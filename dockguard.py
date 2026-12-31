#!/usr/bin/env python3
"""
DockGuard — Zero-dependency Python 3.9+ CLI to lint Dockerfiles & Docker Compose
configs, score container readiness, and pack redacted LLM Container Audit Briefs.

License: MIT
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

__version__ = "1.0.0"

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
SEVERITY_PENALTY = {"LOW": 4, "MEDIUM": 10, "HIGH": 20}

SENSITIVE_KEY_RE = re.compile(
    r"(?:PASS(?:WORD)?|API[_-]?KEY|ACCESS[_-]?TOKEN|AUTH[_-]?TOKEN|PRIVATE[_-]?KEY|"
    r"CLIENT[_-]?SECRET|DB[_-]?PASS|JWT[_-]?SECRET|AWS[_-]?SECRET|SIGNING[_-]?KEY)",
    re.IGNORECASE,
)

PLACEHOLDER_VALUES = {
    "",
    "changeme",
    "change_me",
    "example",
    "placeholder",
    "your_key_here",
    "replace_me",
    "dummy",
    "none",
    "null",
    "false",
    "true",
}

SENSITIVE_PORTS = {"5432", "3306", "6379", "27017", "9200", "5672", "11211"}

IGNORE_RE = re.compile(r"#\s*dockguard:ignore=([A-Za-z0-9_,]+)", re.IGNORECASE)


@dataclass
class Finding:
    file: str
    line: int
    rule_id: str
    severity: str
    message: str
    suggestion: str
    snippet: str = ""

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _extract_ignores(line: str) -> Set[str]:
    match = IGNORE_RE.search(line)
    if not match:
        return set()
    return {item.strip().upper() for item in match.group(1).split(",") if item.strip()}


def _is_ignored(rule_id: str, lines: Sequence[str], line_idx: int) -> bool:
    targets: Set[str] = set()
    if 0 <= line_idx < len(lines):
        targets |= _extract_ignores(lines[line_idx])
    if line_idx - 1 >= 0:
        targets |= _extract_ignores(lines[line_idx - 1])
    return "ALL" in targets or rule_id.upper() in targets


def _is_placeholder(val: str) -> bool:
    cleaned = val.strip().strip('"').strip("'").strip()
    if not cleaned:
        return True
    if cleaned.startswith("$") or "${" in cleaned:
        return True
    lower = cleaned.lower()
    if lower in PLACEHOLDER_VALUES:
        return True
    if lower.startswith("<") and lower.endswith(">"):
        return True
    if "example" in lower or "changeme" in lower or "your_" in lower:
        return True
    return False


def _merge_dockerfile_lines(raw_lines: Sequence[str]) -> List[Tuple[int, str]]:
    """Merge backslash-continued Dockerfile instructions while keeping starting 1-based line numbers."""
    merged: List[Tuple[int, str]] = []
    buf = ""
    start_line = 0
    for idx, raw in enumerate(raw_lines, start=1):
        stripped = raw.rstrip("\r\n")
        if not buf:
            if not stripped.strip() or stripped.lstrip().startswith("#"):
                continue
            start_line = idx
            buf = stripped.strip()
        else:
            buf += " " + stripped.strip()

        if buf.endswith("\\"):
            buf = buf[:-1].rstrip()
        else:
            merged.append((start_line, buf))
            buf = ""
    if buf:
        merged.append((start_line, buf))
    return merged


def lint_dockerfile_text(text: str, file_label: str = "Dockerfile") -> List[Finding]:
    raw_lines = text.splitlines()
    instructions = _merge_dockerfile_lines(raw_lines)
    findings: List[Finding] = []

    stages: List[Dict[str, object]] = []
    stage_aliases: Set[str] = set()

    for line_no, instr in instructions:
        parts = instr.split(None, 1)
        if not parts:
            continue
        cmd = parts[0].upper()
        rest = parts[1].strip() if len(parts) > 1 else ""
        line_idx = line_no - 1

        if cmd == "FROM":
            # Parse optional --platform=... and optional AS alias
            tokens = rest.split()
            image_ref = ""
            alias = ""
            i = 0
            while i < len(tokens):
                tok = tokens[i]
                if tok.startswith("--"):
                    i += 1
                    continue
                if not image_ref:
                    image_ref = tok
                elif tok.upper() == "AS" and i + 1 < len(tokens):
                    alias = tokens[i + 1].lower()
                    i += 1
                i += 1

            current_stage = {
                "line": line_no,
                "image": image_ref,
                "alias": alias,
                "user": None,
                "has_healthcheck": False,
            }
            stages.append(current_stage)
            if alias:
                stage_aliases.add(alias)

            image_lower = image_ref.lower()
            if image_lower and image_lower != "scratch" and image_lower not in stage_aliases:
                has_digest = "@sha256:" in image_lower
                # Strip registry port before checking tag colon
                tail = image_lower.rsplit("/", 1)[-1]
                is_unpinned = (not has_digest) and (":" not in tail or tail.endswith(":latest"))
                if is_unpinned and not _is_ignored("DG001", raw_lines, line_idx):
                    findings.append(
                        Finding(
                            file=file_label,
                            line=line_no,
                            rule_id="DG001",
                            severity="HIGH",
                            message=f"Unpinned base image '{image_ref}' (uses :latest or omits explicit tag/digest).",
                            suggestion="Pin to an explicit version tag or immutable @sha256 digest (e.g., python:3.12-slim).",
                            snippet=instr[:140],
                        )
                    )

        elif cmd == "USER":
            if stages:
                user_val = rest.split()[0].lower() if rest.split() else ""
                stages[-1]["user"] = user_val

        elif cmd == "HEALTHCHECK":
            if stages and not rest.upper().startswith("NONE"):
                stages[-1]["has_healthcheck"] = True

        elif cmd in ("ENV", "ARG"):
            # Handle KEY=VAL pairs or KEY VAL syntax
            pairs: List[Tuple[str, str]] = []
            if "=" in rest:
                for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\"[^\"]*\"|'[^']*'|\S+)", rest):
                    pairs.append((m.group(1), m.group(2)))
            else:
                kv = rest.split(None, 1)
                if len(kv) == 2:
                    pairs.append((kv[0], kv[1]))
            for key, val in pairs:
                if SENSITIVE_KEY_RE.search(key) and not _is_placeholder(val):
                    if not _is_ignored("DG003", raw_lines, line_idx):
                        findings.append(
                            Finding(
                                file=file_label,
                                line=line_no,
                                rule_id="DG003",
                                severity="HIGH",
                                message=f"Hardcoded sensitive value in {cmd} '{key}'.",
                                suggestion="Inject runtime credentials via Docker/Kubernetes runtime env or BuildKit --mount=type=secret.",
                                snippet=f"{cmd} {key}=<REDACTED>",
                            )
                        )

        elif cmd == "RUN":
            if re.search(r"\b(?:curl|wget)\b[^|]*\|\s*(?:sh|bash|zsh)\b", rest, re.IGNORECASE):
                if not _is_ignored("DG004", raw_lines, line_idx):
                    findings.append(
                        Finding(
                            file=file_label,
                            line=line_no,
                            rule_id="DG004",
                            severity="HIGH",
                            message="Remote script piped directly to shell (curl/wget | sh).",
                            suggestion="Download the artifact, verify its SHA-256 checksum, then execute it.",
                            snippet=instr[:140],
                        )
                    )

            if re.search(r"\bapt-get\s+install\b", rest, re.IGNORECASE):
                missing_no_rec = "--no-install-recommends" not in rest
                missing_clean = "/var/lib/apt/lists" not in rest
                if (missing_no_rec or missing_clean) and not _is_ignored("DG006", raw_lines, line_idx):
                    findings.append(
                        Finding(
                            file=file_label,
                            line=line_no,
                            rule_id="DG006",
                            severity="MEDIUM",
                            message="apt-get install missing '--no-install-recommends' or '/var/lib/apt/lists/*' cleanup.",
                            suggestion="Add '--no-install-recommends' and '&& rm -rf /var/lib/apt/lists/*' in the same RUN layer.",
                            snippet=instr[:140],
                        )
                    )

            if re.search(r"\bpip3?\s+install\b", rest, re.IGNORECASE):
                if "--no-cache-dir" not in rest and not _is_ignored("DG007", raw_lines, line_idx):
                    findings.append(
                        Finding(
                            file=file_label,
                            line=line_no,
                            rule_id="DG007",
                            severity="LOW",
                            message="pip install without '--no-cache-dir' inflates image layer size.",
                            suggestion="Pass '--no-cache-dir' to pip install (or set PIP_NO_CACHE_DIR=1).",
                            snippet=instr[:140],
                        )
                    )

        elif cmd == "ADD":
            if not _is_ignored("DG005", raw_lines, line_idx):
                findings.append(
                    Finding(
                        file=file_label,
                        line=line_no,
                        rule_id="DG005",
                        severity="MEDIUM",
                        message="ADD instruction used instead of COPY (implicit archive extraction / remote fetch risk).",
                        suggestion="Prefer COPY for local files, or curl + checksum verification for remote downloads.",
                        snippet=instr[:140],
                    )
                )

    # Check final stage security & reliability
    if stages:
        final_stage = stages[-1]
        final_line = int(final_stage["line"])
        final_idx = final_line - 1
        final_user = final_stage["user"]
        final_image = str(final_stage["image"]).lower()

        if final_image != "scratch":
            if final_user in (None, "", "root", "0", "0:0"):
                if not _is_ignored("DG002", raw_lines, final_idx):
                    findings.append(
                        Finding(
                            file=file_label,
                            line=final_line,
                            rule_id="DG002",
                            severity="HIGH",
                            message="Final container stage runs as root (no non-root USER instruction).",
                            suggestion="Create a dedicated non-root user and switch via 'USER appuser' before CMD/ENTRYPOINT.",
                            snippet=f"FROM {final_stage['image']}",
                        )
                    )

            if not final_stage["has_healthcheck"]:
                if not _is_ignored("DG008", raw_lines, final_idx):
                    findings.append(
                        Finding(
                            file=file_label,
                            line=final_line,
                            rule_id="DG008",
                            severity="LOW",
                            message="Final container stage has no HEALTHCHECK instruction.",
                            suggestion="Add a lightweight HEALTHCHECK (or orchestrator liveness/readiness probe) to detect hung processes.",
                            snippet=f"FROM {final_stage['image']}",
                        )
                    )

    return findings


def lint_compose_text(text: str, file_label: str = "docker-compose.yml") -> List[Finding]:
    """Dependency-free line-aware linter for docker-compose YAML files."""
    raw_lines = text.splitlines()
    findings: List[Finding] = []

    in_services = False
    services_indent = -1
    current_service: Optional[str] = None
    service_indent = -1
    service_start_line = 1
    service_has_restart = False
    in_ports = False
    ports_indent = -1

    def finalize_service() -> None:
        if current_service and not service_has_restart:
            if not _is_ignored("DG012", raw_lines, service_start_line - 1):
                findings.append(
                    Finding(
                        file=file_label,
                        line=service_start_line,
                        rule_id="DG012",
                        severity="MEDIUM",
                        message=f"Compose service '{current_service}' has no explicit 'restart:' policy.",
                        suggestion="Add 'restart: unless-stopped' (or 'on-failure') for resilient service recovery.",
                        snippet=f"{current_service}:",
                    )
                )

    for idx, raw in enumerate(raw_lines):
        line_no = idx + 1
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(raw) - len(raw.lstrip(" "))

        if re.match(r"^services\s*:", stripped) and indent == 0:
            in_services = True
            services_indent = indent
            continue

        if in_services and indent <= services_indent and re.match(r"^[A-Za-z0-9_-]+\s*:", stripped):
            finalize_service()
            in_services = False
            current_service = None
            in_ports = False
            continue

        if not in_services:
            continue

        # Detect service header (direct child of services:)
        if current_service is None or indent <= service_indent:
            svc_match = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*(?:#.*)?$", stripped)
            if svc_match and indent > services_indent:
                finalize_service()
                current_service = svc_match.group(1)
                service_indent = indent
                service_start_line = line_no
                service_has_restart = False
                in_ports = False
                continue

        if current_service is None:
            continue

        # Reset ports block when indentation drops
        if in_ports and indent <= ports_indent and not stripped.startswith("-"):
            in_ports = False

        if re.match(r"^restart\s*:", stripped):
            service_has_restart = True

        if re.match(r"^ports\s*:", stripped):
            in_ports = True
            ports_indent = indent
            continue

        # DG009: privileged: true or docker.sock mount
        if re.search(r"\bprivileged\s*:\s*true\b", stripped, re.IGNORECASE) or "/var/run/docker.sock" in stripped:
            if not _is_ignored("DG009", raw_lines, idx):
                findings.append(
                    Finding(
                        file=file_label,
                        line=line_no,
                        rule_id="DG009",
                        severity="HIGH",
                        message=f"Service '{current_service}' grants privileged mode or mounts docker.sock (host takeover risk).",
                        suggestion="Remove 'privileged: true' and docker.sock bind mounts; grant only minimal Linux capabilities.",
                        snippet=stripped[:140],
                    )
                )

        # DG010: network_mode: host or pid: host
        if re.search(r"\b(?:network_mode|pid)\s*:\s*[\"']?host[\"']?\b", stripped, re.IGNORECASE):
            if not _is_ignored("DG010", raw_lines, idx):
                findings.append(
                    Finding(
                        file=file_label,
                        line=line_no,
                        rule_id="DG010",
                        severity="HIGH",
                        message=f"Service '{current_service}' shares host network or PID namespace.",
                        suggestion="Use an isolated user-defined bridge network instead of host namespace sharing.",
                        snippet=stripped[:140],
                    )
                )

        # DG011: Sensitive DB/cache port exposed on 0.0.0.0 or unqualified host interface
        if in_ports and stripped.startswith("-"):
            port_spec = stripped.lstrip("-").strip().strip('"').strip("'").split("#", 1)[0].strip()
            parts = port_spec.split(":")
            exposed_all = False
            target_port = ""
            if len(parts) == 2:
                # e.g. 5432:5432 -> binds 0.0.0.0 by default
                exposed_all = True
                target_port = parts[1].split("/")[0]
            elif len(parts) == 3 and parts[0] in ("0.0.0.0", ""):
                exposed_all = True
                target_port = parts[2].split("/")[0]
            if exposed_all and target_port in SENSITIVE_PORTS:
                if not _is_ignored("DG011", raw_lines, idx):
                    findings.append(
                        Finding(
                            file=file_label,
                            line=line_no,
                            rule_id="DG011",
                            severity="MEDIUM",
                            message=f"Service '{current_service}' exposes sensitive port {target_port} on all interfaces ({port_spec}).",
                            suggestion=f"Bind to localhost only ('127.0.0.1:{target_port}:{target_port}') or keep internal to the Compose network.",
                            snippet=stripped[:140],
                        )
                    )

        # DG003 inside Compose environment lines
        env_match = re.match(r"^(?:-\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(.+)$", stripped)
        if env_match and not stripped.startswith(("image:", "build:", "ports:", "volumes:", "restart:", "command:")):
            key = env_match.group(1)
            val = env_match.group(2).split("#", 1)[0].strip()
            if SENSITIVE_KEY_RE.search(key) and not _is_placeholder(val):
                if not _is_ignored("DG003", raw_lines, idx):
                    findings.append(
                        Finding(
                            file=file_label,
                            line=line_no,
                            rule_id="DG003",
                            severity="HIGH",
                            message=f"Hardcoded sensitive value '{key}' in Compose service '{current_service}'.",
                            suggestion="Reference '${" + key + "}' from an untracked .env file or Compose secrets.",
                            snippet=f"{key}=<REDACTED>",
                        )
                    )

    finalize_service()
    return findings


def is_dockerfile(path: Path) -> bool:
    name = path.name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def is_compose_file(path: Path) -> bool:
    name = path.name.lower()
    return (
        (name.startswith("docker-compose") or name.startswith("compose"))
        and name.endswith((".yml", ".yaml"))
    )


def discover_targets(paths: Sequence[str]) -> List[Path]:
    found: List[Path] = []
    seen: Set[Path] = set()
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}

    for raw in paths:
        p = Path(raw)
        if p.is_file():
            resolved = p.resolve()
            if resolved not in seen:
                seen.add(resolved)
                found.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if any(part in skip_dirs for part in child.parts):
                    continue
                if child.is_file() and (is_dockerfile(child) or is_compose_file(child)):
                    resolved = child.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        found.append(child)
    return found


def lint_path(path: Path) -> List[Finding]:
    text = path.read_text(encoding="utf-8", errors="replace")
    label = str(path)
    if is_compose_file(path):
        return lint_compose_text(text, file_label=label)
    return lint_dockerfile_text(text, file_label=label)


def compute_score(findings: Sequence[Finding]) -> Tuple[int, str]:
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 5) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85:
        tier = "LOW"
    elif score >= 65:
        tier = "MEDIUM"
    elif score >= 40:
        tier = "HIGH"
    else:
        tier = "CRITICAL"
    return score, tier


def redact_sensitive_text(text: str) -> str:
    """Redact literal values assigned to sensitive keys before packing an LLM brief."""
    out_lines: List[str] = []
    for line in text.splitlines():
        redacted = re.sub(
            r"(\b[A-Za-z_]*?(?:PASS(?:WORD)?|API[_-]?KEY|ACCESS[_-]?TOKEN|AUTH[_-]?TOKEN|PRIVATE[_-]?KEY|CLIENT[_-]?SECRET|DB[_-]?PASS|JWT[_-]?SECRET|AWS[_-]?SECRET|SIGNING[_-]?KEY)[A-Za-z0-9_]*\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)",
            lambda m: m.group(1) + (m.group(2) if _is_placeholder(m.group(2)) else "<REDACTED_BY_DOCKGUARD>"),
            line,
            flags=re.IGNORECASE,
        )
        out_lines.append(redacted)
    return "\n".join(out_lines)


def build_llm_brief(targets: Sequence[Path], findings: Sequence[Finding], max_chars: int = 12000) -> str:
    score, tier = compute_score(findings)
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines: List[str] = [
        "# Container Security & Reliability Audit Brief (DockGuard)",
        "",
        f"- **Files Audited:** {len(targets)}",
        f"- **Readiness Score:** {score}/100 (Risk Tier: `{tier}`)",
        f"- **Findings:** HIGH={counts['HIGH']}, MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}",
        "",
        "## Detected Findings",
        "",
    ]

    if not findings:
        lines.append("- No issues detected by DockGuard static rules.")
    else:
        for f in findings:
            lines.append(
                f"- **[{f.severity}] `{f.rule_id}`** `{f.file}:{f.line}` — {f.message} *(Fix: {f.suggestion})*"
            )

    lines.extend(
        [
            "",
            "## Redacted Container Configs",
            "",
        ]
    )

    body_prefix = "\n".join(lines) + "\n"
    prompt_footer = (
        "\n## LLM Refactoring Instructions\n"
        "1. Refactor the Dockerfile(s) into a minimal, deterministic multi-stage build running as a non-root user.\n"
        "2. Resolve every HIGH and MEDIUM finding above without introducing external build-time secrets.\n"
        "3. Preserve existing application ports, entrypoints, and runtime environment variable contracts.\n"
        "4. Return unified diffs plus a short verification command checklist (`docker build`, `docker run --rm`).\n"
    )

    budget = max(500, max_chars - len(body_prefix) - len(prompt_footer))
    snippets: List[str] = []
    used = 0
    for path in targets:
        raw = path.read_text(encoding="utf-8", errors="replace")
        safe = redact_sensitive_text(raw)
        lang = "yaml" if is_compose_file(path) else "dockerfile"
        block = f"### `{path}`\n```{lang}\n{safe}\n```\n\n"
        if used + len(block) > budget:
            remaining = budget - used - 60
            if remaining > 80:
                snippets.append(f"### `{path}` (truncated)\n```{lang}\n{safe[:remaining]}\n...\n```\n\n")
            break
        snippets.append(block)
        used += len(block)

    return body_prefix + "".join(snippets) + prompt_footer


def format_findings_text(findings: Sequence[Finding], score: int, tier: str) -> str:
    if not findings:
        return f"DockGuard: 0 findings | Readiness Score: {score}/100 ({tier})"
    lines = [f"DockGuard: {len(findings)} finding(s) | Readiness Score: {score}/100 ({tier})", ""]
    for f in findings:
        lines.append(f"[{f.severity}] {f.rule_id} {f.file}:{f.line} — {f.message}")
        lines.append(f"    Fix: {f.suggestion}")
    return "\n".join(lines)


def format_findings_markdown(findings: Sequence[Finding], score: int, tier: str) -> str:
    lines = [
        f"### DockGuard Report — Score `{score}/100` (`{tier}`)",
        "",
        "| Severity | Rule | Location | Message |",
        "| :--- | :--- | :--- | :--- |",
    ]
    if not findings:
        lines.append("| OK | — | — | No container issues detected |")
    else:
        for f in findings:
            lines.append(f"| `{f.severity}` | `{f.rule_id}` | `{f.file}:{f.line}` | {f.message} |")
    return "\n".join(lines)


def _should_fail(findings: Sequence[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = SEVERITY_RANK[fail_on.upper()]
    return any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings)


def main(argv: Optional[Sequence[str]] = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(
        prog="dockguard",
        description="Zero-dependency Python 3.9+ CLI to lint Dockerfiles/Compose, score readiness, and pack LLM Audit Briefs.",
    )
    parser.add_argument("--version", action="version", version=f"dockguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_lint = sub.add_parser("lint", help="Lint Dockerfiles and Docker Compose files")
    p_lint.add_argument("paths", nargs="*", default=["."], help="Files or directories to scan")
    p_lint.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p_lint.add_argument("--fail-on", choices=["none", "low", "medium", "high"], default="high")

    p_score = sub.add_parser("score", help="Compute 0-100 Container Readiness Score")
    p_score.add_argument("paths", nargs="*", default=["."], help="Files or directories to scan")
    p_score.add_argument("--format", choices=["text", "json"], default="text")
    p_score.add_argument("--min-score", type=int, default=0, help="Exit 1 if score is below this threshold")

    p_brief = sub.add_parser("brief", help="Generate redacted, token-budgeted LLM Container Audit Brief")
    p_brief.add_argument("paths", nargs="*", default=["."], help="Files or directories to audit")
    p_brief.add_argument("--max-chars", type=int, default=12000, help="Maximum brief size in characters")
    p_brief.add_argument("--output", "-o", default="", help="Write brief to file instead of stdout")

    args = parser.parse_args(argv)
    targets = discover_targets(args.paths)

    all_findings: List[Finding] = []
    for target in targets:
        all_findings.extend(lint_path(target))

    score, tier = compute_score(all_findings)

    if args.command == "lint":
        if args.format == "json":
            payload = {
                "version": __version__,
                "files_scanned": [str(t) for t in targets],
                "score": score,
                "risk_tier": tier,
                "findings": [f.to_dict() for f in all_findings],
            }
            print(json.dumps(payload, indent=2))
        elif args.format == "markdown":
            print(format_findings_markdown(all_findings, score, tier))
        else:
            print(format_findings_text(all_findings, score, tier))
        return 1 if _should_fail(all_findings, args.fail_on) else 0

    if args.command == "score":
        if args.format == "json":
            print(
                json.dumps(
                    {
                        "files_scanned": len(targets),
                        "findings_count": len(all_findings),
                        "score": score,
                        "risk_tier": tier,
                    },
                    indent=2,
                )
            )
        else:
            print(f"Container Readiness Score: {score}/100 ({tier}) across {len(targets)} file(s), {len(all_findings)} finding(s).")
        return 1 if score < args.min_score else 0

    if args.command == "brief":
        brief_md = build_llm_brief(targets, all_findings, max_chars=args.max_chars)
        if args.output:
            Path(args.output).write_text(brief_md, encoding="utf-8")
            print(f"Wrote LLM Container Audit Brief ({len(brief_md)} chars) to {args.output}")
        else:
            print(brief_md)
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

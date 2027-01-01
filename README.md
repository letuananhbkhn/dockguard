# DockGuard — Zero-Dependency Dockerfile & Compose Linter + LLM Audit Brief

**DockGuard** is a single-file, zero-dependency Python 3.9+ CLI that catches high-risk container misconfigurations in `Dockerfile` and `docker-compose.yml` before they reach production—and packs a redacted, token-budgeted **LLM Container Audit Brief** for fast, safe refactoring.

## Benchmark & Footprint (Verified)

| Metric | Measured Result |
| :--- | :--- |
| **Single-File Size** | **`28.2 KB`** (`724` lines of pure Python 3.9+ stdlib) |
| **External Dependencies** | **`0`** (no `pip install`, no Docker daemon required) |
| **Cold-Start + Workload** | **`81.7 ms`** median (lint Dockerfile + 20-service `docker-compose.yml`, 5 runs on Python 3.13) |
| **Network / Telemetry** | **`0 bytes`** (100% local offline execution) |

> Part of the **Zero-Dependency Python Dev & SRE Suite** — get the [Pro Kit ($9)](https://letuananhbkhn.gumroad.com/l/ruynlm) or the **[Complete 8-in-1 All-Access Pro Bundle ($42 — save $30)](https://letuananhbkhn.gumroad.com/l/mbztl)**.

- **Zero dependencies:** Pure Python 3.9+ standard library (`re`, `json`, `argparse`, `pathlib`). No `pip install`, no Docker daemon required.
- **12 deterministic rules (`DG001`–`DG012`):** Catches `:latest`/unpinned base images, root containers, hardcoded `ENV`/`ARG` keys, `curl | sh`, `ADD` misuse, bloated `apt-get`/`pip` layers, missing `HEALTHCHECK`, `privileged: true` / `docker.sock`, host namespaces, exposed DB ports (`0.0.0.0:5432`), and missing Compose `restart:` policies.
- **Inline suppressions:** `# dockguard:ignore=DG001,DG008` right above or on the line.
- **CI-ready:** Text, JSON, and Markdown PR comment output + `--fail-on high|medium|low` and `--min-score`.
- **LLM-ready:** `dockguard brief` redacts sensitive literals automatically before packing a concise Markdown brief for Claude, ChatGPT, or Gemini.

## Quick Start

```bash
# 1. Lint all Dockerfiles & docker-compose files in the current repo
python3 dockguard.py lint . --fail-on high

# 2. Output a Markdown table for GitHub/GitLab PR comments
python3 dockguard.py lint Dockerfile docker-compose.yml --format markdown

# 3. Compute a 0–100 Container Readiness Score
python3 dockguard.py score . --min-score 80

# 4. Generate a redacted LLM Container Audit Brief
python3 dockguard.py brief . --max-chars 12000 -o container-audit-brief.md
```

## Rules Reference

| Rule | Severity | Target | What It Catches |
| :--- | :---: | :--- | :--- |
| `DG001` | `HIGH` | Dockerfile | Unpinned base image (`:latest` or omitted tag/digest) |
| `DG002` | `HIGH` | Dockerfile | Final stage runs as `root` (no non-root `USER`) |
| `DG003` | `HIGH` | Both | Hardcoded sensitive value in `ENV`, `ARG`, or Compose `environment` |
| `DG004` | `HIGH` | Dockerfile | Remote script piped to shell (`curl \| sh`, `wget \| bash`) |
| `DG005` | `MEDIUM` | Dockerfile | `ADD` used instead of `COPY` |
| `DG006` | `MEDIUM` | Dockerfile | `apt-get install` missing `--no-install-recommends` or `/var/lib/apt/lists/*` cleanup |
| `DG007` | `LOW` | Dockerfile | `pip install` without `--no-cache-dir` |
| `DG008` | `LOW` | Dockerfile | Final stage missing `HEALTHCHECK` |
| `DG009` | `HIGH` | Compose | `privileged: true` or `/var/run/docker.sock` bind mount |
| `DG010` | `HIGH` | Compose | `network_mode: host` or `pid: host` |
| `DG011` | `MEDIUM` | Compose | Database/cache port (`5432`, `3306`, `6379`, `27017`, `9200`) bound to `0.0.0.0` |
| `DG012` | `MEDIUM` | Compose | Service missing explicit `restart:` policy |

## Run Unit Tests

```bash
python3 -m unittest test_dockguard.py -v
```

## Pro Kit & Full Zero-Dependency Python Dev Suite

The core CLI (`dockguard.py`, `test_dockguard.py`) is **100% open-source (MIT)**.  
Need ready-to-drop GitHub Actions / GitLab CI workflows, a Container Hardening Checklist, and **10 Production Container Hardening & Multi-Stage Playbooks**?

- **DockGuard Pro Kit ($9):** https://letuananhbkhn.gumroad.com/l/ruynlm
- **Complete 6-in-1 Ultimate Pro Bundle ($34 — Repo2Context, EnvGuard, DiffBrief, LogLens, SqlCheck, CronWatch):** https://letuananhbkhn.gumroad.com/l/wuwqpk

## License

MIT License — see [LICENSE](LICENSE).

#!/usr/bin/env python3
"""Unit tests for DockGuard v1.0.0 (stdlib unittest only)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import dockguard


class TestDockGuard(unittest.TestCase):
    def test_clean_multistage_dockerfile_passes(self) -> None:
        df = """
FROM python:3.12-slim AS builder
WORKDIR /app
RUN pip install --no-cache-dir -r requirements.txt

FROM python:3.12-slim
WORKDIR /app
RUN useradd -m appuser
COPY --from=builder /usr/local /usr/local
COPY . .
USER appuser
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["python", "app.py"]
"""
        findings = dockguard.lint_dockerfile_text(df, "Dockerfile")
        self.assertEqual(findings, [])
        score, tier = dockguard.compute_score(findings)
        self.assertEqual(score, 100)
        self.assertEqual(tier, "LOW")

    def test_unpinned_latest_root_and_pipe_shell(self) -> None:
        df = """
FROM ubuntu:latest
RUN curl -sSL https://example.com/install.sh | bash
RUN apt-get update && apt-get install -y git
RUN pip install flask
ADD https://example.com/app.tar.gz /app/
CMD ["python", "app.py"]
"""
        findings = dockguard.lint_dockerfile_text(df, "Dockerfile")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("DG001", rule_ids)
        self.assertIn("DG002", rule_ids)
        self.assertIn("DG004", rule_ids)
        self.assertIn("DG005", rule_ids)
        self.assertIn("DG006", rule_ids)
        self.assertIn("DG007", rule_ids)
        self.assertIn("DG008", rule_ids)

    def test_hardcoded_env_value_detected_and_placeholder_ignored(self) -> None:
        df = """
FROM python:3.12-slim
ENV API_KEY=live_9988776655443322
ENV DB_PASSWORD=${DB_PASSWORD}
ENV AUTH_TOKEN=changeme
USER 1000
HEALTHCHECK CMD true
"""
        findings = dockguard.lint_dockerfile_text(df, "Dockerfile")
        dg003 = [f for f in findings if f.rule_id == "DG003"]
        self.assertEqual(len(dg003), 1)
        self.assertIn("API_KEY", dg003[0].message)
        self.assertNotIn("live_9988776655443322", dg003[0].snippet)

    def test_inline_suppression_works(self) -> None:
        df = """
# dockguard:ignore=DG001,DG002,DG008
FROM alpine:latest
CMD ["sh"]
"""
        findings = dockguard.lint_dockerfile_text(df, "Dockerfile")
        self.assertEqual(findings, [])

    def test_scratch_final_stage_skips_root_and_healthcheck(self) -> None:
        df = """
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY . .

FROM scratch
COPY --from=build /src/app /app
ENTRYPOINT ["/app"]
"""
        findings = dockguard.lint_dockerfile_text(df, "Dockerfile")
        self.assertEqual(findings, [])

    def test_compose_security_and_port_exposure(self) -> None:
        compose = """
services:
  db:
    image: postgres:16-alpine
    privileged: true
    network_mode: host
    ports:
      - "5432:5432"
    environment:
      - DB_PASSWORD=super_unsafe_literal_99
"""
        findings = dockguard.lint_compose_text(compose, "docker-compose.yml")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("DG003", rule_ids)
        self.assertIn("DG009", rule_ids)
        self.assertIn("DG010", rule_ids)
        self.assertIn("DG011", rule_ids)
        self.assertIn("DG012", rule_ids)

    def test_compose_localhost_binding_and_restart_passes(self) -> None:
        compose = """
services:
  db:
    image: postgres:16-alpine
    restart: unless-stopped
    ports:
      - "127.0.0.1:5432:5432"
    environment:
      - DB_PASSWORD=${DB_PASSWORD}
"""
        findings = dockguard.lint_compose_text(compose, "docker-compose.yml")
        self.assertEqual(findings, [])

    def test_brief_redacts_sensitive_values_and_respects_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            df_path = Path(tmp) / "Dockerfile"
            df_path.write_text(
                "FROM python:3.12-slim\nENV API_KEY=prod_xyz_123456789\nCMD [\"python\"]\n",
                encoding="utf-8",
            )
            findings = dockguard.lint_path(df_path)
            brief = dockguard.build_llm_brief([df_path], findings, max_chars=2500)
            self.assertIn("<REDACTED_BY_DOCKGUARD>", brief)
            self.assertNotIn("prod_xyz_123456789", brief)
            self.assertLessEqual(len(brief), 2600)

    def test_cli_json_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            df_path = Path(tmp) / "Dockerfile"
            df_path.write_text("FROM ubuntu:latest\nCMD [\"bash\"]\n", encoding="utf-8")

            rc_fail = dockguard.main(["lint", str(df_path), "--format", "json", "--fail-on", "high"])
            self.assertEqual(rc_fail, 1)

            rc_ok = dockguard.main(["lint", str(df_path), "--format", "markdown", "--fail-on", "none"])
            self.assertEqual(rc_ok, 0)

            rc_score = dockguard.main(["score", str(df_path), "--format", "json", "--min-score", "90"])
            self.assertEqual(rc_score, 1)


if __name__ == "__main__":
    unittest.main()

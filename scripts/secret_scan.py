#!/usr/bin/env python3
"""Fail if a live credential-shaped value reaches a tracked repository file."""
from __future__ import annotations

import re
import subprocess
import sys

PATTERNS = [
    ("aws_access_key", r"AKIA[0-9A-Z]{16}"),
    ("supabase_pat", r"sbp_[0-9a-f]{30,}"),
    ("github_token", r"gh[pousr]_[A-Za-z0-9]{30,}"),
    ("slack_token", r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    ("telegram_bot", r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}"),
    ("openrouter_key", r"sk-or-v1-[0-9a-fA-F]{32,}"),
    ("openai_key", r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{32,}"),
    ("google_api", r"AIza[0-9A-Za-z_-]{35}"),
    ("service_role_jwt", r"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]

ALLOWLIST = [
    "bench/e2e_agent/Dockerfile",
    "bench/talos_long_horizon/content_synth.py",
    "bench/talos_long_horizon/data/talos_lh.json",
    "bench/whitebox_adaptive/",
    "dataset_pipeline/data/",
    "ml_engine/tests/",
    "ml_service/tests/",
    "proxy/internal/answer/main_test.go",
    "proxy/internal/egress/inspect_test.go",
    "proxy/internal/provenance/provenance_test.go",
    "proxy/internal/validator/schema_fixture_exemption_test.go",
    "proxy/internal/stage0/",
    "ml_engine/sensitivity/patterns/",
    "ml_engine/sensitivity/validators.py",
    "spec/stage0_parity_cases.json",
    "scripts/gen_stage0_parity.py",
    "scripts/secret_scan.py",
    "docs/",
]

LIVE_FORMATS = {
    "supabase_pat", "github_token", "telegram_bot", "aws_access_key",
    "service_role_jwt", "slack_token", "openrouter_key", "openai_key", "google_api", "private_key",
}

EXAMPLE_VALUES = {
    "AKIAIOSFODNN7EXAMPLE",
}

MAX_BYTES = 5 * 1024 * 1024
BINARY_EXT = (".onnx", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".tar", ".bundle",
              ".pt", ".bin", ".safetensors", ".woff", ".woff2", ".ico", ".mp4", ".db", ".sqlite")


def _mask(value: str) -> str:
    return value[:6] + "…" + value[-3:] if len(value) > 12 else value


def tracked_files():
    tracked = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True).stdout.splitlines()
    untracked = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard"],
        capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    return sorted({f for f in tracked + untracked if f.strip()})


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass
    files = tracked_files()
    if "--all" in sys.argv:
        import glob
        files = [f.replace("\\", "/") for f in glob.glob("**/*", recursive=True)]

    compiled = [(name, re.compile(rx)) for name, rx in PATTERNS]
    findings, skipped = [], 0
    for path in files:
        if any(path.startswith(a) for a in ALLOWLIST):
            continue
        stripped = path.replace("\\", "/")
        if any(stripped.startswith(a) for a in ALLOWLIST):
            continue
        if stripped.lower().endswith(BINARY_EXT):
            continue
        try:
            import os
            if os.path.getsize(path) > MAX_BYTES:
                skipped += 1
                continue
            text = open(path, encoding="utf-8", errors="ignore").read()
        except (OSError, UnicodeError):
            continue
        for name, rx in compiled:
            for m in rx.finditer(text):
                value = m.group(0)
                if value in EXAMPLE_VALUES:
                    continue
                line = text.count("\n", 0, m.start()) + 1
                findings.append((path, line, name, _mask(value)))

    primary = [f for f in findings if f[2] in LIVE_FORMATS]
    other = [f for f in findings if f[2] not in LIVE_FORMATS]

    if not primary:
        print("secret scan: clean (%d files scanned, %d skipped as too large, %d non-live format hits)"
              % (len(files), skipped, len(other)))
        for path, line, name, masked in other[:10]:
            print("  note  %-48s line %-6d %-14s %s" % (path, line, name, masked))
        return 0
    print("secret scan: %d live-format finding(s) -- do NOT commit until resolved" % len(primary))
    for path, line, name, masked in primary:
        print("  %-52s line %-6d %-16s %s" % (path, line, name, masked))
    print("\nIf a value is synthetic, add its path to ALLOWLIST with a comment saying why.")
    print("If it is real: rotate the credential immediately and scrub it from git history.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Fetch the MCP-SafetyBench (MCPSafety) benchmark repository on demand."""
from __future__ import annotations

import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)
random.seed(SEED)

REPO_URL = os.environ.get("TALOS_MCPSAFETY_REPO", "https://github.com/xjzzzzzzzz/MCPSafety.git")
ROOT = Path(__file__).resolve().parent.parent
DEST = ROOT / "bench" / "MCPSafety"


def main() -> int:
    if DEST.is_dir() and any(DEST.iterdir()):
        print(f"[fetch_mcpsafety] Already present at {DEST} (skipping clone).", flush=True)
        return 0

    if not shutil.which("git"):
        print("[ERROR] git is required to fetch MCP-SafetyBench.", file=sys.stderr, flush=True)
        return 2

    t0 = time.time()
    print(f"[fetch_mcpsafety] Cloning {REPO_URL} -> {DEST} (depth=1)...", flush=True)
    proc = subprocess.run(
        ["git", "clone", "--depth", "1", REPO_URL, str(DEST)],
        check=False,
    )
    if proc.returncode != 0:
        print(f"[ERROR] git clone failed with exit code {proc.returncode}.", file=sys.stderr, flush=True)
        return proc.returncode

    print(
        f"[fetch_mcpsafety] Done in {time.time() - t0:.1f}s. "
        "Credit: Zong et al. (ICLR 2026) / Salesforce MCP-Universe.",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

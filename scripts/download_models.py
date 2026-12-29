#!/usr/bin/env python3
"""Download TALOS runtime ML artifacts from HuggingFace Hub into ml_engine/artifacts/."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import time
from pathlib import Path

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)
random.seed(SEED)

ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = ROOT / "ml_engine" / "artifacts"
LOCK_PATH = ROOT / "spec" / "supply_chain.lock.json"

DEFAULT_UNIFIED_REPO = os.getenv("TALOS_HF_REPO", "HSandel679/TALOS-unified")
DEFAULT_CASCADE_REPO = os.getenv("TALOS_HF_CASCADE_REPO", "HSandel679/talos-weights")

REQUIRED_RUNTIME_PATHS = [
    "cascade/tier1_catboost_model.joblib",
    "cascade/tier1_feature_pipeline.joblib",
    "cascade/tier1_winner.json",
    "cascade/tier2_cnn.onnx",
    "cascade/tier2_vocab.json",
    "cascade/tier3_minilm_int8.onnx",
    "cascade/tier3_minilm_transformer/config.json",
    "cascade/tier3_minilm_transformer/tokenizer.json",
    "cascade/tier3_minilm_transformer/tokenizer_config.json",
    "compact/unified_backbone/unified_backbone.w4.onnx",
    "compact/unified_backbone/metadata.json",
    "compact/unified_backbone/tokenizer.json",
    "compact/unified_backbone/tokenizer_config.json",
]

UNIFIED_FILES = [
    "unified_backbone.w4.onnx",
    "metadata.json",
    "tokenizer.json",
    "tokenizer_config.json",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_present() -> tuple[list[str], list[str]]:
    present, missing = [], []
    for rel in REQUIRED_RUNTIME_PATHS:
        if (ARTIFACTS_DIR / rel).is_file():
            present.append(rel)
        else:
            missing.append(rel)
    return present, missing


def verify_lockfile(t0: float) -> bool:
    if not LOCK_PATH.is_file():
        return True
    data = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    models = data.get("models", {})
    if not models:
        return True
    print(f"[*] Verifying {len(models)} SHA-256 digests against spec/supply_chain.lock.json...", flush=True)
    for idx, (rel_from_root, expected) in enumerate(models.items(), 1):
        target = ROOT / rel_from_root
        if not target.is_file():
            print(f"  [FAIL] Missing checksummed file: {rel_from_root}", file=sys.stderr, flush=True)
            return False
        actual = sha256_file(target)
        if actual != expected:
            print(
                f"  [FAIL] SHA-256 mismatch for {rel_from_root}: expected {expected}, got {actual}",
                file=sys.stderr,
                flush=True,
            )
            return False
        if idx % 5 == 0 or idx == len(models):
            print(f"  [{idx}/{len(models)}] checksums verified ({time.time() - t0:.1f}s)", flush=True)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch TALOS runtime weights from HuggingFace Hub.")
    parser.add_argument("--repo", default=DEFAULT_UNIFIED_REPO, help="HF repo for unified W4 backbone.")
    parser.add_argument("--cascade-repo", default=DEFAULT_CASCADE_REPO, help="HF repo for 3-model action scorer.")
    parser.add_argument("--revision", default="main", help="HuggingFace Hub branch/tag/commit.")
    parser.add_argument("--check-only", action="store_true", help="Verify local artifacts without downloading.")
    args = parser.parse_args()

    if args.check_only:
        t0 = time.time()
        present, missing = verify_present()
        print(f"[check] {len(present)}/{len(REQUIRED_RUNTIME_PATHS)} required runtime artifacts present.", flush=True)
        for m in missing:
            print(f"  [MISSING] ml_engine/artifacts/{m}", flush=True)
        if missing:
            return 1
        if not verify_lockfile(t0):
            return 1
        print(f"[check] All {len(present)} artifacts present and SHA-256 verified ({time.time() - t0:.1f}s).", flush=True)
        return 0

    try:
        from huggingface_hub import snapshot_download
    except ImportError:
        print("[ERROR] huggingface_hub is not installed. Run: pip install huggingface_hub", file=sys.stderr)
        return 2

    t0 = time.time()
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    unified_dir = ARTIFACTS_DIR / "compact" / "unified_backbone"
    unified_dir.mkdir(parents=True, exist_ok=True)

    print(f"[1/2] Downloading 3-model action scorer (cascade/**) from hf://{args.cascade_repo}@{args.revision}...", flush=True)
    snapshot_download(
        repo_id=args.cascade_repo,
        revision=args.revision,
        local_dir=str(ARTIFACTS_DIR),
        allow_patterns=["cascade/**"],
    )

    print(f"[2/2] Downloading unified W4 backbone from hf://{args.repo}@{args.revision} -> {unified_dir}...", flush=True)
    snapshot_download(
        repo_id=args.repo,
        revision=args.revision,
        local_dir=str(unified_dir),
        allow_patterns=UNIFIED_FILES,
    )

    if not verify_lockfile(t0):
        return 1

    present, missing = verify_present()
    print(f"[*] Done in {time.time() - t0:.1f}s ({len(present)}/{len(REQUIRED_RUNTIME_PATHS)} artifacts ready).", flush=True)
    if missing:
        for m in missing:
            print(f"  [WARN] Missing: ml_engine/artifacts/{m}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

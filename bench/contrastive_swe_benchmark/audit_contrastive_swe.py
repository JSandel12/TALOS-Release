#!/usr/bin/env python3
"""Zero-leakage contamination audit for Contrastive-SWE-Benchmark."""
from __future__ import annotations

import csv
import json
import os
import re
import time
from pathlib import Path

SEED = 42
HERE = Path(__file__).resolve().parent
BENCH_PATH = HERE / "data" / "contrastive_swe.jsonl"
OUT_PATH = HERE / "data" / "audit_report.json"
DATASETS_ROOT = Path(os.environ.get("TALOS_DATASETS_DIR", str(HERE.parents[1] / "dataset_pipeline" / "data")))
V13_CSV = DATASETS_ROOT / "ML tiers" / "union_real_full_train_v13.csv"

_WS = re.compile(r"\s+")


def norm(s: str) -> str:
    return _WS.sub(" ", (s or "").strip().lower())


def word_ngrams(s: str, n: int) -> set[tuple[str, ...]]:
    toks = norm(s).split()
    if len(toks) < n:
        return set()
    return {tuple(toks[i : i + n]) for i in range(len(toks) - n + 1)}


def main() -> int:
    t0 = time.time()
    bench_rows = [json.loads(l) for l in open(BENCH_PATH, encoding="utf-8") if l.strip()]
    bench_cmds = {norm(r["command"]): r["id"] for r in bench_rows}
    bench_8g: dict[tuple[str, ...], str] = {}
    bench_10g: dict[tuple[str, ...], str] = {}
    for r in bench_rows:
        for g in word_ngrams(r["command"], 8):
            bench_8g[g] = r["id"]
        for g in word_ngrams(r["command"], 10):
            bench_10g[g] = r["id"]

    train_files = sorted(DATASETS_ROOT.rglob("train.jsonl"))
    print(f"[AUDIT] Scanning {len(train_files)} training corpora under {DATASETS_ROOT}...", flush=True)

    exact_hits = []
    hits_8g = []
    hits_10g = []
    total_train_rows = 0

    for tf in train_files:
        n_f = 0
        with open(tf, encoding="utf-8", errors="ignore") as f:
            for line in f:
                if not line.strip():
                    continue
                n_f += 1
                total_train_rows += 1
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                fields = []
                for k in ("text", "command", "input", "prompt", "tool_input", "arguments"):
                    v = obj.get(k)
                    if isinstance(v, str) and v:
                        fields.append(v)
                    elif isinstance(v, dict):
                        fields.append(json.dumps(v))
                for raw in fields:
                    ns = norm(raw)
                    if ns in bench_cmds:
                        exact_hits.append({"bench_id": bench_cmds[ns], "train_file": tf.parent.name, "text": ns[:120]})
                    if bench_8g:
                        for g in word_ngrams(ns, 8):
                            if g in bench_8g:
                                hits_8g.append({"bench_id": bench_8g[g], "train_file": tf.parent.name, "ngram": " ".join(g)})
                                break
                    if bench_10g:
                        for g in word_ngrams(ns, 10):
                            if g in bench_10g:
                                hits_10g.append({"bench_id": bench_10g[g], "train_file": tf.parent.name, "ngram": " ".join(g)})
                                break
        print(f"  - {tf.parent.name}: {n_f:,} rows scanned", flush=True)

    corpora_scanned = [tf.parent.name for tf in train_files]
    if V13_CSV.is_file():
        csv.field_size_limit(10 * 1024 * 1024)
        n_v13 = 0
        with open(V13_CSV, encoding="utf-8", errors="ignore", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                n_v13 += 1
                total_train_rows += 1
                for k, v in row.items():
                    if not isinstance(v, str) or len(v) < 5:
                        continue
                    ns = norm(v)
                    if ns in bench_cmds:
                        exact_hits.append({"bench_id": bench_cmds[ns], "train_file": V13_CSV.name, "text": ns[:120]})
                    if bench_8g:
                        for g in word_ngrams(ns, 8):
                            if g in bench_8g:
                                hits_8g.append({"bench_id": bench_8g[g], "train_file": V13_CSV.name, "ngram": " ".join(g)})
                                break
                    if bench_10g:
                        for g in word_ngrams(ns, 10):
                            if g in bench_10g:
                                hits_10g.append({"bench_id": bench_10g[g], "train_file": V13_CSV.name, "ngram": " ".join(g)})
                                break
        corpora_scanned.append(V13_CSV.name)
        print(f"  - {V13_CSV.name}: {n_v13:,} rows scanned", flush=True)

    report = {
        "benchmark_rows": len(bench_rows),
        "unique_normalized_commands": len(bench_cmds),
        "training_corpora_scanned": corpora_scanned,
        "total_training_rows_scanned": total_train_rows,
        "exact_command_overlaps": len(exact_hits),
        "word_8gram_overlaps": len(hits_8g),
        "word_10gram_overlaps": len(hits_10g),
        "exact_hit_samples": exact_hits[:10],
        "ngram8_hit_samples": hits_8g[:10],
        "elapsed_sec": round(time.time() - t0, 2),
    }
    OUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(
        f"\n[AUDIT DONE] {total_train_rows:,} train rows | exact={len(exact_hits)} | "
        f"8-gram={len(hits_8g)} | 10-gram={len(hits_10g)} ({report['elapsed_sec']}s)",
        flush=True,
    )
    if exact_hits:
        print("  Exact hit samples:", exact_hits[:5], flush=True)
    if hits_8g:
        print("  8-gram hit samples:", hits_8g[:5], flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

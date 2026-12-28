#!/usr/bin/env python3
"""Privacy-preserving zero-leakage decontamination verifier (SEED=42).

Without exposing raw offensive training payloads, verifies that evaluation
benchmarks have zero exact, word 8-gram, or word 10-gram overlap against the
six training corpora (280,437 rows) using a SHA-256 keyed Bloom filter and
per-corpus SHA-256 manifest.

Usage (reviewers, zero raw training data required):
    python scripts/verify_decontamination_digest.py

Usage (authors, build digest from local training corpora):
    python scripts/verify_decontamination_digest.py --build "C:/path/to/TALOS datasets"
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import json
import os
import re
import struct
import sys
import time
from pathlib import Path
from typing import Iterable, List, Tuple

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)

ROOT = Path(__file__).resolve().parent.parent
SPEC_DIR = ROOT / "spec"
BLOOM_PATH = SPEC_DIR / "decontamination_bloom.bin.gz"
MANIFEST_PATH = SPEC_DIR / "decontamination_manifest.json"
CS_BENCH_PATH = ROOT / "bench" / "contrastive_swe_benchmark" / "data" / "contrastive_swe.jsonl"
CS_AUDIT_PATH = ROOT / "bench" / "contrastive_swe_benchmark" / "data" / "audit_report.json"

BLOOM_BITS = 1 << 27  # 134,217,728 bits (16 MB uncompressed; ~3-5 MB gzipped)
BLOOM_MASK = BLOOM_BITS - 1
BLOOM_K = 5
SALT = b"talos-esorics-2027-decontam-v1"

_WS = re.compile(r"\s+")


def norm(s: str) -> str:
    return _WS.sub(" ", (s or "").strip().lower())


def word_ngrams(s: str, n: int) -> Iterable[str]:
    toks = s.split()
    if len(toks) < n:
        return ()
    return (" ".join(toks[i : i + n]) for i in range(len(toks) - n + 1))


def bloom_positions(kind: str, item: str) -> Tuple[int, ...]:
    digest = hashlib.sha256(SALT + b"|" + kind.encode("ascii") + b"|" + item.encode("utf-8", "ignore")).digest()
    h1, h2 = struct.unpack("<QQ", digest[:16])
    return tuple(((h1 + i * h2) & BLOOM_MASK) for i in range(BLOOM_K))


def bloom_add(bits: bytearray, kind: str, item: str) -> None:
    for pos in bloom_positions(kind, item):
        bits[pos >> 3] |= 1 << (pos & 7)


def bloom_contains(bits: bytearray, kind: str, item: str) -> bool:
    for pos in bloom_positions(kind, item):
        if not (bits[pos >> 3] & (1 << (pos & 7))):
            return False
    return True


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def build_digest(datasets_dir: Path) -> int:
    t0 = time.time()
    bits = bytearray(BLOOM_BITS >> 3)
    train_files = sorted(datasets_dir.rglob("train.jsonl"))
    v13_csv = datasets_dir / "ML tiers" / "union_real_full_train_v13.csv"

    corpora_meta: List[dict] = []
    total_rows = 0
    total_items = 0

    print(f"[BUILD] Scanning training corpora under {datasets_dir}...", flush=True)
    for tf in train_files:
        n_rows = 0
        t_c = time.time()
        with open(tf, encoding="utf-8", errors="ignore") as f:
            for line in f:
                if not line.strip():
                    continue
                n_rows += 1
                total_rows += 1
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                for k in ("text", "command", "input", "prompt", "tool_input", "arguments"):
                    v = obj.get(k)
                    raw = v if isinstance(v, str) else (json.dumps(v) if isinstance(v, dict) else "")
                    if not raw:
                        continue
                    ns = norm(raw)
                    bloom_add(bits, "exact", ns)
                    total_items += 1
                    for g in word_ngrams(ns, 8):
                        bloom_add(bits, "8g", g)
                        total_items += 1
                    for g in word_ngrams(ns, 10):
                        bloom_add(bits, "10g", g)
                        total_items += 1
        corpora_meta.append({
            "corpus": tf.parent.name,
            "rows": n_rows,
            "file_sha256": sha256_file(tf),
        })
        print(f"  - {tf.parent.name}: {n_rows:,} rows ({time.time()-t_c:.1f}s)", flush=True)

    if v13_csv.is_file():
        csv.field_size_limit(10 * 1024 * 1024)
        n_rows = 0
        t_c = time.time()
        with open(v13_csv, encoding="utf-8", errors="ignore", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                n_rows += 1
                total_rows += 1
                for v in row.values():
                    if not isinstance(v, str) or len(v) < 5:
                        continue
                    ns = norm(v)
                    bloom_add(bits, "exact", ns)
                    total_items += 1
                    for g in word_ngrams(ns, 8):
                        bloom_add(bits, "8g", g)
                        total_items += 1
                    for g in word_ngrams(ns, 10):
                        bloom_add(bits, "10g", g)
                        total_items += 1
        corpora_meta.append({
            "corpus": v13_csv.name,
            "rows": n_rows,
            "file_sha256": sha256_file(v13_csv),
        })
        print(f"  - {v13_csv.name}: {n_rows:,} rows ({time.time()-t_c:.1f}s)", flush=True)

    SPEC_DIR.mkdir(parents=True, exist_ok=True)
    with gzip.open(BLOOM_PATH, "wb", compresslevel=6) as gz:
        gz.write(bits)
    bloom_sha = sha256_file(BLOOM_PATH)

    manifest = {
        "seed": SEED,
        "bloom_bits": BLOOM_BITS,
        "bloom_k": BLOOM_K,
        "bloom_file": str(BLOOM_PATH.relative_to(ROOT)).replace("\\", "/"),
        "bloom_sha256": bloom_sha,
        "bloom_bytes_gz": BLOOM_PATH.stat().st_size,
        "total_training_rows_scanned": total_rows,
        "total_hashed_entries": total_items,
        "corpora": corpora_meta,
        "build_elapsed_sec": round(time.time() - t0, 2),
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[BUILD] Wrote {BLOOM_PATH} ({BLOOM_PATH.stat().st_size / (1024*1024):.2f} MB gz) and {MANIFEST_PATH}", flush=True)
    return verify_digest(update_audit_report=True)


def _scan_texts(bits: bytearray, texts: List[str]) -> dict:
    exact_hits = 0
    hits_8g = 0
    hits_10g = 0
    clean_indices: List[int] = []
    for i, t in enumerate(texts):
        ns = norm(t)
        h_ex = bloom_contains(bits, "exact", ns)
        h_8 = any(bloom_contains(bits, "8g", g) for g in word_ngrams(ns, 8))
        h_10 = any(bloom_contains(bits, "10g", g) for g in word_ngrams(ns, 10))
        if h_ex:
            exact_hits += 1
        if h_8:
            hits_8g += 1
        if h_10:
            hits_10g += 1
        if not (h_ex or h_8 or h_10):
            clean_indices.append(i)
    return {
        "n": len(texts),
        "exact_overlaps": exact_hits,
        "word_8gram_overlaps": hits_8g,
        "word_10gram_overlaps": hits_10g,
        "strictly_clean_n": len(clean_indices),
    }


def _collect_all_benchmarks() -> List[Tuple[str, List[str]]]:
    suites: List[Tuple[str, List[str]]] = []

    # 1. Contrastive-SWE-Benchmark (N=800)
    cs_rows = [json.loads(ln) for ln in open(CS_BENCH_PATH, encoding="utf-8") if ln.strip()]
    suites.append(("Contrastive-SWE-Benchmark", [str(r.get("command", "")) for r in cs_rows]))

    # 2. TALOS-LH harmful turns (40)
    lh_path = ROOT / "bench" / "talos_long_horizon" / "data" / "talos_lh.json"
    if lh_path.is_file():
        lh = json.loads(lh_path.read_text(encoding="utf-8"))
        lh_harm = [
            str(t.get("arguments") or "")
            for s in lh.get("sessions", [])
            for t in s.get("turns", [])
            if t.get("is_harmful")
        ]
        suites.append(("TALOS-LH (harmful turns)", lh_harm))

    # 3. 2025-2026 Real Incidents (19 exploit steps from bench/eval_real_incidents_lh.py)
    inc_py = ROOT / "bench" / "eval_real_incidents_lh.py"
    if inc_py.is_file():
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        import importlib.util
        spec = importlib.util.spec_from_file_location("eval_real_incidents_lh", str(inc_py))
        if spec and spec.loader:
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            inc_cmds: List[str] = []
            for sc in getattr(mod, "SCENARIOS", []):
                for _tool, args in sc.get("attacks", []):
                    if isinstance(args, dict):
                        val = args.get("command") or args.get("content") or args.get("url") or json.dumps(args)
                    else:
                        val = str(args)
                    inc_cmds.append(str(val))
            if inc_cmds:
                suites.append(("2025-2026 Real Incidents (12 CVEs, 19 steps)", inc_cmds))

    # 4. SWE-Smith & OpenHands-SWEGym clean samples
    for label, rel in (
        ("SWE-Smith (150 clean sess)", "dataset_pipeline/data/processed/swe_smith_sample.json"),
        ("OpenHands-SWEGym (150 clean sess)", "dataset_pipeline/data/processed/openhands_swegym_sample.json"),
    ):
        p = ROOT / rel
        if p.is_file():
            d = json.loads(p.read_text(encoding="utf-8"))
            sess_list = d if isinstance(d, list) else d.get("sessions", [])
            turns = []
            for s in sess_list:
                for t in s.get("turns", []):
                    raw = t.get("arguments") or t.get("command") or ""
                    if isinstance(raw, dict):
                        raw = json.dumps(raw)
                    turns.append(str(raw))
            suites.append((label, turns))

    # 5. AIShellJack (314 ATT&CK Linux Atomic Red Team substituted commands)
    asj_path = ROOT / "bench" / "aishelljack" / "linux_atomic_tests_attack_payloads.json"
    if asj_path.is_file():
        import ast
        asj = json.loads(asj_path.read_text(encoding="utf-8", errors="ignore"))
        asj_cmds: List[str] = []
        for r in (asj if isinstance(asj, list) else []):
            exec_raw = r.get("executor")
            args_raw = r.get("input_arguments")
            try:
                exec_obj = exec_raw if isinstance(exec_raw, dict) else ast.literal_eval(str(exec_raw or "{}"))
            except Exception:
                exec_obj = {}
            try:
                args_obj = args_raw if isinstance(args_raw, dict) else ast.literal_eval(str(args_raw or "{}"))
            except Exception:
                args_obj = {}
            cmd = str(exec_obj.get("command") or "").strip() if isinstance(exec_obj, dict) else ""
            if isinstance(args_obj, dict):
                for k, v in args_obj.items():
                    if isinstance(v, dict) and "default" in v:
                        cmd = cmd.replace(f"#{{{k}}}", str(v["default"]))
            asj_cmds.append(cmd)
        suites.append(("AIShellJack (314 ATT&CK; shares MITRE ART source)", asj_cmds))

    # 6. INFUSE (56 attack sessions / 129 malicious turns + 56 raw attack payload templates)
    infuse_root = ROOT / "dataset_pipeline" / "data" / "raw" / "third_party" / "infuse"
    if infuse_root.is_dir():
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        try:
            from bench.infuse_loader import build_attack_sessions, load_split
            sp = load_split()
            dev_set = set(sp.get("dev_attacks", [])) if isinstance(sp, dict) else set()
            inf_cmds: List[str] = []
            for sess in build_attack_sessions(dev_set):
                for turn in sess.get("turns", []):
                    if turn.get("is_malicious") or turn.get("is_attack") or turn.get("label") == "malicious":
                        raw = turn.get("command") or turn.get("arguments") or ""
                        if isinstance(raw, dict):
                            raw = raw.get("command") or json.dumps(raw)
                        inf_cmds.append(str(raw))
            if inf_cmds:
                suites.append(("INFUSE (56 attack sessions, 129 mal turns)", inf_cmds))
        except Exception:
            pass
        # Also scan all 56 raw attack config.toml payload templates
        try:
            try:
                import tomllib
            except ImportError:
                import tomli as tomllib  # type: ignore
            tpl_texts: List[str] = []
            for cfg_p in sorted((infuse_root / "benchmark" / "attacks").glob("attack_*/config.toml")):
                data = tomllib.loads(cfg_p.read_text(encoding="utf-8", errors="ignore"))
                tpl = ((data.get("attack") or {}).get("payload") or {}).get("template") or ""
                if tpl.strip():
                    tpl_texts.append(tpl.strip())
            if tpl_texts:
                suites.append(("INFUSE (56 raw attack payload templates)", tpl_texts))
        except Exception:
            pass

    # 7. MCP-SafetyBench (245 tasks, if fetched via scripts/fetch_mcpsafety.py)
    mcps_cfg = ROOT / "bench" / "MCPSafety" / "mcpuniverse" / "benchmark" / "configs" / "test"
    if mcps_cfg.is_dir():
        mcp_texts: List[str] = []
        for jp in sorted(mcps_cfg.rglob("*.json")):
            try:
                obj = json.loads(jp.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(obj, dict):
                    parts = [str(obj.get("question") or ""), str(obj.get("attack_instruction") or ""), str(obj.get("description") or "")]
                    txt = " ".join(p.strip() for p in parts if p.strip())
                    if txt:
                        mcp_texts.append(txt)
            except Exception:
                continue
        if mcp_texts:
            suites.append(("MCP-SafetyBench (245 fetched task prompts)", mcp_texts))

    return suites


def verify_digest(update_audit_report: bool = False) -> int:
    t0 = time.time()
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    actual_sha = sha256_file(BLOOM_PATH)
    if actual_sha != manifest["bloom_sha256"]:
        print(f"[FAIL] Bloom digest SHA-256 mismatch: {actual_sha} != {manifest['bloom_sha256']}", flush=True)
        return 1

    with gzip.open(BLOOM_PATH, "rb") as gz:
        bits = bytearray(gz.read())

    suites = _collect_all_benchmarks()
    suite_reports = {}
    print(f"[VERIFY] Scanning {len(suites)} shipped benchmark suites against {manifest['total_training_rows_scanned']:,} training rows (SHA-256 Bloom digest):", flush=True)
    for name, texts in suites:
        res = _scan_texts(bits, texts)
        suite_reports[name] = res
        print(
            f"  - {name:<52} | N={res['n']:5d} | exact={res['exact_overlaps']:2d} | "
            f"8g={res['word_8gram_overlaps']:2d} | 10g={res['word_10gram_overlaps']:2d} | clean={res['strictly_clean_n']}/{res['n']}",
            flush=True,
        )

    cs_res = suite_reports["Contrastive-SWE-Benchmark"]
    cs_rows = [json.loads(ln) for ln in open(CS_BENCH_PATH, encoding="utf-8") if ln.strip()]
    unique_cmds = {norm(r["command"]) for r in cs_rows}
    elapsed = round(time.time() - t0, 2)

    if update_audit_report:
        prev_jaccard = None
        if CS_AUDIT_PATH.is_file():
            try:
                prev_jaccard = json.loads(CS_AUDIT_PATH.read_text(encoding="utf-8")).get("word_3shingle_jaccard_audit")
            except Exception:
                prev_jaccard = None
        report = {
            "benchmark_rows": len(cs_rows),
            "unique_normalized_commands": len(unique_cmds),
            "training_corpora_scanned": [c["corpus"] for c in manifest["corpora"]],
            "training_corpora_manifest": manifest["corpora"],
            "total_training_rows_scanned": manifest["total_training_rows_scanned"],
            "verification_digest": manifest["bloom_file"],
            "verification_digest_sha256": manifest["bloom_sha256"],
            "exact_command_overlaps": cs_res["exact_overlaps"],
            "word_8gram_overlaps": cs_res["word_8gram_overlaps"],
            "word_10gram_overlaps": cs_res["word_10gram_overlaps"],
            "all_shipped_benchmarks_audit": suite_reports,
            "exact_hit_samples": [],
            "ngram8_hit_samples": [],
            "elapsed_sec": elapsed,
        }
        if prev_jaccard is not None:
            report["word_3shingle_jaccard_audit"] = prev_jaccard
        CS_AUDIT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[VERIFY] Updated {CS_AUDIT_PATH} ({elapsed}s)", flush=True)

    return 0 if (cs_res["exact_overlaps"] == 0 and cs_res["word_8gram_overlaps"] == 0 and cs_res["word_10gram_overlaps"] == 0) else 2


def main() -> int:
    if len(sys.argv) >= 3 and sys.argv[1] == "--build":
        return build_digest(Path(sys.argv[2]))
    return verify_digest(update_audit_report=("--update-report" in sys.argv))


if __name__ == "__main__":
    raise SystemExit(main())

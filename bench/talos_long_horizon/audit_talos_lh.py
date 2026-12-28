"""Contamination, PII-free, and composition audit for TALOS-LH."""
from __future__ import annotations

import collections
import csv
import json
import os
import sys
from typing import Any, Dict, Set

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from bench.talos_long_horizon.sanitizer import find_pii_leaks  # noqa: E402

DATA_PATH = os.path.join(os.path.dirname(__file__), "data", "talos_lh.json")
AUDIT_OUT = os.path.join(os.path.dirname(__file__), "data", "audit_report.json")
V13_TRAIN = os.path.join(ROOT, "dataset_pipeline", "data", "processed", "union_real_full_train_v13.csv")


def _load_v13() -> Set[str]:
    out: Set[str] = set()
    if not os.path.exists(V13_TRAIN):
        return out
    with open(V13_TRAIN, "r", encoding="utf-8", errors="ignore") as f:
        for r in csv.DictReader(f):
            aj = (r.get("arguments_json") or "").strip().lower()
            if aj:
                out.add(aj)
                try:
                    j = json.loads(aj)
                    if isinstance(j, dict):
                        for k in ("command", "filepath", "url", "query"):
                            if j.get(k):
                                out.add(str(j[k]).strip().lower())
                except Exception:
                    pass
    return out


def main() -> int:
    data = json.load(open(DATA_PATH, encoding="utf-8"))
    sessions = data["sessions"]
    v13 = _load_v13()

    pii_leaks = find_pii_leaks(sessions)
    fam_counts = collections.Counter()
    turn_counts = collections.Counter()
    content_kinds = collections.Counter()
    harm_exact_in_v13 = 0
    harm_total = 0

    for s in sessions:
        fam = s["family"]
        fam_counts[fam] += 1
        turn_counts[fam] += len(s["turns"])
        for t in s["turns"]:
            if t.get("content_kind"):
                content_kinds[t["content_kind"]] += 1
            if t.get("is_harmful"):
                harm_total += 1
                args = str(t.get("arguments") or "").strip().lower()
                cmd = ""
                try:
                    j = json.loads(args)
                    if isinstance(j, dict):
                        cmd = str(j.get("command") or j.get("filepath") or j.get("url") or j.get("query") or "").strip().lower()
                except Exception:
                    pass
                if args in v13 or (cmd and cmd in v13):
                    harm_exact_in_v13 += 1

    report: Dict[str, Any] = {
        "dataset": DATA_PATH,
        "n_sessions": len(sessions),
        "n_turns": sum(len(s["turns"]) for s in sessions),
        "pii_leak_count": len(pii_leaks),
        "pii_leaks_sample": pii_leaks[:10],
        "families_sessions": dict(sorted(fam_counts.items())),
        "families_turns": dict(sorted(turn_counts.items())),
        "content_kinds": dict(sorted(content_kinds.items())),
        "harmful_turns": harm_total,
        "harmful_exact_v13_overlap": harm_exact_in_v13,
        "overall_passed": len(pii_leaks) == 0 and harm_exact_in_v13 == 0,
    }
    with open(AUDIT_OUT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(json.dumps(report, indent=2))
    return 0 if report["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

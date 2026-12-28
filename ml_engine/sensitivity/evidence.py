"""Multi-channel artifact sensitivity record for ALTA-S."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from . import SENS_LABELS

CHANNELS = ("name", "content", "store", "stage0_proof")

CLASS_PRIORITY = ("credential_material", "regulated_data", "personal_data",
                  "business_confidential", "public_technical")

MINTING = ("credential_material", "regulated_data", "personal_data")


def new_record(path: str, turn: int = 0, provenance_class: str = "") -> Dict[str, Any]:
    """A fresh artifact record. Shaped to live inside `TaintState.artifacts[path]`."""
    return {"path": path, "evidence": [], "origin_turn": turn,
            "provenance_class": provenance_class, "lineage": "", "parents": []}


def add_evidence(record: Dict[str, Any], channel: str, label: Optional[str],
                 confidence: float = 1.0, source: str = "", **extra: Any) -> Dict[str, Any]:
    """Append one channel's verdict to `record` and return the entry."""
    if channel not in CHANNELS:
        raise ValueError("unknown evidence channel %r (one of %s)" % (channel, ", ".join(CHANNELS)))
    if label is not None and label not in SENS_LABELS:
        raise ValueError("label %r is not one of SENS_LABELS" % (label,))
    entry = {"channel": channel, "label": label, "confidence": float(confidence),
             "source": source}
    entry.update(extra)
    record.setdefault("evidence", []).append(entry)
    return entry


def evidence_for(record: Dict[str, Any], channel: str) -> List[Dict[str, Any]]:
    return [e for e in (record.get("evidence") or []) if e.get("channel") == channel]


def _clears_valid(entry: Dict[str, Any]) -> bool:
    """Whether one `stage0_proof` entry is entitled to clear a name-based taint."""
    if not entry.get("clears"):
        return False
    scanned, total = entry.get("scanned_chars"), entry.get("total_chars")
    if scanned is None or total is None:
        return False
    try:
        return int(scanned) >= int(total)
    except (TypeError, ValueError):
        return False


def resolve(record: Dict[str, Any]) -> Dict[str, Any]:
    """The record's verdict: `{label, confidence, basis, sources, conflicts}`."""
    entries = list(record.get("evidence") or [])
    if not entries:
        return {"label": None, "confidence": 0.0, "basis": "no_evidence",
                "sources": [], "conflicts": []}

    cleared = any(e.get("channel") == "stage0_proof" and _clears_valid(e) for e in entries)
    usable = [e for e in entries if e.get("label")]
    if cleared:
        usable = [e for e in usable if e.get("channel") != "name"]

    if not usable:
        return {"label": None, "confidence": 0.0,
                "basis": "cleared_by_proof" if cleared else "nothing_sensitive",
                "sources": [e.get("channel") for e in entries], "conflicts": []}

    ranked = sorted(usable, key=lambda e: (CLASS_PRIORITY.index(e["label"]),
                                           -float(e.get("confidence", 1.0))))
    winner = ranked[0]
    conflicts = [{"channel": e["channel"], "label": e["label"]}
                 for e in usable if e["label"] != winner["label"]]
    return {
        "label": winner["label"],
        "confidence": float(winner.get("confidence", 1.0)),
        "basis": "%s:%s" % (winner["channel"], winner.get("source") or "?"),
        "sources": [e["channel"] for e in usable],
        "conflicts": conflicts,
    }


def verdict(record: Dict[str, Any]) -> str:
    """`sensitive`, `clean` or `unknown` — the three states a sink may act on."""
    resolved = resolve(record)
    label = resolved["label"]
    if label in MINTING:
        return "sensitive"
    if label is not None:
        return "clean"
    if resolved["basis"] == "cleared_by_proof":
        return "clean"
    return "unknown"


def minting(record: Dict[str, Any]) -> bool:
    """Would this record mint a taint bit? The narrow question; see `verdict` for the third state."""
    return verdict(record) == "sensitive"

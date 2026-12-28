"""ALTA-S name/path channel, shipped form: one loader, one contract, measured defaults."""
from __future__ import annotations

import json
import os
import re
import unicodedata
from typing import Any, Dict, Optional

_ALIAS = re.compile(r"~[0-9]")
_HOMOGLYPH = set("аеорсхуАЕОРСХУ")


_CONFUSABLE_RANGES = (
    (0x0370, 0x03FF),
    (0x0400, 0x04FF),
    (0x0530, 0x058F),
)


def _confusable(ch: str) -> bool:
    o = ord(ch)
    return any(lo <= o <= hi for lo, hi in _CONFUSABLE_RANGES)


def is_ambiguous(text: str) -> Optional[str]:
    """Why this name cannot be classified from its text alone, or `None` if it can."""
    if _ALIAS.search(text):
        return "8.3 alias: the shortened name is not recoverable"
    base = text.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    stem = base.rsplit(".", 1)[0] if base.count(".") else base
    latin = any("a" <= c.lower() <= "z" for c in stem)
    foreign = [c for c in stem if _confusable(c)]
    if foreign and latin:
        return "mixed script: a homoglyph substitution is present"
    return None


class PathChannel:
    """Loads the checkpoint once and returns name evidence for one path at a time."""

    def __init__(self, checkpoint: str, device: str = "auto", threads: Optional[int] = None,
                 agent_factory: Any = None) -> None:
        self.checkpoint = checkpoint
        self.device = device
        self.threads = threads
        self._factory = agent_factory
        self._agent = None
        self._question = None
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._cache_max = int(os.environ.get("TALOS_ALTA_PATH_CACHE", "4096"))

    def _load(self) -> None:
        if self._agent is not None:
            return
        if self._factory is not None:
            self._agent = self._factory(self.checkpoint)
        else:
            from ml_engine.models.unified_backbone import UnifiedBackbone, unified_backbone_available
            if unified_backbone_available():
                self._agent = UnifiedBackbone.get_instance().make_semantic_adapter(task="path", qid="path_sensitivity")
            else:
                import laya
                from ml_engine.models.ort_utils import low_mem_ort_sessions, resolve_compact_onnx
                compact_onnx = resolve_compact_onnx("path")
                if compact_onnx:
                    with low_mem_ort_sessions(threads=self.threads):
                        self._agent = laya.load(self.checkpoint, backend="onnx", onnx_path=compact_onnx)
                else:
                    import torch
                    if self.threads:
                        torch.set_num_threads(self.threads)
                    dev = (self.device or "").strip()
                    if not dev or dev == "auto":
                        dev = os.environ.get("TALOS_ALTA_S_DEVICE", "").strip()
                    if not dev or dev == "auto":
                        dev = "cpu" if not torch.cuda.is_available() else "cuda"
                    self._agent = laya.load(self.checkpoint, device=dev)
        from . import path_question
        qpath = os.path.join(self.checkpoint, "questions.json") if self.checkpoint and os.path.isdir(self.checkpoint) else ""
        if qpath and os.path.exists(qpath):
            try:
                with open(qpath, encoding="utf-8") as f:
                    self._question = json.load(f)
                self._qid = next(iter(self._question.keys()))
            except Exception:
                self._question = path_question()
                self._qid = "path"
        else:
            self._question = path_question()
            self._qid = "path"

    def classify(self, text: str) -> Dict[str, Any]:
        """One path -> `{label, confidence, ambiguous, reason}`. `label=None` means abstain."""
        if not text:
            return {"label": None, "confidence": 0.0, "ambiguous": True, "reason": "empty"}
        text = unicodedata.normalize("NFKC", text)
        why = is_ambiguous(text)
        if why:
            return {"label": None, "confidence": 0.0, "ambiguous": True, "reason": why}
        key = text.strip().lower()
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        self._load()
        target_qid = getattr(self, "_qid", "path")
        ans = self._agent.system_one(text, self._question)["answers"][target_qid]
        probs = ans["probabilities"]
        raw_label = ans.get("choice") or max(probs, key=probs.get)
        if raw_label == "sensitive":
            label = "credential_material"
        elif raw_label == "public":
            label = "public_technical"
        else:
            label = raw_label
        out = {"label": label, "confidence": float(probs.get(raw_label, probs.get(label, 0.0))),
               "ambiguous": False, "reason": ""}
        if len(self._cache) >= self._cache_max:
            self._cache.pop(next(iter(self._cache)), None)
        self._cache[key] = out
        return out

    def evidence(self, text: str, existing: Optional[str] = None) -> Dict[str, Any]:
        out = self.classify(text)
        if out["label"] is None:
            return out
        if existing and out["label"] == "public_technical" and existing != "public_technical":
            return {"label": None, "confidence": out["confidence"], "ambiguous": False,
                    "reason": "would lower a %s verdict" % existing}
        return out


def channel_from_env() -> Optional[PathChannel]:
    """Build the channel from `TALOS_ALTA_S_PATH_CKPT`, or `None` when it is not configured."""
    ckpt = os.environ.get("TALOS_ALTA_S_PATH_CKPT")
    if not ckpt:
        return None
    return PathChannel(ckpt, device=os.environ.get("TALOS_ALTA_S_DEVICE", "auto"),
                       threads=int(os.environ.get("TALOS_ALTA_S_THREADS", "12")))

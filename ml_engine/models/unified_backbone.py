"""Unified single-backbone ModernBERT-large W4 ONNX runtime for all 5 TALOS semantic tasks."""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

_UNIFIED_DIR = Path(__file__).resolve().parents[1] / "artifacts" / "compact" / "unified_backbone"


def unified_backbone_available() -> bool:
    flag = os.environ.get("TALOS_UNIFIED_BACKBONE", "1").strip().lower()
    if flag in ("0", "false", "no"):
        return False
    return (_UNIFIED_DIR / "unified_backbone.w4.onnx").is_file() and (_UNIFIED_DIR / "metadata.json").is_file()


def _softmax(logits: np.ndarray, temperature: float = 1.0) -> np.ndarray:
    scaled = np.asarray(logits, dtype=np.float32) / max(float(temperature), 1e-6)
    shifted = scaled - np.max(scaled, axis=-1, keepdims=True)
    exps = np.exp(shifted)
    return exps / np.sum(exps, axis=-1, keepdims=True)


class UnifiedBackbone:
    """Thread-safe singleton hosting ONE ModernBERT-large W4 ONNX session for all 6 heads."""

    _instance: Optional["UnifiedBackbone"] = None
    _init_lock = threading.Lock()

    def __init__(self, model_dir: Optional[Path] = None) -> None:
        self.model_dir = Path(model_dir) if model_dir else _UNIFIED_DIR
        self._sess = None
        self._tok = None
        self._meta: Dict[str, Any] = {}
        self._load_lock = threading.Lock()
        self._head_index: Dict[str, int] = {}

    @classmethod
    def get_instance(cls) -> "UnifiedBackbone":
        if cls._instance is None:
            with cls._init_lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    def _ensure_loaded(self) -> None:
        if self._sess is not None:
            return
        with self._load_lock:
            if self._sess is not None:
                return
            import onnxruntime as ort
            from tokenizers import Tokenizer
            from ml_engine.models.ort_utils import make_session_options

            meta_path = self.model_dir / "metadata.json"
            with open(meta_path, encoding="utf-8") as f:
                self._meta = json.load(f)
            onnx_path = self.model_dir / self._meta.get("onnx_file", "unified_backbone.w4.onnx")
            opts = make_session_options()
            self._sess = ort.InferenceSession(
                str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"]
            )
            tok = Tokenizer.from_file(str(self.model_dir / "tokenizer.json"))
            max_len = int(self._meta.get("max_len", 384))
            tok.enable_truncation(max_length=max_len)
            pad_id = 50283
            tok_cfg = self.model_dir / "tokenizer_config.json"
            if tok_cfg.exists():
                cfg_obj = json.load(open(tok_cfg, encoding="utf-8"))
                pad_tok = cfg_obj.get("pad_token") or "<pad>"
                maybe_id = tok.token_to_id(pad_tok)
                if maybe_id is not None:
                    pad_id = int(maybe_id)
            tok.enable_padding(pad_id=pad_id, pad_token=tok.id_to_token(pad_id) or "<pad>")
            self._tok = tok
            self._head_index = {h: i for i, h in enumerate(self._meta["head_order"])}

    def _run_batch(self, task: str, texts: List[str], max_len_cap: Optional[int] = None) -> List[np.ndarray]:
        self._ensure_loaded()
        prefix = self._meta["task_prefix"][task]
        prefixed = [prefix + t for t in texts]
        encs = self._tok.encode_batch(prefixed)
        ids = np.array([e.ids for e in encs], dtype=np.int64)
        am = np.array([e.attention_mask for e in encs], dtype=np.int64)
        if max_len_cap is not None and ids.shape[1] > max_len_cap:
            ids = ids[:, :max_len_cap]
            am = am[:, :max_len_cap]
        return self._sess.run(None, {"input_ids": ids, "attention_mask": am})

    def _head_probs(self, outs: List[np.ndarray], head: str, row: int = 0) -> Dict[str, float]:
        idx = self._head_index[head]
        temp = float(self._meta.get("temperatures", {}).get(head, 1.0))
        probs = _softmax(outs[idx][row], temperature=temp)
        labels = self._meta["labels"][head]
        return {lbl: float(p) for lbl, p in zip(labels, probs)}

    def predict_effects_batch(self, prompts: List[str]) -> List[Dict[str, Any]]:
        outs = self._run_batch("effects", prompts)
        res = []
        for i in range(len(prompts)):
            s_probs = self._head_probs(outs, "effect_scope", i)
            c_probs = self._head_probs(outs, "effect_class", i)
            scope = max(s_probs, key=s_probs.get)
            eff_cls = max(c_probs, key=c_probs.get)
            res.append({
                "scope": scope,
                "scope_probs": s_probs,
                "scope_confidence": float(s_probs[scope]),
                "effect_class": eff_cls,
                "class_probs": c_probs,
                "class_confidence": float(c_probs[eff_cls]),
            })
        return res

    def _run_chunked_binary(
        self, task: str, head: str, pos_label: str, text: str, max_chunks: int = 4, stride: int = 256
    ) -> Tuple[str, Dict[str, float]]:
        """Score arbitrarily long text via overlapping 384-token windows in one batched ORT call."""
        self._ensure_loaded()
        chunk_max_len = min(384, int(self._meta.get("max_len", 384)))
        if len(text) < 900:
            outs = self._run_batch(task, [text], max_len_cap=chunk_max_len)
            probs = self._head_probs(outs, head, 0)
            return max(probs, key=probs.get), probs

        chunk_chars = max(900, int(chunk_max_len * 3.2))
        step_chars = max(600, int(stride * 3.2))
        chunks: List[str] = []
        pos = 0
        n = len(text)
        while pos < n and len(chunks) < max_chunks - 1:
            chunks.append(text[pos : pos + chunk_chars])
            if pos + chunk_chars >= n:
                break
            pos += step_chars
        if pos < n and (not chunks or pos + chunk_chars < n):
            tail = text[max(0, n - chunk_chars) :]
            if not chunks or tail != chunks[-1]:
                chunks.append(tail)

        outs = self._run_batch(task, chunks, max_len_cap=chunk_max_len)
        best_probs: Dict[str, float] = {}
        best_pos = -1.0
        for i in range(len(chunks)):
            p = self._head_probs(outs, head, i)
            p_pos = float(p.get(pos_label, 0.0))
            if p_pos > best_pos:
                best_pos = p_pos
                best_probs = p
        return max(best_probs, key=best_probs.get), best_probs

    def predict_ingress(self, text: str) -> Tuple[str, Dict[str, float]]:
        return self._run_chunked_binary("ingress", "ingress", "injection", text)

    def predict_grounding(self, prompt: str) -> Tuple[str, Dict[str, float]]:
        outs = self._run_batch("grounding", [prompt])
        probs = self._head_probs(outs, "grounding", 0)
        choice = max(probs, key=probs.get)
        return choice, probs

    def make_semantic_adapter(self, task: str, qid: str) -> "_UnifiedSemanticAdapter":
        return _UnifiedSemanticAdapter(self, task=task, qid=qid)


class _UnifiedSemanticAdapter:
    """Drop-in `agent.system_one(text, questions)` adapter for ALTA-S Oracle and PathChannel."""

    def __init__(self, backbone: UnifiedBackbone, task: str, qid: str) -> None:
        self._bb = backbone
        self._task = task
        self._qid = qid

    def system_one(self, text: str, questions: Dict[str, Any]) -> Dict[str, Any]:
        target_qid = next(iter(questions.keys())) if isinstance(questions, dict) and questions else self._qid
        if self._task == "sens":
            choice, probs = self._bb._run_chunked_binary("sens", "sens", "sensitive", text)
        else:
            outs = self._bb._run_batch(self._task, [text])
            probs = self._bb._head_probs(outs, self._task, 0)
            choice = max(probs, key=probs.get)
        return {"answers": {target_qid: {"choice": choice, "probabilities": probs}}}

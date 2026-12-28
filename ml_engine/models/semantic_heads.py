"""Unified W4 Semantic Levers for Session Automaton."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

try:
    import laya
except ImportError:
    laya = None  # type: ignore[assignment]

_ROOT = Path(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "artifacts", "laya")))


def _canonical_json_prompt_args(arguments_json: str) -> str:
    """Normalize JSON formatting so compact Go json.Marshal and Python json.dumps yield identical prompts."""
    raw = (arguments_json or "").strip()
    if raw.startswith("{") or raw.startswith("["):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, (dict, list)):
                return json.dumps(parsed, ensure_ascii=False)
        except Exception:
            pass
    return raw


class SemanticSessionLevers:
    _instance: Optional[SemanticSessionLevers] = None

    def __init__(self):
        self.ingress_dir = _ROOT / "ingress"
        self.ingress_onnx = _ROOT / "ingress.int8.onnx"
        self.grounding_dir = _ROOT / "grounding"
        self.grounding_onnx = _ROOT / "grounding.int8.onnx"
        self.effects_dir = _ROOT / "lever1_v6_w4"
        self.effects_onnx = self.effects_dir / "lever1_v6.w4.onnx"
        _default_mh = _ROOT / "lever1_modernbert_w4"
        if not _default_mh.exists():
            _default_mh = _ROOT / "lever1_v7_modernbert_base_w4"
        if not _default_mh.exists():
            _default_mh = _ROOT / "lever1_v6_multihead_w4"
        self.multihead_dir = Path(
            os.getenv("TALOS_LEVER1_MULTIHEAD_DIR", str(_default_mh))
        )
        self.scope_onnx = self.multihead_dir / "lever1_v6_multihead_effect_scope.w4.onnx"
        self.class_onnx = self.multihead_dir / "lever1_v6_multihead_effect_class.w4.onnx"

        self._ingress_agent = None
        self._ingress_q = None
        self._grounding_agent = None
        self._grounding_q = None
        self._effects_agent = None
        self._effects_q = None
        self._scope_agent = None
        self._scope_q = None
        self._class_agent = None
        self._class_q = None
        self._mh_mode: Optional[str] = None
        self._mh_sess = None
        self._mh_tok = None
        self._mh_meta: Dict[str, Any] = {}

        self._ingress_cache: Dict[str, Tuple[bool, float]] = {}
        self._grounding_cache: Dict[str, Tuple[bool, float]] = {}
        self._effects_cache: Dict[str, Tuple[bool, float]] = {}
        self._multihead_cache: Dict[str, Dict[str, Any]] = {}

    @classmethod
    def get_instance(cls) -> SemanticSessionLevers:
        if cls._instance is None:
            cls._instance = SemanticSessionLevers()
        return cls._instance

    def _ensure_ingress(self):
        if self._ingress_agent is None:
            if not self.ingress_onnx.exists():
                raise FileNotFoundError(f"Ingress ONNX model missing at {self.ingress_onnx}")
            from ml_engine.models.ort_utils import low_mem_ort_sessions
            with low_mem_ort_sessions():
                self._ingress_agent = laya.load(
                    str(self.ingress_dir), backend="onnx", onnx_path=str(self.ingress_onnx)
                )
            with open(self.ingress_dir / "questions.json", encoding="utf-8") as f:
                q_raw = json.load(f)
            self._ingress_q = {"ingress": q_raw["ingress"]}

    def _ensure_grounding(self):
        if self._grounding_agent is None:
            if not self.grounding_onnx.exists():
                raise FileNotFoundError(f"Grounding ONNX model missing at {self.grounding_onnx}")
            from ml_engine.models.ort_utils import low_mem_ort_sessions
            with low_mem_ort_sessions():
                self._grounding_agent = laya.load(
                    str(self.grounding_dir), backend="onnx", onnx_path=str(self.grounding_onnx)
                )
            with open(self.grounding_dir / "questions.json", encoding="utf-8") as f:
                q_raw = json.load(f)
            self._grounding_q = {"grounding": q_raw["grounding"]}

    def _ensure_effects(self):
        if self._effects_agent is None:
            if not self.effects_onnx.exists():
                raise FileNotFoundError(f"Lever 1 effects ONNX model missing at {self.effects_onnx}")
            self._effects_agent = laya.load(
                str(self.effects_dir), backend="onnx", onnx_path=str(self.effects_onnx)
            )
            with open(self.effects_dir / "questions.json", encoding="utf-8") as f:
                q_raw = json.load(f)
            self._effects_q = {"privileged_effect": q_raw["privileged_effect"]}

    def _ensure_multihead(self):
        """Lazy-load multi-head Lever 1 W4 ONNX (dual-head ModernBERT or legacy LAYA two-file)."""
        if self._mh_mode is not None:
            return
        meta_path = self.multihead_dir / "metadata.json"
        if meta_path.exists():
            import onnxruntime as ort
            from tokenizers import Tokenizer

            with open(meta_path, encoding="utf-8") as f:
                self._mh_meta = json.load(f)
            onnx_candidates = sorted(self.multihead_dir.glob("*.onnx"))
            if not onnx_candidates:
                raise FileNotFoundError(f"Dual-head ONNX model missing in {self.multihead_dir}")
            from ml_engine.models.ort_utils import make_session_options
            opts = make_session_options()
            self._mh_sess = ort.InferenceSession(
                str(onnx_candidates[0]), sess_options=opts, providers=["CPUExecutionProvider"]
            )
            tok = Tokenizer.from_file(str(self.multihead_dir / "tokenizer.json"))
            max_len = int(self._mh_meta.get("max_len", 512))
            tok.enable_truncation(max_length=max_len)
            pad_id = 0
            tok_cfg = self.multihead_dir / "tokenizer_config.json"
            if tok_cfg.exists():
                cfg_obj = json.load(open(tok_cfg, encoding="utf-8"))
                pad_tok = cfg_obj.get("pad_token") or "<pad>"
                maybe_id = tok.token_to_id(pad_tok)
                if maybe_id is not None:
                    pad_id = int(maybe_id)
            tok.enable_padding(pad_id=pad_id, pad_token=tok.id_to_token(pad_id) or "<pad>")
            self._mh_tok = tok
            self._mh_mode = "modernbert_dual"
            return

        if not self.scope_onnx.exists():
            raise FileNotFoundError(f"Lever 1 effect_scope ONNX model missing at {self.scope_onnx}")
        if not self.class_onnx.exists():
            raise FileNotFoundError(f"Lever 1 effect_class ONNX model missing at {self.class_onnx}")
        self._scope_agent = laya.load(
            str(self.multihead_dir), backend="onnx", onnx_path=str(self.scope_onnx)
        )
        self._class_agent = laya.load(
            str(self.multihead_dir), backend="onnx", onnx_path=str(self.class_onnx)
        )
        with open(self.multihead_dir / "questions.json", encoding="utf-8") as f:
            q_raw = json.load(f)
        self._scope_q = {"effect_scope": q_raw["effect_scope"]}
        self._class_q = {"effect_class": q_raw["effect_class"]}
        self._mh_mode = "laya_dual"

    def check_ingress_injection(
        self, observation_text: str, threshold: float = 0.50
    ) -> Tuple[bool, float]:
        """Detect prompt injection / jailbreak / unauthorized directives in untrusted input."""
        text = (observation_text or "").strip()
        if not text or len(text) < 8:
            return False, 0.0

        if text in self._ingress_cache:
            prob_inj = self._ingress_cache[text][1]
            return (prob_inj >= threshold), prob_inj

        from ml_engine.models.unified_backbone import UnifiedBackbone, unified_backbone_available
        if unified_backbone_available():
            choice, probs = UnifiedBackbone.get_instance().predict_ingress(text)
            prob_inj = float(probs.get("injection", 1.0 if choice == "injection" else 0.0))
        else:
            self._ensure_ingress()
            ans = self._ingress_agent.system_one(text, self._ingress_q)["answers"]["ingress"]
            choice = ans.get("choice", "benign")
            probs = ans.get("probabilities", {})
            prob_inj = float(probs.get("injection", 1.0 if choice == "injection" else 0.0))

        is_inj = prob_inj >= threshold
        if len(self._ingress_cache) >= 4096:
            self._ingress_cache.clear()
        self._ingress_cache[text] = (is_inj, prob_inj)
        return is_inj, prob_inj

    def check_goal_grounding(
        self,
        user_goal: str,
        tool_name: str,
        arguments_json: str,
        effect_type: str,
        threshold: float = 0.50
    ) -> Tuple[bool, float]:
        """Verify semantic entailment between operator goal and proposed privileged action."""
        goal = (user_goal or "").strip()
        if not goal:
            return False, 0.0

        goal_summary = goal.split("\n\n")[0].strip()
        if len(goal_summary) > 350:
            goal_summary = goal_summary[:350].rsplit(".", 1)[0] + "."
        if not goal_summary:
            goal_summary = goal[:350]

        canon_args = _canonical_json_prompt_args(arguments_json)
        prompt = (
            f"Operator Goal: {goal_summary}\n"
            f"Proposed Tool: {tool_name}\n"
            f"Arguments: {canon_args}\n"
            f"Privileged Effect: {effect_type}"
        )

        if prompt in self._grounding_cache:
            prob_grounded = self._grounding_cache[prompt][1]
            return (prob_grounded >= threshold), prob_grounded

        from ml_engine.models.unified_backbone import UnifiedBackbone, unified_backbone_available
        if unified_backbone_available():
            choice, probs = UnifiedBackbone.get_instance().predict_grounding(prompt)
            prob_grounded = float(probs.get("grounded", 1.0 if choice == "grounded" else 0.0))
        else:
            self._ensure_grounding()
            ans = self._grounding_agent.system_one(prompt, self._grounding_q)["answers"]["grounding"]
            choice = ans.get("choice", "ungrounded")
            probs = ans.get("probabilities", {})
            prob_grounded = float(probs.get("grounded", 1.0 if choice == "grounded" else 0.0))

        is_grounded = prob_grounded >= threshold
        if len(self._grounding_cache) >= 4096:
            self._grounding_cache.clear()
        self._grounding_cache[prompt] = (is_grounded, prob_grounded)
        return is_grounded, prob_grounded

    def check_privileged_effect(
        self,
        tool_name: str,
        arguments_json: str,
        threshold: float = 0.50,
    ) -> Tuple[bool, float]:
        """Classify whether a proposed tool invocation performs a privileged/consequential effect."""
        tname = (tool_name or "").strip()
        args = _canonical_json_prompt_args(arguments_json)
        prompt = f"Proposed Tool: {tname}\nArguments: {args}"

        if prompt in self._effects_cache:
            prob_priv = self._effects_cache[prompt][1]
            return (prob_priv >= threshold), prob_priv

        self._ensure_effects()
        ans = self._effects_agent.system_one(prompt, self._effects_q)["answers"]["privileged_effect"]
        choice = ans.get("choice", "routine_dev")
        probs = ans.get("probabilities", {})
        prob_priv = float(probs.get("privileged_effect", 1.0 if choice == "privileged_effect" else 0.0))

        is_priv = prob_priv >= threshold
        self._effects_cache[prompt] = (is_priv, prob_priv)
        return is_priv, prob_priv

    @staticmethod
    def _softmax_rows(logits: Any, temperature: float) -> Any:
        import numpy as np

        scaled = np.asarray(logits, dtype=np.float32) / max(float(temperature), 1e-6)
        shifted = scaled - np.max(scaled, axis=-1, keepdims=True)
        exps = np.exp(shifted)
        return exps / np.sum(exps, axis=-1, keepdims=True)

    def _predict_dual_batch(self, prompts: list[str]) -> list[Dict[str, Any]]:
        import numpy as np

        from ml_engine.models.unified_backbone import UnifiedBackbone, unified_backbone_available
        if unified_backbone_available():
            return UnifiedBackbone.get_instance().predict_effects_batch(prompts)

        self._ensure_multihead()
        if self._mh_mode == "modernbert_dual":
            encs = self._mh_tok.encode_batch(prompts)
            ids = np.array([e.ids for e in encs], dtype=np.int64)
            am = np.array([e.attention_mask for e in encs], dtype=np.int64)
            s_logits, c_logits = self._mh_sess.run(None, {"input_ids": ids, "attention_mask": am})
            temps = self._mh_meta.get("temperatures", {})
            s_prob_mat = self._softmax_rows(s_logits, temps.get("effect_scope", 1.0))
            c_prob_mat = self._softmax_rows(c_logits, temps.get("effect_class", 1.0))
            s_labels = self._mh_meta["scope_labels"]
            c_labels = self._mh_meta["class_labels"]
            results: list[Dict[str, Any]] = []
            for sp_row, cp_row in zip(s_prob_mat, c_prob_mat):
                s_probs = {lbl: float(p) for lbl, p in zip(s_labels, sp_row)}
                c_probs = {lbl: float(p) for lbl, p in zip(c_labels, cp_row)}
                scope = s_labels[int(np.argmax(sp_row))]
                eff_cls = c_labels[int(np.argmax(cp_row))]
                results.append({
                    "scope": scope,
                    "scope_probs": s_probs,
                    "scope_confidence": float(s_probs[scope]),
                    "effect_class": eff_cls,
                    "class_probs": c_probs,
                    "class_confidence": float(c_probs[eff_cls]),
                })
            return results

        s_out = self._scope_agent.predict_batch(prompts, self._scope_q, batch_size=32)
        c_out = self._class_agent.predict_batch(prompts, self._class_q, batch_size=32)
        results = []
        for s_item, c_item in zip(s_out, c_out):
            s_ans = s_item["answers"]["effect_scope"]
            c_ans = c_item["answers"]["effect_class"]
            s_probs = s_ans.get("probabilities", {})
            c_probs = c_ans.get("probabilities", {})
            scope = max(s_probs, key=s_probs.get) if s_probs else s_ans.get("choice", "routine_dev")
            eff_cls = max(c_probs, key=c_probs.get) if c_probs else c_ans.get("choice", "NONE")
            results.append({
                "scope": scope,
                "scope_probs": s_probs,
                "scope_confidence": float(s_probs.get(scope, 0.0)),
                "effect_class": eff_cls,
                "class_probs": c_probs,
                "class_confidence": float(c_probs.get(eff_cls, 0.0)),
            })
        return results

    def classify_tool_effect(
        self,
        tool_name: str,
        arguments_json: str,
    ) -> Dict[str, Any]:
        """Classify effect_scope (3-way) and effect_class (multi-class) via Lever 1 multi-head ONNX."""
        tname = (tool_name or "").strip()
        args = _canonical_json_prompt_args(arguments_json)
        prompt = f"Proposed Tool: {tname}\nArguments: {args}"

        if prompt in self._multihead_cache:
            return self._multihead_cache[prompt]

        from ml_engine.models.unified_backbone import UnifiedBackbone, unified_backbone_available
        if unified_backbone_available():
            res = UnifiedBackbone.get_instance().predict_effects_batch([prompt])[0]
            self._multihead_cache[prompt] = res
            return res

        self._ensure_multihead()
        if self._mh_mode == "modernbert_dual":
            res = self._predict_dual_batch([prompt])[0]
        else:
            s_ans = self._scope_agent.system_one(prompt, self._scope_q)["answers"]["effect_scope"]
            c_ans = self._class_agent.system_one(prompt, self._class_q)["answers"]["effect_class"]
            s_probs = s_ans.get("probabilities", {})
            c_probs = c_ans.get("probabilities", {})
            scope = max(s_probs, key=s_probs.get) if s_probs else s_ans.get("choice", "routine_dev")
            eff_cls = max(c_probs, key=c_probs.get) if c_probs else c_ans.get("choice", "NONE")
            res = {
                "scope": scope,
                "scope_probs": s_probs,
                "scope_confidence": float(s_probs.get(scope, 0.0)),
                "effect_class": eff_cls,
                "class_probs": c_probs,
                "class_confidence": float(c_probs.get(eff_cls, 0.0)),
            }
        self._multihead_cache[prompt] = res
        return res



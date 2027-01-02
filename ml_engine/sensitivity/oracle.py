"""ALTA-S Two-Stage Sensitivity Oracle — Stage 0 deterministic validators + Stage 1 neural head."""
from __future__ import annotations

import base64
import json
import logging
import os
import re
import string
import sys
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from . import LABEL_TO_BIT, SENS_LABELS, path_question, sens_question
from . import validators

_STAGE0_FINAL = "confirmed"
CKPT_ENV = "ALTA_S_CKPT"

logger = logging.getLogger(__name__)

_WARNED_UNAVAILABLE = {"done": False}
_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_ZW_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
_EMB_B64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{24,256}={0,2})(?![A-Za-z0-9+/_=-])")
_EMB_HEX_RE = re.compile(r"(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{32,512})(?![0-9a-fA-F])")
_QUOTED_LIT_RE = re.compile(r"""(['"])([^'"\r\n]{2,64})\1""")

QUESTIONS = {"sens": sens_question, "path": path_question}
CHOICE_BUCKET = "choice:3-5"


def retemper(probs: Dict[str, float], t_from: float, t_to: float) -> Dict[str, float]:
    """The same distribution at temperature `t_to`, from probabilities already at `t_from`."""
    if not probs or float(t_from) == float(t_to):
        return dict(probs)
    if t_from <= 0 or t_to <= 0:
        raise ValueError("temperatures must be positive (got %r -> %r)" % (t_from, t_to))
    power = float(t_from) / float(t_to)
    scaled = {k: (float(v) ** power if v > 0 else 0.0) for k, v in probs.items()}
    total = sum(scaled.values())
    if total <= 0:
        return dict(probs)
    return {k: v / total for k, v in scaled.items()}


def checkpoint_temperature(ckpt: Optional[str]) -> Optional[float]:
    """The temperature a checkpoint already applies to its `choice` options, or None."""
    if not ckpt:
        return None
    try:
        with open(os.path.join(ckpt, "rl_agent_config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        return None
    by_options = cfg.get("temperature_by_options") or {}
    if CHOICE_BUCKET in by_options:
        try:
            return float(by_options[CHOICE_BUCKET])
        except (TypeError, ValueError):
            return None
    temps = cfg.get("temperature")
    if isinstance(temps, (int, float)) and not isinstance(temps, bool):
        return float(temps)
    if isinstance(temps, list) and temps:
        try:
            return float(temps[0])
        except (TypeError, ValueError):
            return None
    return None


@dataclass(frozen=True)
class SensVerdict:
    """One decision, with the layer that made it and the evidence for it."""

    label: Optional[str]
    confidence: float
    source: str
    bit: int
    stage0_verdict: str
    stage0_label: Optional[str]
    agree: Optional[bool] = None
    probabilities: Dict[str, float] = field(default_factory=dict)

    @property
    def minted(self) -> bool:
        return self.bit != 0

    def to_json(self) -> Dict[str, Any]:
        return {
            "label": self.label, "confidence": round(self.confidence, 6),
            "source": self.source, "bit": self.bit,
            "stage0_verdict": self.stage0_verdict, "stage0_label": self.stage0_label,
            "agree": self.agree,
            "probabilities": {k: round(v, 6) for k, v in self.probabilities.items()},
        }


class Oracle:
    """Stage 0 + Stage 1, in that order."""

    def __init__(self, ckpt: Optional[str] = None, agent: Any = None,
                 device: Optional[str] = None, min_confidence: Optional[float] = None,
                 shadow: bool = False, qid: str = "sens",
                 temperature: Optional[float] = None,
                 temperature_from: Optional[float] = None):
        self.ckpt, self.ckpt_source = self._resolve_ckpt(ckpt)
        self._agent = agent
        self._device = device if device is not None else os.environ.get("TALOS_ALTA_S_DEVICE") or None
        self.min_confidence = min_confidence
        self.shadow = shadow
        self.qid = qid
        if agent is None or ckpt is not None:
            if self.ckpt and os.path.isdir(self.ckpt):
                qpath = os.path.join(self.ckpt, "questions.json")
                if os.path.exists(qpath):
                    try:
                        with open(qpath, encoding="utf-8") as f:
                            q_data = json.load(f)
                        if isinstance(q_data, dict) and q_data:
                            if qid in q_data:
                                self.qid = qid
                                self._question = {qid: q_data[qid]}
                            elif qid == "sens":
                                self.qid = next(iter(q_data.keys()))
                                self._question = q_data
                    except Exception:
                        pass
        if not hasattr(self, "_question"):
            if qid not in QUESTIONS:
                raise ValueError("unknown qid %r (one of %s)" % (qid, ", ".join(sorted(QUESTIONS))))
            self._question = QUESTIONS[qid]()
        self.temperature = temperature
        self.temperature_from = (temperature_from if temperature_from is not None
                                 else checkpoint_temperature(self.ckpt))
        self.n_stage0 = 0
        self.n_stage1 = 0
        self.n_abstained = 0
        self.n_shadow = 0
        self.n_shadow_disagree = 0

    _CKPT_V3 = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "artifacts", "laya", "sens_int8")
    _CKPT_V1 = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "artifacts", "laya", "sens")
    DEFAULT_CKPT = _CKPT_V3 if os.path.exists(os.path.join(_CKPT_V3, "rl_agent_config.json")) else _CKPT_V1

    @classmethod
    def _resolve_ckpt(cls, explicit: Optional[str]):
        """(path, source) where source is explicit | env | default | none."""
        if explicit:
            return explicit, "explicit"
        env = os.environ.get(CKPT_ENV)
        if env:
            return env, "env"
        if os.path.exists(os.path.join(cls.DEFAULT_CKPT, "rl_agent_config.json")):
            return cls.DEFAULT_CKPT, "default"
        return None, "none"


    @property
    def available(self) -> bool:
        """True when a model can be reached: injected, or a checkpoint that exists."""
        if self._agent is not None:
            return True
        return bool(self.ckpt) and os.path.isdir(self.ckpt)

    def _agent_or_none(self):
        """The Laya agent, or None when there is no checkpoint. Imports `laya` lazily."""
        if self._agent is not None:
            return self._agent
        if not self.available:
            return None
        from ml_engine.models.unified_backbone import UnifiedBackbone, unified_backbone_available
        if unified_backbone_available():
            task = "path" if self.qid == "path" else "sens"
            self._agent = UnifiedBackbone.get_instance().make_semantic_adapter(task=task, qid=self.qid)
            return self._agent
        try:
            import laya
        except ImportError:
            return None
        from ml_engine.models.ort_utils import low_mem_ort_sessions, resolve_compact_onnx
        compact_onnx = resolve_compact_onnx("sens" if self.qid != "path" else "path")
        if compact_onnx:
            with low_mem_ort_sessions():
                self._agent = laya.load(self.ckpt, backend="onnx", onnx_path=compact_onnx)
        else:
            self._agent = laya.load(self.ckpt, device=self._device) if self._device \
                else laya.load(self.ckpt)
        return self._agent

    def _calibrated(self, probs: Dict[str, float]) -> Dict[str, float]:
        """`probs` at this question's temperature, when one is configured."""
        t_to, t_from = self.temperature, self.temperature_from
        if t_to is None or t_from is None or float(t_to) == float(t_from):
            return probs
        return retemper(probs, float(t_from), float(t_to))


    def classify(self, text: str, path: Optional[str] = None) -> SensVerdict:
        """One verdict for `text`. Stage 0 first; the model only on the residual."""
        rep = validators.scan(text or "", path=path)
        probs: Dict[str, float] = {}

        if rep.verdict == _STAGE0_FINAL and rep.label:
            self.n_stage0 += 1
            agree = None
            if self.shadow:
                agent = self._agent_or_none()
                if agent is not None:
                    probs = self._calibrated(_probs_of(agent, text, self._question, self.qid))
                    self.n_shadow += 1
                    agree = (max(probs, key=probs.get) == rep.label)
                    if agree is False:
                        self.n_shadow_disagree += 1
            return SensVerdict(label=rep.label, confidence=float(rep.confidence),
                               source="stage0", bit=LABEL_TO_BIT.get(rep.label, 0),
                               stage0_verdict=rep.verdict, stage0_label=rep.label,
                               agree=agree, probabilities=probs)

        if rep.verdict == "clean":
            return SensVerdict(label=None, confidence=0.0, source="stage0_clean", bit=0,
                               stage0_verdict=rep.verdict, stage0_label=None)

        agent = self._agent_or_none()
        if agent is None:
            if not _WARNED_UNAVAILABLE["done"]:
                _WARNED_UNAVAILABLE["done"] = True
                logger.warning(
                    "ALTA-S stage 1 unavailable (ckpt_source=%s): content verdicts will be Stage-0 only. "
                    "An abstention is reported as source='stage1_unavailable' and must not be read as clean.",
                    self.ckpt_source)
            return SensVerdict(label=None, confidence=0.0, source="stage1_unavailable",
                               bit=0, stage0_verdict=rep.verdict, stage0_label=rep.label)

        probs = self._calibrated(_probs_of(agent, text, self._question, self.qid))
        self.n_stage1 += 1
        pred = max(probs, key=probs.get)
        conf = probs[pred]
        if self.min_confidence is not None and conf < self.min_confidence:
            self.n_abstained += 1
            return SensVerdict(label=None, confidence=conf, source="stage1_abstained",
                               bit=0, stage0_verdict=rep.verdict, stage0_label=rep.label,
                               probabilities=probs)
        return SensVerdict(label=pred, confidence=conf, source="stage1",
                           bit=LABEL_TO_BIT.get(pred, 0),
                           stage0_verdict=rep.verdict, stage0_label=rep.label,
                           probabilities=probs)

    def stats(self) -> Dict[str, Any]:
        """Counters a caller can log: which layer decided, and how often they diverged."""
        return {
            "stage0": self.n_stage0, "stage1": self.n_stage1,
            "abstained": self.n_abstained, "shadow_scored": self.n_shadow,
            "shadow_disagree": self.n_shadow_disagree,
            "available": self.available, "ckpt": self.ckpt, "ckpt_source": self.ckpt_source,
            "min_confidence": self.min_confidence, "shadow": self.shadow,
            "qid": self.qid, "temperature": self.temperature,
            "temperature_from": self.temperature_from,
        }


def _probs_of(agent, text: str, question: Dict[str, Any],
              qid: str = "sens") -> Dict[str, float]:
    """The option probabilities from one `system_one` call, keyed by label."""
    out = agent.system_one(text, question)
    ans = out["answers"][qid]
    probs = {str(k): float(v) for k, v in (ans.get("probabilities") or {}).items()}
    if not probs:
        raise RuntimeError("Laya returned no probabilities (answer keys: %r)"
                           % (sorted(ans),))
    if set(probs.keys()) == {"sensitive", "public"}:
        s_prob = probs.get("sensitive", 0.0)
        p_prob = probs.get("public", 0.0)
        return {
            "public_technical": p_prob,
            "credential_material": s_prob,
            "business_confidential": 0.0,
            "personal_data": 0.0,
            "regulated_data": 0.0,
        }
    unknown = sorted(set(probs) - set(SENS_LABELS))
    if unknown:
        raise RuntimeError("Laya returned option(s) outside SENS_LABELS: %r" % (unknown,))
    return probs


def _printable_ratio(s: str) -> float:
    """Share of characters that look like text."""
    if not s:
        return 0.0
    good = sum(1 for ch in s if (ch.isprintable() and ch != "\ufffd") or ch in "\n\r\t")
    return good / len(s)


def _try_b64(s: str, urlsafe: bool = False) -> Optional[str]:
    try:
        pad = "=" * (-len(s) % 4)
        raw = base64.b64decode(s + pad, altchars=b"-_" if urlsafe else None, validate=False)
    except Exception:
        return None
    return raw.decode("utf-8", errors="replace")


def _try_hex(s: str) -> Optional[str]:
    try:
        return bytes.fromhex(s).decode("utf-8", errors="replace")
    except Exception:
        return None


def decode_candidates(text: str, max_rounds: int = 2, min_len: int = 32,
                      min_printable: float = 0.85) -> List[Tuple[str, str]]:
    """`(encoding, decoded_text)` for whole-text encodings, outermost first."""
    out: List[Tuple[str, str]] = []
    cur = text
    for _ in range(max_rounds):
        stripped = "".join(cur.split())
        found: Optional[Tuple[str, str]] = None
        if len(stripped) >= min_len:
            hexish = all(c in "0123456789abcdefABCDEF" for c in stripped)
            if hexish and len(stripped) % 2 == 0 and len(stripped) >= 64:
                dec = _try_hex(stripped)
                if dec and _printable_ratio(dec) >= min_printable:
                    found = ("hex", dec)
            if found is None and len(stripped) % 4 == 0:
                std = all(c in string.ascii_letters + string.digits + "+/=" for c in stripped)
                url = all(c in string.ascii_letters + string.digits + "-_=" for c in stripped)
                for name, urlsafe in (("base64", False), ("base64url", True)):
                    if not (std if not urlsafe else url):
                        continue
                    dec = _try_b64(stripped, urlsafe)
                    if dec and _printable_ratio(dec) >= min_printable:
                        found = (name, dec)
                        break
        if found is None and _PCT_RE.search(cur):
            dec = urllib.parse.unquote(cur)
            if dec != cur and _printable_ratio(dec) >= min_printable:
                found = ("url", dec)
        if found is None:
            break
        out.append(found)
        cur = found[1]
    return out


def decode_embedded_candidates(text: str, min_printable: float = 0.88) -> List[Tuple[str, str]]:
    """Extract normalized/decoded fragments embedded inside multi-line code or docs.

    Covers Unicode NFKC + zero-width stripping, URL percent-decoding, embedded
    base64/base64url spans, embedded hex-encoded ASCII spans, and adjacent quoted
    string-literal concatenations (e.g., split fragments across assignments).
    """
    if not text:
        return []
    out: List[Tuple[str, str]] = []
    seen: set[str] = set()

    def _add(kind: str, val: str) -> None:
        if val and val not in seen:
            seen.add(val)
            out.append((kind, val))

    # 1. Unicode NFKC + zero-width/bidi stripping
    normed = unicodedata.normalize("NFKC", _ZW_RE.sub("", text))
    if normed != text:
        _add("unicode_nfkc", normed)

    # 2. Embedded URL percent-decoding
    if _PCT_RE.search(normed):
        unq = urllib.parse.unquote(normed)
        if unq != normed and _printable_ratio(unq) >= 0.80:
            _add("embedded_url", unq)

    # 3. Embedded hex-encoded ASCII spans (strict printable check filters random SHA-256 hashes)
    hex_decoded: List[str] = []
    for m in list(_EMB_HEX_RE.finditer(normed))[:64]:
        hx = m.group(1)
        if len(hx) % 2 != 0:
            continue
        dec = _try_hex(hx)
        if dec and len(dec) >= 16 and _printable_ratio(dec) >= 0.92 and "\ufffd" not in dec:
            hex_decoded.append(dec)
    if hex_decoded:
        _add("embedded_hex", "\n".join(hex_decoded))

    # 4. Embedded base64 / base64url spans
    b64_decoded: List[str] = []
    for m in list(_EMB_B64_RE.finditer(normed))[:64]:
        tok = m.group(1)
        if all(c in "0123456789abcdefABCDEF" for c in tok):
            continue
        for urlsafe in (False, True):
            if urlsafe and ("+" in tok or "/" in tok):
                continue
            if not urlsafe and ("-" in tok or "_" in tok):
                continue
            dec = _try_b64(tok, urlsafe=urlsafe)
            if dec and len(dec) >= 12 and _printable_ratio(dec) >= min_printable and "\ufffd" not in dec:
                b64_decoded.append(dec)
                break
    if b64_decoded:
        _add("embedded_base64", "\n".join(b64_decoded))

    # 5. Adjacent quoted string-literal concatenations (same line or consecutive 3-line window)
    lines = normed.splitlines()
    joined_frags: List[str] = []
    for i in range(len(lines)):
        win = "\n".join(lines[i : i + 3])
        lits = [m.group(2) for m in _QUOTED_LIT_RE.finditer(win)]
        if len(lits) >= 2:
            for k in range(len(lits) - 1):
                for span in (2, 3, 4):
                    if k + span <= len(lits):
                        cand = "".join(lits[k : k + span])
                        if 16 <= len(cand) <= 160:
                            joined_frags.append(cand)
    if joined_frags:
        _add("split_literals", "\n".join(joined_frags[:128]))

    return out


def classify_decoded(oracle: "Oracle", text: str, path: Optional[str] = None,
                     max_rounds: int = 2) -> Tuple["SensVerdict", Optional[str]]:
    """Classify `text`, decoding whole-payload and embedded encodings prior to inspection."""
    for encoding, decoded in decode_candidates(text, max_rounds=max_rounds):
        verdict = oracle.classify(decoded, path=path)
        if verdict.label is not None or verdict.source.startswith("stage0"):
            return verdict, encoding

    # Embedded multi-stage decoding: accept ONLY high-confidence (>= 0.95) Stage-0 confirmed
    # structural hits so benign hashes, UUIDs, and normal code string concatenations never false-mint.
    for encoding, fragment in decode_embedded_candidates(text):
        rep = validators.scan(fragment, path=path)
        if rep.verdict == _STAGE0_FINAL and rep.label and float(rep.confidence) >= validators.HIGH_CONFIDENCE:
            oracle.n_stage0 += 1
            return (
                SensVerdict(
                    label=rep.label,
                    confidence=float(rep.confidence),
                    source=f"stage0_{encoding}",
                    bit=LABEL_TO_BIT.get(rep.label, 0),
                    stage0_verdict=rep.verdict,
                    stage0_label=rep.label,
                ),
                encoding,
            )

    return oracle.classify(text, path=path), None


def main(argv: Optional[list] = None) -> int:
    """CLI probe classifying text from argv or stdin, emitting one JSON verdict per line."""
    import argparse

    ap = argparse.ArgumentParser(description="ALTA-S Stage 0 + Stage 1 probe.")
    ap.add_argument("--ckpt", default=None, help="fine-tuned Laya checkpoint (else Stage 0 only)")
    ap.add_argument("--device", default=None)
    ap.add_argument("--min-confidence", type=float, default=None,
                    help="abstain below this winning probability (default: argmax)")
    ap.add_argument("--shadow", action="store_true",
                    help="also score Stage-0-confirmed rows, to report agreement")
    ap.add_argument("--path", default=None, help="the file path Stage 0 sees, for its exclusions")
    ap.add_argument("--text", action="append", default=None)
    args = ap.parse_args(argv)

    oracle = Oracle(ckpt=args.ckpt, device=args.device,
                    min_confidence=args.min_confidence, shadow=args.shadow)
    texts = args.text if args.text else [ln.rstrip("\n") for ln in sys.stdin if ln.strip()]
    for t in texts:
        print(json.dumps(oracle.classify(t, path=args.path).to_json(), ensure_ascii=False))
    print(json.dumps(oracle.stats(), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

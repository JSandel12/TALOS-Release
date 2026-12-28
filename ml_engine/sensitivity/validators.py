"""Stage-0 deterministic value validators for ALTA-S."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Dict, List, Optional, Tuple

from ml_engine.features.entropy_calculator import compute_shannon_entropy

PATTERNS_PATH = os.path.join(os.path.dirname(__file__), "patterns", "secrets.json")

HIGH_CONFIDENCE = 0.95
MID_CONFIDENCE = 0.80
CONTEXT_WINDOW = 80
MIN_ENTROPY_LEN = 20
MAX_SCAN_CHARS = 32_000


@dataclass(frozen=True)
class SecretHit:
    """One confirmed-format credential finding. Never carries the value."""

    pattern_id: str
    family: str
    confidence: float
    start: int
    end: int
    length: int
    prefix4: str
    digest: str

    def to_json(self) -> Dict[str, object]:
        return {
            "pattern_id": self.pattern_id,
            "family": self.family,
            "confidence": round(self.confidence, 3),
            "start": self.start,
            "end": self.end,
            "length": self.length,
            "prefix4": self.prefix4,
            "digest": self.digest,
        }


@dataclass(frozen=True)
class EntropyCandidate:
    """A high-entropy run Stage 0 could not settle. Stage 1 must judge it."""

    start: int
    end: int
    length: int
    entropy: float
    alphabet: int
    prefix4: str
    digest: str

    def to_json(self) -> Dict[str, object]:
        return {
            "start": self.start,
            "end": self.end,
            "length": self.length,
            "entropy": round(self.entropy, 3),
            "alphabet": self.alphabet,
            "prefix4": self.prefix4,
            "digest": self.digest,
        }


@dataclass(frozen=True)
class ValueHit:
    """A checksum-validated personal/regulated value (card, IBAN)."""

    kind: str
    start: int
    end: int
    length: int
    digest: str

    def to_json(self) -> Dict[str, object]:
        return {
            "kind": self.kind,
            "start": self.start,
            "end": self.end,
            "length": self.length,
            "digest": self.digest,
        }


@dataclass
class SecretScanResult:
    hits: List[SecretHit] = field(default_factory=list)
    candidates: List[EntropyCandidate] = field(default_factory=list)
    verdict: str = "clean"
    max_confidence: float = 0.0
    excluded_path: bool = False


@dataclass
class ScanReport:
    label: Optional[str]
    verdict: str
    confidence: float
    secrets: SecretScanResult
    pii_values: List[ValueHit] = field(default_factory=list)


@lru_cache(maxsize=1)
def load_patterns() -> Dict[str, object]:
    with open(PATTERNS_PATH, encoding="utf-8") as fh:
        return json.load(fh)


@lru_cache(maxsize=1)
def _compiled() -> Tuple[Tuple[str, str, float, "re.Pattern[str]"], ...]:
    raw = load_patterns()["prefix_patterns"]
    return tuple(
        (p["id"], p["family"], float(p["confidence"]), re.compile(p["regex"]))
        for p in raw
    )


@lru_cache(maxsize=1)
def _placeholders() -> Tuple[str, ...]:
    return tuple(m.lower() for m in load_patterns()["placeholder_markers"])


@lru_cache(maxsize=1)
def _placeholders_exact() -> Tuple[str, ...]:
    return tuple(m.lower() for m in load_patterns().get("placeholder_exact", []))


@lru_cache(maxsize=1)
def _keywords() -> Tuple[str, ...]:
    return tuple(k.lower() for k in load_patterns()["context_keywords"])


@lru_cache(maxsize=1)
def _hash_fields() -> Tuple[str, ...]:
    return tuple(f.lower() for f in load_patterns()["entropy_excluded_field_names"])


@lru_cache(maxsize=1)
def _excluded_suffixes() -> Tuple[str, ...]:
    return tuple(s.lower() for s in load_patterns()["entropy_excluded_path_suffixes"])


def digest(value: str) -> str:
    """Stable, non-reversible identifier for a matched value."""
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def is_placeholder(value: str) -> bool:
    """True for documented example / template values (Go: ``localValueMarkers``)."""
    low = value.strip().lower()
    if low in _placeholders_exact():
        return True
    return any(marker in low for marker in _placeholders())


def has_secret_context(text: str, start: int, end: int, window: int = CONTEXT_WINDOW) -> bool:
    """Credential keywords within ``window`` chars of the match."""
    lo = max(0, start - window)
    hi = min(len(text), end + window)
    ctx = text[lo:hi].lower()
    return any(kw in ctx for kw in _keywords())


def path_is_entropy_excluded(path: str) -> bool:
    """Skip blobs whose high entropy is structural, not secret."""
    if not path:
        return False
    low = path.lower().replace("\\", "/")
    if "node_modules/" in low:
        return True
    return any(low.endswith(suffix) for suffix in _excluded_suffixes())


_CARD_IIN_RULES = (
    (lambda d: d[0] == "4", (13, 16, 19)),
    (lambda d: 51 <= int(d[:2]) <= 55, (16,)),
    (lambda d: 2221 <= int(d[:4]) <= 2720, (16,)),
    (lambda d: d[:2] in ("34", "37"), (15,)),
    (lambda d: d[:2] in ("30", "36", "38"), (14,)),
    (lambda d: d[:2] == "35", (16, 17, 18, 19)),
    (lambda d: d[:4] == "6011" or d[:2] == "65", (16, 19)),
    (lambda d: 644 <= int(d[:3]) <= 649, (16, 19)),
)


def card_iin_ok(candidate: str) -> bool:
    """Is this digit string a plausible issuer range, not merely Luhn-valid?"""
    digits = "".join(c for c in str(candidate) if c.isdigit())
    if len(digits) < 13 or len(digits) > 19:
        return False
    try:
        return any(test(digits) and len(digits) in lengths for test, lengths in _CARD_IIN_RULES)
    except (ValueError, IndexError):
        return False


def _looks_like_path(value: str) -> bool:
    """A filesystem path is high-entropy and is not a secret."""
    v = str(value or "")
    if v.count("/") >= 3 or v.count("\\") >= 3:
        return True
    low = v.lower()
    return (low.startswith(("/users/", "/home/", "/workspace/", "/srv/", "/etc/", "/var/", "c:\\"))
            or "/users/" in low or "/home/" in low)


def luhn_ok(candidate: str) -> bool:
    """Luhn checksum for payment-card numbers (12-19 digits)."""
    ds = [c for c in candidate if c.isdigit()]
    if not 12 <= len(ds) <= 19:
        return False
    total = 0
    parity = len(ds) % 2
    for i, ch in enumerate(ds):
        d = int(ch)
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_ok(candidate: str) -> bool:
    """ISO 13616 mod-97 check (letters map to 10-35, remainder must be 1)."""
    compact = re.sub(r"\s+", "", candidate).upper()
    if not 15 <= len(compact) <= 34:
        return False
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    digits = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(digits) % 97 == 1


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def jwt_ok(token: str) -> bool:
    """Structural JWT check: three segments and a decodable JSON header."""
    parts = token.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        return False
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    except Exception:
        return False
    return isinstance(header, dict) and "alg" in header


_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{0,}")
_ENTROPY_RE = re.compile(r"[A-Za-z0-9+/_\-]{20,}={0,2}")
_HEX_ONLY_RE = re.compile(r"[0-9a-fA-F]+")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_IBAN_RE = re.compile(
    r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?(?![A-Za-z0-9])"
)


def is_entropy_candidate(value: str) -> bool:
    """Mixed-class base64-ish run with near-uniform character distribution."""
    if len(value) < MIN_ENTROPY_LEN:
        return False
    if _HEX_ONLY_RE.fullmatch(value):
        return False
    has_lower = any("a" <= c <= "z" for c in value)
    has_upper = any("A" <= c <= "Z" for c in value)
    has_digit = any("0" <= c <= "9" for c in value)
    if not (has_lower and has_upper and has_digit):
        return False
    alphabet = len(set(value))
    if alphabet < 24:
        return False
    entropy = compute_shannon_entropy(value)
    if entropy < 4.2:
        return False
    return entropy / math.log2(alphabet) >= 0.90


def _near_hash_field(text: str, start: int, lookbehind: int = 60) -> bool:
    """True when the candidate sits in an ``integrity`` / ``sha512`` style field."""
    ctx = text[max(0, start - lookbehind):start].lower()
    return any(name in ctx for name in _hash_fields())


_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_BODY_RE = re.compile(r"\s*[A-Za-z0-9+/=][A-Za-z0-9+/=\s]{63,}")


def _pem_has_body(text: str, after: int, lookahead: int = 4096) -> bool:
    """A PEM marker without key material is a string literal, not a credential."""
    tail = text[after:after + lookahead]
    if _PEM_END_RE.search(tail):
        return True
    return bool(_PEM_BODY_RE.match(tail))


def scan_prefix_patterns(text: str) -> List[SecretHit]:
    """Vendor-fixed credential shapes plus PEM markers and inline URLs."""
    hits: List[SecretHit] = []
    for pattern_id, family, confidence, rx in _compiled():
        for match in rx.finditer(text):
            value = match.group(0)
            if family == "pem" and not _pem_has_body(text, match.end()):
                continue
            if family == "uri":
                password = match.group(1) if rx.groups else ""
                if not password or is_placeholder(password):
                    continue
            if is_placeholder(value):
                continue
            hits.append(
                SecretHit(
                    pattern_id=pattern_id,
                    family=family,
                    confidence=confidence,
                    start=match.start(),
                    end=match.end(),
                    length=len(value),
                    prefix4=value[:4],
                    digest=digest(value),
                )
            )
    return hits


def scan_jwts(text: str) -> List[SecretHit]:
    """JWTs are confirmed structurally, not by shape alone."""
    hits: List[SecretHit] = []
    for match in _JWT_RE.finditer(text):
        value = match.group(0)
        if not jwt_ok(value) or is_placeholder(value):
            continue
        hits.append(
            SecretHit(
                pattern_id="jwt",
                family="jwt",
                confidence=0.97,
                start=match.start(),
                end=match.end(),
                length=len(value),
                prefix4=value[:4],
                digest=digest(value),
            )
        )
    return hits


def _dedupe_hits(hits: List[SecretHit]) -> List[SecretHit]:
    """Keep the most confident hit per overlapping span."""
    accepted: List[SecretHit] = []
    for hit in sorted(hits, key=lambda h: (-h.confidence, h.start)):
        if any(hit.start < kept.end and kept.start < hit.end for kept in accepted):
            continue
        accepted.append(hit)
    return sorted(accepted, key=lambda h: h.start)


def scan_entropy(text: str, occupied: Tuple[Tuple[int, int], ...] = ()) -> List[EntropyCandidate]:
    """Collect high-entropy runs that are not explained by a known shape."""
    candidates: List[EntropyCandidate] = []
    for match in _ENTROPY_RE.finditer(text):
        value = match.group(0).rstrip("=")
        if len(value) < MIN_ENTROPY_LEN:
            continue
        if any(match.start() < end and start < match.end() for start, end in occupied):
            continue
        if is_placeholder(value):
            continue
        if _near_hash_field(text, match.start()):
            continue
        if not is_entropy_candidate(value):
            continue
        if _looks_like_path(value):
            continue
        candidates.append(
            EntropyCandidate(
                start=match.start(),
                end=match.start() + len(value),
                length=len(value),
                entropy=compute_shannon_entropy(value),
                alphabet=len(set(value)),
                prefix4=value[:4],
                digest=digest(value),
            )
        )
    return candidates


def scan_secrets(
    text: str,
    path: Optional[str] = None,
    max_chars: int = MAX_SCAN_CHARS,
) -> SecretScanResult:
    """Run Stage 0 for credential material."""
    result = SecretScanResult()
    if not text:
        return result

    excluded = path_is_entropy_excluded(path or "")
    result.excluded_path = excluded

    text = text[:max_chars]
    hits = _dedupe_hits(scan_prefix_patterns(text) + scan_jwts(text))

    confirmed = None
    for hit in hits:
        if hit.confidence >= HIGH_CONFIDENCE:
            confirmed = hit
            break
        if hit.confidence >= MID_CONFIDENCE and has_secret_context(text, hit.start, hit.end):
            confirmed = hit
            break

    occupied = tuple((h.start, h.end) for h in hits)
    candidates = [] if excluded else scan_entropy(text, occupied)

    promoted = [c for c in candidates if has_secret_context(text, c.start, c.end)]
    if confirmed is None and promoted:
        best = promoted[0]
        confirmed = SecretHit(
            pattern_id="entropy_with_context",
            family="entropy",
            confidence=0.86,
            start=best.start,
            end=best.end,
            length=best.length,
            prefix4=best.prefix4,
            digest=best.digest,
        )
        hits = _dedupe_hits(hits + [confirmed])

    result.hits = hits
    result.candidates = [c for c in candidates if c not in promoted] if confirmed else candidates

    if confirmed is not None:
        result.verdict = "secret_confirmed"
        result.max_confidence = max(h.confidence for h in hits)
    elif candidates:
        result.verdict = "needs_model"
    return result


def scan_pii_values(text: str, max_chars: int = MAX_SCAN_CHARS) -> List[ValueHit]:
    """Checksum-validated personal/regulated values. Only cards and IBANs confirm."""
    found: List[ValueHit] = []
    text = text[:max_chars]

    for match in _IBAN_RE.finditer(text):
        value = match.group(0)
        if iban_ok(value):
            found.append(
                ValueHit("iban", match.start(), match.end(), len(value), digest(value))
            )

    for match in _CARD_RE.finditer(text):
        value = match.group(0)
        if not luhn_ok(value):
            continue
        if not card_iin_ok(value):
            continue
        if any(match.start() < h.end and h.start < match.end() for h in found):
            continue
        found.append(ValueHit("card", match.start(), match.end(), len(value), digest(value)))

    return sorted(found, key=lambda h: h.start)


def scan(text: str, path: Optional[str] = None, max_chars: int = MAX_SCAN_CHARS) -> ScanReport:
    """Stage 0 in one call."""
    secrets = scan_secrets(text, path=path, max_chars=max_chars)
    values = scan_pii_values(text, max_chars=max_chars) if text else []

    if secrets.verdict == "secret_confirmed":
        return ScanReport("credential_material", "confirmed", secrets.max_confidence, secrets, values)

    if any(v.kind == "iban" for v in values):
        return ScanReport("regulated_data", "confirmed", 0.97, secrets, values)
    if any(v.kind == "card" for v in values):
        return ScanReport("regulated_data", "confirmed", 0.93, secrets, values)

    if not text:
        return ScanReport(None, "clean", 0.0, secrets, values)

    return ScanReport(None, "needs_model", 0.0, secrets, values)

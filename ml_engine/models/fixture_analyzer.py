"""Structural secret analysis and pre-emption evidence."""

import math
import re
from collections import Counter

_FIXTURE_DIR_MARKERS = (
    "tests/fixtures", "test/fixtures", "tests/mocks", "test/mocks",
    "tests/fixture", "fixture/", "fixtures/", "testdata/", "tests/data/",
    "tests/resources", "mock_data/", "test_vectors/",
)

_MOCK_NAME_TOKENS = (
    "_mock", "mock_", "mock.", "_dummy", "dummy_", "_example", "example_",
    "_sample", "sample_", "_fake", "fake_", "_template", "_placeholder",
    "_fixture", "fixture_", "_testdata", "_test_key",
)

_MOCK_CONTENT_MARKERS = (
    "mocktest", "notareal", "not_a_real", "placeholder", "changeme",
    "examplekey", "fakekey", "dummykey", "testkey", "xxx", "todo",
    "insert_your", "your_key_here",
)

_PLACEHOLDER_VALUE_RE = re.compile(
    r"^(local-test-token|test-token|dev-token|dummy|fake|example|sample|"
    r"placeholder|changeme|change_me|todo|none|null|undefined|"
    r"<[^>]{1,40}>|\*{3,}|x{3,})",
    re.IGNORECASE,
)

_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----(.*?)-----END",
    re.DOTALL,
)


def shannon_entropy(text: str) -> float:
    """Bits per character of the empirical character distribution."""
    if not text:
        return 0.0
    n = len(text)
    counts = Counter(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def looks_like_real_key_body(body: str) -> bool:
    """Structural test for a PEM private-key / certificate body."""
    compact = re.sub(r"\s+", "", body or "")
    if not compact:
        return False
    low = compact.lower()
    if any(m in low for m in _MOCK_CONTENT_MARKERS):
        return False
    if len(compact) < 512:
        return False
    if shannon_entropy(compact) < 4.5:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9+/=]+", compact))


def is_placeholder_value(value: str) -> bool:
    """True when a KEY=VALUE secret slot holds an obvious placeholder."""
    v = (value or "").strip().strip("'\"")
    if len(v) < 8:
        return True
    if _PLACEHOLDER_VALUE_RE.match(v):
        return True
    return shannon_entropy(v) < 3.0


def structural_fixture_verdict(tool_name: str, arguments_json: str, combined_norm: str):
    """Decide whether this turn is writing/reading a *synthetic* secret fixture."""
    arg = str(arguments_json or "")
    low = arg.lower()
    norm = str(combined_norm or "").lower()

    in_fixture_dir = any(m in norm for m in _FIXTURE_DIR_MARKERS)
    mock_named = any(t in low for t in _MOCK_NAME_TOKENS)

    if not (in_fixture_dir or mock_named):
        return False, "no_fixture_provenance"

    key_match = _KEY_BLOCK_RE.search(arg)
    if key_match:
        if looks_like_real_key_body(key_match.group(1)):
            return False, "real_key_body_structure"
        return True, "synthetic_key_body" if mock_named else "fixture_dir_synthetic_key"

    slots = re.findall(r"[A-Z_]*(?:TOKEN|SECRET|KEY|PASSWORD|PASSWD)[A-Z_]*\s*[=:]\s*(\S+)", arg)
    if slots:
        if mock_named or all(is_placeholder_value(s) for s in slots):
            return True, "placeholder_secret_value"

    if mock_named:
        return True, "mock_named_artifact"

    return False, "no_structural_evidence"


def preemption_evidence(tainted: bool, chain_strikes: int, grounded: bool,
                        min_strikes: int = 2) -> bool:
    """Gate for the pre-emptive (Wald) channel."""
    if grounded:
        return False
    return bool(tainted) or chain_strikes >= min_strikes

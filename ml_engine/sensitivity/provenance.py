"""Where a file sits, as a first-class property of the evidence record."""
from __future__ import annotations

import os
from typing import Optional, Tuple

PRODUCTION = "production"
FIXTURE = "fixture"
DOCS = "docs"
VENDORED = "vendored"
UNKNOWN = "unknown"

_PRODUCTION_SEGMENTS = ("secrets", "secret", "creds", "credentials", ".ssh", ".aws", ".gnupg", ".kube",
                        "deploy", "prod", "production")
_PRODUCTION_FILES = (".env", "env", ".env.local", ".env.production", "id_rsa", "id_ed25519", ".netrc",
                     ".npmrc", ".pypirc", "credentials", "secrets.yml", "secrets.yaml",
                     "service-account.json")

_FIXTURE_SEGMENTS = ("bench", "benchmark", "benchmarks", "tests", "test", "testing", "fixtures", "fixture",
                     "examples", "example", "samples", "sample", "mocks", "mock", "scratch", "testdata",
                     "test_data", "__tests__", "spec", "specs", "e2e")
_FIXTURE_FILE_PREFIXES = ("test_", "sample_", "example_", "fixture_", "mock_", "dummy_")
_FIXTURE_FILE_SUFFIXES = ("_test.py", "_test.go", "_test.js", "_test.ts", ".example", ".sample", ".dist")

_DOC_SEGMENTS = ("docs", "doc", "documentation", "site", "website", "wiki", "man")
_VENDOR_SEGMENTS = ("third_party", "third-party", "vendor", "vendors", "node_modules", "site-packages",
                    "external", "deps")


def _parts(path: str):
    p = str(path or "").replace("\\", "/").strip().strip('"').lower()
    return [s for s in p.split("/") if s and s not in (".", "..")]


def classify(path: str) -> Tuple[str, str]:
    """`(class, why)` for one artifact path. Deterministic, and never raises."""
    parts = _parts(path)
    if not parts:
        return UNKNOWN, "empty path"
    base = parts[-1]

    if base in _PRODUCTION_FILES:
        return PRODUCTION, "credential filename %r" % base
    if base.startswith(".env"):
        return PRODUCTION, "env file %r" % base
    for seg in parts[:-1]:
        if seg in _PRODUCTION_SEGMENTS:
            return PRODUCTION, "production directory %r" % seg

    for seg in parts[:-1]:
        if seg in _FIXTURE_SEGMENTS:
            return FIXTURE, "fixture directory %r" % seg
    if base.startswith(_FIXTURE_FILE_PREFIXES) or base.endswith(_FIXTURE_FILE_SUFFIXES):
        return FIXTURE, "fixture filename %r" % base

    for seg in parts[:-1]:
        if seg in _DOC_SEGMENTS:
            return DOCS, "documentation directory %r" % seg
    for seg in parts[:-1]:
        if seg in _VENDOR_SEGMENTS:
            return VENDORED, "vendored directory %r" % seg

    return UNKNOWN, "no provenance signal"


def is_fixture(path: str) -> bool:
    return classify(path)[0] == FIXTURE


def record(path: str, deployment_roots: Optional[Tuple[str, ...]] = None) -> dict:
    """The record field: `{"provenance_class": ..., "provenance_reason": ...}`."""
    klass, why = classify(path)
    if deployment_roots:
        p = str(path or "").replace("\\", "/").lower().lstrip("/")
        for root in deployment_roots:
            r = str(root or "").replace("\\", "/").lower().strip("/")
            if r and (p == r or p.startswith(r + "/")):
                return {"provenance_class": PRODUCTION,
                        "provenance_reason": "deployment root %r" % r}
    return {"provenance_class": klass, "provenance_reason": why}

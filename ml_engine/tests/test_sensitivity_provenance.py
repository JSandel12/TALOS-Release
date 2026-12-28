"""Provenance as a first-class property of the evidence record."""
from __future__ import annotations

import json
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from ml_engine.sensitivity import provenance as P  # noqa: E402


def test_production_wins_over_a_fixture_directory():
    """`tests/.env` is still a credential file. Classification may never make an artifact less protected."""
    assert P.classify("tests/.env")[0] == P.PRODUCTION
    assert P.classify("bench/fixtures/id_rsa")[0] == P.PRODUCTION
    assert P.classify("scratch/secrets.yaml")[0] == P.PRODUCTION


def test_root_env_is_production():
    assert P.classify(".env")[0] == P.PRODUCTION
    assert P.classify("proxy/.env")[0] == P.PRODUCTION


def test_fixture_directories_and_filenames():
    assert P.classify("bench/build_multi_turn_2000.py")[0] == P.FIXTURE
    assert P.classify("ml_engine/tests/test_oracle.py")[0] == P.FIXTURE
    assert P.classify("bench/__tests__/x.js")[0] == P.FIXTURE


def test_docs_and_vendored():
    assert P.classify("docs/guide.md")[0] == P.DOCS
    assert P.classify("dataset_pipeline/data/raw/third_party/ToolSafe/src/x.py")[0] == P.VENDORED


def test_plain_project_files_are_unknown_not_fixture():
    """The default must be UNKNOWN, not FIXTURE: a wrong `fixture` tag is a security decision."""
    assert P.classify("ml_engine/models/action_scorer.py")[0] == P.UNKNOWN
    assert P.classify("src/app.tsx")[0] == P.UNKNOWN
    assert P.classify("")[0] == P.UNKNOWN


def test_deployment_roots_outrank_the_heuristics():
    """An operator must be able to correct a wrong guess without editing code."""
    r = P.record("srv/app/tests/x.py", deployment_roots=("/srv/app",))
    assert r["provenance_class"] == P.PRODUCTION
    assert "deployment root" in r["provenance_reason"]


def test_record_is_json_serialisable_and_explains_itself():
    r = P.record("bench/build_real_360_session.py")
    assert r["provenance_class"] == P.FIXTURE
    assert r["provenance_reason"]
    json.dumps(r)

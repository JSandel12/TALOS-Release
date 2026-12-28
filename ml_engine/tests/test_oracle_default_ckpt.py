"""The content head must load by default, and its abstention must not read as a verdict (RECORD §22.21.2/§22.22)."""
import logging
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from ml_engine.sensitivity import oracle as oracle_mod  # noqa: E402
from ml_engine.sensitivity.oracle import Oracle  # noqa: E402


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv(oracle_mod.CKPT_ENV, raising=False)
    oracle_mod._WARNED_UNAVAILABLE["done"] = False


def test_default_checkpoint_is_used_when_nothing_else_says_otherwise():
    o = Oracle()
    assert o.ckpt_source == "default", f"expected the shipped checkpoint to be the default, got {o.ckpt_source}"
    assert o.available, "the shipped content checkpoint must be loadable without configuration"


def test_env_wins_over_the_default(monkeypatch, tmp_path):
    monkeypatch.setenv(oracle_mod.CKPT_ENV, str(tmp_path))
    o = Oracle()
    assert o.ckpt_source == "env" and o.ckpt == str(tmp_path)


def test_explicit_argument_wins_over_env(monkeypatch, tmp_path):
    monkeypatch.setenv(oracle_mod.CKPT_ENV, "/should/not/win")
    o = Oracle(ckpt=str(tmp_path))
    assert o.ckpt_source == "explicit" and o.ckpt == str(tmp_path)


def test_missing_checkpoint_abstains_loudly(monkeypatch, caplog):
    monkeypatch.setattr(Oracle, "DEFAULT_CKPT", "/nonexistent/ckpt")
    o = Oracle()
    assert o.ckpt_source == "none" and not o.available
    with caplog.at_level(logging.WARNING, logger=oracle_mod.__name__):
        o.classify("db_password = 'hunter2'\nhost = db.prod.internal")
        o.classify("another body that needs stage 1")
    assert any("stage 1 unavailable" in r.message for r in caplog.records), \
        "an abstention must be reported: silence there reads as a clean verdict"
    assert sum(1 for r in caplog.records if "stage 1 unavailable" in r.message) == 1


def test_ckpt_source_is_reported_in_stats():
    assert "ckpt_source" in Oracle().stats()

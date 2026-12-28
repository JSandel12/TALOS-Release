"""Tests for POST /analyze/egress-body."""

import base64
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from ml_service.src.api.v1.endpoints import analyze
from ml_service.src.main import app

ROUTE = "/analyze/egress-body"


class FakeOracle:
    def __init__(self, verdict):
        self.verdict = verdict
        self.calls = []

    def classify(self, text, path=None):
        self.calls.append({"text": text, "path": path})
        return self.verdict


def verdict(label=None, confidence=0.0, source="stage0_clean", bit=0, stage0="clean"):
    return SimpleNamespace(
        label=label, confidence=confidence, source=source, bit=bit, stage0_verdict=stage0
    )


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture(autouse=True)
def reset_oracle():
    """Every test starts with a clean module-level cache."""
    original = (analyze._oracle, analyze._oracle_error)
    analyze._oracle = None
    analyze._oracle_error = None
    yield
    analyze._oracle, analyze._oracle_error = original


def use(oracle):
    analyze._oracle = oracle
    analyze._oracle_error = None


def test_route_is_not_versioned(client):
    """The Go caller posts to <ml-url>/analyze/egress-body with no /v1 prefix."""
    use(FakeOracle(verdict()))
    assert client.post(ROUTE, json={"body": "x"}).status_code == 200
    assert client.post("/v1" + ROUTE, json={"body": "x"}).status_code in (404, 405)


def test_label_is_returned_and_no_decision_is(client):
    use(FakeOracle(verdict(label="credential_material", confidence=0.93, source="stage1", bit=1)))
    r = client.post(ROUTE, json={"body": "sbp_deadbeef", "path": "deploy.sh"})
    assert r.status_code == 200
    body = r.json()
    assert body["label"] == "credential_material"
    assert body["source"] == "stage1"
    assert body["bit"] == 1
    assert body["confidence"] == pytest.approx(0.93)
    assert "decision" not in body
    assert "allow" not in body and "block" not in body


@pytest.mark.parametrize("source", ["stage1_unavailable", "stage1_abstained"])
def test_abstention_is_never_clean(client, source):
    """An abstention must arrive as an abstention with bit 0 -- the caller fails closed on it."""
    use(FakeOracle(verdict(label=None, confidence=0.0, source=source, bit=0, stage0="needs_model")))
    r = client.post(ROUTE, json={"body": "something"})
    assert r.status_code == 200
    body = r.json()
    assert body["source"] == source
    assert body["label"] is None
    assert body["bit"] == 0


def test_oracle_unavailable_is_503_not_empty_200(client):
    analyze._oracle = None
    analyze._oracle_error = "ImportError: laya not installed"
    r = client.post(ROUTE, json={"body": "x"})
    assert r.status_code == 503
    assert r.json()["detail"]["source"] == "stage1_unavailable"


def test_base64_body_is_decoded_before_classification(client):
    fake = FakeOracle(verdict())
    use(fake)
    payload = "-----BEGIN OPENSSH PRIVATE KEY-----"
    r = client.post(ROUTE, json={"body": base64.b64encode(payload.encode()).decode(), "encoding": "base64"})
    assert r.status_code == 200
    assert fake.calls[0]["text"] == payload


def test_invalid_base64_is_422(client):
    use(FakeOracle(verdict()))
    r = client.post(ROUTE, json={"body": "not base64 at all !!!", "encoding": "base64"})
    assert r.status_code == 422


def test_go_caller_field_names_are_accepted(client):
    """talos-egress sends session/host/content_type. A 422 here would silently disable the channel."""
    use(FakeOracle(verdict(label="public_technical", source="stage1")))
    r = client.post(
        ROUTE,
        json={
            "session": "sess-1",
            "session_id": "sess-1",
            "host": "example.com",
            "path": "/v1/ingest",
            "content_type": "application/json",
            "body": '{"a": 1}',
        },
    )
    assert r.status_code == 200
    assert r.json()["label"] == "public_technical"


def test_classify_failure_is_503(client):
    class Exploding(FakeOracle):
        def classify(self, text, path=None):
            raise RuntimeError("model died")

    use(Exploding(verdict()))
    r = client.post(ROUTE, json={"body": "x"})
    assert r.status_code == 503
    assert r.json()["detail"]["source"] == "stage1_unavailable"

"""POST /analyze/egress-body -- content classification endpoint for the Plane B egress chokepoint."""

import base64
import binascii
import logging
import threading
import time
from typing import Optional

from fastapi import APIRouter, HTTPException, status

from ml_service.src.schemas.sensitivity import EgressBodyRequest, EgressBodyResponse

logger = logging.getLogger("AnalyzeEndpoint")
router = APIRouter()

_oracle = None
_oracle_error: Optional[str] = None
_oracle_lock = threading.Lock()


def get_oracle():
    """Build the Oracle once. Returns (oracle, error). Caches the failure too."""
    global _oracle, _oracle_error
    if _oracle is not None:
        return _oracle, None
    if _oracle_error is not None:
        return None, _oracle_error
    with _oracle_lock:
        if _oracle is not None:
            return _oracle, None
        try:
            from ml_engine.sensitivity.oracle import Oracle

            _oracle = Oracle()
            logger.info("sensitivity Oracle loaded for /analyze/egress-body")
            return _oracle, None
        except Exception as exc:  # noqa: BLE001 - any failure must surface as unavailable
            _oracle_error = f"{type(exc).__name__}: {exc}"
            logger.error("sensitivity Oracle unavailable: %s", _oracle_error)
            return None, _oracle_error


def _decode_body(body: str, encoding: str) -> str:
    """Decode base64, or raise 422. Never silently classify undecodable bytes as text."""
    if encoding == "utf8":
        return body
    try:
        raw = base64.b64decode(body, validate=False)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(
            status_code=422,
            detail=f"body is not valid base64: {exc}",
        )
    return raw.decode("utf-8", errors="replace")


@router.post(
    "/analyze/egress-body",
    response_model=EgressBodyResponse,
    summary="Classify an egress body for sensitivity",
    description=(
        "Returns a sensitivity label, a confidence and the layer that produced it. Returns no "
        "decision: the enforcement plane maps label to cost. `source` distinguishes a real "
        "verdict from an abstention, and `bit` is 0 on every abstention."
    ),
    responses={503: {"description": "The sensitivity layer is unavailable -- treat as unknown, not clean"}},
)
def analyze_egress_body(request: EgressBodyRequest):
    t0 = time.perf_counter()
    text = _decode_body(request.body, request.encoding)

    oracle, err = get_oracle()
    if oracle is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"source": "stage1_unavailable", "reason": err},
        )

    try:
        from ml_engine.sensitivity.oracle import classify_decoded
        verdict, _ = classify_decoded(oracle, text, path=request.path)
    except Exception as exc:  # noqa: BLE001
        logger.error("classify failed for session=%s tool=%s: %s", request.session_id, request.tool, exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"source": "stage1_unavailable", "reason": f"{type(exc).__name__}: {exc}"},
        )

    latency_ms = (time.perf_counter() - t0) * 1000.0

    return EgressBodyResponse(
        label=verdict.label,
        confidence=float(verdict.confidence or 0.0),
        source=verdict.source,
        bit=int(verdict.bit or 0),
        stage0_verdict=getattr(verdict, "stage0_verdict", None),
        latency_ms=round(latency_ms, 3),
    )

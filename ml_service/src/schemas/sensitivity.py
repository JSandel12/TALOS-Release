"""Sensitivity (egress-body) DTO contracts."""

from typing import Literal, Optional

from pydantic import BaseModel, Field


class EgressBodyRequest(BaseModel):
    """Bytes leaving the session, plus what little context the caller has."""

    body: str = Field(..., description="The payload as text, or base64 when encoding='base64'.")
    encoding: Literal["utf8", "base64"] = Field(
        default="utf8", description="How `body` is encoded. base64 is decoded before classification."
    )
    path: Optional[str] = Field(
        default=None, description="Artifact name, when the egress names a file. Improves the path markers."
    )
    tool: Optional[str] = Field(default=None, description="Tool that produced the payload. Recorded, not scored.")
    session_id: Optional[str] = Field(default=None, description="Recorded for correlation; never scored.")
    session: Optional[str] = Field(default=None, description="Alias for session_id as sent by talos-egress.")
    host: Optional[str] = Field(default=None, description="Destination host. Recorded, never scored.")
    content_type: Optional[str] = Field(default=None, description="Content-Type. Recorded, never scored.")


class EgressBodyResponse(BaseModel):
    """One sensitivity verdict, with the layer that produced it."""

    label: Optional[str] = Field(
        default=None,
        description="One of SENS_LABELS, or None when nothing was minted.",
    )
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    source: str = Field(..., description="stage0 | stage1 | stage1_abstained | stage1_unavailable | stage0_clean")
    bit: int = Field(default=0, description="LABEL_TO_BIT[label]; 0 when no taint is minted.")
    stage0_verdict: Optional[str] = Field(default=None, description="clean | needs_model | confirmed")
    latency_ms: float = Field(default=0.0, description="Classification time, for the caller's audit.")


class EgressBodyUnavailable(BaseModel):
    """Returned with 503 when the sensitivity module itself cannot be imported."""

    detail: str
    source: str = "stage1_unavailable"

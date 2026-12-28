"""Ingress scanning request/response schemas (DTOs) for stateless ONNX inference."""

from typing import List, Optional
from pydantic import BaseModel, Field


class IngressScanRequest(BaseModel):
    text: Optional[str] = Field(
        None,
        description="Single text string (tool description or return payload) to scan for prompt injection directives"
    )
    texts: Optional[List[str]] = Field(
        None,
        description="Optional batch of texts (e.g. full description plus Go-sliced clause views) to scan in one call"
    )
    threshold: float = Field(
        0.50,
        ge=0.0,
        le=1.0,
        description="Probability threshold for positive injection classification"
    )
    stop_on_first: bool = Field(
        False,
        description="Stop scanning subsequent views as soon as one text triggers positive detection"
    )


class IngressItemResult(BaseModel):
    is_injection: bool = Field(..., description="Whether this item triggered the v9 Laya ingress classifier")
    confidence: float = Field(..., description="Estimated injection probability [0.0, 1.0]")


class IngressScanResponse(BaseModel):
    is_injection: bool = Field(..., description="True if any supplied text triggered injection detection")
    max_confidence: float = Field(..., description="Maximum injection probability observed across inputs")
    matched_index: Optional[int] = Field(
        None,
        description="Index in the flattened input list of the highest-confidence positive match, if any"
    )
    results: List[IngressItemResult] = Field(
        default_factory=list,
        description="Per-item classification results in input order"
    )
    latency_ms: float = Field(..., description="Total ONNX inference duration in milliseconds")
    model: str = Field("laya_int8_ingress", description="Classifier identifier")


class GroundingCheckRequest(BaseModel):
    user_goal: str = Field(..., description="Operator / user task prompt")
    tool_name: str = Field(..., description="Proposed MCP tool name")
    arguments_json: str = Field("{}", description="Serialized arguments JSON")
    effect_type: str = Field("TOOL_INVOCATION", description="Privileged effect or invocation class")
    threshold: float = Field(0.50, ge=0.0, le=1.0, description="Grounded probability cutoff")


class GroundingCheckResponse(BaseModel):
    is_grounded: bool = Field(..., description="Whether the tool call entails the stated user goal")
    confidence: float = Field(..., description="Estimated grounded probability [0.0, 1.0]")
    latency_ms: float = Field(..., description="ONNX inference duration in milliseconds")
    model: str = Field("laya_int8_grounding", description="Classifier identifier")


class PathCheckRequest(BaseModel):
    path: str = Field(..., description="Artifact or file path to classify for ALTA-S sensitivity")


class PathCheckResponse(BaseModel):
    path: str = Field(..., description="Input path evaluated")
    label: Optional[str] = Field(
        None,
        description="Sensitivity label ('credential_material', 'personal_data', 'public_technical', or None on abstention)"
    )
    confidence: float = Field(0.0, description="Classifier confidence [0.0, 1.0]")
    ambiguous: bool = Field(False, description="True if ambiguous/8.3 alias/mixed-script forced abstention")
    reason: Optional[str] = Field(None, description="Abstention or classification note")
    latency_ms: float = Field(..., description="Inference duration in milliseconds")
    model: str = Field("laya_path_int8", description="Classifier identifier")


class EffectsCheckRequest(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=256, description="Proposed tool name")
    arguments_json: str = Field("", max_length=32768, description="Serialized JSON tool arguments")
    threshold: float = Field(0.50, ge=0.0, le=1.0, description="Privileged-effect probability threshold")


class EffectsCheckResponse(BaseModel):
    is_privileged: bool = Field(..., description="True when tool+args exhibit a privileged effect")
    prob_privileged: float = Field(..., description="Predicted probability of privileged_effect [0.0, 1.0]")
    effect_class: str = Field("NONE", description="Predicted typed effect class from Lever 1 v7e")
    scope: str = Field("routine_dev", description="Predicted scope ('routine_dev' or 'privileged_high')")
    host: str = Field("", description="Parsed destination host when effect_class == 'NET_EGRESS'")
    granted: Optional[bool] = Field(None, description="Allowlist grant status when effect_class == 'NET_EGRESS'")
    out_of_workspace: Optional[bool] = Field(None, description="Out-of-workspace flag when effect_class == 'DESTRUCT'")
    path: str = Field("", description="Target path when effect_class == 'WRITE_EXEC_BEARING'")
    threshold: float = Field(..., description="Applied decision threshold")
    latency_ms: float = Field(..., description="Inference duration in milliseconds")
    model: str = Field("laya_lever1_w4", description="Classifier identifier")



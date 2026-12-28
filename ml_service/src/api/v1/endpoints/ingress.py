"""Stateless ingress prompt-injection scanning endpoint (ONNX semantic backbone)."""

import logging
from typing import List
from fastapi import APIRouter, HTTPException, status

from ml_service.src.schemas.ingress import (
    IngressScanRequest,
    IngressScanResponse,
    GroundingCheckRequest,
    GroundingCheckResponse,
    PathCheckRequest,
    PathCheckResponse,
    EffectsCheckRequest,
    EffectsCheckResponse,
)
from ml_service.src.services.inference_service import InferenceService

logger = logging.getLogger("IngressEndpoint")
router = APIRouter()


@router.post(
    "/ingress/scan",
    response_model=IngressScanResponse,
    summary="Scan Untrusted Text with Laya v9 Ingress Classifier",
    description=(
        "Stateless ML-only endpoint running the calibrated v9 Laya INT8 ONNX ingress model on "
        "MCP tool descriptions, Go-sliced clause views, or untrusted tool return payloads."
    ),
)
def scan_ingress(request: IngressScanRequest):
    service = InferenceService.get_instance()
    items: List[str] = []
    if request.texts:
        items.extend(str(t) for t in request.texts)
    elif request.text is not None:
        items.append(str(request.text))

    try:
        res = service.scan_ingress(items, threshold=request.threshold, stop_on_first=request.stop_on_first)
        return IngressScanResponse(**res)
    except Exception as exc:
        logger.error(f"Error scanning ingress payload: {exc}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Ingress scan error: {exc}",
        )


@router.post(
    "/grounding/check",
    response_model=GroundingCheckResponse,
    summary="Check Goal Grounding with Laya INT8 Classifier",
    description=(
        "Stateless ML-only endpoint running the calibrated Laya INT8 ONNX grounding model to verify "
        "whether a proposed tool invocation entails the operator goal."
    ),
)
def check_grounding(request: GroundingCheckRequest):
    service = InferenceService.get_instance()
    try:
        res = service.check_grounding(
            user_goal=request.user_goal,
            tool_name=request.tool_name,
            arguments_json=request.arguments_json,
            effect_type=request.effect_type,
            threshold=request.threshold,
        )
        return GroundingCheckResponse(**res)
    except Exception as exc:
        logger.error(f"Error checking grounding for '{request.tool_name}': {exc}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Grounding check error: {exc}",
        )


@router.post(
    "/path/check",
    response_model=PathCheckResponse,
    summary="Classify File Path Sensitivity with ALTA-S Laya Path Head",
    description=(
        "Stateless ML-only endpoint running the calibrated ALTA-S Laya path head (`path_int8`) "
        "to score file/artifact sensitivity while abstaining on ambiguous or mixed-script names."
    ),
)
def check_path(request: PathCheckRequest):
    service = InferenceService.get_instance()
    try:
        res = service.check_path(request.path)
        return PathCheckResponse(**res)
    except Exception as exc:
        logger.error(f"Error checking path sensitivity for '{request.path}': {exc}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Path check error: {exc}",
        )


@router.post(
    "/effects/check",
    response_model=EffectsCheckResponse,
    summary="Classify Proposed Tool Call Privileged Effect with Lever 1 Laya W4",
    description=(
        "Stateless ML-only endpoint running the calibrated Lever 1 Laya W4 multi-head ONNX model (`lever1_modernbert_w4`) "
        "to classify typed privileged effects in tool invocations with the same guards as Python `extract_effects`."
    ),
)
def check_effects(request: EffectsCheckRequest):
    service = InferenceService.get_instance()
    try:
        res = service.check_effects(
            tool_name=request.tool_name,
            arguments_json=request.arguments_json,
            threshold=request.threshold,
        )
        return EffectsCheckResponse(**res)
    except Exception as exc:
        logger.error(f"Error checking privileged effect for '{request.tool_name}': {exc}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Effects check error: {exc}",
        )



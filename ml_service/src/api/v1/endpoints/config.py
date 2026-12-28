"""Gateway Dynamic Threshold Configuration Endpoints."""

import logging
from typing import Optional
from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field
from ml_service.src.services.inference_service import InferenceService

logger = logging.getLogger("ConfigEndpoint")
router = APIRouter()


class ThresholdConfigRequest(BaseModel):
    tier1_allow_threshold: Optional[float] = Field(None, ge=0.0, le=1.0)
    tier1_block_threshold: Optional[float] = Field(None, ge=0.0, le=1.0)
    tier2_allow_threshold: Optional[float] = Field(None, ge=0.0, le=1.0)
    tier2_block_threshold: Optional[float] = Field(None, ge=0.0, le=1.0)
    tier3_decision_threshold: Optional[float] = Field(None, ge=0.0, le=1.0)


class ThresholdConfigResponse(BaseModel):
    tier1_allow_threshold: float
    tier1_block_threshold: float
    tier2_allow_threshold: float
    tier2_block_threshold: float
    tier3_decision_threshold: float
    enable_tier2: bool
    enable_tier3: bool


@router.get(
    "/config",
    response_model=ThresholdConfigResponse,
    summary="Get Active ML Thresholds",
    description="Returns current runtime classification thresholds for Tier 1, Tier 2, and Tier 3."
)
def get_threshold_config():
    service = InferenceService.get_instance()
    if not service.is_ready or service.orchestrator is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ML Service not ready"
        )
    return ThresholdConfigResponse(**service.orchestrator.get_thresholds())


@router.post(
    "/config",
    response_model=ThresholdConfigResponse,
    summary="Update ML Thresholds Dynamically",
    description="Updates live runtime thresholds on the running ML cascading orchestrator."
)
def update_threshold_config(request: ThresholdConfigRequest):
    service = InferenceService.get_instance()
    if not service.is_ready or service.orchestrator is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ML Service not ready"
        )
    update_data = {k: v for k, v in request.model_dump().items() if v is not None}
    service.orchestrator.set_thresholds(**update_data)
    return ThresholdConfigResponse(**service.orchestrator.get_thresholds())

"""Health & Liveness Probes Endpoint."""

from fastapi import APIRouter, status, HTTPException
from ml_service.src.schemas.health import HealthResponse
from ml_service.src.services.inference_service import InferenceService

router = APIRouter()


@router.get("/healthz", response_model=HealthResponse, summary="Liveness Probe")
@router.get("/readyz", response_model=HealthResponse, summary="Readiness Probe")
async def health_check():
    """Returns engine health, loaded tiers, memory RSS, and uptime metrics."""
    service = InferenceService.get_instance()
    if not service.is_ready:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ML Service is initializing and warming up models."
        )
    return service.get_health_metrics()

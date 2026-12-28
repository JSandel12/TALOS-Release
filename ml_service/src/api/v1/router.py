"""V1 API Master Router."""

from fastapi import APIRouter
from ml_service.src.api.v1.endpoints import health, evaluate, canonicalize, config, ingress

api_router = APIRouter()

api_router.include_router(health.router, tags=["System Health"])
api_router.include_router(evaluate.router, tags=["Security Evaluation"])
api_router.include_router(ingress.router, tags=["Ingress Scanning"])
api_router.include_router(canonicalize.router, tags=["De-Obfuscation"])
api_router.include_router(config.router, tags=["Dynamic Thresholds"])

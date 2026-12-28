"""FastAPI Application Factory."""

import importlib.util
import os
import sys
from contextlib import asynccontextmanager

if importlib.util.find_spec("laya") is None:
    _venv_sp = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".venv", "Lib", "site-packages"))
    if os.path.isdir(_venv_sp) and _venv_sp not in sys.path:
        sys.path.append(_venv_sp)
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from ml_service.src.core.config import settings
from ml_service.src.core.logging import setup_logging
from ml_service.src.services.inference_service import InferenceService
from ml_service.src.middleware.timing_middleware import TimingMiddleware
from ml_service.src.api.v1.router import api_router
from ml_service.src.api.v1.endpoints.health import router as root_health_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_logging()
    
    service = InferenceService.get_instance()
    service.initialize()
    
    yield


def create_application() -> FastAPI:
    """Factory function creating the configured FastAPI instance."""
    app = FastAPI(
        title=settings.PROJECT_NAME,
        version=settings.VERSION,
        description="""
        ### TALOS Semantic Firewall ML Engine
        Provides ultra-low latency (< 1ms) cascading inference for detecting and blocking
        malicious AI tool calls (RCE, SQLi, LFI, SSRF, PrivEsc, and Prompt Injections).
        
        * **Tier 1:** Fast-Path CatBoost (< 0.5ms CPU)
        * **Tier 2:** Multi-Scale 1D-CNN Masked ONNX (< 3.2ms)
        * **Tier 3:** all-MiniLM-L6-v2 INT8 ONNX (< 12ms GPU/CPU)
        """,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc"
    )

    app.add_middleware(TimingMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:8080",
            "http://127.0.0.1:8080",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(root_health_router)

    app.include_router(api_router, prefix=settings.API_V1_STR)

    from ml_service.src.api.v1.endpoints import analyze as analyze_endpoint

    app.include_router(analyze_endpoint.router, tags=["Sensitivity (Egress Body)"])

    return app


app = create_application()

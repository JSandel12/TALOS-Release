"""Application Configuration Module."""

import os
from pydantic import BaseModel, Field


class Settings(BaseModel):
    PROJECT_NAME: str = "TALOS Semantic Firewall ML Service"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/v1"
    
    HOST: str = os.getenv("ML_SERVICE_HOST", "0.0.0.0")
    PORT: int = int(os.getenv("ML_SERVICE_PORT", "8081"))
    WORKERS: int = int(os.getenv("ML_SERVICE_WORKERS", "1"))
    DEBUG: bool = os.getenv("ML_SERVICE_DEBUG", "false").lower() == "true"
    
    ENABLE_TIER2: bool = os.getenv("ENABLE_TIER2", "true").lower() == "true"
    ENABLE_TIER3: bool = os.getenv("ENABLE_TIER3", "true").lower() == "true"
    TIER3_BACKEND: str = os.getenv("TIER3_BACKEND", "minilm").lower()
    DISABLE_PRE_FILTER: bool = os.getenv("DISABLE_PRE_FILTER", "false").lower() in ("true", "1", "yes")
    
    ONNX_INTRA_OP_THREADS: int = int(os.getenv("ONNX_INTRA_OP_THREADS", "4"))
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")


settings = Settings()

"""Health & Readiness Schemas (DTOs)."""

from typing import List
from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: str = Field("healthy", description="Overall health status")
    service: str = Field("TALOS Semantic Firewall ML Engine", description="Service identifier")
    loaded_tiers: List[str] = Field(..., description="Active ML tiers ready for inference")
    tier1_model: str = Field(..., description="Active fast-path classifier (CatBoost)")
    memory_ram_mb: float = Field(..., description="Process resident set size memory in megabytes")
    uptime_seconds: float = Field(..., description="Service uptime duration in seconds")

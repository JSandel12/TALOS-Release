"""Canonicalization and De-Obfuscation DTO Schemas."""

from typing import Dict
from pydantic import BaseModel, Field


class CanonicalizeRequest(BaseModel):
    payload: str = Field(
        ...,
        description="Raw potentially mutated or obfuscated text payload",
        examples=["c'a't /e't'c/s'h'a'd'o'w"]
    )


class CanonicalizeResponse(BaseModel):
    original: str
    canonicalized: str
    was_modified: bool
    mutation_flags: Dict[str, bool]

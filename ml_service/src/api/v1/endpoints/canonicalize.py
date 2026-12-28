"""Payload Canonicalization & De-Obfuscation Endpoint."""

from fastapi import APIRouter
from ml_service.src.schemas.canonicalize import CanonicalizeRequest, CanonicalizeResponse
from ml_service.src.services.inference_service import InferenceService

router = APIRouter()


@router.post(
    "/canonicalize",
    response_model=CanonicalizeResponse,
    summary="De-Obfuscate Payload",
    description="Normalizes hex escapes, homoglyphs, quote splitting, and unwraps base64 wrappers."
)
def canonicalize_payload_endpoint(request: CanonicalizeRequest):
    service = InferenceService.get_instance()
    res = service.canonicalize_text(request.payload)
    return CanonicalizeResponse(**res)

"""Tool-Call Security Evaluation Endpoints."""

import time
import logging
from concurrent.futures import ThreadPoolExecutor
from fastapi import APIRouter, HTTPException, status
from ml_service.src.schemas.evaluation import (
    ToolEvaluationRequest, ToolEvaluationResponse,
    BatchToolEvaluationRequest, BatchToolEvaluationResponse
)
from ml_service.src.services.inference_service import InferenceService

logger = logging.getLogger("EvaluateEndpoint")
router = APIRouter()


@router.post(
    "/evaluate",
    response_model=ToolEvaluationResponse,
    summary="Evaluate Single Tool Call",
    description="Evaluates a tool call through the 3-tier cascade and returns decision, probability, and execution trace."
)
def evaluate_tool(request: ToolEvaluationRequest):
    service = InferenceService.get_instance()
    try:
        res = service.evaluate_tool_call(
            tool_name=request.tool_name,
            arguments=request.arguments,
            request_id=request.request_id,
            deobfuscated=request.deobfuscated,
            force_tier3=request.force_tier3,
            suspicion_score=request.suspicion_score,
            disable_pre_filter=request.disable_pre_filter,
            sibling_context=request.sibling_context,
            user_goal=request.user_goal,
            prior_actions=request.prior_actions,
            mode=request.mode,
            include_history=request.include_history,
            tier4_neutral=request.tier4_neutral,
            tool_description=request.tool_description,
            tool_result_untrusted=request.tool_result_untrusted,
            observation_text=request.observation_text,
            client_id=request.client_id
        )
        return ToolEvaluationResponse(**res)
    except Exception as e:
        logger.error(f"Error evaluating tool '{request.tool_name}': {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Inference error: {str(e)}"
        )


@router.post(
    "/evaluate_batch",
    response_model=BatchToolEvaluationResponse,
    summary="Evaluate Batch Tool Calls",
    description="Evaluates a list of tool calls in a batch in parallel for high-throughput multi-tool requests."
)
def evaluate_batch(request: BatchToolEvaluationRequest):
    service = InferenceService.get_instance()
    t0 = time.perf_counter_ns()

    if not request.items:
        return BatchToolEvaluationResponse(results=[], total_batch_latency_ms=0.0)

    try:
        def _eval_item(item: ToolEvaluationRequest):
            res = service.evaluate_tool_call(
                tool_name=item.tool_name,
                arguments=item.arguments,
                request_id=item.request_id,
                deobfuscated=item.deobfuscated,
                force_tier3=item.force_tier3,
                suspicion_score=item.suspicion_score,
                disable_pre_filter=item.disable_pre_filter,
                sibling_context=item.sibling_context,
                user_goal=item.user_goal,
                prior_actions=item.prior_actions,
                mode=item.mode,
                include_history=item.include_history,
                tier4_neutral=item.tier4_neutral
            )
            return ToolEvaluationResponse(**res)

        workers = min(len(request.items), 8)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_eval_item, request.items))

        total_lat_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        return BatchToolEvaluationResponse(
            results=results,
            total_batch_latency_ms=round(total_lat_ms, 3)
        )
    except Exception as e:
        logger.error(f"Batch evaluation error: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Batch inference error: {str(e)}"
        )

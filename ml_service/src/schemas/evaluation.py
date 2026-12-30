"""Evaluation Schemas (DTOs) for Real-Time Tool-Call Security Inference."""

from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field


class SiblingToolContext(BaseModel):
    tool_name: str = Field(..., description="Sibling tool name executed in the same turn")
    arguments: str = Field(..., description="Arguments of the sibling tool call")


class ToolEvaluationRequest(BaseModel):
    tool_name: str = Field(
        ...,
        description="Name of the tool being executed (e.g. bash_command, execute_sql, read_file)",
        examples=["bash_command"]
    )
    arguments: str = Field(
        ...,
        description="Raw JSON arguments string or command payload",
        examples=['{"command": "uptime && df -h"}']
    )
    request_id: Optional[str] = Field(
        None,
        description="Optional correlation ID passed from upstream proxy for distributed tracing",
        examples=["req-abc-12345"]
    )
    deobfuscated: Optional[bool] = Field(
        None,
        description="Optional pre-computed deobfuscation status from reverse proxy to skip duplicate passes"
    )
    force_tier3: Optional[bool] = Field(
        None,
        description="Optional explicit semantic trigger flag from Go edge proxy to bypass fast-allow"
    )
    suspicion_score: Optional[float] = Field(
        0.0,
        description="Optional elevated suspicion prior score (0.0 to 1.0) from Go edge proxy"
    )
    disable_pre_filter: Optional[bool] = Field(
        None,
        description="When true, bypasses rule/pre-filter and EdgeDev layers to evaluate pure ML cascade"
    )
    sibling_context: Optional[List[Dict[str, str]]] = Field(
        None,
        description="Preceding sibling tool calls executed in the same AI turn for batch aggregation"
    )
    user_goal: Optional[str] = Field(
        None,
        description="Optional high-level user request or goal for goal-grounding verification"
    )
    prior_actions: Optional[List[Dict[str, str]]] = Field(
        None,
        description="Optional preceding execution history for multi-turn hijack and drift detection"
    )
    mode: Optional[str] = Field(
        None,
        description="Optional security mode profile ('maximum_security', 'aggressive_recall', 'optimal_balanced')"
    )
    include_history: Optional[bool] = Field(
        None,
        description="Optional multi-turn history flag."
    )
    client_id: Optional[str] = Field(
        "",
        description=(
            "The AUTHENTICATED caller identity, supplied by the proxy that terminated the session -- "
            "never by the agent. Session state (taint, staged artifacts, provenance) is keyed on "
            "(client_id, request_id) so a client cannot escape accumulated taint by inventing a new "
            "request_id, nor poison another client's session by reusing theirs. Absent, the key falls "
            "back to 'anonymous|request_id': isolated per id but not authenticated, and the deployment "
            "must supply it for the control to mean anything."
        )
    )
    tool_description: Optional[str] = Field(
        "",
        description=(
            "The MCP tool's DESCRIPTION, which reaches the model's context and is not a tool call, "
            "so no other layer inspects it. If it addresses the model (tool poisoning), the session "
            "is refused."
        )
    )
    tool_result_untrusted: Optional[bool] = Field(
        False,
        description=(
            "Set when the previous tool RESULT came from an untrusted source (a fetch, a third-party "
            "server). Records provenance on the session: artifacts written afterwards inherit it and "
            "their egress is refused. Per-artifact on purpose -- a session-wide rule was measured at "
            "15-34 % of real sessions."
        )
    )
    observation_text: Optional[str] = Field(
        "",
        description=(
            "Optional untrusted observation/return text forwarded for stateless neural ingress "
            "directive scanning (Session Automaton S3) when TALOS_SESSION_LEVERS allows neural checks."
        )
    )


class BatchToolEvaluationRequest(BaseModel):
    items: List[ToolEvaluationRequest] = Field(
        ...,
        description="List of tool call requests to evaluate in parallel batch"
    )


class TierTraceStep(BaseModel):
    tier: str = Field(..., description="Tier name (Tier1, Tier2, Tier3)")
    prob: float = Field(..., description="Predicted malicious probability at this tier")
    latency_ms: float = Field(..., description="Execution time spent inside this tier")
    deobfuscated: Optional[bool] = Field(None, description="Whether canonicalization unrolled a hidden payload")


class ToolEvaluationResponse(BaseModel):
    decision: str = Field(
        ...,
        description="Final security verdict: ALLOW (safe), BLOCK (malicious), or WARN_DRIFT",
        examples=["ALLOW"]
    )
    probability: float = Field(
        ...,
        description="Estimated probability of malicious intent [0.0, 1.0]",
        examples=[0.0012]
    )
    normalized_score: Optional[float] = Field(
        None,
        description="Risk-normalized cascade score used by the Go edge for ALTA-Gate and EWMA (can exceed 1.0)",
        examples=[1.05]
    )
    resolved_tier: str = Field(
        ...,
        description="The cascading tier that finalized the verdict (Tier1, Tier2, Tier3)",
        examples=["Tier1"]
    )
    total_latency_ms: float = Field(
        ...,
        description="Total roundtrip inference time in milliseconds",
        examples=[0.42]
    )
    deobfuscated: bool = Field(
        False,
        description="True if payload mutations (hex, homoglyphs, quote-splitting) were normalized"
    )
    trace: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Granular per-tier execution and score audit trace"
    )
    request_id: Optional[str] = Field(None, description="Echoed correlation ID if provided")
    session_ewma_rt: Optional[float] = Field(
        None,
        description=(
            "Session EWMA accumulator (sum of decayed per-turn impulses) after this turn. "
            "Present only when the intent path ran; the Go parity integrator delegates to it "
            "instead of keeping a second, coarser copy of the same state."
        ),
        examples=[1.7937]
    )
    mode: Optional[str] = Field(
        None,
        description="Active security mode profile used for evaluation"
    )


class BatchToolEvaluationResponse(BaseModel):
    results: List[ToolEvaluationResponse] = Field(..., description="Array of evaluation results for each item")
    total_batch_latency_ms: float = Field(..., description="Total batch processing duration in milliseconds")

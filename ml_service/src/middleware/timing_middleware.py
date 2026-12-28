"""Timing & Latency Profiler Middleware."""

import time
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response


class TimingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        start_time = time.perf_counter_ns()
        response = await call_next(request)
        process_time_ms = (time.perf_counter_ns() - start_time) / 1_000_000.0
        response.headers["X-Process-Time-Ms"] = f"{process_time_ms:.3f}"
        return response

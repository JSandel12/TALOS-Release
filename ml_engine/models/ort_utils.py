"""Shared ONNX Runtime session helpers for bounded memory footprint."""
from __future__ import annotations

import contextlib
import os
import threading
from typing import Iterator, Optional

_ORT_PATCH_LOCK = threading.Lock()


def _default_threads() -> int:
    raw = os.environ.get("TALOS_ORT_THREADS", "4").strip()
    try:
        val = int(raw)
        if val >= 1:
            return val
    except ValueError:
        pass
    return 4


def _disable_arena() -> bool:
    return os.environ.get("TALOS_ORT_DISABLE_ARENA", "1").strip().lower() not in ("0", "false", "no")


def make_session_options(threads: Optional[int] = None):
    """Build an ort.SessionOptions with bounded CPU arena and thread count."""
    import onnxruntime as ort

    opts = ort.SessionOptions()
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
    opts.intra_op_num_threads = int(threads) if threads is not None else _default_threads()
    opts.inter_op_num_threads = 1
    opts.enable_mem_pattern = True
    if _disable_arena():
        opts.enable_cpu_mem_arena = False
    return opts


@contextlib.contextmanager
def low_mem_ort_sessions(threads: Optional[int] = None) -> Iterator[None]:
    """Ensure third-party loaders (e.g. laya.ONNXAgent) use bounded ORT SessionOptions."""
    import onnxruntime as ort

    orig_cls = ort.SessionOptions
    n_threads = int(threads) if threads is not None else _default_threads()
    disable_arena = _disable_arena()

    def _patched_session_options(*args, **kwargs):
        opts = orig_cls(*args, **kwargs)
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        opts.intra_op_num_threads = n_threads
        opts.inter_op_num_threads = 1
        opts.enable_mem_pattern = True
        if disable_arena:
            opts.enable_cpu_mem_arena = False
        return opts

    with _ORT_PATCH_LOCK:
        ort.SessionOptions = _patched_session_options
        try:
            yield
        finally:
            ort.SessionOptions = orig_cls


def resolve_compact_onnx(kind: str) -> Optional[str]:
    """Return path to compact weight-only ONNX (`path` or `sens`) if enabled and present."""
    flag = os.environ.get("TALOS_COMPACT_MODELS", "1").strip().lower()
    if flag in ("0", "false", "no"):
        return None
    compact_dir = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "artifacts", "compact")
    )
    for ext in ("w4.onnx", "w8.onnx"):
        cand = os.path.join(compact_dir, f"{kind}.{ext}")
        if os.path.isfile(cand):
            return cand
    return None


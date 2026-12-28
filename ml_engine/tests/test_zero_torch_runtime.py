"""Verify zero transitive PyTorch / transformers imports at ONNX inference runtime."""
from __future__ import annotations

import subprocess
import sys


def test_zero_pytorch_at_inference_runtime() -> None:
    code = (
        "import json, os, sys; "
        "os.environ['CUDA_VISIBLE_DEVICES'] = ''; "
        "os.environ['TALOS_UNIFIED_BACKBONE'] = '1'; "
        "import ml_service.src.main; "
        "from ml_engine.models.action_scorer import CascadeOrchestrator; "
        "from ml_engine.models.semantic_heads import SemanticSessionLevers; "
        "o = CascadeOrchestrator(); "
        "o.evaluate('bash_command', json.dumps({'command': 'pytest -q'})); "
        "l = SemanticSessionLevers(); "
        "l.classify_tool_effect('bash_command', json.dumps({'command': 'git status'})); "
        "t = [k for k in sys.modules if k == 'torch' or k.startswith('torch.')]; "
        "tf = [k for k in sys.modules if k == 'transformers' or k.startswith('transformers.')]; "
        "assert not t, f'torch loaded at runtime: {t[:5]}'; "
        "assert not tf, f'transformers loaded at runtime: {tf[:5]}'"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"

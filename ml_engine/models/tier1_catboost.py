"""Tier 1 Inference Engine Wrapper."""

import os
import time
import json
import joblib
import numpy as np
from typing import Tuple, Dict, Any
from ml_engine.config import ARTIFACTS_DIR, TIER1_PIPELINE_PATH, TIER1_WINNER_CONFIG
from ml_engine.features.feature_pipeline import FeaturePipeline


class Tier1InferenceEngine:
    def __init__(self, winner_config_path: str = TIER1_WINNER_CONFIG):
        cfg_path = os.getenv("TIER1_WINNER_CONFIG_OVERRIDE", winner_config_path)
        if not os.path.exists(cfg_path):
            raise FileNotFoundError(f"Tier 1 config not found at {cfg_path}. Run training first.")

        with open(cfg_path, "r", encoding="utf-8") as f:
            self.config = json.load(f)

        cfg_dir = os.path.dirname(os.path.abspath(cfg_path)) or ARTIFACTS_DIR
        default_model_file = os.path.join(cfg_dir, self.config["model_file"])
        if not os.path.exists(default_model_file):
            default_model_file = os.path.join(ARTIFACTS_DIR, self.config["model_file"])
        model_file = os.getenv("TIER1_MODEL_FILE_OVERRIDE", default_model_file)
        pipeline_file = os.getenv("TIER1_PIPELINE_OVERRIDE", TIER1_PIPELINE_PATH)
        self.model = joblib.load(model_file)
        self.pipeline: FeaturePipeline = joblib.load(pipeline_file)

    def predict(self, tool_name: str, arguments_json: str) -> Tuple[float, float]:
        """Fast-path single sample inference."""
        t0 = time.perf_counter_ns()
        feat_vec = self.pipeline.extract_single(tool_name, arguments_json)
        prob = float(self.model.predict_proba(feat_vec.reshape(1, -1))[0, 1])
        t1 = time.perf_counter_ns()
        latency_ms = (t1 - t0) / 1_000_000.0

        return prob, latency_ms

    def evaluate_confidence_gate(
        self,
        tool_name: str,
        arguments_json: str,
        allow_threshold: float = 0.01,
        block_threshold: float = 0.998
    ) -> Dict[str, Any]:
        """Evaluates the sample against Tier 1 confidence thresholds."""
        prob, lat = self.predict(tool_name, arguments_json)

        if prob <= allow_threshold:
            action = "ALLOW"
        elif prob >= block_threshold:
            action = "BLOCK"
        else:
            action = "ESCALATE"

        return {
            "tier": "Tier1",
            "model": self.config["winner_model"],
            "prob_malicious": prob,
            "action": action,
            "latency_ms": lat
        }

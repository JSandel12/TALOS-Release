"""Unified Tabular Feature Pipeline for Tier 1 Classifiers."""

import numpy as np
import pandas as pd
from typing import List, Dict, Any, Tuple
from ml_engine.config import SUPPORTED_TOOLS
from ml_engine.features.entropy_calculator import extract_entropy_features
from ml_engine.features.statistical_extractor import extract_json_meta, extract_syntax_features
from ml_engine.features.http_extractor import extract_http_features


class FeaturePipeline:
    def __init__(self):
        self.feature_names: List[str] = []
        self._init_feature_names()

    def _init_feature_names(self):
        tools = [f"tool_{t}" for t in SUPPORTED_TOOLS]
        dummy_json = extract_json_meta("{}")
        dummy_syntax = extract_syntax_features("")
        dummy_entropy = extract_entropy_features("")
        dummy_http = extract_http_features("")

        self.feature_names = (
            tools
            + list(dummy_json.keys())
            + list(dummy_syntax.keys())
            + list(dummy_entropy.keys())
            + list(dummy_http.keys())
        )

    def extract_single(self, tool_name: str, arguments_json: str) -> np.ndarray:
        """Extracts a 1D feature array for a single tool-call sample (fast path < 0.1ms)."""
        feat_dict = {}

        for t in SUPPORTED_TOOLS:
            feat_dict[f"tool_{t}"] = 1.0 if tool_name == t else 0.0

        feat_dict.update(extract_json_meta(arguments_json))

        feat_dict.update(extract_syntax_features(arguments_json))

        feat_dict.update(extract_entropy_features(arguments_json))

        feat_dict.update(extract_http_features(arguments_json))

        vec = [feat_dict.get(k, 0.0) for k in self.feature_names]
        return np.array(vec, dtype=np.float32)

    def transform_df(self, df: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray]:
        """Transforms an entire DataFrame into (X, y) feature matrices."""
        records = []
        labels = []

        for _, row in df.iterrows():
            t_name = str(row.get("tool_name", "bash_command"))
            args = str(row.get("arguments_json", "{}"))
            lbl = int(row.get("label", 0))

            vec = self.extract_single(t_name, args)
            records.append(vec)
            labels.append(lbl)

        X = np.vstack(records)
        y = np.array(labels, dtype=np.int32)
        return X, y

    def get_feature_names(self) -> List[str]:
        return list(self.feature_names)

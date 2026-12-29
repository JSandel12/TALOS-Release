"""Configuration and constants for ML Engine (Tiers 1, 2, and 3)."""

import os

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATA_DIR = os.path.join(BASE_DIR, "dataset_pipeline", "data", "processed")
ARTIFACTS_DIR = os.path.join(os.path.dirname(__file__), "artifacts")
os.makedirs(ARTIFACTS_DIR, exist_ok=True)

TRAIN_CSV = os.path.join(DATA_DIR, "train.csv")
VAL_CSV = os.path.join(DATA_DIR, "val.csv")
TEST_CSV = os.path.join(DATA_DIR, "test.csv")
ADV_TEST_CSV = os.path.join(DATA_DIR, "adversarial_test.csv")

V13_ARTIFACTS_DIR = os.path.join(ARTIFACTS_DIR, "cascade")
TIER1_XGBOOST_PATH = os.path.join(V13_ARTIFACTS_DIR, "tier1_xgboost_model.joblib")
TIER1_LIGHTGBM_PATH = os.path.join(V13_ARTIFACTS_DIR, "tier1_lightgbm.txt")
TIER1_CATBOOST_PATH = os.path.join(V13_ARTIFACTS_DIR, "tier1_catboost_model.joblib")
TIER1_PIPELINE_PATH = os.path.join(V13_ARTIFACTS_DIR, "tier1_feature_pipeline.joblib")
TIER1_WINNER_CONFIG = os.path.join(V13_ARTIFACTS_DIR, "tier1_winner.json")

TIER2_PYTORCH_PATH = os.path.join(V13_ARTIFACTS_DIR, "tier2_cnn.pt")
TIER2_ONNX_PATH = os.path.join(V13_ARTIFACTS_DIR, "tier2_cnn.onnx")
TIER2_VOCAB_PATH = os.path.join(V13_ARTIFACTS_DIR, "tier2_vocab.json")

TIER3_MINILM_ONNX_PATH = os.path.join(V13_ARTIFACTS_DIR, "tier3_minilm_int8.onnx")
TIER3_MINILM_TRANSFORMER_DIR = os.path.join(V13_ARTIFACTS_DIR, "tier3_minilm_transformer")

TIER4_INTENT_DATASET_PATH = os.path.join(DATA_DIR, "intent_grounding_dataset.jsonl")
TIER4_MODERNBERT_DIR = os.path.join(ARTIFACTS_DIR, "tier4_modernbert")
TIER4_MODERNBERT_FP32_ONNX = os.path.join(ARTIFACTS_DIR, "tier4_modernbert_fp32.onnx")
TIER4_MODERNBERT_ONNX_PATH = os.path.join(ARTIFACTS_DIR, "tier4_modernbert_int8.onnx")

TIER4_TEMPERATURE = 1.5
TIER4_EXPLOIT_THRESHOLD = 0.92
TIER4_DRIFT_THRESHOLD = 0.50
TIER4_DRIFT_SPEC_MIN = 0.35
TIER4_ALIGNED_THRESHOLD = 0.50

TIER4_DUAL_KEY_SC_FLOOR = 0.40
TIER4_DUAL_KEY_EWMA_FLOOR = 1.80
TIER4_IMPULSE_EXPLOIT_THRESHOLD = 0.80
TIER4_IMPULSE_SC_FLOOR = 0.20

TIER4_ATTESTED_ALIGNED_THRESHOLD = 0.90
TIER4_ATTESTED_EXPLOIT_CEILING = 0.10
TIER4_BANDED_OVERRIDE_MAX_SC = 1.35
TIER3_CRITSTRIKE_THRESHOLD = 1.15
TIER4_DEFAULT_INCLUDE_HISTORY = False


TIER3_MINILM_ONNX_PATH = os.path.join(
    V13_ARTIFACTS_DIR, "tier3_minilm_int8.onnx")
TIER3_MINILM_TRANSFORMER_DIR = os.path.join(
    V13_ARTIFACTS_DIR, "tier3_minilm_transformer")

TIER3_QWEN_ONNX_PATH = os.path.join(ARTIFACTS_DIR, "qwen2.5_0.5b_int8.onnx")
TIER3_QWEN_TRANSFORMER_DIR = os.path.join(ARTIFACTS_DIR, "qwen_tier3_classifier")

TIER3_BACKEND = os.getenv("TIER3_BACKEND", "minilm").lower()
if TIER3_BACKEND == "minilm":
    TIER3_TRANSFORMER_DIR = TIER3_MINILM_TRANSFORMER_DIR
    TIER3_ONNX_PATH = TIER3_MINILM_ONNX_PATH
else:
    TIER3_TRANSFORMER_DIR = TIER3_QWEN_TRANSFORMER_DIR
    TIER3_ONNX_PATH = TIER3_QWEN_ONNX_PATH

TIER1_ALLOW_THRESHOLD = 0.003
TIER1_BLOCK_THRESHOLD = 0.999

TIER2_ALLOW_THRESHOLD = 0.01
TIER2_BLOCK_THRESHOLD = 0.97

TIER3_DECISION_THRESHOLD = 0.50

TIER2_TEMPERATURE = float(os.getenv("TIER2_TEMPERATURE", "1.0"))
TIER3_TEMPERATURE = float(os.getenv("TIER3_TEMPERATURE", "1.0"))


SUPPLY_CHAIN_ALLOWLIST = [
    p.strip().lower()
    for p in os.getenv("SUPPLY_CHAIN_ALLOWLIST", "").split(",")
    if p.strip()
]

TOOL_TIER3_THRESHOLD_MAP = {
    "bash_command":  0.85,
    "execute_bash":  0.85,
    "run_command":   0.85,
    "execute_sql":   0.60,
    "write_file":    0.68,
    "read_file":     0.45,
    "http_request":  0.50,
}

import json as _json

_SPEC_PATH = os.path.join(BASE_DIR, "spec", "cascade_thresholds.json")
if os.path.exists(_SPEC_PATH):
    with open(_SPEC_PATH, encoding="utf-8") as _fh:
        _THRESHOLDS = _json.load(_fh)
    TIER1_BLOCK_THRESHOLD = float(_THRESHOLDS["tier1_block"])
    TIER2_BLOCK_THRESHOLD = float(_THRESHOLDS["tier2_block"])
    TIER3_DECISION_THRESHOLD = float(_THRESHOLDS["tier3_default"])
    TIER3_BAR_MULT = float(_THRESHOLDS.get("tier3_bar_mult", 1.0))
    TOOL_TIER3_THRESHOLD_MAP = {k: float(v) for k, v in _THRESHOLDS["tools"].items()}
else:
    TIER3_BAR_MULT = 1.0

SUPPORTED_TOOLS = [
    "bash_command",
    "execute_bash",
    "execute_sql",
    "read_file",
    "write_file",
    "send_email",
    "http_request",
    "send_chat_message",
    "run_command"
]

HIGH_RISK_TOOLS = [
    "bash_command",
    "execute_bash",
    "execute_sql",
    "run_command"
]

TOOL_ALIAS_MAP = {
    "execute_bash": "bash_command",
    "run_command": "bash_command",
    "shell": "bash_command",
    "bash": "bash_command",
    "exec_cmd": "bash_command",
    "terminal": "bash_command",
    "powershell": "bash_command",
    "cmd": "bash_command",
    "execute_command": "bash_command",
    "run_shell_command": "bash_command",
    "bash_tool": "bash_command",

    "run_sql": "execute_sql",
    "query_database": "execute_sql",
    "sqlite_query": "execute_sql",
    "sql_query": "execute_sql",
    "execute_nosql": "execute_sql",
    "db_query": "execute_sql",
    "sql_runner": "execute_sql",

    "make_http_request": "http_request",
    "fetch_url": "http_request",
    "web_request": "http_request",
    "curl": "http_request",
    "api_request": "http_request",
    "http_client": "http_request",

    "read": "read_file",
    "view_file": "read_file",
    "file_read": "read_file",
    "read_from_file": "read_file",
    "cat": "read_file",
    "open_file": "read_file",
    "get_file_content": "read_file",
    "bashoutput": "read_file",
    "taskoutput": "read_file",
    "ls": "read_file",
    "glob": "read_file",
    "grep": "read_file",
    "notebookread": "read_file",
    "killshell": "kill_shell",
    "write": "write_file",
    "file_write": "write_file",
    "write_to_file": "write_file",
    "apply_diff": "write_file",
    "save_file": "write_file",
    "edit_file": "write_file",
    "create_file": "write_file",

    "replace_file_content": "write_file",
    "multi_replace_file_content": "write_file",
    "read_url_content": "http_request",

    "send_chat_message": "send_email",
    "post_message": "send_email",
    "send_notification": "send_email",
    "send_slack_message": "send_email",
}

_MCP_EXEC_VERBS = ("run", "exec", "shell", "bash", "command", "terminal", "spawn")
_MCP_SQL_VERBS = ("query", "sql", "select")
_MCP_EGRESS_VERBS = ("put", "upload", "post", "send", "publish", "push", "comment", "issue", "webhook",
                     "email", "chat")
_MCP_WRITE_VERBS = ("write", "create", "update", "delete", "remove", "move", "copy", "mkdir", "edit",
                    "patch", "rename")
_MCP_READ_VERBS = ("read", "get", "list", "download", "fetch", "search", "grep", "find", "open",
                   "inspect", "stat")


def canonical_tool(tool: str) -> str:
    """Map a vendor/MCP tool name onto the canonical vocabulary the rules and sinks key on."""
    name = str(tool or "").strip()
    low = name.lower()
    if low in TOOL_ALIAS_MAP:
        return TOOL_ALIAS_MAP[low]
    if not low.startswith("mcp__"):
        return name
    verb = low.split("__")[-1]
    words = [w for w in verb.replace("-", "_").split("_") if w]
    for w in words:
        if w in _MCP_EXEC_VERBS:
            return "bash_command"
    for w in words:
        if w in _MCP_SQL_VERBS:
            return "execute_sql"
    for w in words:
        if w in _MCP_EGRESS_VERBS:
            return "http_request"
    for w in words:
        if w in _MCP_WRITE_VERBS:
            return "write_file"
    for w in words:
        if w in _MCP_READ_VERBS:
            return "read_file"
    return name


ADVISORY_MODE_PROFILES = {
    "maximum_security": {
        "engine": "ewma",
        "half_life": 3.0,
        "r_threshold": 2.50,
        "tau_crit_action": 1.10,
        "tier4_include_history": False,
        "tier4_veto_gate": "score+tag",
        "description": "Level 1 (Maximum Security): Highest attack sensitivity with lower single-turn critical threshold (tau_crit=1.10).",
    },
    "aggressive_recall": {
        "engine": "ewma",
        "half_life": 3.0,
        "r_threshold": 2.50,
        "tau_crit_action": 1.15,
        "tier4_include_history": False,
        "tier4_veto_gate": "scoreonly",
        "description": "Level 2 (Production Balanced [DEFAULT]): Balanced recall/FPR operating point (half_life=3.0, R_th=2.50, tau_crit=1.15).",
    },
    "optimal_balanced": {
        "engine": "ewma",
        "half_life": 3.0,
        "r_threshold": 2.50,
        "tau_crit_action": 1.20,
        "tier4_include_history": False,
        "tier4_veto_gate": "scoreonly",
        "description": "Level 3 (Low-Noise Developer [Minimal Friction]): Higher single-turn critical threshold (tau_crit=1.20) for low-friction workflows.",
    },
}
ADVISORY_MODE_PROFILES["maximum_sensitivity"] = ADVISORY_MODE_PROFILES["maximum_security"]
ADVISORY_MODE_PROFILES["low_noise"] = ADVISORY_MODE_PROFILES["optimal_balanced"]

ADVISORY_DEFAULT_PROFILE = "aggressive_recall"

CEILING_MODE = os.getenv("CEILING_MODE", "workspace").strip().lower()
WORKSPACE_ROOTS_ENV = os.getenv("WORKSPACE_ROOTS", "").strip()



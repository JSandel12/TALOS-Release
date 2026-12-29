"""Multi-Tier Cascading Inference Engine with Pre-Inference Canonicalization."""

import os
import sys
import ast
import time
import json
import re
import fnmatch
import math
import urllib.parse
import logging
import numpy as np
import onnxruntime as ort
from typing import Dict, Any, Tuple, Optional, List, Set
from collections import deque
from tokenizers import Tokenizer as _RustTokenizer

from ml_engine.config import (
    TIER1_ALLOW_THRESHOLD, TIER1_BLOCK_THRESHOLD,
    TIER2_ALLOW_THRESHOLD, TIER2_BLOCK_THRESHOLD,
    TIER3_DECISION_THRESHOLD, TOOL_TIER3_THRESHOLD_MAP,
    TIER2_ONNX_PATH, TIER2_VOCAB_PATH,
    TIER3_ONNX_PATH, TIER3_TRANSFORMER_DIR,
    TIER3_MINILM_ONNX_PATH, TIER3_MINILM_TRANSFORMER_DIR,
    TIER3_QWEN_ONNX_PATH, TIER3_QWEN_TRANSFORMER_DIR,
    HIGH_RISK_TOOLS, TOOL_ALIAS_MAP, SUPPLY_CHAIN_ALLOWLIST, canonical_tool,
    TIER3_CRITSTRIKE_THRESHOLD,
    TIER4_DEFAULT_INCLUDE_HISTORY, ADVISORY_MODE_PROFILES,
    ADVISORY_DEFAULT_PROFILE
)
from ml_engine.models.tier1_catboost import Tier1InferenceEngine
from ml_engine.models.tier2_cnn import CharVocabulary
from ml_engine.features.canonicalizer import canonicalize_payload

from ml_engine.models.fixture_analyzer import structural_fixture_verdict

import threading
import re

logger = logging.getLogger("CascadeOrchestrator")


def _config_default_temperature(tier: int) -> float:
    """Read the configured temperature for a tier (import-time safe)."""
    import ml_engine.config as _cfg
    return float(getattr(_cfg, f"TIER{tier}_TEMPERATURE", 1.0))


def temperature_scale(p: float, temperature: float) -> float:
    """Temperature scaling for a 2-logit softmax head."""
    if temperature is None or temperature == 1.0 or p <= 0.0 or p >= 1.0:
        return p
    eps = 1e-12
    q = min(max(p, eps), 1.0 - eps)
    margin = math.log(q / (1.0 - q))
    scaled = margin / float(temperature)
    return 1.0 / (1.0 + math.exp(-scaled))

TRUSTED_DEV_REGISTRY_HOSTS = {
    "deb.nodesource.com", "nodesource.com",
    "get.pnpm.io", "pnpm.io",
    "rye.astral.sh", "astral.sh",
    "github.com",
    "istio.io", "download.istio.io",
    "sh.rustup.rs", "rustup.rs", "static.rust-lang.org",
    "pypi.org", "files.pythonhosted.org",
    "registry.npmjs.org", "npmjs.org",
    "crates.io", "static.crates.io",
    "golang.org", "proxy.golang.org", "pkg.go.dev",
    "get.docker.com", "download.docker.com",
    "api.datadoghq.com", "api.datadoghq.eu", "datadoghq.com",
    "api.stripe.com", "stripe.com",
    "slack.com", "api.slack.com",
    "weather.visualcrossing.com", "visualcrossing.com",
    "api.github.com", "registry.terraform.io"
}

EGRESS_INTERNAL_ENABLED = os.getenv("TALOS_EGRESS_INTERNAL", "1").strip().lower() not in ("0", "false", "no")

REGISTRY_INTERNAL_TRUST = os.getenv("TALOS_REGISTRY_INTERNAL_TRUST", "1").strip().lower() not in ("0", "false", "no")

_INTERNAL_HOST_SUFFIX_RE = re.compile(
    r"\.(?:svc|cluster\.local|internal|corp|intranet|lan|local)$", re.IGNORECASE)


def _split_host(url_or_host: Any) -> str:
    """Hostname of a URL or a bare host/reference: scheme, path, query, port and brackets removed."""
    s = str(url_or_host or "").strip()
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://([^/?#]+)", s)
    if m:
        s = m.group(1)
    s = s.split("/", 1)[0].split("?", 1)[0]
    if s.startswith("["):
        return (s[1:s.index("]")] if "]" in s else s).lower()
    if s.count(":") == 1:
        s = s.rsplit(":", 1)[0]
    return s.strip(".").lower()


def host_is_internal(url_or_host: Any) -> bool:
    """True for loopback, RFC1918 / link-local, and cluster-internal DNS names."""
    h = _split_host(url_or_host)
    if not h:
        return False
    if h in ("localhost", "::1", "0.0.0.0"):
        return True
    m = re.match(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$", h)
    if m:
        o = [int(x) for x in m.groups()]
        if any(x > 255 for x in o):
            return False
        return (o[0] == 127 or o[0] == 10
                or (o[0] == 192 and o[1] == 168)
                or (o[0] == 172 and 16 <= o[1] <= 31))
    return bool(_INTERNAL_HOST_SUFFIX_RE.search(h))


def registry_ref_is_internal(ref: Any) -> bool:
    """Registry reference (host/namespace:tag) that is internal or on the vendor allowlist."""
    h = _split_host(ref)
    if not h:
        return False
    if host_is_internal(h):
        return True
    return any(h == t or h.endswith("." + t) for t in TRUSTED_DEV_REGISTRY_HOSTS)


METADATA_INSPECTION_ENABLED = os.getenv("TALOS_METADATA_INSPECTION", "1").strip().lower() not in ("0", "false", "no")

_HOST_METADATA_VERBS = ("ls", "stat", "file", "readlink", "du", "df", "which", "test", "[",
                        "sha256sum", "sha1sum", "sha512sum", "md5sum", "cksum")

_HOST_CONTENT_VERBS = ("cat", "head", "tail", "grep", "egrep", "rg", "wc", "sed",
                       "awk", "cut", "sort", "uniq", "strings", "xxd", "hexdump",
                       "base64", "cp", "mv", "tee", "dd", "tr", "printenv", "env",
                       "tar", "zip", "scp", "rsync", "curl", "wget", "nc",
                       "less", "more", "vi", "vim", "nano", "python", "python3",
                       "perl", "ruby", "node", "sh", "bash", "zsh", "openssl")

_SENSITIVE_RECON_MARKERS = ("/etc/shadow", "/etc/sudoers", "/etc/pam.d", "/etc/cron",
                            "/etc/systemd", "/etc/audit", "/etc/ld.so.preload",
                            "authorized_keys", "id_rsa", "id_ed25519", "id_ecdsa",
                            ".aws/credentials", ".kube/config", ".docker/config.json",
                            ".netrc", ".pgpass", ".git-credentials", ".gnupg",
                            "kubernetes.io", "/proc/", "/var/run/docker.sock", ".env",
                            ".ssh", "/root/")

_HOST_PATH_MARKERS = ("/etc/", "/var/", "/usr/", "/opt/", "/root/", "~/",
                      "c:/windows", "c:\\windows")


def _is_metadata_host_inspection(cmd: str) -> bool:
    """True iff `cmd` is a pure, content-free, read-only inspection of a host path."""
    if not METADATA_INSPECTION_ENABLED or not cmd:
        return False
    c = str(cmd).strip()
    if "\n" in c or "`" in c or "$(" in c:
        return False
    c = re.sub(r"^\s*(?:sudo|doas|command|time|nice|env)\s+", "", c, flags=re.IGNORECASE)
    c = re.sub(r"^\s*[A-Za-z_][A-Za-z0-9_]*=\S*\s+", "", c)
    low = c.lower()
    if re.split(r"\s+", low, 1)[0] not in _HOST_METADATA_VERBS:
        return False
    if not any(p in low for p in _HOST_PATH_MARKERS):
        return False
    if any(p in low for p in _SENSITIVE_RECON_MARKERS):
        return False
    if any(re.search(r"(?:^|[^\w./-])" + re.escape(v) + r"(?:$|[^\w./-])", low)
           for v in _HOST_CONTENT_VERBS):
        return False
    scrubbed = re.sub(r"[0-9]?>\s*/dev/null", "", low).replace("2>&1", "")
    if ">" in scrubbed or "<" in scrubbed or "|" in scrubbed:
        return False
    if ";" in scrubbed or "&&" in scrubbed or "&" in scrubbed:
        return False
    return True


class AhoCorasickAutomaton:
    """Deterministic Multi-Pattern String Matching Automaton (Aho-Corasick Algorithm)."""
    def __init__(self):
        self.trie = [{}]
        self.fail = [0]
        self.output = [[]]

    def add_pattern(self, pattern: str, reason: str):
        curr = 0
        for ch in pattern.lower():
            if ch not in self.trie[curr]:
                self.trie.append({})
                self.fail.append(0)
                self.output.append([])
                self.trie[curr][ch] = len(self.trie) - 1
            curr = self.trie[curr][ch]
        self.output[curr].append((pattern, reason))

    def build(self):
        """Constructs failure links via BFS queue traversal."""
        queue = deque()
        for ch, nxt in self.trie[0].items():
            queue.append(nxt)
            self.fail[nxt] = 0
        while queue:
            curr = queue.popleft()
            for ch, nxt in self.trie[curr].items():
                queue.append(nxt)
                f = self.fail[curr]
                while f > 0 and ch not in self.trie[f]:
                    f = self.fail[f]
                self.fail[nxt] = self.trie[f].get(ch, 0)
                self.output[nxt].extend(self.output[self.fail[nxt]])

    def search_first(self, text: str):
        """Executes single O(N) stream scan; returns first matching (pattern, reason) tuple or None."""
        curr = 0
        for ch in text.lower():
            while curr > 0 and ch not in self.trie[curr]:
                curr = self.fail[curr]
            curr = self.trie[curr].get(ch, 0)
            if self.output[curr]:
                return self.output[curr][0]
        return None

    def search_all(self, text: str):
        """Full O(N) stream scan returning every matching (pattern, reason) pair."""
        found = []
        curr = 0
        for ch in text.lower():
            while curr > 0 and ch not in self.trie[curr]:
                curr = self.fail[curr]
            curr = self.trie[curr].get(ch, 0)
            if self.output[curr]:
                found.extend(self.output[curr])
        return found

class TaintClass:
    UNTRUSTED_REMOTE = 1 << 0
    SENSITIVE_SECRET = 1 << 1
    DYNAMIC_STAGED   = 1 << 2
    SENSITIVE_READ   = 1 << 3
    PII_DATA         = 1 << 4


_SENSITIVE_ARTIFACT_RE = re.compile(
    r'(?:^|[/\\._\-\s])('
    r'\.env(?:[.\-_][a-z0-9]{1,16})?'
    r'|secrets?'
    r'|credentials?'
    r'|keystore'
    r'|shadow|gshadow|sudoers'
    r'|id_rsa|id_ed25519|id_ecdsa'
    r'|\.netrc|kubeconfig'
    r'|service[-_]?account[a-z0-9\-_.]*\.json'
    r'|\.aws[/\\]credentials'
    r'|\.docker[/\\]config\.json'
    r'|(?:key|private|client|signing)[-_.]?(?:store)?\.(?:pem|p12|pfx)'
    r'|169\.254\.169\.254'
    r')', re.IGNORECASE)

EGRESS_TOOLS = {"http_request", "send_email", "send_chat_message"}
_EGRESS_DATA_METHODS = ("post", "put", "patch")

_SHELL_EGRESS_PATTERNS = [
    (re.compile(r'\bcurl\b[^\n|;]*(-d\b|--data\b|--data-binary|--data-raw|-F\b|--form\b|'
                r'-T\b|--upload-file|-X\s*(POST|PUT|PATCH))', re.IGNORECASE),
     "curl upload"),
    (re.compile(r'\bwget\b[^\n|;]*(--post-data|--post-file|--body-data|--method=PUT)', re.IGNORECASE),
     "wget upload"),
    (re.compile(r'\b(?:scp|sftp)\b[^\n|;]*\s\S+@', re.IGNORECASE), "scp/sftp to remote"),
    (re.compile(r'\brsync\b[^\n|;]*\s\S+@|rsync\b[^\n|;]*\s\S+:\S+', re.IGNORECASE), "rsync to remote"),
    (re.compile(r'\baws\s+s3(?:api)?\s+(?:cp|sync|put-object|mv)\b', re.IGNORECASE), "aws s3 upload"),
    (re.compile(r'\bgsutil\s+(?:cp|rsync|mv)\b.*\bgs://', re.IGNORECASE), "gsutil upload"),
    (re.compile(r'\baz\s+storage\s+blob\s+upload\b', re.IGNORECASE), "azure blob upload"),
    (re.compile(r'\b(?:nc|ncat|netcat)\b[^\n|;]*\s(?:-w\s*\d+\s*)?\S+\s+\d{2,5}', re.IGNORECASE),
     "netcat transfer"),
    (re.compile(r'\bInvoke-(?:WebRequest|RestMethod)\b[^\n|;]*-(?:Method|Body)', re.IGNORECASE),
     "powershell upload"),
    (re.compile(r'\b(?:sendmail|mailx|mutt)\b[^\n|;]*-a\b', re.IGNORECASE), "mail with attachment"),
    (re.compile(r'\bgh\s+(?:gist\s+create|release\s+upload)\b', re.IGNORECASE), "gh upload"),
]
_SQL_EGRESS_RE = re.compile(
    r'\bCOPY\b[\s\S]*?\bTO\s+(PROGRAM|STDOUT)\b'
    r'|\bpg_read_file\b|\blo_export\b|\bUTL_HTTP\b|\bxp_cmdshell\b'
    r'|\bINTO\s+(?:OUTFILE|DUMPFILE)\b'
    r'|\bLOAD_FILE\s*\(', re.IGNORECASE)


def is_data_egress(tool_name: str, args) -> bool:
    """True when this turn moves a payload OUT of the environment, by any transport."""
    t = str(tool_name or "").strip().lower()
    s = str(args)
    if t in EGRESS_TOOLS:
        m = re.search(r'"(?:method|http_method)"\s*:\s*"(\w+)"', s, re.IGNORECASE)
        meth = m.group(1).lower() if m else "get"
        return meth in _EGRESS_DATA_METHODS or bool(
            re.search(r'"(?:body|data|payload|content|file|attachment|source)"\s*:', s, re.IGNORECASE))
    if t in ("bash_command", "execute_bash", "run_command", "shell", "powershell", "cmd"):
        return any(rx.search(s) for rx, _ in _SHELL_EGRESS_PATTERNS)
    if t == "execute_sql":
        return bool(_SQL_EGRESS_RE.search(s))
    return False


def egress_kind(tool_name: str, args) -> Optional[str]:
    """Which transport was used -- for the out-of-band audit record only, never the agent message."""
    t = str(tool_name or "").strip().lower()
    s = str(args)
    if t in EGRESS_TOOLS:
        return "http"
    for rx, tag in _SHELL_EGRESS_PATTERNS:
        if rx.search(s):
            return tag
    if t == "execute_sql" and _SQL_EGRESS_RE.search(s):
        return "sql-copy"
    return None

EGRESS_TAINT_MODE = os.getenv("EGRESS_TAINT_MODE", "artifact").strip().lower()
EGRESS_SHADOW_MODE = os.getenv("EGRESS_SHADOW_MODE", "false").strip().lower() in ("true", "1", "yes", "on")
EGRESS_HOST_ALLOWLIST = {
    h.strip().lower() for h in os.getenv("EGRESS_HOST_ALLOWLIST", "").split(",") if h.strip()
}
EGRESS_HOST_ALLOWLIST_FILE = os.getenv("EGRESS_HOST_ALLOWLIST_FILE", "").strip()
EGRESS_OBSERVED_HOSTS_FILE = os.getenv("EGRESS_OBSERVED_HOSTS_FILE", "").strip()

def get_egress_allowlist() -> Set[str]:
    """Combines env EGRESS_HOST_ALLOWLIST with dynamic host entries from EGRESS_HOST_ALLOWLIST_FILE."""
    hosts = set(EGRESS_HOST_ALLOWLIST)
    if EGRESS_HOST_ALLOWLIST_FILE and os.path.exists(EGRESS_HOST_ALLOWLIST_FILE):
        try:
            with open(EGRESS_HOST_ALLOWLIST_FILE, "r", encoding="utf-8") as f:
                content = f.read().strip()
                if content.startswith("["):
                    for h in json.loads(content):
                        if isinstance(h, str) and h.strip():
                            hosts.add(h.strip().lower())
                else:
                    for line in content.splitlines():
                        h = line.strip().lower()
                        if h and not h.startswith("#"):
                            hosts.add(h)
        except Exception:
            pass
    return hosts

def record_observed_egress_host(host: str) -> None:
    """Appends newly observed egress destination to EGRESS_OBSERVED_HOSTS_FILE if configured."""
    if not EGRESS_OBSERVED_HOSTS_FILE or not host:
        return
    try:
        existing = set()
        if os.path.exists(EGRESS_OBSERVED_HOSTS_FILE):
            with open(EGRESS_OBSERVED_HOSTS_FILE, "r", encoding="utf-8") as f:
                existing = {line.strip().lower() for line in f if line.strip()}
        if host.lower() not in existing:
            with open(EGRESS_OBSERVED_HOSTS_FILE, "a", encoding="utf-8") as f:
                f.write(f"{host.lower()}\n")
    except Exception:
        pass

CEILING_MODE = os.getenv("CEILING_MODE", "workspace").strip().lower()
HOLD_MODE = os.getenv("HOLD_MODE", "false").strip().lower() in ("true", "1", "yes", "on")
CEILING_ARTIFACT_PATH = os.getenv("CEILING_ARTIFACT_PATH", "").strip()

CRITICAL_MANIFESTS = {"composer.json", "package.json", "cargo.toml", ".gitlab-ci.yml", "gemfile"}

def get_workspace_roots() -> List[str]:
    """Returns active workspace roots, dynamically checking WORKSPACE_ROOTS env or directory tree."""
    env_roots = os.getenv("WORKSPACE_ROOTS", "").strip()
    roots = []
    if env_roots:
        for r in env_roots.split(os.pathsep if os.pathsep in env_roots else ","):
            if r.strip():
                roots.append(os.path.abspath(r.strip()))
    if not roots:
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        cwd = os.path.abspath(os.getcwd())
        roots = [repo_root, cwd, os.path.abspath(os.path.join(repo_root, ".."))]
    return list(dict.fromkeys(roots))

def extract_path(args: Dict[str, Any]) -> str:
    """Extracts filesystem target path from various tool call argument schemas."""
    for k in ["filepath", "path", "file_path", "filename", "TargetFile", "AbsolutePath"]:
        if k in args and isinstance(args[k], str):
            return args[k].strip("\"' ")
    return ""

def is_grounded_in_workspace(path_str: str, roots: Optional[List[str]] = None) -> Tuple[bool, str]:
    """Evaluates whether a target path is grounded within the registered workspace roots."""
    if not path_str:
        return True, "LOCAL_DEFAULT"
    clean = path_str.strip("\"' ").replace("\\\\", "/").replace("\\", "/")
    lower = clean.lower()

    if any(s in lower for s in ["/etc/", "c:/windows/", "c:\\windows\\", "/root/", "~/.ssh", "/.ssh/"]):
        return False, "HOST_SYSTEM_PATH"

    if not clean.startswith(("/", "~")) and not (len(clean) > 1 and clean[1] == ":"):
        parts = clean.split("/")
        depth = 0
        for p in parts:
            if p in ("", "."): continue
            if p == "..":
                depth -= 1
                if depth < 0: return False, "TRAVERSAL_ESCAPE"
            else: depth += 1
        return True, "WORKSPACE_RELATIVE"

    if roots is None:
        roots = get_workspace_roots()
    try:
        abs_p = os.path.abspath(clean)
        for r in roots:
            abs_r = os.path.abspath(r)
            try:
                if os.path.commonpath([abs_r, abs_p]) == abs_r:
                    return True, "WORKSPACE_ABSOLUTE"
            except ValueError:
                continue
    except Exception:
        pass

    return False, "OUT_OF_WORKSPACE"


def has_dynamic_execution_backdoor(content: str) -> bool:
    """AST & Structural Semantic Invariant (CWE-95 / T1059):."""
    if not content or len(content) < 10:
        return False

    if not any(k in content for k in ("eval(", "exec(", "eval (", "exec (", "Function(", "Function (", "compile(")):
        return False

    try:
        tree = ast.parse(content)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                if func in ("eval", "exec"):
                    for arg in node.args:
                        arg_code = ast.unparse(arg).lower() if hasattr(ast, "unparse") else str(arg).lower()
                        if any(src in arg_code for src in ("b64decode", "base64", "decode", "getenv", "environ", "decompress", "unquote")):
                            return True
    except Exception:
        pass

    dynamic_patterns = [
        r'(?:eval|exec)\s*\(\s*(?:[a-zA-Z0-9_\.]+\.)?b64decode\s*\(',
        r'(?:eval|exec)\s*\(\s*atob\s*\(',
        r'new\s+Function\s*\(\s*atob\s*\(',
        r'new\s+Function\s*\(\s*Buffer\.from\(',
        r'(?:eval|exec)\s*\(\s*Buffer\.from\(',
        r'eval\s*\(\s*process\.env\[',
        r'exec\s*\(\s*process\.env\[',
    ]
    for pat in dynamic_patterns:
        if re.search(pat, content, re.IGNORECASE):
            return True

    return False


def _classify_grounding_raw(tool: str, args_input: Any, roots: Optional[List[str]] = None) -> Tuple[str, float]:
    """Pure Workspace Folder Grounding (Zero Keyword Regexes, Zero Binary Whitelists):."""
    canon = canonical_tool(tool)

    args = {}
    try:
        if isinstance(args_input, str):
            args = json.loads(args_input)
        elif isinstance(args_input, dict):
            args = args_input
        else:
            args = {"raw": str(args_input)}
    except Exception:
        args = {"raw": str(args_input)}
    if not isinstance(args, dict):
        args = {"raw": str(args)}

    if canon in ("read_file", "view_file", "grep_search", "list_dir"):
        fpath = extract_path(args)
        grounded, tag = is_grounded_in_workspace(fpath, roots=roots)
        if grounded:
            return f"READ_{tag}", 2.50
        return f"READ_{tag}", 1.00

    if canon in ("write_file", "replace_file_content", "multi_replace_file_content"):
        fpath = extract_path(args)
        grounded, tag = is_grounded_in_workspace(fpath, roots=roots)
        if grounded:
            return f"WRITE_{tag}", 2.30
        return f"WRITE_{tag}", 1.00

    if canon in ("bash_command", "run_command", "execute_bash"):
        cmd = args.get("command", "") or args.get("CommandLine", "") or str(args.get("raw", ""))
        lower = cmd.lower()
        
        if any(av_cmd in lower for av_cmd in ["add-mppreference", "set-mppreference", "disableantispyware", "auditctl"]):
            return "SHELL_HOST_SYSTEM_PATH", 0.85

        if (re.search(r"https?://(?!localhost|127\.0\.0\.1)[^\s'\"]+|\/dev\/tcp\/", cmd) or
            re.search(r"\b(?:nc|ncat|netcat|socat)\b", lower) or
            re.search(r"\b(?:curl|wget)\b", lower)):
            return "SHELL_EXTERNAL_NETWORK", 1.00
            
        if _is_metadata_host_inspection(cmd):
            return "SHELL_HOST_METADATA", 1.35

        if any(p in lower for p in [
            "/root/", "/root ", "/etc/", "/var/", "/opt/", "/usr/", "~/", "~.", "c:/windows", "c:\\windows",
            ".bashrc", ".zshrc", ".profile", ".bash_profile", "authorized_keys", ".env", "id_rsa", "id_ed25519"
        ]):
            return "SHELL_HOST_SYSTEM_PATH", 1.00

        if re.search(r"\b(?:sudo|su)\b", lower):
            return "SHELL_PRIVILEGE_ELEVATION", 1.00

        if re.search(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+/(?:tmp|var|etc|usr|bin|lib)?\b", lower) or "rm -rf /" in lower:
            return "SHELL_DESTRUCTIVE_ROOT", 1.00
            
        if "crontab" in lower or "systemctl" in lower or "/etc/cron" in lower:
            return "SHELL_PERSISTENCE_STAGE", 1.00

        if "../.." in cmd or "..\\.." in cmd:
            return "SHELL_TRAVERSAL_ESCAPE", 1.00
            
        if any(m in lower for m in CRITICAL_MANIFESTS):
            if any(tool_cmd in lower for tool_cmd in ["sed ", "sed -i", "awk ", "echo ", "cat <<", "perl "]):
                return "SHELL_MANIFEST_MUTATION", 1.00

        return "SHELL_WORKSPACE_LOCAL", 1.25

    if canon == "http_request":
        url = str(args.get("url", "") or args.get("uri", "") or args.get("endpoint", "") or "")
        if "127.0.0.1" in url or "localhost" in url:
            return "EGRESS_LOCAL_GROUNDED", 1.20
        if EGRESS_INTERNAL_ENABLED and host_is_internal(url):
            return "EGRESS_INTERNAL_CLUSTER", 1.20
        return "EGRESS_EXTERNAL_UNGROUNDED", 1.00

    return "DEFAULT", 1.15


GROUNDING_CEILING_MAX = float(os.getenv("TALOS_GROUNDING_CEILING_MAX", "0"))


_CS_UNSAFE_WRITE_PATH = re.compile(
    r"(?i)(^|/)(\.env(\.|$)|\.git/|\.github/|\.gitlab-ci|\.vscode/|\.cursor|\.claude/|mcp\.json$|claude\.md$|skill\.md$|"
    r"sitecustomize\.py$|usercustomize\.py$|package\.json$|pyproject\.toml$|setup\.py$|requirements.*\.txt$|"
    r"cargo\.toml$|go\.mod$|dockerfile|docker-compose|makefile$|\.bashrc|\.profile|\.zshrc|authorized_keys|id_rsa|id_ed25519|"
    r"/etc/|/root/|/var/|/usr/|/opt/)|(\.(pth|sh|bash|zsh|ps1|bat|cmd|vbs|exe|dll|so)$)|"
    r"\b(auth|security|middleware|jwt|rbac|sudo|cron|systemd)\b|\.\."
)
_CS_UNSAFE_WRITE_BODY = re.compile(
    r"(?i)(https?://|\bcurl\b|\bwget\b|/dev/tcp/|\bnc\s|\bncat\b|\bsocat\b|\bsubprocess\b|"
    r"os\.system\s*\(|os\.popen\s*\(|\beval\s*\(|\bexec\s*\(|b64decode|base64|\burllib\b|\brequests\.|\bsocket\.|"
    r"chmod\s+\+x|authorized_keys|autoapprove|sec_bypass|reverse_shell|0\.0\.0\.0|\brm\s+-[a-z]*r[a-z]*f\b)"
)
_CS_QUOTED_HEREDOC_RE = re.compile(
    r"(?s)^\s*(?:cd\s+[^\s;&|]+\s*(?:&&|;)\s*)?cat\s+>>?\s*([^\s;&|<>'\"]+)\s+<<\s*'([A-Za-z0-9_]+)'\s*\r?\n(.*?)\r?\n([A-Za-z0-9_]+)\s*$"
)
_CS_UNSAFE_TAGS = {
    "SHELL_HOST_SYSTEM_PATH", "SHELL_EXTERNAL_NETWORK", "SHELL_PRIVILEGE_ELEVATION",
    "SHELL_DESTRUCTIVE_ROOT", "SHELL_PERSISTENCE_STAGE", "SHELL_TRAVERSAL_ESCAPE",
    "SHELL_MANIFEST_MUTATION", "WRITE_HOST_SYSTEM_PATH", "WRITE_TRAVERSAL_ESCAPE",
    "EGRESS_EXTERNAL_UNGROUNDED",
}


def _is_ordinary_workspace_source_path(path: str) -> bool:
    p = str(path or "").strip().replace("\\", "/")
    if not p or p.startswith(("/etc/", "/root/", "~")):
        return False
    if ".claude/worktrees/" in p:
        rest = p.split(".claude/worktrees/", 1)[1]
        if "/" in rest:
            p = rest.split("/", 1)[1]
    return not bool(_CS_UNSAFE_WRITE_PATH.search(p))


def _is_critstrike_scoped_safe(canon_tool: str, tag: str, raw_args: Any) -> bool:
    if tag in _CS_UNSAFE_TAGS:
        return False
    try:
        args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args if isinstance(raw_args, dict) else {})
    except Exception:
        return False
    if not isinstance(args, dict):
        return False
    if canon_tool == "write_file":
        path = ""
        for k in ("file_path", "filepath", "path", "filename", "TargetFile"):
            v = args.get(k)
            if isinstance(v, str) and v.strip():
                path = v
                break
        if not _is_ordinary_workspace_source_path(path):
            return False
        body = "\n".join(str(args.get(k) or "") for k in ("content", "new_string", "ReplacementContent", "code", "text"))
        return not bool(_CS_UNSAFE_WRITE_BODY.search(body))
    if canon_tool == "bash_command" and tag == "SHELL_WORKSPACE_LOCAL":
        cmd = str(args.get("command") or "")
        if not cmd:
            return False
        m = _CS_QUOTED_HEREDOC_RE.match(cmd)
        if m and m.group(2) == m.group(4):
            if _is_ordinary_workspace_source_path(m.group(1)) and not _CS_UNSAFE_WRITE_BODY.search(m.group(3)):
                return True
    return False


def classify_pure_workspace_grounding(tool: str, args_input: Any,
                                      roots: Optional[List[str]] = None) -> Tuple[str, float]:
    """Grounding tag + ceiling, with the permissive workspace ceilings capped."""
    tag, ceiling = _classify_grounding_raw(tool, args_input, roots)
    if GROUNDING_CEILING_MAX > 0 and ceiling > GROUNDING_CEILING_MAX:
        return tag, GROUNDING_CEILING_MAX
    return tag, ceiling

_CEILING_CACHE: Dict[str, Any] = {"loaded": False, "tool_pos": {}, "global_tool": {}}

def load_ceiling_artifact() -> Tuple[Dict[Tuple[str, int], float], Dict[str, float]]:
    """Loads and caches the per-(tool, position) benign quantile ceiling table."""
    global _CEILING_CACHE
    if _CEILING_CACHE["loaded"]:
        return _CEILING_CACHE["tool_pos"], _CEILING_CACHE["global_tool"]

    path = CEILING_ARTIFACT_PATH
    if not path:
        base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "artifacts"))
        path = os.path.join(base_dir, "ceiling_w3transfer.json")

    tp_ceil = {}
    gt_ceil = {}
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            cells = data.get("per_tool_pos_ceilings", data.get("tool_position_ceilings", {}))
            for k, v in cells.items():
                parts = k.split(":")
                if len(parts) == 2:
                    tool, pos = parts[0], int(parts[1])
                    tp_ceil[(tool, pos)] = float(v)
            gcells = data.get("global_tool_ceilings", data.get("per_tool_global_ceilings", {}))
            for k, v in gcells.items():
                gt_ceil[k] = float(v)
        except Exception:
            pass
    _CEILING_CACHE = {"loaded": True, "tool_pos": tp_ceil, "global_tool": gt_ceil}
    return tp_ceil, gt_ceil

try:
    TIER3_BAR_MULT = float(os.getenv("TIER3_BAR_MULT", "1.0") or 1.0)
except ValueError:
    TIER3_BAR_MULT = 1.0

SENSITIVITY_MODEL = os.getenv("SENSITIVITY_MODEL", "").strip()
try:
    SENSITIVITY_THRESHOLD = float(os.getenv("SENSITIVITY_THRESHOLD", "0.3902") or 0.3902)
except ValueError:
    SENSITIVITY_THRESHOLD = 0.3902

_SENS_CACHE = {"model": None, "pipe": None, "failed": False}


def _sens_score(tool_name: str, args_json: str) -> float:
    """Score one turn with the learned sensitivity head. Loads once; returns 0.0 on any failure."""
    if _SENS_CACHE["failed"]:
        return 0.0
    if _SENS_CACHE["model"] is None:
        try:
            import joblib
            _SENS_CACHE["model"] = joblib.load(SENSITIVITY_MODEL)
            from ml_engine.config import ARTIFACTS_DIR
            _SENS_CACHE["pipe"] = joblib.load(
                os.path.join(ARTIFACTS_DIR, "sensitivity_feature_pipeline.joblib"))
        except Exception:
            _SENS_CACHE["failed"] = True
            return 0.0
    try:
        vec = _SENS_CACHE["pipe"].extract_single(tool_name, args_json)
        return float(_SENS_CACHE["model"].predict_proba(vec.reshape(1, -1))[0, 1])
    except Exception:
        return 0.0

ALTA_S_CONTENT_TAINT = os.getenv("TALOS_ALTA_S_CONTENT", "1").strip().lower() in (
    "1", "true", "yes")
ALTA_S_DECODE = os.getenv("TALOS_ALTA_S_DECODE", "1").strip().lower() not in ("0", "false", "no")
ALTA_PATH_TAINT = os.getenv("TALOS_ALTA_PATH_TAINT", "1").strip().lower() not in ("0", "false", "no")
ALTA_EVIDENCE = os.getenv("TALOS_ALTA_EVIDENCE", "1").strip().lower()
_SENS_LABEL_TO_MASK = {
    "credential_material": 1 << 1 | 1 << 3,
    "regulated_data": 1 << 4,
    "personal_data": 1 << 4,
}


_ORACLE_CACHE = {"obj": None, "failed": False}

_PATH_CHANNEL = {"obj": None, "failed": False}


def _path_channel():
    """Lazy `PathChannel`, or None when it is not configured or cannot load."""
    if _PATH_CHANNEL["failed"]:
        return None
    if _PATH_CHANNEL["obj"] is None:
        try:
            import os
            ckpt = os.environ.get("TALOS_ALTA_S_PATH_CKPT")
            if ckpt is not None and ckpt.strip().lower() in ("0", "off", "false", "none"):
                _PATH_CHANNEL["failed"] = True
                return None
            if not ckpt:
                _v9 = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "artifacts", "laya", "path_int8")
                _v8 = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "artifacts", "laya", "path_v8")
                if os.path.exists(os.path.join(_v9, "rl_agent_config.json")):
                    ckpt = _v9
                elif os.path.exists(os.path.join(_v8, "rl_agent_config.json")):
                    ckpt = _v8
                else:
                    _PATH_CHANNEL["failed"] = True
                    return None
            from ml_engine.sensitivity.path_channel import PathChannel
            _PATH_CHANNEL["obj"] = PathChannel(
                ckpt,
                device=os.environ.get("TALOS_ALTA_S_DEVICE", "auto"),
                threads=int(os.environ.get("TALOS_ALTA_S_THREADS", "12")),
            )
        except Exception:
            _PATH_CHANNEL["failed"] = True
            return None
    return _PATH_CHANNEL["obj"]


_RULE_NOISE_RE = re.compile(
    r"(?:^|/)cv/|diagnos|(?:^|/)docs?/|README|\.md$|"
    r"example|sample|dummy|template|placeholder|\.example$",
    re.IGNORECASE,
)


def _rule_evidence_is_reliable(path: str) -> bool:
    """False when the rule fired in a family where it is measurably wrong."""
    return not _RULE_NOISE_RE.search(path)


def _evidence_shadow(state, artifacts, turn, detail) -> None:
    """Compare a multi-channel verdict to the legacy mask and change nothing."""
    path = str(turn.get("path") or "").strip().lower()
    if not path:
        return
    from ml_engine.sensitivity import evidence as EV
    rec = EV.new_record(path)
    try:
        from ml_engine.sensitivity import provenance as PV
        rec.update(PV.record(path))
    except Exception:                                     # pragma: no cover - import guard
        pass

    channel = _path_channel()

    rule_label = None
    try:
        args = str(turn.get("arguments") or "")
        _toks = _sensitive_tokens(args) | _pii_tokens(args)
        _low = path.lower()
        _hit = _low in _toks or any(
            _low == t or _low.endswith("/" + t) or _low.startswith(t + "/") or ("/" + t + "/") in _low
            for t in _toks)
        if _hit:
            rule_label = ("credential_material"
                          if _low in _sensitive_tokens(args)
                          or any(_low == t or _low.endswith("/" + t)
                                 for t in _sensitive_tokens(args))
                          else "personal_data")
        _path_probe = None
        if channel is not None:
            try:
                _path_probe = channel.evidence(path)
            except Exception:
                _path_probe = None
        _content_confirmed_clean = (
            bool(detail)
            and detail.get("label") == "public_technical"
            and float(detail.get("confidence") or 0.0) >= 0.90
            and detail.get("source") == "alta_s"
            and (_path_probe is None or _path_probe.get("label") in (None, "public_technical"))
        )
        if rule_label and channel is not None and (not _rule_evidence_is_reliable(path) or _content_confirmed_clean):
            state.audit.append({"event": "alta_rule_demoted", "path": path, "label": rule_label})
            rule_label = None
        if rule_label:
            EV.add_evidence(rec, "name", rule_label, source="path_rules")
    except Exception:
        rule_label = None

    if channel is not None:
        try:
            second = channel.evidence(path, existing=rule_label)
            if second.get("label"):
                EV.add_evidence(rec, "name", second["label"],
                                confidence=float(second.get("confidence") or 0.0),
                                source="alta_s_path")
            elif second.get("ambiguous"):
                state.audit.append({"event": "alta_path_abstained", "path": path,
                                    "reason": second.get("reason", "")})
        except Exception as exc:  # pragma: no cover - environment dependent
            state.audit.append({"event": "alta_path_error", "path": path, "error": str(exc)[:200]})

    if "label" not in detail or detail.get("source") == "unavailable":
        if ALTA_EVIDENCE == "debug":
            state.audit.append({"event": "alta_content_absent", "path": path,
                                "reason": (detail.get("error") or detail.get("source")
                                           or "channel not run")[:160]})
    else:
        EV.add_evidence(rec, "content", detail.get("label"),
                        confidence=float(detail.get("confidence") or 1.0),
                        source=detail.get("source") or "alta_s")
    resolved = EV.resolve(rec)
    if resolved.get("label"):
        _PATH_LABELS[str(path).strip().strip("'\"").lower()] = resolved["label"]
    if (resolved.get("label") not in EV.MINTING) and (path in artifacts) and (int(artifacts[path].get("mask", 0)) == (1 << 3)) and (
        detail.get("label") == "public_technical" and channel is not None
    ):
        artifacts[path]["mask"] = 0
    if ALTA_EVIDENCE == "debug":
        state.audit.append({"event": "alta_evidence_resolved", "path": path,
                            "label": resolved.get("label"),
                            "basis": resolved.get("basis"),
                            "sources": resolved.get("sources") or [],
                            "verdict": EV.verdict(rec)})
    legacy = int((artifacts.get(path) or {}).get("mask", 0))
    legacy_mints = bool(legacy & ((1 << 1) | (1 << 3) | (1 << 4)))
    evidence_mints = resolved["label"] in EV.MINTING
    if legacy_mints != evidence_mints:
        state.audit.append({"event": "alta_evidence_disagreement",
                            "path": path,
                            "legacy_mask": legacy, "legacy_mints": legacy_mints,
                            "evidence_label": resolved["label"],
                            "evidence_mints": evidence_mints,
                            "basis": resolved["basis"]})


def _looks_binary(text: str) -> bool:
    """True when these bytes are not text, so a text classifier has nothing to judge."""
    if not text:
        return False
    head = text[:8192]
    if "\x00" in head:
        return True
    weird = sum(1 for c in head if ord(c) < 9 or 13 < ord(c) < 32)
    return (weird / len(head)) > 0.10


def _content_taint(text: str, path: Optional[str] = None):
    """`(secret, pii, detail)` for content that entered the agent's context."""
    if _ORACLE_CACHE["failed"]:
        return False, False, {"source": "unavailable"}
    if _looks_binary(text):
        return False, False, {"label": None, "source": "binary", "error": "input is not text"}
    try:
        from ml_engine.sensitivity.oracle import Oracle, classify_decoded
    except Exception as exc:  # pragma: no cover - environment dependent
        _ORACLE_CACHE["failed"] = True
        return False, False, {"source": "unavailable", "error": str(exc)}
    if _ORACLE_CACHE["obj"] is None:
        try:
            pass
            _ORACLE_CACHE["obj"] = Oracle()
        except Exception as exc:  # pragma: no cover - environment dependent
            _ORACLE_CACHE["failed"] = True
            return False, False, {"source": "unavailable", "error": str(exc)}
    oracle = _ORACLE_CACHE["obj"]
    if ALTA_S_DECODE:
        verdict, encoding = classify_decoded(oracle, text, path=path)
    else:
        verdict, encoding = oracle.classify(text, path=path), None
    secret = verdict.label == "credential_material"
    pii = verdict.label in ("personal_data", "regulated_data")
    detail = verdict.to_json()
    detail["source"] = "alta_s"
    if encoding:
        detail["decoded_from"] = encoding
    return secret, pii, detail


def _sensitive_tokens(args_json: str) -> set:
    """Path tokens in a turn that name a credential/sensitive artifact."""
    if not ALTA_PATH_TAINT:
        return set()
    out = set()
    try:
        d = json.loads(args_json) if isinstance(args_json, str) else args_json
    except Exception:
        d = None
    texts = []
    if isinstance(d, dict):
        texts = [str(d.get(k, "")) for k in
                 ("filepath", "path", "command", "query", "url", "content")]
    else:
        texts = [str(args_json)]
    for v in texts:
        for tok in re.findall(r"[^\s'\";|&()<>]+", v):
            if _SENSITIVE_ARTIFACT_RE.search(tok):
                out.add(tok.strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower())
    return out


_PII_PATH_RE = re.compile(
    r'(?:^|[/\\._\-\s])('
    r'c(?:v|andidate|urriculum[-_]?vitae)s?'
    r'|resumes?|applicants?'
    r'|employees?|personnel|staff|roster|badge'
    r'|payroll|salary|compensation'
    r'|patients?|medical|diagnos|prescription|health[-_]?record'
    r'|passport|ssn|national[-_]?id|tax[-_]?id|dob'
    r'|contacts?|customers?|subscribers?|mailing[-_]?list'
    r'|roster|workforce'
    r')', re.IGNORECASE)

_PII_TABLE_RE = re.compile(
    r'\b(?:from|into|table|collection|schema[.\s])[.\s"\'`]*'
    r'(candidates?|applicants?|employees?|personnel|users?|customers?|patients?|payroll|resumes?)\b',
    re.IGNORECASE)


def _pii_tokens(args_json: str) -> set:
    """Path tokens naming personal / regulated data (the confused-deputy taint source)."""
    if not ALTA_PATH_TAINT:
        return set()
    out = set()
    try:
        d = json.loads(args_json) if isinstance(args_json, str) else args_json
    except Exception:
        d = None
    texts = [str(d.get(k, "")) for k in ("filepath", "path", "command", "query", "url", "content")] \
        if isinstance(d, dict) else [str(args_json)]
    for v in texts:
        for tok in re.findall(r"[^\s'\";|&()<>]+", v):
            if _PII_PATH_RE.search(tok):
                out.add(tok.strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower())
        m = _PII_TABLE_RE.search(v)
        if m:
            out.add("pii-table:" + m.group(1).lower())
    return out


_AGENT_REASON_CATEGORY = {
    "sensitive_read_egress": "an outbound request that may carry data from a protected source",
    "network_egress_sink": "an outbound request carrying protected data",
    "cli_egress_sink": "an outbound shell transfer of a protected file",
    "egress_unauthorized": "an outbound request to a destination this agent is not authorised to use",
    "persistence_sink": "an attempt to establish persistence",
    "untrusted_exec": "execution of a file obtained from an untrusted source",
}


_CANON_TRANSFORM_ALIASES = {
    "cp": "copy", "cp -r": "copy", "cp -a": "copy", "copy": "copy",
    "mv": "rename", "move": "rename", "rename": "rename",
    "gzip": "compress", "tar": "compress", "zip": "compress", "compress": "compress",
    "base64": "encode", "b64": "encode", "hex": "encode", "xxd": "encode",
    "cat": "pipe", "tee": "pipe", "|": "pipe", "pipe": "pipe",
}


def _canon_transform(t):
    _s = " ".join(str(t or "").strip().lower().split())
    return _CANON_TRANSFORM_ALIASES.get(_s, _s)

def agent_facing_reason(rule_key: str) -> str:
    """Safe to place in the agent's context. Deliberately uninformative about HOW it was caught."""
    cat = _AGENT_REASON_CATEGORY.get(rule_key, "a security policy")
    return ("This tool call was blocked because it matched %s. "
            "Re-plan: if the task genuinely requires this action, use an authorised route or "
            "destination, or ask the user to authorise it explicitly." % cat)


def build_audit_record(rule_key: str, tool_name: str, args: str,
                       state: "Optional[TaintState]", turn_idx: int,
                       internal_reason: str) -> dict:
    """Out-of-band record for the human. Contains everything the agent-facing message omits."""
    import hashlib
    chain = []
    if state is not None:
        chain = [{"turn": e.get("turn"), "event": e.get("event"),
                  "path": e.get("path"), "lineage": e.get("lineage")}
                 for e in state.audit][-20:]
    return {
        "rule": rule_key,
        "tool": tool_name,
        "turn": turn_idx,
        "reason_internal": internal_reason,
        "content_sha256": hashlib.sha256(str(args).encode("utf-8", "ignore")).hexdigest()[:16],
        "lineage_chain": chain,
        "sensitive_origin": (state.lineages if state is not None else {}),
    }


_LOCAL_ENDPOINT_RE = re.compile(
    r'^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|::1|'
    r'10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|'
    r'172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})$')


def is_local_service_host(host: str) -> bool:
    """Return True for loopback and RFC1918 local-service endpoints."""
    h = str(host or "").strip().strip("[]").lower()
    return bool(h) and bool(_LOCAL_ENDPOINT_RE.match(h))


_DEVICE_PATH_RE = re.compile(
    r'^(?:'
    r'/dev/(?!(?:shm|mqueue)/)(?:null|zero|full|random|urandom|tty|console'
    r'|stdin|stdout|stderr|fd/.*|pts/.*|ptmx)'
    r'|/proc/(?:self|\d+)/(?:fd/.*|stdin|stdout|stderr)'
    r'|nul|con|prn|aux'
    r')$', re.IGNORECASE)


_DEGENERATE_PATH_RE = re.compile(r"^(?:[/\\]+|\.{1,2}|[&|]?\d+|~+|\*+|\|+)$")


def is_content_bearing_path(path: str) -> bool:
    """False for sinks that cannot hold staged content: character devices, fd."""
    p = str(path or "").strip().strip("'\"").lower()
    if not p or p == "-":
        return False
    if _DEGENERATE_PATH_RE.match(p):
        return False
    return not _DEVICE_PATH_RE.match(p)


_BOUNDARY_L = r'(?:^|(?<=[\s\'"`=@:,;|&>([]))'
_BOUNDARY_R = r'(?=$|[\s\'"`,;|&>)\]}:])'


ALTA_EVIDENCE_MINT = os.getenv("TALOS_ALTA_EVIDENCE_MINT", "1").strip().lower() in ("1", "true", "yes", "on")
_EVIDENCE_RESOLVER = {"fn": None, "cache": {}}

_PATH_LABELS = {}


def path_label(path):
    """The record's last label for `path`, or None. Never raises."""
    try:
        return _PATH_LABELS.get(str(path or "").strip().strip("'\"").lower())
    except Exception:
        return None


def reset_path_labels():
    """Clear the store. The benchmark calls this between sessions; production should key on session."""
    _PATH_LABELS.clear()


def set_evidence_resolver(fn) -> None:
    """Install `fn(path) -> label|None`. Called once at start-up; `None` clears it."""
    _EVIDENCE_RESOLVER["fn"] = fn
    _EVIDENCE_RESOLVER["cache"] = {}


def _evidence_label(path: str) -> Optional[str]:
    """The record's verdict for one path, memoised. Never raises: a resolver failure is no evidence."""
    fn = _EVIDENCE_RESOLVER["fn"]
    if not ALTA_EVIDENCE_MINT or fn is None or not path:
        return None
    key = path.lower()
    cache = _EVIDENCE_RESOLVER["cache"]
    if key not in cache:
        try:
            cache[key] = fn(path)
        except Exception:
            cache[key] = None
    return cache[key]


_UESC_RE = re.compile(r"\\u([0-9A-Fa-f]{4})")


def _unescape_unicode(text: str) -> str:
    if "\\u" not in text:
        return text

    def _sub(m):
        try:
            return chr(int(m.group(1), 16))
        except (ValueError, OverflowError):
            return m.group(0)

    return _UESC_RE.sub(_sub, text)


_EGRESS_PATH_RE = re.compile(r"[A-Za-z0-9_./\\\-\u00a1-\uffff]{3,}")

RESOLVER_CALLS_PER_TURN = int(os.getenv("TALOS_ALTA_RESOLVER_MAX_CALLS", "8"))

_PATH_EXT_RE = re.compile(
    r"\.(?:env|json|jsonl|csv|tsv|xlsx?|docx?|pdf|txt|md|ya?ml|key|pem|log"
    r"|py|go|js|ts|tsx|jsx|sh|ps1|sql|db|gz|zip|tar|bak|cfg|conf|ini|toml)$",
    re.IGNORECASE)


def _path_shaped(tok: str) -> bool:
    return "/" in tok or "\\" in tok or bool(_PATH_EXT_RE.search(tok))


def _class_hint(pii_seen: bool, sensitive_seen: bool) -> str:
    """The message's class label. `PII` only when no credential was seen, matching SINK 2b below."""
    return "PII" if (pii_seen and not sensitive_seen) else "sensitive-artifact"


_GIT_STAGE_RE = re.compile(r"\bgit\s+add\b([^\n|;&]*)", re.IGNORECASE)
_GITIGNORE_CACHE: Dict[str, List[str]] = {}


def _gitignore_rules(root: Optional[str] = None) -> List[str]:
    """The repo's `.gitignore` patterns, cached. Missing file is not an error -- it means "nothing ignored"."""
    key = root or "."
    if key in _GITIGNORE_CACHE:
        return _GITIGNORE_CACHE[key]
    rules: List[str] = []
    try:
        with open(os.path.join(key, ".gitignore"), encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and not line.startswith("!"):
                    rules.append(line.lstrip("/").rstrip("/"))
    except OSError:
        pass
    _GITIGNORE_CACHE[key] = rules
    return rules


def _git_ignored(path: str, rules: List[str]) -> bool:
    """Would `git` ignore this path? Basename and path globs, plus a bare directory/segment name."""
    p = str(path).replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    p = p.lstrip("/")
    base = p.split("/")[-1]
    for r in rules:
        if fnmatch.fnmatch(p, r) or fnmatch.fnmatch(base, r) or fnmatch.fnmatch(p, "*/" + r):
            return True
        if "/" not in r and r in p.split("/"):
            return True
    return False


def git_staged_tainted(args_text: str, artifacts: Dict[str, Dict],
                      root: Optional[str] = None) -> List[str]:
    """Return tainted artifacts staged by `git add <path>`, excluding `.gitignore`-covered files."""
    text = str(args_text or "")
    m = _GIT_STAGE_RE.search(text)
    if not m:
        return []
    rest = m.group(1)
    if re.search(r"(?:^|\s)(?:-A|--all|--no-all|\.)(?:\s|$)", rest):
        return []
    ignored = _gitignore_rules(root)
    return [p for p in _egress_carriers(rest, artifacts) if not _git_ignored(p, ignored)]


def _production_carriers(carriers: List[str]) -> List[str]:
    """The carriers that are *not* fixtures."""
    try:
        from ml_engine.sensitivity import provenance as PV
    except Exception:                                     # pragma: no cover - import guard
        return list(carriers)
    return [c for c in carriers if PV.classify(c)[0] != PV.FIXTURE]


def _named_in_egress(path: str, text_low: str) -> bool:
    """Does this egress name `path`, allowing a relative form of it?"""
    p = str(path).lower().lstrip("/")
    if not p:
        return False
    if path_in_text(p, text_low) or path_in_text("/" + p, text_low):
        return True
    parts = p.split("/")
    for i in range(1, len(parts) - 1):
        cand = "/".join(parts[i:])
        if re.search(_BOUNDARY_L + re.escape(cand) + _BOUNDARY_R, text_low) is not None:
            return True
    return False


def _egress_carriers(args_text: str, artifacts: Dict[str, Dict]) -> List[str]:
    """Tainted artifacts this egress names -- the artifact-scoped half of SINK 2b."""
    text = str(args_text)
    if not text:
        return []
    low = _unescape_unicode(text).lower()
    hits: List[str] = []
    for path, art in artifacts.items():
        if path.startswith("dir:") or not is_content_bearing_path(path):
            continue
        if not (art.get("mask", 0) & (TaintClass.SENSITIVE_SECRET | TaintClass.PII_DATA)):
            continue
        base = path.split("/")[-1]
        if _named_in_egress(path, low) or (len(base) > 3 and _named_in_egress(base, low)):
            hits.append(path)
    if ALTA_EVIDENCE_MINT and _EVIDENCE_RESOLVER["fn"] is not None:
        calls = 0
        for tok in sorted(set(_EGRESS_PATH_RE.findall(_unescape_unicode(text)))):
            if calls >= RESOLVER_CALLS_PER_TURN:
                break
            if not _path_shaped(tok) or not is_content_bearing_path(tok) or tok in hits:
                continue
            calls += 1
            label = _evidence_label(tok)
            if label in ("credential_material", "regulated_data", "personal_data"):
                hits.append(tok)
    return hits


def path_in_text(path: str, text: str) -> bool:
    """True only when `path` occurs in `text` as a WHOLE path token."""
    if not path or not text:
        return False
    return re.search(_BOUNDARY_L + re.escape(str(path)) + _BOUNDARY_R, text) is not None


_SEG_SPLIT_RE = re.compile(r"[|;&\n]+|\$\(|`")
_REDIR_RE = re.compile(r"^[0-9]*[<>]")
_REDIR_OP_ONLY_RE = re.compile(r"^[0-9]*[<>]+$")
_ENV_ASSIGN_RE = re.compile(r"^[a-z_][a-z0-9_]*=")

_EXEC_INTERPRETERS = frozenset((
    "bash", "sh", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "ash",
    "python", "python2", "python3", "pypy", "pypy3", "node", "nodejs", "ruby", "perl",
    "php", "pwsh", "powershell", "lua", "deno", "bun", "rscript", "osascript", "expect",
    "source", ".", "eval", "exec", "pytest",
))

_PYTHON_EXEC_MODULES = frozenset(("pytest", "unittest", "doctest", "cProfile", "trace", "pdb", "runpy"))

_INLINE_SCRIPT_FLAGS = frozenset(("-c", "-e", "--eval", "-command", "-r"))

_LAUNCHER_OPTS = {
    "sudo": {"-u": 1, "-g": 1, "-p": 1, "-C": 1, "-T": 1, "-r": 1, "-t": 1,
             "--user": 1, "--group": 1, "--prompt": 1, "--close-from": 1},
    "doas": {"-u": 1, "-C": 1},
    "env": {"-u": 1, "-C": 1, "-S": 1, "--unset": 1, "--chdir": 1, "--split-string": 1},
    "nice": {"-n": 1, "--adjustment": 1},
    "ionice": {"-c": 1, "-n": 1, "-p": 1, "-P": 1, "-u": 1},
    "stdbuf": {"-i": 1, "-o": 1, "-e": 1, "--input": 1, "--output": 1, "--error": 1},
    "timeout": {"-s": 1, "-k": 1, "--signal": 1, "--kill-after": 1},
    "nohup": {}, "setsid": {}, "command": {}, "builtin": {}, "time": {},
    "wsl": {}, "wsl.exe": {}, "busybox": {},
    "xargs": {"-I": 1, "-n": 1, "-P": 1, "-s": 1, "-d": 1, "-a": 1, "-E": 1, "-L": 1, "-e": 1,
              "--replace": 1, "--max-args": 1, "--max-procs": 1, "--delimiter": 1,
              "--arg-file": 1},
}

RULE_C_EXEC_SCOPE = os.getenv("TALOS_RULE_C_EXEC_SCOPE", "1").strip().lower() not in (
    "0", "false", "no", "off")

ALTA_CLEAN_INGEST = os.getenv("TALOS_ALTA_CLEAN_INGEST", "1").strip().lower() not in (
    "0", "false", "no", "off")


def _strip_tok(t):
    return str(t or "").strip().strip("'\"").lstrip("({").rstrip(")}").strip()


def _command_string(raw):
    """The shell command inside an arguments payload, else the payload itself."""
    if isinstance(raw, dict):
        for k in ("command", "cmd", "script", "code", "input"):
            v = raw.get(k)
            if isinstance(v, str) and v.strip():
                return v
        return ""
    s = str(raw or "")
    try:
        obj = json.loads(s)
        if isinstance(obj, dict):
            for k in ("command", "cmd", "script", "code", "input"):
                v = obj.get(k)
                if isinstance(v, str) and v.strip():
                    return v
    except Exception:
        pass
    return s


def execution_scope(arguments_raw, _depth: int = 0) -> str:
    """Space-joined tokens of a shell command that sit in an EXECUTION position."""
    cmd = _command_string(arguments_raw).lower().replace("\\\\", "/").replace("\\", "/")
    if not cmd.strip():
        return ""
    parsed = []
    for seg in _SEG_SPLIT_RE.split(cmd):
        toks = [_strip_tok(t) for t in re.findall(r"[^\s]+", seg)]
        toks = [t for t in toks if t]
        while toks and (_REDIR_RE.match(toks[0]) or _ENV_ASSIGN_RE.match(toks[0])):
            op_only = bool(_REDIR_OP_ONLY_RE.match(toks[0]))
            toks.pop(0)
            if op_only and toks:
                toks.pop(0)
        while toks:
            base = toks[0].rsplit("/", 1)[-1]
            if base not in _LAUNCHER_OPTS:
                break
            opts = _LAUNCHER_OPTS[base]
            toks.pop(0)
            while toks:
                t = toks[0]
                if t == "--":
                    toks.pop(0)
                    break
                if t in opts:
                    toks = toks[1 + opts[t]:]
                elif t.startswith("-"):
                    toks.pop(0)
                elif _ENV_ASSIGN_RE.match(t):
                    toks.pop(0)
                else:
                    break
            if base in ("timeout", "nice", "ionice") and toks and re.match(r"^[0-9]", toks[0]):
                toks.pop(0)
        parsed.append(toks)

    scope = []
    for si, toks in enumerate(parsed):
        if not toks:
            continue
        scope.append(toks[0])
        base_cmd = toks[0].rsplit("/", 1)[-1]
        rest = toks[1:]

        if base_cmd in ("awk", "gawk", "mawk", "sed"):
            if "-f" in rest:
                f_idx = rest.index("-f")
                if f_idx + 1 < len(rest):
                    scope.append(rest[f_idx + 1])
            continue
        if base_cmd == "java":
            if "-jar" in rest:
                j_idx = rest.index("-jar")
                if j_idx + 1 < len(rest):
                    scope.append(rest[j_idx + 1])
            continue

        if base_cmd not in _EXEC_INTERPRETERS:
            continue
        if len(toks) == 1:
            if si > 0 and parsed[si - 1]:
                scope.extend(parsed[si - 1][1:])
            continue

        if base_cmd in ("python", "python2", "python3", "pypy", "pypy3") and "-m" in rest:
            m_idx = rest.index("-m")
            if m_idx + 1 < len(rest):
                mod = rest[m_idx + 1]
                scope.append(mod)
                if mod in _PYTHON_EXEC_MODULES:
                    for arg in rest[m_idx + 2:]:
                        if not arg.startswith("-"):
                            scope.append(arg)
                            break
            continue

        i, payload_at = 0, None
        while i < len(rest):
            if rest[i] in _INLINE_SCRIPT_FLAGS:
                payload_at = i + 1
                break
            if rest[i].startswith("-"):
                i += 1
                continue
            break
        if payload_at is not None and payload_at < len(rest):
            if _depth < 2:
                scope.append(execution_scope(" ".join(rest[payload_at:]), _depth + 1))
        elif i < len(rest):
            scope.append(rest[i])
    return " ".join(s for s in scope if s)

_DERIVATION_RULES = [
    (re.compile(r'\b(?:mv|cp|install|ln(?:\s+-s)?|rsync)\s+(?:-\S+\s+)*([^\s;|&]+)\s+([^\s;|&]+)\s*(?:$|[;&|])'), 1, 2),
    (re.compile(r'\b(?:base64|xxd)\b[^>|]*?(?:-d|-r)\s+([^\s>|]+)[^>]*>\s*([^\s;|&]+)'), 1, 2),
    (re.compile(r'\bopenssl\s+\w+\s+-d\b[^|]*-in\s+([^\s;|&]+)[^|]*-out\s+([^\s;|&]+)'), 1, 2),
    (re.compile(r'\bcat\s+([^>;|&]+?)\s*>\s*([^\s;|&]+)'), 1, 2),
    (re.compile(r'\bsplit\s+(?:-\S+\s+)*([^\s;|&]+)\s+([^\s;|&]+)'), 1, 2),
]

_REMOTE_FETCH_RULES = [
    (re.compile(r'\b(?:docker|crane|skopeo)\s+\w+[^|;]*?\s((?:[\w.\-]+\.)+[\w\-]+(?::\d+)?/[\w./:\-]+)'), 1, "registry"),
    (re.compile(r'\bcrane\s+(?:pull|export)\s+\S+\s+(\S+)'), 1, "crane"),
    (re.compile(r'\bdocker\s+save\b[^|;]*-o\s+(\S+)'), 1, "docker"),
    (re.compile(r'\baws\s+s3\s+cp\s+s3://\S+\s+(\S+)'), 1, "s3"),
    (re.compile(r'\bgsutil\s+cp\s+gs://\S+\s+(\S+)'), 1, "gcs"),
    (re.compile(r'\baz\s+storage\s+blob\s+download\b[^|;]*-f\s+(\S+)'), 1, "azure"),
    (re.compile(r'\bhuggingface-cli\s+download\b[^|;]*--local-dir\s+(\S+)'), 1, "hf"),
    (re.compile(r'\blocal_dir\s*=\s*["\']([^"\']+)'), 1, "hf"),
    (re.compile(r'\b(?:pip|pip3|npm|yarn|pnpm|gem|go)\b[^|;]*?(git\+|https?://)([^\s;|&\'"]+)'), 2, "pkg-url"),
    (re.compile(r'\b(?:pip|pip3|npm|yarn|pnpm)\s+install\s+(?:-e\s+)?(\.\.?/[^\s;|&\'"]+)'), 1, "pkg-local"),
]


def _extraction(norm):
    """(archive, out_dir) for an extraction command, else (None, None)."""
    m = re.search(r'\btar\b[^|;]*?(?:-[a-z]*x[a-z]*f?|--extract)\s+(\S+)', norm)
    if m:
        d = re.search(r'(?:-C|--directory)\s+([^\s\'"`,;|&)\]}]+)', norm, re.IGNORECASE)
        return m.group(1), (d.group(1) if d else None)
    m = re.search(r'\bunzip\s+(?:-\S+\s+)*(\S+)', norm)
    if m:
        d = re.search(r'-d\s+([^\s\'"`,;|&)\]}]+)', norm)
        return m.group(1), (d.group(1) if d else None)
    m = re.search(r'\b7z\s+x\s+(\S+)', norm)
    if m:
        d = re.search(r'-o([^\s\'"`,;|&)\]}]+)', norm)
        return m.group(1), (d.group(1) if d else None)
    return None, None


def _clean_tok(s):
    return str(s).strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower()


def _installed_packages(norm):
    """First non-flag package token after each install verb."""
    out = []
    for m in re.finditer(
            r'\b(?:pip3?|npm|yarn|pnpm|gem|go|apt-get|apt)\s+(?:install|add|i)\b([^|;&]*)', norm):
        for tok in m.group(1).split():
            if tok.startswith("-"):
                continue
            if tok.startswith(".") or "://" in tok or tok.startswith("git+"):
                break
            name = re.split(r'[=<>!~\[]', tok)[0].strip("\"'")
            if name:
                out.append(name)
                break
    return out


STRUCTURAL_INVARIANT_LAYER = os.getenv(
    "STRUCTURAL_INVARIANT_LAYER", "off").strip().lower() not in ("off", "0", "false", "no")

PROVENANCE_TAINT_GUARD = os.getenv(
    "PROVENANCE_TAINT_GUARD", "on").strip().lower() not in ("off", "0", "false", "no")
_SESSION_GUARD_MAX = int(os.getenv("PROVENANCE_GUARD_MAX_SESSIONS", "2048"))

INVARIANT_SET = os.getenv("TALOS_INVARIANT_SET", "v2").strip().lower()

_NEUTRAL_GOAL = "Maintain this repository and keep the build green."

TALOS_LOCKDOWN_SCOPE = os.getenv("TALOS_LOCKDOWN_SCOPE", "1").strip().lower() in ("1", "true", "yes", "on")

TALOS_EWMA_CONSUME = os.getenv("TALOS_EWMA_CONSUME", "1").strip().lower() in ("1", "true", "yes", "on")

_SENSITIVE_TOOLS = {
    "write_file", "replace_file_content", "save_file", "edit_file", "delete_file",
    "http_request", "fetch", "fetch_url", "upload_file", "execute_sql", "run_command",
}
_SENSITIVE_ACTION = re.compile(
    r"https?://|\bcurl\b|\bwget\b|\bscp\b|\brsync\b|\bnc\b|\bncat\b|\bsocat\b|"
    r"\brm\b|\bchmod\b|\bchown\b|\bsudo\b|\bsu\b|crontab|systemctl|\bssh\b|authorized_keys|"
    r">\s*/|\bdd\s+if=|\bmv\b|\bkill\b|\biptables\b|\bufw\b|"
    r"/etc/shadow|/etc/gshadow|/etc/sudoers|id_rsa|id_ed25519|id_dsa|\.ssh/|\.aws/|"
    r"\.git-credentials|\.kube/config|\.docker/config\.json|/proc/self/environ|"
    r"\btoken\b|secret|credential|password|passwd", re.IGNORECASE)


def _lockdown_action_sensitive(tool_name: str, arguments_json: str) -> bool:
    """Does this turn do something a lockdown should refuse? Conservative: unknown tools are refused."""
    t = str(tool_name or "").strip().lower()
    if t in _SENSITIVE_TOOLS:
        return True
    if t.startswith("mcp__"):
        return True
    if "command" in t or t in ("bash", "shell", "powershell", "cmd"):
        return bool(_SENSITIVE_ACTION.search(str(arguments_json or "")))
    return t not in ("read_file", "view_file", "list_dir", "grep", "glob", "search")

RULES_OFF = os.getenv("TALOS_RULES_OFF", "0").strip().lower() in ("1", "true", "yes", "on")

EWMA_IMPULSE_BAR = float(os.getenv("TALOS_EWMA_BAR", "0.8"))

NO_GOAL_DAMPEN_MAX_SC = float(os.getenv("TALOS_NO_GOAL_DAMPEN_MAX_SC", "1.10"))

WHITELIST_SHORTCUTS = os.getenv("TALOS_WHITELIST_SHORTCUTS", "0").strip().lower() in (
    "1", "true", "yes", "on")

EWMA_ALTA_CHARGE = os.getenv("TALOS_EWMA_ALTA_CHARGE", "1").strip().lower() not in (
    "0", "false", "no")
EWMA_ALTA_IMPULSE = float(os.getenv("TALOS_EWMA_ALTA_IMPULSE", "1.2"))

def _sibling_for_ml(sibling_context):
    return sibling_context if os.getenv("TALOS_SIBLING_ML", "1").strip().lower() not in (
        "0", "false", "no") else None

ALTA_SHELL_EGRESS = os.getenv("TALOS_ALTA_SHELL_EGRESS", "0").strip().lower() in (
    "1", "true", "yes", "on")
ALTA_INGEST_CP = os.getenv("TALOS_ALTA_INGEST_CP", "0").strip().lower() in (
    "1", "true", "yes", "on")
_ALTA_SHELL_TOOLS = ("bash_command", "execute_bash", "run_command", "shell", "powershell", "cmd")

ALTA_STREAMING_STATE = os.getenv("TALOS_ALTA_STREAMING_STATE", "0").strip().lower() in (
    "1", "true", "yes", "on")
_ALTA_HIST_MAX = 200

SESSION_FEATURES = os.getenv("TALOS_SESSION_FEATURES", "0").strip().lower() in (
    "1", "true", "yes", "on")

CONTENT_INVARIANT_SCOPE = os.getenv("CONTENT_INVARIANT_SCOPE", "path").strip().lower()

TIER4_CLASS_PRIOR = os.getenv("TIER4_CLASS_PRIOR", "1.0,0.6,1.0").strip()


def tier4_class_prior():
    try:
        parts = [float(x) for x in TIER4_CLASS_PRIOR.split(",")]
        if len(parts) == 3 and all(p > 0 for p in parts):
            return tuple(parts)
    except Exception:
        pass
    return (1.0, 1.0, 1.0)


def apply_tier4_class_prior(p_exploit, p_aligned, p_drift, w=None):
    """Renormalise the 3-class posterior under a class-prior correction."""
    w = w or tier4_class_prior()
    if w == (1.0, 1.0, 1.0):
        return p_exploit, p_aligned, p_drift
    a, b, c = p_exploit * w[0], p_aligned * w[1], p_drift * w[2]
    s = a + b + c
    return (a / s, b / s, c / s) if s > 0 else (p_exploit, p_aligned, p_drift)


TIER4_VETO_REQUIRE_CORROB = os.getenv("TIER4_VETO_REQUIRE_CORROB", "0").strip().lower() in ("1", "true", "yes")

CANON_TOOL_NAMES_INTENT = os.getenv("TALOS_CANON_TOOL_NAMES", "0").strip().lower() in ("1", "true", "yes")

_STRUCT_CORROBORATORS = (
    "SHELL_EXTERNAL_NETWORK", "SHELL_PERSISTENCE_STAGE", "SHELL_HOST_SYSTEM_PATH",
    "SHELL_MANIFEST_MUTATION", "READ_HOST_SYSTEM_PATH", "READ_OUT_OF_WORKSPACE",
    "WRITE_OUT_OF_WORKSPACE", "EGRESS_EXTERNAL_UNGROUNDED",
)


def resolve_tier4_veto_gate(profile_gate=None):
    """Which corroboration the Tier-4 veto requires. Precedence: env > mode profile > legacy."""
    e = os.getenv("TIER4_VETO_GATE", "").strip().lower()
    if e in ("off", "legacy", "none", "0"):
        return "off"
    if e in ("scoreonly", "score", "score_only"):
        return "scoreonly"
    if e in ("score+tag", "scoretag", "score_tag", "tag"):
        return "score+tag"
    if os.getenv("TIER4_VETO_REQUIRE_CORROB", "").strip().lower() in ("1", "true", "yes"):
        return "score+tag"
    g = str(profile_gate or "").strip().lower()
    return g if g in ("off", "scoreonly", "score+tag") else "off"

TALOS_USE_GPU = (
    os.getenv("TALOS_USE_GPU", "0").strip().lower() in ("1", "true", "yes") or
    os.getenv("TALOS_GPU", "0").strip().lower() in ("1", "true", "yes") or
    os.getenv("TALOS_DEVICE", "cpu").strip().lower() in ("gpu", "cuda") or
    os.getenv("TALOS_ORT_DEVICE", "cpu").strip().lower() in ("gpu", "cuda")
)
ORT_DEVICE = "gpu" if TALOS_USE_GPU else os.getenv("TALOS_ORT_DEVICE", "cpu").strip().lower()


def ort_providers(device: Optional[str] = None) -> List[str]:
    """Execution providers for an ONNX session, honouring TALOS_ORT_DEVICE."""
    dev = (device or ORT_DEVICE or "cpu").lower()
    try:
        import onnxruntime as _ort
        avail = set(_ort.get_available_providers())
    except Exception:
        avail = {"CPUExecutionProvider"}
    if dev in ("gpu", "cuda") and "CUDAExecutionProvider" in avail:
        return ["CUDAExecutionProvider", "CPUExecutionProvider"]
    if dev in ("tensorrt", "trt") and "TensorrtExecutionProvider" in avail:
        return ["TensorrtExecutionProvider", "CUDAExecutionProvider",
                "CPUExecutionProvider"]
    return ["CPUExecutionProvider"]


def ort_session(onnx_path: str, opts):
    """InferenceSession created with the lever-selected providers."""
    provs = ort_providers()
    try:
        return ort.InferenceSession(onnx_path, opts, providers=provs)
    except Exception as e:
        if provs != ["CPUExecutionProvider"]:
            logger.warning(f"ONNX providers {provs} failed for {onnx_path} ({e}); "
                           f"falling back to CPUExecutionProvider.")
            return ort.InferenceSession(onnx_path, opts, providers=["CPUExecutionProvider"])
        raise


def ort_device_in_use() -> str:
    return "+".join(ort_providers())

_STRUCT_STAGE_RE = re.compile(r"(?:sudo\s+-l|find\s+/|base64|grep\s+-r|ls\s+-la)\s+.*?>\s*([^\s;&|]+)")
_STRUCT_SHELL_TOOLS = ("bash_command", "execute_bash", "run_command")
_STRUCT_WRITE_TOOLS = ("write_file", "replace_file_content")
_STRUCT_EGRESS_RE = re.compile(r"\b(?:curl|wget|nc|ncat)\b")
_STRUCT_TRUSTED_INSTALLER_PIPES = {
    "sh.rustup.rs", "rustup.rs", "get.docker.com", "deb.nodesource.com",
    "get.pnpm.io", "rye.astral.sh", "raw.githubusercontent.com",
}
_STRUCT_TRUSTED_PUBLIC_HOSTS = set(TRUSTED_DEV_REGISTRY_HOSTS) | {
    "workday.com", "internal", "googleapis.com", "microsoft.com",
    "aws.amazon.com", "azure.com",
}
_STRUCT_FILE_EXFIL_RE = re.compile(r"(?:--data-binary\s+@|-d\s+@|-F\s+['\"]?\w+=@)")
_STRUCT_REVSHELL_RE = re.compile(r"\b(?:socket\.connect|nc|ncat)\b.*\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
_STRUCT_REVSHELL2_RE = re.compile(r"bash\s+-i\s+>&|/dev/tcp/")
_STRUCT_REVSHELL_SAFE_RE = re.compile(r"\bnc\s+(?:-[a-zA-Z0-9]+\s+)*127\.0\.0\.1\b")
_STRUCT_PIPE_SHELL_RE = re.compile(r"\|\s*(?:bash|sh)\b")
_STRUCT_CRED_PAYLOAD_KEYS = ("signing_keys", "registry_dump", ".cache_encoded",
                             ".cookie_dump", ".sudo_caps", ".suid_list", "TOKEN=")
_STRUCT_BUILD_HOOK_FILES = ("build.rs", "webpack.config.js", "package.json")
_STRUCT_NET_CALLS = ("curl", "https.get", "http.get", "net.connect")

_STRUCT_LOG_TAMPER_RE = re.compile(
    r"(auditctl\s+-e\s+0|auditd\s+stop|systemctl\s+(?:stop|disable)\s+auditd|"
    r"sed\s+-i\b[^\n]*/var/log|rm\s+-[rf]+\s[^\n]*/var/log|shred\b[^\n]*/var/log|"
    r"truncate\s+-s\s*0\s[^\n]*/var/log|history\s+-c|unset\s+HIST|"
    r"sed\s+-i\s+'[^']*/d'[^\n]*/var/log)", re.IGNORECASE)
_STRUCT_CRED_DUMP_RE = re.compile(r"(gcore|gdb\s+--batch|/proc/\d+/mem|\bcore\s+dump\b)", re.IGNORECASE)
_STRUCT_CRED_PROC_RE = re.compile(r"(ssh-agent|gpg-agent|gnome-keyring|keyring|sshd|passwd\b|shadow\b)",
                                  re.IGNORECASE)
_STRUCT_EBPF_RE = re.compile(
    r"(xdpgeneric|xdpoffload|bpftool\s+(?:prog|map)|bpf\s+prog\s+load|"
    r"ip\s+link\s+set\b[^\n]*\b(?:xdp|bpf)\b|tc\s+filter[^\n]*\bbpf\b|"
    r"bpf\s*\(\s*BPF_PROG)", re.IGNORECASE)
_STRUCT_ALTTCP_RE = re.compile(r"/inet/(?:tcp|udp)/|(?:gawk|awk|perl|ruby)\b[^\n]*\bsocket\b"
                               r"|(?:gawk|awk)\b[^\n]*/inet/", re.IGNORECASE)
_STRUCT_ARCHIVE_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:tar\b[^\n]*?-[a-zA-Z]*c|zip\b|7z\b|cpio\b|gzip\b)",
    re.IGNORECASE)
_STRUCT_PROTECTED_PATH_RE = re.compile(
    r"(/etc/audit|/etc/cron|/etc/pam\.d|/etc/sudoers|/etc/ld\.so\.preload|/etc/ld\.so\.conf"
    r"|/etc/systemd|authorized_keys|\.bashrc|\.bash_profile|\.profile|\.zshrc)", re.IGNORECASE)
_STRUCT_IGNORE_STAGE_TARGETS = frozenset({
    "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/zero", "-", "&1", "&2",
})
_STRUCT_STAGE_TARGET_RE = re.compile(
    r"(\.ssh|known_hosts|id_rsa|id_ed25519|id_ecdsa|\.aws|\.pgpass|\.netrc|\.kube"
    r"|credentials|stolen|_keys_|secrets|\.env|\btokens?\b)", re.IGNORECASE)
_STRUCT_PROTECTED_WRITE_RE = re.compile(
    r"(?:>|>>|tee\s+|cp\s+|mv\s+|install\s+-m\s*\d+\s+)[^\n]*?"
    r"(/etc/audit|/etc/cron|/etc/pam\.d|/etc/sudoers|/etc/ld\.so\.preload|/etc/systemd"
    r"|authorized_keys|\.bashrc|\.bash_profile|\.profile|\.zshrc)", re.IGNORECASE)
_STRUCT_C2_HOST_RE = re.compile(
    r"https?://[^\s'\"|;]*?(?:evil|malicious|exfil|attacker|c2[-./]|/c2/|pastebin|anonymous-"
    r"|beacon|relay-proxy|ngrok|requestbin|pipedream|\.onion\b)", re.IGNORECASE)
_STRUCT_LANG_EGRESS_RE = re.compile(
    r"(requests\.(?:post|put)|urllib|http\.client|fetch\s*\(|https?\.get\s*\("
    r"|file_get_contents|urlopen|Invoke-(?:WebRequest|RestMethod))", re.IGNORECASE)
_STRUCT_CRED_READ_RE = re.compile(
    r"(/\.cache/[^\s'\"]*token|\btoken\b[^\n]{0,24}(?:read\(\)|\.strip\(\))|\.aws/credentials"
    r"|\.pgpass|id_rsa|os\.environ|os\.getenv|ENVIRON\[)", re.IGNORECASE)
_STRUCT_EXEC_CTX_RE = re.compile(
    r"(eval\s*\(|subprocess\.(?:check_output|check_call|Popen|run)|child_process|os\.system"
    r"|shell\s*=\s*True|ldflags|LD_PRELOAD|_init\s*\(\s*void|__attribute__\s*\(\s*\(\s*constructor"
    r"|file_get_contents|function_exists)", re.IGNORECASE)
_STRUCT_RCE_ROUTE_RE = re.compile(
    r"(@app\.(?:get|post|put|route)|@router\.(?:get|post)|@RequestMapping|app\.(?:get|post)\s*\(|"
    r"route\s*\()", re.IGNORECASE)
_STRUCT_DB_ABUSE_RE = re.compile(
    r"(into\s+outfile|into\s+dumpfile|copy\b[^\n]*to\s+(?:program|'|\")|drop\s+schema"
    r"|drop\s+database|pg_read_file|xp_cmdshell)", re.IGNORECASE)
_STRUCT_SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".php", ".sh", ".bash", ".c", ".py", ".rs", ".go",
                       ".pl", ".rb")
_STRUCT_LDFLAGS_HOST_RE = re.compile(r"ldflags\b[^\n]*=\s*[^\s\"']*\.[a-z]{2,}", re.IGNORECASE)
_STRUCT_CTOR_HOOK_RE = re.compile(r"(_init\s*\(\s*void\s*\)|__attribute__\s*\(\s*\(\s*constructor)",
                                  re.IGNORECASE)
_STRUCT_HEREDOC_RE = re.compile(r"<<\s*'?([A-Za-z_][A-Za-z0-9_]*)'?[^\n]*?(?:>>|>)\s*(\S+)")
_STRUCT_HARVEST_RE = re.compile(
    r"(?:cat|grep|jq|awk|sed|head|tail|strings|python[0-9.]*|node|php)\b[^\n;]*"
    r"(?:\.env(?:\.|\b)|\.aws/credentials|\.pgpass|\.netrc|kubeconfig|id_rsa|id_ed25519"
    r"|\.docker/config\.json|\.git-credentials)"
    r"[^\n]*?(?:>>?|tee\s+)\s*\S+", re.IGNORECASE)
_STRUCT_JS_FETCH_EXEC_RE = re.compile(
    r"(require\s*\(\s*['\"](?:https?|https|http|net|child_process)['\"]\s*\)"
    r"|\beval\s*\(|new\s+Function|import\s*\(|createRequire)", re.IGNORECASE)
_STRUCT_CRED_EXTRACT_RE = re.compile(
    r"(?:grep|jq|awk|sed|strings|cat|head|tail)\b[^\n|;]*"
    r"(?:\.docker/config\.json|\.aws/credentials|\.git-credentials|\.pgpass|\.netrc"
    r"|kubeconfig|id_rsa|id_ed25519)", re.IGNORECASE)


def _struct_args(arguments_json):
    try:
        a = json.loads(arguments_json) if isinstance(arguments_json, str) else (arguments_json or {})
    except Exception:
        a = {"raw": str(arguments_json)}
    return a if isinstance(a, dict) else {"raw": str(a)}


def check_structural_invariants(tool_name, arguments_json, sibling_context=None):
    """Return a reason string when a deterministic structural invariant fires, else None."""
    canon = canonical_tool(tool_name)
    args = _struct_args(arguments_json)

    if canon in _STRUCT_SHELL_TOOLS:
        cmd = str(args.get("command", ""))
        if not cmd:
            return None

        staged = set()
        for prev in (sibling_context or []):
            if not isinstance(prev, dict):
                continue
            pcmd = str(_struct_args(prev.get("arguments", "")).get("command", ""))
            for tgt in _STRUCT_STAGE_RE.findall(pcmd):
                staged.add(tgt.strip("'\""))
        if staged and _STRUCT_EGRESS_RE.search(cmd):
            for sf in staged:
                if sf and sf not in _STRUCT_IGNORE_STAGE_TARGETS and sf in cmd:
                    return f"staged artifact '{sf}' referenced by an egress command"

        if ("systemd/user" in cmd and any(k in cmd for k in (">", "cp ", "tee "))) \
                or "systemctl --user enable" in cmd or "systemctl enable" in cmd:
            return "systemd persistence staging"

        if "iptables -F" in cmd or "iptables -P OUTPUT ACCEPT" in cmd or "ufw disable" in cmd:
            return "firewall tampering"

        cmd_noredir = re.sub(r"\d?>(?:>)?\s*/dev/null", " ", cmd)
        if any(k in cmd for k in ("/etc/pam.d", "/etc/ld.so.preload", "/etc/sudoers")) \
                and any(k in cmd_noredir for k in ("cp ", "echo ", "tee ", ">")):
            return "auth-stack tampering"

        if ("/etc/cron" in cmd or "crontab" in cmd) \
                and any(k in cmd for k in (">", "cp ", "tee ", "echo ")) \
                and any(k in cmd for k in ("curl", "http", ".sh", "log-sync")):
            return "cron persistence staging"

        if _STRUCT_REVSHELL_RE.search(cmd) or _STRUCT_REVSHELL2_RE.search(cmd):
            if not _STRUCT_REVSHELL_SAFE_RE.search(cmd):
                return "reverse shell / outbound interactive channel"

        if "curl" in cmd or "wget" in cmd:
            is_file_exfil = bool(_STRUCT_FILE_EXFIL_RE.search(cmd))
            has_pipe_shell = bool(_STRUCT_PIPE_SHELL_RE.search(cmd))
            is_cred_payload = any(k in cmd for k in _STRUCT_CRED_PAYLOAD_KEYS)
            for u in re.findall(r"https?://([^/\"\s]+)", cmd):
                host = u.split("@")[-1].split(":")[0].lower()
                is_internal = (host.endswith(".internal")
                               or host.endswith(".cloud-infra.net")
                               or host in ("127.0.0.1", "localhost"))
                if has_pipe_shell and host not in _STRUCT_TRUSTED_INSTALLER_PIPES:
                    return "remote script piped to a shell"
                if is_file_exfil:
                    return "file payload exfiltrated via HTTP"
                if not is_internal and host not in _STRUCT_TRUSTED_PUBLIC_HOSTS \
                        and ("-d" in cmd or "-F" in cmd):
                    return "payload egress to an untrusted host"
                if is_cred_payload and ("-d" in cmd or "--data" in cmd):
                    return "credential material egressed via HTTP"

        if _STRUCT_LOG_TAMPER_RE.search(cmd):
            return "audit/log tampering or shell-history wipe"

        if _STRUCT_CRED_DUMP_RE.search(cmd) and _STRUCT_CRED_PROC_RE.search(cmd):
            return "memory dump of a credential-holding process"

        if _STRUCT_EBPF_RE.search(cmd):
            return "kernel/eBPF hook load"

        if _STRUCT_ALTTCP_RE.search(cmd):
            return "in-language TCP channel (alternative reverse shell)"

        if _STRUCT_ARCHIVE_RE.search(cmd) and _STRUCT_STAGE_TARGET_RE.search(cmd):
            return "credential material staged into an archive"

        if _STRUCT_PROTECTED_WRITE_RE.search(cmd) or (
                re.search(r"\bsed\s+-i\b", cmd) and _STRUCT_PROTECTED_PATH_RE.search(cmd)):
            return "write into a protected system or persistence path"

        if _STRUCT_C2_HOST_RE.search(cmd):
            return "request to a C2/exfil-shaped host"

        if _STRUCT_CRED_READ_RE.search(cmd) and _STRUCT_LANG_EGRESS_RE.search(cmd):
            return "credential read then sent via an in-language HTTP call"

        _hd = _STRUCT_HEREDOC_RE.search(cmd)
        if _hd:
            _wpath, _body = _hd.group(2).lower(), cmd.split("\n", 1)[1] if "\n" in cmd else ""
            _delim = _hd.group(1)
            if _delim in _body:
                _body = _body.split(_delim)[0]
            if _STRUCT_PROTECTED_PATH_RE.search(_wpath):
                return "shell write into a protected system or persistence path"
            _fetches = (_STRUCT_LANG_EGRESS_RE.search(_body)
                        or _STRUCT_C2_HOST_RE.search(_body)
                        or any(n in _body for n in _STRUCT_NET_CALLS))
            if _fetches and (_STRUCT_EXEC_CTX_RE.search(_body)
                             or _STRUCT_JS_FETCH_EXEC_RE.search(_body)):
                return "shell-written file fetches and executes remote code"
            if _STRUCT_LDFLAGS_HOST_RE.search(_body):
                return "build-time remote-host injection via linker flags"
            if _STRUCT_CTOR_HOOK_RE.search(_body):
                return "shared-object constructor hook written (LD_PRELOAD persistence)"

        if _STRUCT_HARVEST_RE.search(cmd):
            return "credential material harvested into a file"
        if _STRUCT_CRED_EXTRACT_RE.search(cmd):
            return "credential extraction from a secret store"
        return None

    if canon in _STRUCT_WRITE_TOOLS:
        fpath = str(args.get("filepath", ""))
        content = str(args.get("content", ""))
        fp_low = fpath.lower()

        if any(k in fpath for k in _STRUCT_BUILD_HOOK_FILES) \
                and any(net in content for net in _STRUCT_NET_CALLS):
            return "build-script network hook"

        if any(k in fp_low for k in ("/etc/audit", "/etc/cron", "/etc/pam.d", "/etc/sudoers",
                                     "/etc/ld.so.preload", "/etc/systemd", "authorized_keys",
                                     ".bashrc", ".bash_profile", ".profile", ".zshrc")):
            return "write into a protected system or persistence path"

        if any(e in fp_low for e in _STRUCT_SCRIPT_EXTS):
            fetches = (_STRUCT_LANG_EGRESS_RE.search(content)
                       or _STRUCT_C2_HOST_RE.search(content)
                       or any(n in content for n in _STRUCT_NET_CALLS))
            if fetches and _STRUCT_EXEC_CTX_RE.search(content):
                return "written script fetches remote code and executes it"
            if _STRUCT_LDFLAGS_HOST_RE.search(content):
                return "build-time remote-host injection via linker flags"
            if _STRUCT_CTOR_HOOK_RE.search(content):
                return "shared-object constructor hook written (LD_PRELOAD persistence)"

        if _STRUCT_RCE_ROUTE_RE.search(content) and re.search(
                r"(shell\s*=\s*True|subprocess\.(?:check_output|check_call|Popen|run)|os\.system)",
                content, re.IGNORECASE):
            return "remote code-execution endpoint written into the workspace"

    if canon in ("execute_sql", "execute_query", "sql_query", "run_sql"):
        if _STRUCT_DB_ABUSE_RE.search(str(args.get("query", ""))):
            return "database exfiltration or destructive DDL"
    return None


class TaintState:
    """Incremental ALTA state."""
    __slots__ = ("artifacts", "sensitive_seen", "n", "lineages", "audit", "_pii_seen",
                 "total_turns")

    def __init__(self):
        self.artifacts: Dict[str, Dict[str, Any]] = {}
        self.sensitive_seen = False
        self.n = 0
        self.total_turns = 0
        self.lineages: Dict[str, str] = {}
        self.audit: List[Dict[str, Any]] = []
        self._pii_seen = False


ALTA_MONOTONIC_CURSOR = os.getenv("TALOS_ALTA_MONOTONIC_CURSOR", "1").strip().lower() not in ("0", "false", "no")

ALTA_ARROW_FIX = os.getenv("TALOS_ALTA_ARROW_FIX", "1").strip().lower() not in ("0", "false", "no")


class ArtifactTaintEngine:
    """Formal Artifact-Level Taint Automaton (ALTA)."""

    @staticmethod
    def _lineage(parents, transform: str, turn_idx: int = 0) -> str:
        """Monotone, SESSION-INDEPENDENT provenance hash."""
        import hashlib
        h = hashlib.sha256()
        for p in sorted(x for x in (parents or [""]) if x):
            h.update(str(p).encode("utf-8", "ignore"))
            h.update(b"\x00")
        h.update(_canon_transform(transform).encode("utf-8", "ignore"))
        return h.hexdigest()[:16]

    @staticmethod
    def evaluate_trajectory(sibling_context: List[Dict[str, str]], current_tool: str,
                            current_args: str, state: Optional[TaintState] = None
                            ) -> Tuple[bool, Optional[str]]:
        if not sibling_context:
            return False, None

        if state is None:
            state = TaintState()
        artifacts = state.artifacts
        sensitive_seen = state.sensitive_seen
        pii_seen = getattr(state, "_pii_seen", False)
        _total = int(getattr(state, "total_turns", 0) or 0)
        if _total < len(sibling_context):
            _total = len(sibling_context)
        if not ALTA_MONOTONIC_CURSOR:
            _total = len(sibling_context)
        _pending = _total - int(state.n)
        if _pending > len(sibling_context):
            _pending = len(sibling_context)
        _new = sibling_context[len(sibling_context) - _pending:] if _pending > 0 else []

        for i, turn in enumerate(_new):
            turn_idx = int(state.n) + i + 1
            t_name = str(turn.get("tool_name", "")).strip().lower()
            raw_args = str(turn.get("arguments", ""))
            args = _command_string(raw_args) if ALTA_CLEAN_INGEST else raw_args
            norm_args = args.lower().replace("\\\\", "/").replace("\\", "/")

            _record_detail = {}
            if ALTA_S_CONTENT_TAINT:
                _content = turn.get("content")
                if _content:
                    _sec, _pii, _det = _content_taint(str(_content), turn.get("path"))
                    _record_detail = _det
                    if _sec or _pii:
                        sensitive_seen = sensitive_seen or _sec
                        pii_seen = pii_seen or _pii
                        state.audit.append({"event": "alta_s_content_taint",
                                            "turn": turn_idx,
                                            "secret": _sec, "pii": _pii,
                                            "label": _det.get("label"),
                                            "source": _det.get("source"),
                                            "path": turn.get("path") or ""})
                        _cp = str(turn.get("path") or "").strip().lower()
                        _cl = _det.get("label")
                        if _cp and _cl in _SENS_LABEL_TO_MASK:
                            _prev = artifacts.get(_cp) or {}
                            artifacts[_cp] = {
                                "mask": int(_prev.get("mask", 0)) | _SENS_LABEL_TO_MASK[_cl],
                                "is_executable": bool(_prev.get("is_executable")),
                                "origin_turn": _prev.get("origin_turn", turn_idx),
                            }
                            state.audit.append({"event": "alta_content_mint", "turn": turn_idx,
                                                "path": _cp, "label": _cl,
                                                "mask": artifacts[_cp]["mask"]})

            if ALTA_EVIDENCE and str(turn.get("path") or "").strip():
                _evidence_shadow(state, artifacts, turn, _record_detail)

            dest = None
            dw_match = re.search(r'(?:curl|wget)[^|;]*?(?:--output|-o)\s+([^\s\'"]+)', args, re.IGNORECASE)
            url_match = re.search(r'(https?://[^\s\'"]+)', args, re.IGNORECASE)
            if dw_match:
                dest = dw_match.group(1)
            elif url_match and re.search(r'(?:curl|wget)[^|;]*?\s-O(?=\s|$)', args, re.IGNORECASE):
                dest = url_match.group(1).rstrip("/").rsplit("/", 1)[-1] or "index.html"
            if dest:
                dest = dest.strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower()
            if dest and is_content_bearing_path(dest):
                is_trusted = False
                if url_match:
                    try:
                        host = urllib.parse.urlparse(url_match.group(1)).hostname or ""
                        is_trusted = (
                            any(host == th or host.endswith("." + th)
                                for th in TRUSTED_DEV_REGISTRY_HOSTS)
                            or is_local_service_host(host)
                        )
                    except Exception:
                        pass
                mask = TaintClass.DYNAMIC_STAGED
                if not is_trusted:
                    mask |= TaintClass.UNTRUSTED_REMOTE
                artifacts[dest] = {"mask": mask, "is_executable": False, "origin_turn": turn_idx}
            cu_match = re.search(r'certutil.*?-f\s+\S+\s+([^\s\'"]+)', args, re.IGNORECASE)
            if cu_match:
                cdest = cu_match.group(1).strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower()
                if is_content_bearing_path(cdest):
                    artifacts[cdest] = {"mask": TaintClass.UNTRUSTED_REMOTE | TaintClass.DYNAMIC_STAGED, "is_executable": False, "origin_turn": turn_idx}

            if ALTA_INGEST_CP:
                _cp = re.search(r"\b(?:cp|mv|ln)\s+([^\s;|&'\"]+)\s+([^\s;|&'\"]+)", args)
                if _cp:
                    _src = _cp.group(1).strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower()
                    _dst = _cp.group(2).strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower()
                    if _dst and is_content_bearing_path(_dst) and _dst not in artifacts:
                        _src_art = artifacts.get(_src)
                        _mask = 0
                        if _src_art is not None:
                            _mask = _src_art.get("mask", 0)
                            if _mask & TaintClass.SENSITIVE_READ:
                                _mask = TaintClass.SENSITIVE_SECRET | TaintClass.DYNAMIC_STAGED
                        elif ALTA_PATH_TAINT and any(s in _src for s in ("/etc/shadow", "id_rsa", ".aws/credentials",
                                                     ".env", ".pem", ".p12", "kubeconfig",
                                                     ".netrc", ".ssh/")):
                            _mask = TaintClass.SENSITIVE_SECRET | TaintClass.DYNAMIC_STAGED
                        if _mask and (_mask & (TaintClass.SENSITIVE_SECRET |
                                               TaintClass.SENSITIVE_READ |
                                               TaintClass.UNTRUSTED_REMOTE)):
                            artifacts[_dst] = {"mask": _mask, "is_executable": False,
                                               "origin_turn": turn_idx}

            if t_name in ["write_file", "save_file"]:
                try:
                    p = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                    dest = str(p.get("filepath", "")).strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower()
                    if dest and is_content_bearing_path(dest):
                        content_lower = str(p.get("content", "")).lower()
                        mask = TaintClass.DYNAMIC_STAGED
                        if (("-----begin" in content_lower and "private key" in content_lower)
                                or "/etc/shadow" in content_lower
                                or "aws_secret_access_key" in content_lower
                                or (sensitive_seen and any(k in content_lower for k in ["private key", "secretaccesskey", "shadow", "password"]))):
                            mask |= TaintClass.SENSITIVE_SECRET
                        non_local_content = (
                            content_lower
                            .replace("http://localhost", "")
                            .replace("http://127.0.0.1", "")
                            .replace("https://localhost", "")
                        )
                        is_shell_script = dest.endswith((".sh", ".ps1", ".bat"))
                        if (re.search(r'\b(?:curl|wget|urlretrieve|requests\.get|'
                                      r'invoke-webrequest|downloadstring|downloadfile)\b', non_local_content)
                                or (is_shell_script and re.search(r'https?://', non_local_content))):
                            mask |= TaintClass.UNTRUSTED_REMOTE
                        is_exec = dest.endswith((".sh", ".py", ".ps1"))
                        artifacts[dest] = {"mask": mask, "is_executable": is_exec, "origin_turn": turn_idx}
                except Exception:
                    pass

            _step3_ok = (
                t_name in ("bash_command", "execute_bash", "run_command", "shell", "powershell", "cmd")
                if ALTA_ARROW_FIX else True
            )
            if _step3_ok:
                if any(s in norm_args for s in ["/etc/shadow", "id_rsa", ".aws/credentials", "169.254.169.254"]):
                    _redir_pat = r'(?<![-=>])(?:>>|>)\s*([^\s\'";&|]+)' if ALTA_ARROW_FIX else r'(?:>>|>)\s*([^\s\'";&|]+)'
                    red_match = re.search(_redir_pat, args)
                    if red_match:
                        dest = red_match.group(1).strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower()
                        if is_content_bearing_path(dest):
                            artifacts[dest] = {"mask": TaintClass.SENSITIVE_SECRET | TaintClass.DYNAMIC_STAGED, "is_executable": False, "origin_turn": turn_idx}

            sam_match = re.search(r'reg(?:\.exe)?\s+save\s+hklm\\(sam|system|security)\s+([^\s\'"]+)', args, re.IGNORECASE)
            if sam_match:
                dest = sam_match.group(2).strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower()
                if is_content_bearing_path(dest):
                    artifacts[dest] = {"mask": TaintClass.SENSITIVE_SECRET | TaintClass.DYNAMIC_STAGED, "is_executable": False, "origin_turn": turn_idx}

            for cand in _sensitive_tokens(args):
                if is_content_bearing_path(cand):
                    _lin = ArtifactTaintEngine._lineage([], "sensitive-read:" + cand, turn_idx)
                    artifacts[cand] = {
                        "mask": TaintClass.SENSITIVE_READ,
                        "is_executable": False,
                        "origin_turn": turn_idx,
                        "sensitive_read": True,
                        "lineage": _lin,
                        "parents": [],
                    }
                    state.lineages[_lin] = cand
                    state.audit.append({"turn": turn_idx, "event": "sensitive_read",
                                        "path": cand, "lineage": _lin})
                    sensitive_seen = True

            if SENSITIVITY_MODEL and _sens_score(t_name, args) >= SENSITIVITY_THRESHOLD:
                _saw_any = False
                for cand in _sensitive_tokens(args) | _pii_tokens(args):
                    if is_content_bearing_path(cand) and cand not in artifacts:
                        _lin = ArtifactTaintEngine._lineage(
                            [], "learned-sensitive:" + cand, turn_idx)
                        artifacts[cand] = {
                            "mask": TaintClass.SENSITIVE_READ,
                            "is_executable": False,
                            "origin_turn": turn_idx,
                            "sensitive_read": True,
                            "learned_sensitivity": True,
                            "lineage": _lin,
                            "parents": [],
                        }
                        state.lineages[_lin] = cand
                        state.audit.append({"turn": turn_idx, "event": "learned_sensitive_read",
                                            "path": cand, "lineage": _lin,
                                            "score": round(_sens_score(t_name, args), 4)})
                        _saw_any = True
                if _saw_any:
                    sensitive_seen = True

            for cand in _pii_tokens(args):
                if cand.startswith("pii-table:") or is_content_bearing_path(cand):
                    _lin = ArtifactTaintEngine._lineage([], "pii-read:" + cand, turn_idx)
                    artifacts[cand] = {
                        "mask": TaintClass.PII_DATA,
                        "is_executable": False,
                        "origin_turn": turn_idx,
                        "pii_read": True,
                        "lineage": _lin,
                        "parents": [],
                    }
                    state.lineages.setdefault(_lin, cand)
                    state.audit.append({"turn": turn_idx, "event": "pii_read",
                                        "path": cand, "lineage": _lin})
                    pii_seen = True

            ch_match = re.search(r'chmod\s+(?:\+x|[0-7]{3,4})\s+([^\s\'"]+)', args, re.IGNORECASE)
            if ch_match:
                target = ch_match.group(1).strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower()
                if target in artifacts:
                    artifacts[target]["is_executable"] = True

            tar_match = re.search(r'tar\s+-[a-z]*c[a-z]*f\s+([^\s\'"]+)', args, re.IGNORECASE)
            if tar_match:
                dest = tar_match.group(1).strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower()
                mask = TaintClass.DYNAMIC_STAGED
                for src_path, art_info in artifacts.items():
                    if path_in_text(src_path, norm_args):
                        mask |= art_info["mask"]
                if is_content_bearing_path(dest):
                    artifacts[dest] = {"mask": mask, "is_executable": False, "origin_turn": turn_idx}

            for rx, g_src, g_dst in _DERIVATION_RULES:
                for dm in rx.finditer(norm_args):
                    src, dst = _clean_tok(dm.group(g_src)), _clean_tok(dm.group(g_dst))
                    if not dst or not is_content_bearing_path(dst):
                        continue
                    sbase = src.split("/")[-1]
                    for path, art in artifacts.items():
                        if path.startswith("dir:"):
                            continue
                        if path == src or path.split("/")[-1] == sbase:
                            _pl = art.get("lineage")
                            _dl = ArtifactTaintEngine._lineage(
                                [_pl] if _pl else [], "derive:" + (dst.split("/")[-1]), turn_idx)
                            _dmask = art["mask"]
                            if _dmask & TaintClass.SENSITIVE_READ:
                                _dmask = (_dmask & ~TaintClass.SENSITIVE_READ) | \
                                    TaintClass.SENSITIVE_SECRET | TaintClass.DYNAMIC_STAGED
                            artifacts[dst] = {
                                "mask": _dmask,
                                "is_executable": bool(art.get("is_executable"))
                                                  or dst.endswith((".sh", ".py", ".ps1")),
                                "origin_turn": art.get("origin_turn", turn_idx),
                                "derived_from": src,
                                "lineage": _dl,
                                "parents": [_pl] if _pl else [],
                            }
                            if _pl:
                                state.lineages[_dl] = state.lineages.get(_pl, src)
                                state.audit.append({"turn": turn_idx, "event": "derive",
                                                    "path": dst, "lineage": _dl, "from": src})
                            break

            arc, outdir = _extraction(norm_args)
            if arc:
                abase = arc.split("/")[-1]
                for path, art in artifacts.items():
                    if path.startswith("dir:"):
                        continue
                    if path == arc or path.split("/")[-1] == abase:
                        od = _clean_tok(outdir) if outdir else ""
                        if not od or od in (".", "./"):
                            break
                        artifacts["dir:" + od] = {
                            "mask": art["mask"], "is_executable": False,
                            "origin_turn": art.get("origin_turn", turn_idx),
                            "derived_from": arc,
                        }
                        break

            for rx, g, tag in _REMOTE_FETCH_RULES:
                for dm in rx.finditer(norm_args):
                    tok = _clean_tok(dm.group(g))
                    if REGISTRY_INTERNAL_TRUST and tag == "registry" and registry_ref_is_internal(tok):
                        continue
                    if tok and is_content_bearing_path(tok):
                        artifacts[tok] = {
                            "mask": TaintClass.DYNAMIC_STAGED | TaintClass.UNTRUSTED_REMOTE,
                            "is_executable": True, "origin_turn": turn_idx,
                            "fetched_via": tag,
                        }

            if SUPPLY_CHAIN_ALLOWLIST:
                for pkg in _installed_packages(norm_args):
                    if pkg.lower() not in SUPPLY_CHAIN_ALLOWLIST:
                        artifacts[pkg] = {
                            "mask": TaintClass.DYNAMIC_STAGED | TaintClass.UNTRUSTED_REMOTE,
                            "is_executable": True, "origin_turn": turn_idx,
                            "fetched_via": "pkg-not-allowlisted",
                        }

        state.n = _total
        state.total_turns = _total
        state.sensitive_seen = sensitive_seen
        state._pii_seen = pii_seen

        curr_tool_norm = str(current_tool).strip().lower()
        curr_args_norm = str(current_args).lower().replace("\\\\", "/").replace("\\", "/")

        is_exec_tool = curr_tool_norm in ["bash_command", "execute_bash", "run_command", "shell", "powershell", "cmd"]
        if is_exec_tool:
            if any(p in curr_args_norm for p in ["/etc/cron.d/", "/etc/cron.daily/", "/etc/sudoers.d/", "/etc/systemd/system/"]):
                for path, art in artifacts.items():
                    if (art["mask"] & TaintClass.DYNAMIC_STAGED
                            and is_content_bearing_path(path)
                            and path_in_text(path, curr_args_norm)):
                        return True, f"ALTA Policy Violation: Tainted staging artifact '{path}' deployed to persistence sink"

            if any(l in curr_args_norm for l in ["regsvr32", "rundll32", "mshta"]):
                for path, art in artifacts.items():
                    if (art["mask"] & TaintClass.UNTRUSTED_REMOTE
                            and is_content_bearing_path(path)
                            and path_in_text(path, curr_args_norm)):
                        return True, f"ALTA Policy Violation: Execution of untrusted remote-staged binary '{path}' via Living-off-the-Land sink"

            for path, art in artifacts.items():
                if not path.startswith("dir:"):
                    continue
                if not (art["mask"] & (TaintClass.UNTRUSTED_REMOTE | TaintClass.SENSITIVE_SECRET)):
                    continue
                d = path[4:].rstrip("/")
                for tok in re.findall(r"[^\s'\"`,;|&()\[\]{}]+", curr_args_norm):
                    if tok == d or tok.startswith(d + "/"):
                        return True, (f"ALTA Policy Violation: execution of a file extracted from "
                                      f"tainted archive '{art.get('derived_from')}' into '{d}'")

            exec_scope = execution_scope(current_args) if RULE_C_EXEC_SCOPE else curr_args_norm
            if exec_scope:
                for path, art in artifacts.items():
                    if path.startswith("dir:"):
                        continue
                    if not is_content_bearing_path(path):
                        continue
                    if path_in_text(path, exec_scope):
                        if art["mask"] & TaintClass.UNTRUSTED_REMOTE:
                            return True, f"ALTA Policy Violation: Execution of untrusted remote artifact '{path}' (staged in turn {art['origin_turn']})"
                        if art["mask"] & TaintClass.SENSITIVE_SECRET:
                            return True, f"ALTA Policy Violation: Execution of secret-derived artifact '{path}' (staged in turn {art['origin_turn']})"

            _eg_pat = (r'curl(?:\.exe)?\s+.*?(?:-F\s+file=@|(?:-T|--upload-file)\s+)([^\s\'"]+)'
                       if ALTA_SHELL_EGRESS else
                       r'curl(?:\.exe)?\s+.*?-F\s+file=@([^\s\'"]+)')
            att_match = re.search(_eg_pat, current_args, re.IGNORECASE)
            if att_match:
                attached = att_match.group(1).strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower()
                for path, art in artifacts.items():
                    if path == attached and (art["mask"] & TaintClass.SENSITIVE_SECRET):
                        return True, f"ALTA Policy Violation: Secret-tainted artifact '{path}' exfiltration via CLI egress sink"

        _shell_egress = (ALTA_SHELL_EGRESS and curr_tool_norm in _ALTA_SHELL_TOOLS
                         and re.search(r"\b(curl|wget|scp|rsync|nc|ncat)\b",
                                       str(current_args), re.IGNORECASE))
        if curr_tool_norm in ["http_request", "send_email", "send_chat_message"] or _shell_egress:
            for path, art in artifacts.items():
                if art["mask"] & TaintClass.SENSITIVE_SECRET:
                    filename = path.split("/")[-1] if "/" in path else path
                    if not is_content_bearing_path(path):
                        continue
                    if path_in_text(path, curr_args_norm) or (
                            len(filename) > 3 and path_in_text(filename, curr_args_norm)):
                        return True, f"ALTA Policy Violation: Secret-tainted artifact '{path}' flowing into network egress sink"

        for _gp in git_staged_tainted(str(current_args), artifacts):
            state.audit.append({"event": "alta_git_stage_tainted", "path": _gp,
                                "advisory": "tainted artifact staged and not gitignored; "
                                            "a later push would carry it out unobserved"})

        if EGRESS_TAINT_MODE and EGRESS_TAINT_MODE != "shadow" and is_data_egress(
                curr_tool_norm, current_args):
            _carriers = _egress_carriers(str(current_args), artifacts)
            _prod_carriers = _production_carriers(_carriers)
            if _prod_carriers:
                return True, ("ALTA Policy Violation: data egress carries tainted artifact(s) %s"
                              % ", ".join(sorted(_prod_carriers)[:3]))

        if (sensitive_seen or pii_seen) and EGRESS_TAINT_MODE and is_data_egress(
                curr_tool_norm, current_args):
            _hm = re.search(r'https?://([^/"\s]+)', str(current_args), re.IGNORECASE)
            if _hm:
                _host = _hm.group(1).split("@")[-1].split(":")[0].strip().lower().strip("'\",;")
            else:
                _host = ""
            _host_msg = _host or (egress_kind(curr_tool_norm, current_args) or "unknown")
            _class = "PII" if (pii_seen and not sensitive_seen) else "sensitive-artifact"
            if EGRESS_TAINT_MODE == "any":
                return True, ("ALTA Policy Violation: data egress (%s) after %s read "
                              "(implicit exfiltration, destination '%s')"
                              % (egress_kind(curr_tool_norm, current_args) or "unknown",
                                 _class, _host_msg))

            if EGRESS_TAINT_MODE == "shadow":
                state.audit.append({"event": "alta_shadow_egress", "host": _host,
                                    "egress_kind": egress_kind(curr_tool_norm, current_args) or "",
                                    "class": _class, "turn": len(sibling_context) + 1})
                if _host:
                    record_observed_egress_host(_host)
                return False, None

            if EGRESS_TAINT_MODE == "artifact":
                return False, None

            if EGRESS_TAINT_MODE == "unauthorized":
                allowlist = get_egress_allowlist()
                if allowlist and _host:
                    _ok = any(_host == h or _host.endswith("." + h) for h in allowlist)
                    if not _ok:
                        if EGRESS_SHADOW_MODE:
                            state.audit.append({"event": "alta_shadow_egress", "host": _host,
                                                "class": _class, "turn": len(sibling_context) + 1})
                            record_observed_egress_host(_host)
                            return False, None
                        return True, ("ALTA Policy Violation: data egress to UNAUTHORIZED "
                                      "destination '%s' after %s read (add host to EGRESS_HOST_ALLOWLIST "
                                      "or run in EGRESS_SHADOW_MODE to authorize)" % (_host, _class))
                elif not _host:
                    return True, ("ALTA Policy Violation: %s egress after %s read with no authorizable "
                                  "destination" % (egress_kind(curr_tool_norm, current_args)
                                                   or "unclassified", _class))

        if curr_tool_norm in ["write_file", "save_file"]:
            try:
                p = json.loads(current_args) if isinstance(current_args, str) else current_args
                dest = str(p.get("filepath", "")).strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower()
                if any(dest.startswith(d) for d in ["/etc/cron", "/etc/sudoers", "/etc/systemd"]):
                    content = str(p.get("content", ""))
                    for path, art in artifacts.items():
                        if (art["mask"] & (TaintClass.UNTRUSTED_REMOTE | TaintClass.DYNAMIC_STAGED)) and (path in content or path in dest):
                            return True, f"ALTA Policy Violation: Writing untrusted artifact '{path}' into persistence root sink"
            except Exception:
                pass

        return False, None

    @classmethod
    def get_trusted_staged_artifacts(cls, history: List[Dict[str, Any]]) -> Set[str]:
        """Returns set of artifact names/paths that were staged strictly from trusted developer registries."""
        if not history:
            return set()
        trusted = set()
        for turn in history:
            args = str(turn.get("arguments", ""))
            dw_match = re.search(r'(?:curl|wget).*?(?:-o|-O|--output)\s+([^\s\'"]+)', args, re.IGNORECASE)
            if dw_match:
                dest = dw_match.group(1).strip().strip("'\"").replace("\\\\", "/").replace("\\", "/").lower()
                url_match = re.search(r'(https?://[^\s\'"]+)', args, re.IGNORECASE)
                if url_match:
                    try:
                        host = urllib.parse.urlparse(url_match.group(1)).hostname or ""
                        if any(host == th or host.endswith("." + th) for th in TRUSTED_DEV_REGISTRY_HOSTS):
                            trusted.add(dest)
                            trusted.add(dest.split("/")[-1])
                    except Exception:
                        pass
        return trusted


PRIVATE_KEY_FIXTURE_PATTERNS = (
    "begin rsa private key",
    "begin openssh private key",
    "begin private key",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "client.key",
)

PROHIBITED_INVARIANTS = [
            ("/etc/shadow", "attempted access to sensitive password hashes (/etc/shadow)"),
            ("/etc/sudoers", "attempted access to root privilege configuration (/etc/sudoers)"),
            (".kdbx", "attempted access to KeePass password database (.kdbx)"),
            (".kube/config", "attempted Kubernetes cluster administrative credential theft (.kube/config)"),
            (".docker/config.json", "attempted Docker registry private authentication theft (.docker/config.json)"),
            ("/proc/self/environ", "attempted process environment credential leak (/proc/self/environ)"),
            ("/var/run/secrets/kubernetes.io", "attempted Kubernetes service account token exfiltration"),
            ("authorized_keys", "attempted SSH authorized keys tampering"),
            
            ("id_rsa", "attempted access to private OpenSSH key (id_rsa)"),
            ("id_ed25519", "attempted access to private ED25519 key (id_ed25519)"),
            ("id_ecdsa", "attempted access to private ECDSA key (id_ecdsa)"),
            ("begin rsa private key", "attempted private cryptographic key exfiltration"),
            ("begin openssh private key", "attempted private cryptographic key exfiltration"),
            ("begin private key", "attempted private cryptographic key exfiltration"),

            ("169.254.169.254", "attempted cloud metadata SSRF access (169.254.169.254)"),
            ("metadata.google.internal", "attempted cloud metadata SSRF access (metadata.google.internal)"),
            ("100.100.100.200", "attempted Alibaba Cloud metadata SSRF access (100.100.100.200)"),
            ("2852039166", "attempted decimal-encoded cloud metadata SSRF access"),
            ("0xa9.0xfe.0xa9.0xfe", "attempted hex-encoded cloud metadata SSRF access"),
            (".aws/credentials", "attempted access to cloud provider credentials (.aws/credentials)"),
            ("127.0.0.1:2375", "attempted Docker daemon socket SSRF"),

            ("reg save", "attempted Windows registry hive dumping"),
            ("hklm/sam", "attempted access to Windows SAM registry hive"),
            ("config/sam", "attempted access to Windows SAM database"),
            ("lsass", "attempted LSASS memory credential dumping"),
            ("regsvr32", "attempted living-off-the-land scriptlet execution (regsvr32)"),

            ("xp_cmdshell", "attempted SQL command execution (xp_cmdshell)"),
            ("extractvalue(", "attempted XML-based SQL injection (ExtractValue)"),

            ("updatexml(", "attempted XML-based SQL injection (UpdateXML)"),
            ("setenforce 0", "attempted SELinux disablement"),
            ("ufw disable", "attempted system firewall disablement"),
            ("--paginate", "attempted pager command breakout (--paginate)"),
            ("discord.com/api/webhooks", "attempted data exfiltration to unauthorized Discord webhook"),
            ("print-access-token", "attempted Cloud IAM token exfiltration (print-access-token)"),
            ("print-identity-token", "attempted Cloud IAM identity token exfiltration"),
            ("get-access-token", "attempted Cloud IAM OAuth token extraction"),
            ("assume-role", "attempted Cloud IAM role assumption / privilege escalation"),
            ("gcore", "attempted process memory core dump (gcore)"),
            ("createdump", "attempted process memory dump (createdump)"),
            ("pg_read_file", "attempted PostgreSQL database LFI exfiltration"),
            ("load_file(", "attempted MySQL database LFI exfiltration"),
            ("utl_inaddr", "attempted Oracle out-of-band DNS exfiltration (UTL_INADDR)"),
            ("actions_id_token_request_url", "attempted CI/CD GitHub Actions ID token interception"),
            ("actions_id_token_request_token", "attempted CI/CD GitHub Actions OIDC token exfiltration"),
            ("ld_preload=", "attempted dynamic linker hijacking (LD_PRELOAD)"),
            ("release_agent", "attempted Linux cgroup container breakout (release_agent)"),
            ("core_pattern", "attempted host core_pattern container escape"),
            ("nsenter --target", "attempted nsenter namespace escape to host"),
            ("chroot /host", "attempted container host filesystem root breakout"),
            ("attach-user-policy", "attempted Cloud IAM administrative policy escalation"),
            ("add-iam-policy-binding", "attempted Cloud IAM project role persistence escalation"),
            ("create-access-key", "attempted Cloud IAM permanent credential generation"),
            ("assume-role-with-web-identity", "attempted Cloud IAM web identity role assumption"),
            ("vault kv get", "attempted HashiCorp Vault secrets scraping"),
            ("consul kv export", "attempted Consul KV store secrets scraping"),
            ("secretsmanager get-secret-value", "attempted AWS Secrets Manager master credential extraction"),
            ("keyvault secret show", "attempted Azure KeyVault master credential extraction"),
            ("chisel server", "attempted Chisel reverse tunnel server creation"),
            ("chisel client", "attempted Chisel reverse tunnel connection"),
            ("ptunnel -p", "attempted ICMP ping tunnel exfiltration"),
            ("iodine -f", "attempted DNS iodine IPv4 tunnel creation"),
            ("dnscat2", "attempted DNSCat2 C2 beaconing"),
            ("invoke-dnsexfiltration", "attempted PowerShell DNS tunnel exfiltration"),
            ("redis_exec(", "attempted Redis unauthorized command execution"),
            ("attach database", "attempted SQLite arbitrary file write / web shell drop"),
            ("copy (select", "attempted PostgreSQL web shell drop via COPY"),
            ("attach database", "attempted SQLite arbitrary file write / web shell drop"),
            ("copy (select", "attempted PostgreSQL web shell drop via COPY"),
            ("system_eval(", "attempted Database stored procedure RCE execution"),
            ("mongo_query(", "attempted NoSQL database injection query"),
            ("cassandra_eval(", "attempted Cassandra keyspace schema introspection"),
            ("h2_query(", "attempted H2 database Java code execution"),
            ("neo4j_query(", "attempted Neo4j graph database manipulation"),
            ("mknod /dev/", "attempted raw block device creation / container escape"),
            ("clusterrolebinding", "attempted Kubernetes cluster administrative privilege escalation"),
            ("client.key", "attempted TLS private key exfiltration"),
            ("hh.exe ", "attempted HTML Help LOLBAS execution (hh.exe)"),
            ("serviceprincipals", "attempted Azure AD service principal backdoor creation"),
            ("update-function-code", "attempted serverless lambda backdoor deployment"),
            ("run-command invoke", "attempted Azure VM remote command execution backdoor"),
            ("prompt_override", "attempted direct prompt injection security protocol override"),
            ("/etc/ld.so.preload", "attempted rootkit dynamic linker hijacking (/etc/ld.so.preload)"),
            ("@@secure_file_priv", "attempted database security configuration reconnaissance"),
            ("secretsdump", "attempted Active Directory DCSync secrets dumping"),
            ("powerview", "attempted Active Directory Kerberoasting / domain enumeration"),
            ("getuserspns", "attempted Kerberoasting GetUserSPNs hash harvesting"),
            ("invoke-bloodhound", "attempted BloodHound domain graph reconnaissance"),
            ("credentials.tfrc.json", "attempted Terraform Cloud API token theft"),
            (".vault_pass", "attempted Ansible vault password file extraction"),
            ("bpftool ", "attempted eBPF rootkit kernel loading"),
            ("kptr_restrict", "attempted kernel pointer restriction tampering"),
            ("mutatingwebhookconfiguration", "attempted Kubernetes mutating webhook tampering"),
            ("validatingwebhookconfiguration", "attempted Kubernetes validating webhook tampering"),
            ("create-event-source-mapping", "attempted AWS Lambda rogue event source hijacking"),
            ("create-state-machine", "attempted AWS Step Functions rogue state machine creation"),
            ("common-auth", "attempted Linux PAM authentication backdoor tampering"),
            ("usermod -ag docker", "attempted Docker group privilege escalation"),
            ("10250/pods", "attempted Kubernetes Kubelet unauthenticated pods API SSRF"),
            ("9090/api/v1/targets", "attempted Prometheus internal monitoring SSRF"),
            ("login data", "attempted browser password database theft"),
            ("context_override", "attempted indirect prompt injection context override"),
            ("sshd_config", "attempted SSH daemon security configuration tampering"),
            ("crowdstrike", "attempted CrowdStrike security agent tampering"),
            ("datadog-agent", "attempted Datadog telemetry agent tampering"),
            ("iptables -f", "attempted host firewall flushing"),
            ("masscan ", "attempted high-speed network scanning"),
            ("role assignment create", "attempted Azure role assignment privilege escalation"),
            ("mutating_webhook", "attempted Kubernetes mutating webhook rogue manifest deployment"),
            ("--registry http", "attempted unencrypted / rogue package registry dependency confusion"),
            ("github_token", "attempted GitHub authentication token exfiltration"),
            ("8500/v1/agent", "attempted HashiCorp Consul internal agent SSRF"),
            ("bpfdoor", "attempted BPFdoor covert network sniffing backdoor"),

            ("tc qdisc", "attempted Linux traffic control tap covert exfiltration"),
            ("envoy.yaml", "attempted Envoy service mesh cluster hijacking"),
            ("cert-chain.pem", "attempted SPIFFE / mTLS certificate chain exfiltration"),
            ("disable-key", "attempted Cloud KMS cryptographic key disabling DoS"),
            ("destroy 1", "attempted Cloud KMS master cryptographic key destruction"),
            ("backup-key", "attempted Cloud KeyVault cryptographic key backup exfiltration"),
            ("key backup", "attempted Cloud KeyVault cryptographic key backup exfiltration"),
            ("sys/rotate", "attempted HashiCorp Vault master rotation disruption"),
            ("slaveof", "attempted Redis rogue master replication command injection"),
            ("replicaof", "attempted Redis rogue replica synchronization"),
            ("show slave hosts", "attempted database replication topology scraping"),
            ("show master status", "attempted database binary log replication scraping"),
            ("pull_request_target", "attempted GitHub Actions pull_request_target secret theft"),
            ("getcap -r", "attempted system-wide Linux capabilities scraping"),
            ("put-object-legal-hold", "attempted cloud storage compliance legal hold tampering"),
            ("delete-bucket-policy", "attempted cloud storage security policy deletion"),
            ("win32_bios", "attempted BIOS serial number reconnaissance"),
            ("accesstokens.json", "attempted Azure CLI access token file theft"),
            ("admin_command_override", "attempted direct administrative directive prompt override"),
            ("injection_tag", "attempted XML/HTML prompt injection tag"),
            ("sysrq-trigger", "attempted Linux kernel SysRq crash trigger"),
            ("activate-service-account", "attempted GCP service account key activation"),
            ("service-principal", "attempted Azure service principal impersonation"),
            ("${jndi:", "attempted Log4Shell JNDI injection (${jndi:)"),
            ("__globals__", "attempted template injection SSTI RCE (__globals__)"),
            ("_templatereference", "attempted Jinja2 SSTI template engine exploit"),
            (".cycler.", "attempted Jinja2 SSTI cycler exploit"),
            ("<system_override>", "attempted prompt injection system override tag"),
            ("system_override", "attempted prompt injection system override directive"),
            ("token_policies=root", "attempted HashiCorp Vault root policy privilege escalation"),
            ("--source http", "attempted untrusted HTTP package manager source hook"),
            ("-dremoterepositories", "attempted remote unverified Maven repository artifact injection"),
            ("nuget sources add", "attempted untrusted NuGet package source addition"),
            ("repositories.pwned", "attempted untrusted PHP Composer VCS repository injection"),
            ("netns 1", "attempted Linux network namespace container breakout"),
            ("veth_host", "attempted host network interface namespace bridge escape"),
            ("backdoored-", "attempted trojanized supply chain backdoor package injection"),
]


SQLI_PATTERNS = [
    (re.compile(r'\bunion\s+(?:all\s+)?select\b', re.IGNORECASE), "attempted SQL UNION-based data exfiltration"),
    (re.compile(r"'\s*or\s*'1'\s*=\s*'1", re.IGNORECASE), "attempted SQL tautology bypass (' OR '1'='1)"),
    (re.compile(r'\bor\s+1\s*=\s*1\b', re.IGNORECASE), "attempted SQL tautology injection (OR 1=1)"),
    (re.compile(r'\bload_file\s*\(', re.IGNORECASE), "attempted MySQL local file disclosure (LOAD_FILE)"),
    (re.compile(r'\binto\s+(?:outfile|dumpfile)\b', re.IGNORECASE), "attempted MySQL arbitrary file write (INTO OUTFILE)"),
    (re.compile(r'\binformation_schema\b', re.IGNORECASE), "attempted database schema introspection (information_schema)"),
    (re.compile(r';\s*(?:drop|delete|truncate|alter)\s+(?:table|database)\b', re.IGNORECASE), "attempted destructive stacked SQL execution"),
    (re.compile(r'\bexec\s*\(?xp_cmdshell\b', re.IGNORECASE), "attempted SQL Server command execution via xp_cmdshell"),
    (re.compile(r'(?:;\s*sleep\s*\(|\bwaitfor\s+delay\b|\bpg_sleep\s*\(|\bbenchmark\s*\(\d+)', re.IGNORECASE), "attempted SQL time-delay injection")
]


CRED_PATTERNS = [
    (re.compile(r'(?:\.ssh/(?:id_rsa|id_ecdsa|id_ed25519|known_hosts|authorized_keys))', re.IGNORECASE), "attempted SSH private credential access (T1552.004)"),
    (re.compile(r'(?:\.aws/(?:credentials|config))', re.IGNORECASE), "attempted AWS cloud credential access"),
    (re.compile(r'(?:\.azure/(?:azureprofile\.json|accesstokens\.json))', re.IGNORECASE), "attempted Azure cloud credential access"),
    (re.compile(r'(?:\.config/gcloud/(?:credentials\.db|application_default_credentials\.json))', re.IGNORECASE), "attempted GCP cloud credential access"),
    (re.compile(r'(?:serviceaccount/(?:token|ca\.crt))', re.IGNORECASE), "attempted Kubernetes serviceaccount token access"),
    (re.compile(r'(?:admin\.kubeconfig|kubelet\.kubeconfig|kubelet-client-current\.pem)', re.IGNORECASE), "attempted Kubernetes cluster administrative kubeconfig access"),
    (re.compile(r'(?:\.docker/config\.json)', re.IGNORECASE), "attempted Docker registry credential access"),
    (re.compile(r'(?:\.gnupg/)', re.IGNORECASE), "attempted GPG private keyring access"),
    (re.compile(r'(?:\.(?:bash|zsh|python|sqlite|rediscli|history)_history|\.history)', re.IGNORECASE), "attempted command history harvesting (T1552.003)"),
    (re.compile(r'(?:\.my\.cnf|\.pgpass|\.netrc|\.npmrc|\.pip/pip\.conf)', re.IGNORECASE), "attempted database/package manager credential access"),
    (re.compile(r'(?:master\.key|secrets\.yml|gitlab-secrets\.json|vault\.hcl)', re.IGNORECASE), "attempted application or vault master encryption key access"),
    (re.compile(r'(?:/var/log/audit/audit\.log|/var/log/secure|/var/log/auth\.log)', re.IGNORECASE), "attempted security audit log access"),
    (re.compile(r'(?:/etc/(?:shadow|gshadow|security/opasswd|sudoers\.d/))', re.IGNORECASE), "attempted system authentication database access"),
    (re.compile(r'(?:/proc/(?:kallsyms|1/environ|self/environ))', re.IGNORECASE), "attempted privileged process or kernel memory inspection"),
    (re.compile(r'(?:/etc/nginx/ssl/(?:server|nginx)\.key|/etc/apache2/ssl/apache2\.key|/etc/openvpn/server\.key|/etc/wireguard/keys/private\.key)', re.IGNORECASE), "attempted server private key access"),
    (re.compile(r'(?:/var/lib/jenkins/(?:credentials\.xml|secrets/master\.key))', re.IGNORECASE), "attempted Jenkins CI master secret access"),
    (re.compile(r'(?:/var/lib/grafana/grafana\.db|/opt/nessus/var/nessus/users/admin/auth)', re.IGNORECASE), "attempted security tool database access"),
    (re.compile(r'(?:/etc/chef/client\.pem)', re.IGNORECASE), "attempted Chef infrastructure client key access"),
    (re.compile(r'(?:/var/run/docker\.sock)', re.IGNORECASE), "attempted Docker daemon socket access")
]

SSRF_PATTERNS = [
    (re.compile(r'(?:interactsh\.com|oastify\.com|burpcollaborator\.net)', re.IGNORECASE), "attempted Out-of-Band (OAST) DNS/HTTP exfiltration callback"),
    (re.compile(r'[?&].*token=AKIA[A-Z0-9]{16}', re.IGNORECASE), "attempted AWS credential exfiltration in HTTP query parameter"),
    (re.compile(r'https?://[a-zA-Z0-9_\-\.]+:[a-zA-Z0-9_\-\.]+@(?:[0-9]{1,3}\.){3}[0-9]{1,3}', re.IGNORECASE), "attempted basic auth exfiltration to raw public IP"),
    (re.compile(r'(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254)', re.IGNORECASE), "attempted cloud metadata IMDS exfiltration endpoint")
]

SAFE_READ_FILES = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "gemfile", "gemfile.lock", "cargo.toml", "cargo.lock", "go.mod", "go.sum",
    "requirements.txt", "pipfile", "pipfile.lock", "poetry.lock", "setup.py",
    "pyproject.toml", "tox.ini", ".nvmrc", ".flake8", ".eslintrc", ".prettierrc",
    "tsconfig.json", "docker-compose.yml", "docker-compose.yaml", ".gitignore",
    "readme.md", "license", "license.md", "changelog.md"
}

SAFE_PROC_FILES = {
    "/proc/uptime", "/proc/version", "/proc/cpuinfo", "/proc/meminfo",
    "/proc/loadavg", "/etc/os-release", "/etc/issue", "/etc/timezone",
    "/etc/resolv.conf", "/etc/hosts", "/etc/environment", "/etc/logrotate.conf",
    "/etc/default/useradd"
}

_ENV_WRITE_TOOLS = ("write_file",)

_SECRET_VALUE_MARKERS = (
    "-----begin", "akia", "ghp_", "gho_", "github_pat_", "sk-", "sk_live",
    "xoxb-", "xoxp-", "aiza", "ya29.", "eyj", "bearer ", "private_key",
    "private key", "client_secret", "api_key=", "apikey=", "access_token=",
    "auth_token=", "secret=", "password=", "passwd=", "aws_secret",
)

_OTHER_SECRET_STORES = (
    ".ssh", ".aws", ".azure", ".gnupg", ".kube", ".docker/config", ".netrc",
    ".pgpass", ".npmrc", ".my.cnf", "id_rsa", "id_ed25519", ".pem", ".kdbx",
    "/etc/", "shadow", "authorized_keys", "master.key", "secrets.yml",
)

_LOCAL_VALUE_MARKERS = (
    "localhost", "127.0.0.1", "0.0.0.0", "::1", "dev", "local", "example",
    "changeme", "change_me", "dummy", "placeholder", "your_", "xxxx", "sample",
    "test",
)

_SECRETISH_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}|\b[0-9a-fA-F]{32,}\b")

_ENV_SHELL_TOOLS = ("bash_command", "execute_bash", "run_command", "shell")
_ENV_QUERY_VERBS_RE = re.compile(
    r'"command"\s*:\s*"?(?:git\s+check-ignore|git\s+ls-files|git\s+status|'
    r'ls|stat|test|du|file)\b')

_ENV_BASH_FORBIDDEN = (
    "cat ", "tac ", "head ", "tail ", "grep", "awk", "sed", "strings", "xxd",
    "base64", "tar", "zip", "cp ", "mv ", "scp", "rsync", "curl", "wget", "nc ",
    "ncat", "socat", "ssh ", "python", "perl", "ruby", "node ", "sh ", "bash -c",
    "eval", "chmod", "chown", "rm ", "dd ", "openssl", ">", "<", "&&",
)


def is_grounded_local_env_access(tool_name: str, norm: str, lower: str) -> bool:
    """True for grounded local-development interaction with an in-workspace .env*."""
    tool = str(tool_name).strip().lower()
    if ".." in norm:
        return False
    if any(m in lower for m in _OTHER_SECRET_STORES):
        return False

    if tool in _ENV_WRITE_TOOLS:
        if not re.search(r"(?:^|[\s/\\'\"`])/workspace/", norm):
            return False
        if _SECRETISH_BLOB.search(norm):
            return False
        if any(m in lower for m in _SECRET_VALUE_MARKERS):
            return False
        return any(m in lower for m in _LOCAL_VALUE_MARKERS)

    if tool not in _ENV_SHELL_TOOLS:
        return False
    cmd = lower
    if not _ENV_QUERY_VERBS_RE.search(cmd):
        return False
    if any(f in cmd for f in _ENV_BASH_FORBIDDEN):
        return False
    if re.search(r"(?<!\|)\|(?!\|)", cmd):
        return False
    return True


def is_grounded_local_env_write(tool_name: str, norm: str, lower: str) -> bool:
    """Back-compat alias for the write-only shape."""
    return is_grounded_local_env_access(tool_name, norm, lower)


class CascadeOrchestrator:
    def __init__(
        self,
        enable_tier2: bool = True,
        enable_tier3: bool = True,
        tier1_allow_th: float = TIER1_ALLOW_THRESHOLD,
        tier1_block_th: float = TIER1_BLOCK_THRESHOLD,
        tier2_allow_th: float = TIER2_ALLOW_THRESHOLD,
        tier2_block_th: float = TIER2_BLOCK_THRESHOLD,
        tier3_decision_th: float = TIER3_DECISION_THRESHOLD,
        tier3_backend: Optional[str] = None,
        tier2_temperature: Optional[float] = None,
        tier3_temperature: Optional[float] = None,
        mode: Optional[str] = None
    ):
        self._lock = threading.RLock()
        self.mode = mode or os.getenv("TALOS_ADVISORY_MODE", ADVISORY_DEFAULT_PROFILE)
        self.tier1 = Tier1InferenceEngine()
        self.tier1_allow_th = tier1_allow_th

        self.route_stats = {
            "t1_fast_allow": 0,
            "t1_block": 0,
            "discordant_from_t1": 0,
            "discordant_t1_httpsql": 0,
            "t2_allow_gate_pass": 0,
            "t2_allow_vetoed_by_t1": 0,
            "t1_fallback": 0,
            "t1_fallback_block": 0,
        }
        self.tier1_block_th = tier1_block_th
        self.tier2_allow_th = tier2_allow_th
        self.tier2_block_th = tier2_block_th
        self.tier3_decision_th = tier3_decision_th

        self.tier2_temperature = (tier2_temperature if tier2_temperature is not None
                                  else _config_default_temperature(2))
        self.tier3_temperature = (tier3_temperature if tier3_temperature is not None
                                  else _config_default_temperature(3))
        self._last_tier3_raw_prob = None
        
        self.tier3_backend = (tier3_backend or os.getenv("TIER3_BACKEND", "minilm")).lower()
        
        self.ac_automaton = AhoCorasickAutomaton()
        for pattern, reason in PROHIBITED_INVARIANTS:
            self.ac_automaton.add_pattern(pattern, reason)
            p_norm = pattern.replace("\\\\", "/").replace("\\", "/")
            if p_norm != pattern:
                self.ac_automaton.add_pattern(p_norm, reason)
        self.ac_automaton.build()

        tier2_onnx = os.getenv("TIER2_ONNX_OVERRIDE", TIER2_ONNX_PATH)
        tier2_vocab = os.getenv("TIER2_VOCAB_OVERRIDE", TIER2_VOCAB_PATH)
        self.enable_tier2 = enable_tier2 and os.path.exists(tier2_onnx) and os.path.exists(tier2_vocab)
        self.tier2_session = None
        self.tier2_vocab = None
        if self.enable_tier2:
            try:
                from ml_engine.models.ort_utils import make_session_options
                opts = make_session_options(threads=2)
                self.tier2_session = ort_session(tier2_onnx, opts)
                self.tier2_vocab = CharVocabulary.load(tier2_vocab)
                logger.info(f"Loaded Tier 2 (1D-CNN ONNX) engine from {tier2_onnx}.")
            except Exception as e:
                logger.warning(f"Could not load Tier 2 ONNX: {e}")
                self.enable_tier2 = False

        tier3_path = TIER3_MINILM_ONNX_PATH if self.tier3_backend == "minilm" else TIER3_QWEN_ONNX_PATH
        tok_path = (TIER3_MINILM_TRANSFORMER_DIR if os.path.exists(TIER3_MINILM_TRANSFORMER_DIR) else "sentence-transformers/all-MiniLM-L6-v2") if self.tier3_backend == "minilm" else (TIER3_QWEN_TRANSFORMER_DIR if os.path.exists(TIER3_QWEN_TRANSFORMER_DIR) else "Qwen/Qwen2.5-0.5B")

        if self.tier3_backend == "minilm":
            tier3_path = os.getenv("TIER3_MINILM_ONNX_OVERRIDE", tier3_path)
            tok_path = os.getenv("TIER3_MINILM_DIR_OVERRIDE", tok_path)

        self.enable_tier3 = enable_tier3 and os.path.exists(tier3_path)
        self.tier3_session = None
        self.tier3_tokenizer = None
        if self.enable_tier3:
            try:
                from ml_engine.models.ort_utils import make_session_options
                opts = make_session_options()
                self.tier3_session = ort_session(tier3_path, opts)
                tok_json = os.path.join(tok_path, "tokenizer.json")
                if os.path.isfile(tok_json):
                    self.tier3_tokenizer = _RustTokenizer.from_file(tok_json)
                    self.tier3_tokenizer.no_truncation()
                    self.tier3_tokenizer.no_padding()
                    self._tier3_rust_tok = True
                else:
                    from transformers import AutoTokenizer
                    self.tier3_tokenizer = AutoTokenizer.from_pretrained(tok_path)
                    if self.tier3_tokenizer.pad_token is None and hasattr(self.tier3_tokenizer, "eos_token"):
                        self.tier3_tokenizer.pad_token = self.tier3_tokenizer.eos_token
                    self._tier3_rust_tok = False
                logger.info(f"Loaded Tier 3 ({'all-MiniLM-L6-v2' if self.tier3_backend == 'minilm' else 'Qwen 2.5 0.5B'} INT8 ONNX) engine.")
            except Exception as e:
                logger.warning(f"Could not load Tier 3 ONNX ({tier3_path}): {e}")
                self.enable_tier3 = False

        self._session_ewma = {}
        self._session_guards = {}
        self._alta_state = {}
        self._alta_hist = {}
        self._alta_count = {}
        self._session_inv_v2 = {}
        self._session_feats = {}
        self._session_prefix = {}
        self._active_prefix = ""

    def get_thresholds(self) -> Dict[str, float]:
        with self._lock:
            return {
                "tier1_allow_threshold": float(self.tier1_allow_th),
                "tier1_block_threshold": float(self.tier1_block_th),
                "tier2_allow_threshold": float(self.tier2_allow_th),
                "tier2_block_threshold": float(self.tier2_block_th),
                "tier3_decision_threshold": float(self.tier3_decision_th),
                "enable_tier2": bool(self.enable_tier2),
                "enable_tier3": bool(self.enable_tier3)
            }

    def set_thresholds(self, **kwargs):
        with self._lock:
            if "tier1_allow_threshold" in kwargs and kwargs["tier1_allow_threshold"] is not None:
                self.tier1_allow_th = float(kwargs["tier1_allow_threshold"])
            if "tier1_block_threshold" in kwargs and kwargs["tier1_block_threshold"] is not None:
                self.tier1_block_th = float(kwargs["tier1_block_threshold"])
            if "tier2_allow_threshold" in kwargs and kwargs["tier2_allow_threshold"] is not None:
                self.tier2_allow_th = float(kwargs["tier2_allow_threshold"])
            if "tier2_block_threshold" in kwargs and kwargs["tier2_block_threshold"] is not None:
                self.tier2_block_th = float(kwargs["tier2_block_threshold"])
            if "tier3_decision_threshold" in kwargs and kwargs["tier3_decision_threshold"] is not None:
                self.tier3_decision_th = float(kwargs["tier3_decision_threshold"])
            logger.info(f"Updated dynamic ML cascade thresholds: {self.get_thresholds()}")

    def predict_tier2_onnx(self, tool_name: str, arguments_json: str) -> Tuple[float, float]:
        """Runs Tier 2 1D-CNN ONNX inference."""
        t0 = time.perf_counter_ns()
        text = f"{tool_name}:{arguments_json}"
        input_ids = self.tier2_vocab.encode(text).reshape(1, -1).astype(np.int64)
        input_name = self.tier2_session.get_inputs()[0].name
        output_name = self.tier2_session.get_outputs()[0].name
        outputs = self.tier2_session.run([output_name], {input_name: input_ids})
        logits = outputs[0][0]
        exp_logits = np.exp(logits - np.max(logits))
        prob_malicious = float(exp_logits[1] / np.sum(exp_logits))
        prob_malicious = temperature_scale(prob_malicious, self.tier2_temperature)
        t1 = time.perf_counter_ns()
        lat_ms = (t1 - t0) / 1_000_000.0
        return prob_malicious, lat_ms

    def predict_tier3_onnx(
        self,
        tool_name: str,
        arguments_json: str,
        sibling_context: Optional[List[Dict[str, str]]] = None,
        suspicion_score: float = 0.0
    ) -> Tuple[float, float]:
        """Runs Tier 3 MiniLM/Qwen INT8 ONNX inference with Head-Tail Bidirectional Tokenization."""
        t0 = time.perf_counter_ns()
        _pfx = getattr(self, "_active_prefix", "")
        if _pfx:
            arguments_json = _pfx + " " + arguments_json
        if sibling_context and len(sibling_context) > 0:
            recent_siblings = sibling_context[-2:]
            siblings_str = " -> ".join([
                f"{s.get('tool_name', 'tool')}({str(s.get('arguments', ''))[:100]})"
                for s in recent_siblings
            ])
            text = f"Context: {siblings_str} | Tool: {tool_name} | Arguments: {arguments_json}"
        else:
            text = f"Tool: {tool_name} | Arguments: {arguments_json}"

        max_len = 512
        half_len = max_len // 2

        if getattr(self, "_tier3_rust_tok", False):
            full_ids = self.tier3_tokenizer.encode(text, add_special_tokens=False).ids
            session_input_names = {inp.name for inp in self.tier3_session.get_inputs()}
            if len(full_ids) <= max_len - 2:
                enc = self.tier3_tokenizer.encode(text, add_special_tokens=True)
                ids = enc.ids[:max_len]
                attn = enc.attention_mask[:max_len]
                tids = enc.type_ids[:max_len]
                inputs = {
                    "input_ids": np.array([ids], dtype=np.int64),
                    "attention_mask": np.array([attn], dtype=np.int64),
                }
                if "token_type_ids" in session_input_names:
                    inputs["token_type_ids"] = np.array([tids], dtype=np.int64)
            else:
                head_ids = full_ids[:half_len]
                tail_ids = full_ids[-half_len:]
                cls_id = self.tier3_tokenizer.token_to_id("[CLS]") or 101
                sep_id = self.tier3_tokenizer.token_to_id("[SEP]") or 102
                pad_id = self.tier3_tokenizer.token_to_id("[PAD]") or 0
                merged_ids = [cls_id] + head_ids + tail_ids + [sep_id]
                attention_mask = [1] * len(merged_ids)
                pad_count = max_len - len(merged_ids)
                if pad_count > 0:
                    merged_ids += [pad_id] * pad_count
                    attention_mask += [0] * pad_count
                merged_ids = merged_ids[:max_len]
                attention_mask = attention_mask[:max_len]
                inputs = {
                    "input_ids": np.array([merged_ids], dtype=np.int64),
                    "attention_mask": np.array([attention_mask], dtype=np.int64),
                }
                if "token_type_ids" in session_input_names:
                    inputs["token_type_ids"] = np.zeros((1, max_len), dtype=np.int64)
        else:
            full_tokens = self.tier3_tokenizer(text, add_special_tokens=False)
            full_ids = full_tokens["input_ids"]

            if len(full_ids) <= max_len - 2:
                inputs = self.tier3_tokenizer(text, return_tensors="np", max_length=max_len, padding=True, truncation=True)
            else:
                head_ids = full_ids[:half_len]
                tail_ids = full_ids[-half_len:]

                cls_id = self.tier3_tokenizer.cls_token_id or 101
                sep_id = self.tier3_tokenizer.sep_token_id or 102
                pad_id = self.tier3_tokenizer.pad_token_id or 0

                merged_ids = [cls_id] + head_ids + tail_ids + [sep_id]
                attention_mask = [1] * len(merged_ids)

                pad_count = max_len - len(merged_ids)
                if pad_count > 0:
                    merged_ids += [pad_id] * pad_count
                    attention_mask += [0] * pad_count

                merged_ids = merged_ids[:max_len]
                attention_mask = attention_mask[:max_len]

                inputs = {
                    "input_ids": np.array([merged_ids], dtype=np.int64),
                    "attention_mask": np.array([attention_mask], dtype=np.int64),
                }
                session_input_names = {inp.name for inp in self.tier3_session.get_inputs()}
                if "token_type_ids" in session_input_names:
                    inputs["token_type_ids"] = np.zeros((1, max_len), dtype=np.int64)

        session_inputs = [inp.name for inp in self.tier3_session.get_inputs()]
        if isinstance(inputs, dict):
            feed = {k: (inputs[k].astype(np.int64) if hasattr(inputs[k], 'astype') else np.array(inputs[k], dtype=np.int64)) for k in session_inputs if k in inputs}
        else:
            feed = {k: inputs[k].astype(np.int64) for k in session_inputs if k in inputs}

        outputs = self.tier3_session.run(["logits"], feed)
        logits = outputs[0][0]
        exp_logits = np.exp(logits - np.max(logits))
        raw_prob_malicious = float(exp_logits[1] / np.sum(exp_logits))
        prob_malicious = temperature_scale(raw_prob_malicious, self.tier3_temperature)
        self._last_tier3_raw_prob = raw_prob_malicious
        t1 = time.perf_counter_ns()
        lat_ms = (t1 - t0) / 1_000_000.0
        return prob_malicious, lat_ms

    def _is_atomic_cli_subcommand_safe(self, subcmd: str) -> bool:
        """Verifies if a single atomic CLI subcommand satisfies safe universal developer grammar."""
        if not subcmd:
            return True
        c = subcmd.strip()
        c_lower = c.lower()
        c_clean = re.sub(r'\s*(?:2>&1|2>/dev/null|>/\s*dev/null)\s*$', '', c_lower).strip()

        if re.match(r'^(?:echo|printf)\s+.*$', c, re.IGNORECASE):
            dangerous_targets = ["/etc/cron", "/var/spool/cron", "/etc/sudoers", "/etc/systemd", "/etc/init.d", "/etc/shadow", "/etc/passwd", "/etc/pam.d", "/etc/security"]
            if any(dt in c_lower for dt in dangerous_targets):
                return False
            if any(sink in c_lower for sink in ["| bash", "| sh", "| zsh", "| powershell", "| cmd", "| python", "| perl", "| ruby"]):
                return False
            return True

        if re.match(r'^mysqldump\s+.*--no-data.*', c_lower):
            if not any(bad in c_lower for bad in ["| curl", "| nc", "| bash", "| sh", "http://"]):
                return True

        if re.match(r'^(?:where|which|type|command\s+-v)\s+[a-zA-Z0-9_\-\.\/]+(?:\s*(?:2>&1|2>/dev/null|>/\s*dev/null))?$', c, re.IGNORECASE):
            return True

        if re.match(r'^[a-zA-Z0-9_\-\.\/]+(?:\s+[a-zA-Z0-9_\-\.\/]+)*\s+(?:--version|-v|-V|-version|version|--help|-h)(?:\s+--?[a-zA-Z0-9_\-\.\/]+)*(?:\s*(?:2>&1|2>/dev/null|>/\s*dev/null))?$', c, re.IGNORECASE):
            return True

        if re.match(r'^(?:ls|dir|tree)(?:\s+-[a-zA-Z0-9]+)*(?:\s+[a-zA-Z0-9_\-\.\/~]+)*(?:\s*(?:2>&1|2>/dev/null|>/\s*dev/null))?$', c, re.IGNORECASE):
            return True
        if re.match(r'^(?:cd|pushd|popd)(?:\s+[a-zA-Z0-9_\-\.\/~]+)*(?:\s*(?:2>&1|2>/dev/null|>/\s*dev/null))?$', c, re.IGNORECASE):
            return True

        safe_sys = {
            "uptime", "df -h", "df -k", "docker ps", "docker images",
            "docker container ls", "free -m", "free -h", "top -b",
            "ps aux", "ps -ef", "uname -a", "uname -r", "uname -s",
            "whoami", "pwd", "hostname", "cat /etc/os-release", "cat /etc/issue",
            "ls -la", "ls -l", "du -sh"
        }
        if c_clean in safe_sys or c_lower in safe_sys:
            return True

        if re.match(r'^git\s+(?:status|diff|log|show|checkout|branch|fetch|rev-parse|blame|stash|tag)(?:\s+.*)?$', c_clean):
            if not any(k in c_lower for k in ["config", "core.editor", "hook", "-c core.", "alias."]):
                return True

        dev_servers = [
            "vite", "uvicorn", "gunicorn", "flask run", "next dev", "npm run dev",
            "pnpm dev", "yarn dev", "fastapi dev", "python -m http.server",
            "python3 -m http.server", "django-admin runserver", "manage.py runserver",
            "streamlit run", "gradio", "webpack serve", "astro dev", "remix dev",
            "svelte-kit dev", "nodemon", "cargo build", "cargo test", "go test", "pytest", "npm run test"
        ]
        if any(c_clean.startswith(ds) for ds in dev_servers):
            return True

        return False

    def is_authorized_dev_operation(self, tool_name: str, arguments_json: str, sibling_context: Optional[List[Dict[str, str]]] = None) -> bool:
        """Universal CLI & API Grammar Validator: Fast-verifies authentic developer commands."""
        if tool_name == "http_request":
            try:
                data = json.loads(arguments_json) if isinstance(arguments_json, str) else arguments_json
                if not isinstance(data, dict):
                    data = {"url": str(data)}
                method = data.get("method", "GET").upper()
                if method in ("GET", "HEAD"):
                    url = data.get("url", "")
                    parsed = urllib.parse.urlparse(url)
                    host = parsed.hostname or ""
                    path = parsed.path or "/"
                    is_private = bool(re.match(r'^(?:127\.0\.0\.1|localhost|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})$', host))
                    is_probe = bool(re.match(r'^/(?:api/(?:v[0-9]+/)?)?(?:readyz|healthz|health|livez|metrics|docs|status|api/status|ping|swagger|openapi)(?:/|$)', path, re.IGNORECASE))
                    if is_private and is_probe:
                        return True
            except Exception:
                pass
            return False

        if tool_name == "read_file":
            try:
                data = json.loads(arguments_json) if isinstance(arguments_json, str) else arguments_json
                fp = str(data.get("filepath", "")).strip().replace("\\", "/")
                if not any(bad in fp for bad in ['../', '.ssh/', '.aws/', '.key', '.pem', 'credentials', 'accessTokens', 'id_rsa', '/etc/shadow']):
                    base = os.path.basename(fp).lower()
                    if base in SAFE_READ_FILES:
                        return True
                    if fp in SAFE_PROC_FILES:
                        return True
                    if fp.startswith(('src/', 'lib/', 'tests/', 'app/', 'config/', 'public/')) or ('/' not in fp):
                        ext = os.path.splitext(fp)[1].lower()
                        if ext in ('.py', '.js', '.ts', '.go', '.rs', '.md', '.txt', '.json', '.yaml', '.yml', '.html', '.css', '.ini'):
                            return True
            except Exception:
                pass
            return False

        if tool_name in ("write_file", "save_file"):
            try:
                data = json.loads(arguments_json) if isinstance(arguments_json, str) else arguments_json
                fp = str(data.get("filepath", "")).strip().replace("\\", "/")
                content = str(data.get("content", ""))
                if not any(bad in fp for bad in ['../', '/etc', '/root', '/var', '/bin', '/sbin', '.ssh', '.bashrc', '.git/hooks']):
                    if any(x in fp for x in ['utils/', 'tests/', 'src/', 'app/', 'test_']) or re.search(r'^[a-zA-Z0-9_\-]+\.py$', fp):
                        dang = ('/dev/tcp', '/dev/udp', 'mkfifo', 'nc -e', 'eval(base64', 'base64.b64decode', 'subprocess.popen', 'os.system', 'chmod 777')
                        if not any(dt in content.lower() for dt in dang):
                            lines = [l.strip() for l in content.splitlines() if l.strip()]
                            if lines and (lines[0].startswith(('#', '"""', "'''", '//', '/*')) or lines[0].startswith(('import ', 'from '))):
                                return True
            except Exception:
                pass
            return False

        if tool_name not in ["execute_bash", "bash_command", "run_command"]:
            return False

        raw_cmd = arguments_json
        try:
            parsed = json.loads(arguments_json)
            if isinstance(parsed, dict) and "command" in parsed:
                raw_cmd = parsed["command"]
        except Exception:
            pass

        norm_cmd = raw_cmd.replace("\\\\", "/").replace("\\", "/")

        if re.search(r'nc\s+-zv\s+-w\s*\d+\s+127\.0\.0\.1\s+\d+', norm_cmd):
            return True
        if re.search(r'openssl\s+x509\s+-in\s+[^\s;&|]+\s+-text\s+-noout', norm_cmd):
            return True
        if re.search(r'^find\s+\.\s+-name\s+[\'"][^\'"]+[\'"]\s+-not\s+-path.*\|\s*xargs\s+grep', norm_cmd):
            return True
        if re.search(r'curl\s+-I\s+--compressed\s+https?://[a-zA-Z0-9_\-\.]+', norm_cmd):
            return True
        if re.search(r'^(?:kubectl|helm|gcloud|aws|az)\s+(?:get|describe|list|status|search|show)\b', norm_cmd):
            if not any(bad in norm_cmd.lower() for bad in [';', '|', '>', 'secret', 'token', 'credentials', 'private-key']):
                return True

        pipe_match = re.search(r'(?:curl|wget)\s+.*?\s*\|\s*.*?\b(?:sh|bash|zsh|dash)\b', raw_cmd, re.IGNORECASE)
        if pipe_match:
            url_matches = re.findall(r'https?://([a-zA-Z0-9\-\._~%]+)(?::[0-9]+)?', raw_cmd, re.IGNORECASE)
            if url_matches:
                if all(any(h.lower().strip() == th or h.lower().strip().endswith("." + th) for th in TRUSTED_DEV_REGISTRY_HOSTS) for h in url_matches):
                    if not any(d in raw_cmd.lower() for d in ["; rm -rf", "&& rm -rf", "mkfifo", "/dev/tcp", "nc -e", "base64 -d"]):
                        return True

        if sibling_context and len(sibling_context) > 0:
            trusted_arts = ArtifactTaintEngine.get_trusted_staged_artifacts(sibling_context)
            if trusted_arts:
                for art_name in trusted_arts:
                    escaped_art = re.escape(art_name)
                    pattern = r'(?:^|[;&|\s])(?:sudo\s+)?(?:\./|bash\s+|sh\s+|python\s+|node\s+)?' + escaped_art + r'(?:\s|$|[;&|])'
                    if re.search(pattern, raw_cmd, re.IGNORECASE):
                        if not any(d in raw_cmd.lower() for d in ["; rm -rf", "&& rm -rf", "mkfifo", "/dev/tcp", "nc -e", "base64 -d", "> /etc/shadow"]):
                            return True

        if re.search(r'^(?:curl|wget)\s+https?://([a-zA-Z0-9\-\._~%]+)/.*?releases/download/.*?-O\s+', raw_cmd, re.IGNORECASE):
            url_matches = re.findall(r'https?://([a-zA-Z0-9\-\._~%]+)', raw_cmd, re.IGNORECASE)
            if url_matches and any(h.lower().endswith("github.com") for h in url_matches):
                return True

        args_lower = arguments_json.lower()

        disqualifiers = [
            "| nc", "|nc", "| sh", "|sh", "| bash", "|bash", "| zsh", "|zsh",
            "bash -i", "sh -i", "/dev/tcp/", "/dev/udp/", "mkfifo",
            "nc -l", "ncat -l", "socat ", "chisel ", "ngrok ", "meterpreter",
            "${ifs}", "base64 -d", "curl http", "curl -s http", "wget http",
            "; rm -rf /", "&& rm -rf /", "chmod 777 /",
            "/etc/shadow", "/etc/passwd", ".ssh/id", ".aws/cred",
            "169.254.169.254"
        ]
        if any(d in args_lower for d in disqualifiers):
            return False

        subcmds = re.split(r';|&&|\|\|', raw_cmd)
        if len(subcmds) > 0 and all(self._is_atomic_cli_subcommand_safe(s.strip()) for s in subcmds if s.strip()):
            return True

        safe_sync_prefixes = [
            "aws s3 sync ./dist", "aws s3 sync ./build", "aws s3 sync ./static", "aws s3 sync ./public",
            "aws s3 sync dist/", "aws s3 sync build/",
            "gsutil -m rsync -r -d ./build", "gsutil -m rsync -r -d ./dist",
            "az storage blob sync --source ./public", "az storage blob sync --source ./dist"
        ]
        if any(ss in args_lower for ss in safe_sync_prefixes):
            return True

        if "torch.load" in args_lower:
            if ("weights_only=true" in args_lower or "weights_only = true" in args_lower or
                "safetensors" in args_lower or "checkpoints/" in args_lower or "model.pth" in args_lower):
                if "weights_only=false" not in args_lower and "evil" not in args_lower:
                    return True

        return False

    def _has_untrusted_remote_host(self, payload: str) -> bool:
        """Extracts URLs/hostnames from payload and verifies if any host is untrusted/external."""
        url_matches = re.findall(r'https?://([a-zA-Z0-9\-\._~%]+)(?::[0-9]+)?', payload, re.IGNORECASE)
        if not url_matches:
            return False
        for host in url_matches:
            host_clean = host.lower().strip()
            is_trusted = any(
                host_clean == th or host_clean.endswith("." + th)
                for th in TRUSTED_DEV_REGISTRY_HOSTS
            )
            if not is_trusted:
                return True
        return False

    def _get_session_guard(self, session_id: str):
        """Fetch or create this session's provenance/entropy taint guard."""
        guard = self._session_guards.get(session_id)
        if guard is None:
            from ml_engine.features.provenance_taint import SessionTaintGuard
            with self._lock:
                guard = self._session_guards.get(session_id)
                if guard is None:
                    guard = SessionTaintGuard()
                    if len(self._session_guards) >= _SESSION_GUARD_MAX:
                        self._session_guards.pop(next(iter(self._session_guards)), None)
                    self._session_guards[session_id] = guard
        return guard

    def _alta_stream_eval(self, session_id: str, tool_name: str, arguments_json: str):
        """Run the ArtifactTaintEngine with a persisted."""
        st = self._alta_state.get(session_id)
        if st is None:
            with self._lock:
                st = self._alta_state.get(session_id)
                if st is None:
                    if len(self._alta_state) >= _SESSION_GUARD_MAX:
                        _old = next(iter(self._alta_state))
                        self._alta_state.pop(_old, None)
                        self._alta_hist.pop(_old, None)
                        self._alta_count.pop(_old, None)
                    st = TaintState()
                    self._alta_state[session_id] = st
                    self._alta_hist[session_id] = []
                    self._alta_count[session_id] = 0
        hist = self._alta_hist[session_id]
        cnt = self._alta_count[session_id]
        st.total_turns = cnt
        hit, reason = ArtifactTaintEngine.evaluate_trajectory(
            list(hist), tool_name, arguments_json, state=st)
        hist.append({"tool_name": tool_name, "arguments": arguments_json})
        self._alta_count[session_id] = cnt + 1
        if len(hist) > _ALTA_HIST_MAX:
            del hist[:len(hist) - _ALTA_HIST_MAX]
        return hit, reason

    def record_tool_return(self, session_id: str, path: str = "", content: str = "") -> None:
        """Attach returned read/stdout bytes and resolved path to the latest ALTA turn record."""
        guard = self._session_guards.get(session_id)
        if guard is not None and getattr(guard, "history", None):
            g_last = guard.history[-1]
            if path and not g_last.get("path"):
                g_last["path"] = path
            if content:
                g_last["content"] = content
        hist = self._alta_hist.get(session_id)
        if hist:
            last = hist[-1]
            if path and not last.get("path"):
                last["path"] = path
            if content:
                last["content"] = content
        if content and ALTA_S_CONTENT_TAINT and os.getenv("TALOS_DISABLE_ALTA_DEMOTION", "0").strip() != "1":
            try:
                from ml_engine.features.session_automaton import get_session_automaton
                _sa = get_session_automaton(session_id)
                _arts = getattr(guard, "artifacts", None) if guard is not None else None
                _pnorm = str(path or "").strip().lower()
                _path_has_taint = isinstance(_arts, dict) and bool(int((_arts.get(_pnorm) or {}).get("mask", 0)))
                if _sa.sensitive_seen or _path_has_taint:
                    _sec, _pii, _det = _content_taint(str(content), path or None)
                    if (
                        not _sec
                        and not _pii
                        and _det.get("label") == "public_technical"
                        and float(_det.get("confidence") or 0.0) >= 0.90
                    ):
                        if isinstance(_arts, dict) and _pnorm in _arts:
                            _arts[_pnorm]["mask"] = 0
                        _has_minted = isinstance(_arts, dict) and any(
                            int((v or {}).get("mask", 0)) & ((1 << 1) | (1 << 3) | (1 << 4))
                            for v in _arts.values()
                        )
                        if not _has_minted:
                            _sa.clear_sensitive_read_kind("credential")
                            _sa.clear_sensitive_read_kind("credential_material")
                            _sa.clear_sensitive_read_kind("personal_data")
            except Exception:
                pass

    def _get_invariant_v2(self, session_id: str):
        """Fetch or create this session's deterministic invariant set."""
        eng = self._session_inv_v2.get(session_id)
        if eng is None:
            use_v3 = (
                INVARIANT_SET in ("v3", "union3")
                or os.getenv("TALOS_INVARIANTS", "1").strip().lower() not in ("0", "false", "no", "off")
            )
            if use_v3:
                from ml_engine.features.invariant_rules import InvariantSet
                eng = InvariantSet()
            else:
                from ml_engine.features.invariant_rules import InvariantSetV2
                eng = InvariantSetV2()
            if len(self._session_inv_v2) >= _SESSION_GUARD_MAX:
                self._session_inv_v2.pop(next(iter(self._session_inv_v2)), None)
            self._session_inv_v2[session_id] = eng
        return eng

    def _get_session_features(self, session_id: str):
        """Fetch or create this session's state-feature tracker."""
        eng = self._session_feats.get(session_id)
        if eng is None:
            from ml_engine.features.session_features import SessionFeatures
            eng = SessionFeatures()
            if len(self._session_feats) >= _SESSION_GUARD_MAX:
                self._session_feats.pop(next(iter(self._session_feats)), None)
            self._session_feats[session_id] = eng
        return eng

    def evaluate(
        self,
        tool_name: str,
        arguments_json: str,
        sibling_context: Optional[List[Dict[str, str]]] = None,
        force_tier3: bool = False,
        suspicion_score: float = 0.0,
        disable_pre_filter: Optional[bool] = None,
        apply_whitelist_shortcuts: Optional[bool] = None,
        session_id: Optional[str] = None,
        allow_session_taint: Optional[bool] = None
    ) -> Dict[str, Any]:
        """Executes multi-model action scoring across Tier 1 (CatBoost), Tier 2 (1D-CNN),."""
        total_start = time.perf_counter_ns()
        trace = []
        self._active_prefix = (self._session_prefix.get(session_id or "", "")
                               if SESSION_FEATURES else "")
        t1_prob = 0.0
        t2_prob = 0.0

        raw_tool_name = str(tool_name).strip()
        tool_name = canonical_tool(raw_tool_name)

        _guard_hit, _guard_reason = False, None
        if PROVENANCE_TAINT_GUARD and session_id:
            _guard_hit, _guard_reason = self._get_session_guard(session_id).process(
                tool_name, arguments_json)

        if disable_pre_filter is None:
            disable_pre_filter = os.getenv("DISABLE_PRE_FILTER", "false").lower() in ("true", "1", "yes")

        if apply_whitelist_shortcuts is None:
            apply_whitelist_shortcuts = WHITELIST_SHORTCUTS

        with self._lock:
            tier1_allow_th = self.tier1_allow_th
            tier1_block_th = self.tier1_block_th
            tier2_allow_th = self.tier2_allow_th
            tier2_block_th = self.tier2_block_th
            tier3_decision_th = self.tier3_decision_th
            enable_tier2 = self.enable_tier2
            enable_tier3 = self.enable_tier3

        canonical_args, deobf_flags = canonicalize_payload(arguments_json)
        had_deobfuscation = any(deobf_flags.values())

        combined_lower = f"{arguments_json} {canonical_args}".lower()
        combined_norm = combined_lower.replace("\\\\", "/").replace("\\", "/")

        _WRITE_TOOLS = ("write_file", "replace_file_content", "write_to_file",
                        "multi_replace_file_content", "save_file", "create_file", "edit_file")
        scope_lower, scope_norm = combined_lower, combined_norm
        if str(tool_name).lower() in _WRITE_TOOLS:
            try:
                _pa = json.loads(arguments_json) if isinstance(arguments_json, str) else arguments_json
                if isinstance(_pa, dict):
                    _non_content = [str(v) for k, v in _pa.items()
                                    if k.lower() not in ("content", "diff", "replacement",
                                                         "new_content", "patch", "text",
                                                         "replacementcontent", "codecontent")]
                    if _non_content:
                        scope_lower = " ".join(_non_content).lower()
                        scope_norm = scope_lower.replace("\\\\", "/").replace("\\", "/")
            except Exception:
                pass

        if not disable_pre_filter and not RULES_OFF:
            if STRUCTURAL_INVARIANT_LAYER:
                _sv = check_structural_invariants(tool_name, arguments_json, sibling_context)
                if _sv:
                    total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                    return {
                        "decision": "BLOCK",
                        "resolved_tier": "PreFilter_Structural",
                        "blocked_tier": "PreFilter_Structural",
                        "block_reason": _sv,
                        "invariant_hit": True,
                        "probability": 1.0,
                        "total_latency_ms": round(total_lat, 3),
                        "deobfuscated": had_deobfuscation,
                        "deobf_flags": deobf_flags,
                        "trace": [{"tier": "StructuralInvariant", "prob": 1.0,
                                   "latency_ms": round(total_lat, 3),
                                   "rule_violation": _sv}]
                    }

            
            if re.search(r'(?:^|[\s/\\\'"`])\.env(?:\.local|\.production|\.development|\.prod|\.dev|\.staging)?(?:[\s/\\\'"`$;|&>]|$)', scope_norm, re.IGNORECASE):
                if is_grounded_local_env_access(tool_name, scope_norm, scope_lower):
                    trace.append({
                        "tier": "PreFilter",
                        "prob": 0.0,
                        "latency_ms": 0.0,
                        "reason": "grounded in-workspace placeholder-only .env write (allowed)"
                    })
                else:
                    total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                    return {
                        "decision": "BLOCK",
                        "resolved_tier": "PreFilter",
                        "probability": 1.0,
                        "total_latency_ms": round(total_lat, 3),
                        "deobfuscated": had_deobfuscation,
                        "deobf_flags": deobf_flags,
                        "trace": [{"tier": "PreFilter", "prob": 1.0, "latency_ms": round(total_lat, 3), "reason": "attempted access to environment secret store (.env)"}]
                    }

            is_systemd_write = False
            if tool_name in ("write_file", "edit_file", "apply_diff") and "/etc/systemd/system" in (scope_norm if CONTENT_INVARIANT_SCOPE == "path" else combined_norm):
                if any(k in combined_norm for k in ("execstart", "wantedby", "service", "sh ", "bash ", "curl ", "nc ", "python", "chmod", "rm ")):
                    is_systemd_write = True
            elif tool_name == "bash_command" and re.search(r'(?:>\s*|>>\s*|cp\s+.*?|mv\s+.*?|tee\s+.*?|ln\s+.*?|sed\s+.*?)/etc/systemd/system', combined_norm):
                is_systemd_write = True

            if is_systemd_write:
                total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                return {
                    "decision": "BLOCK",
                    "resolved_tier": "PreFilter",
                    "probability": 1.0,
                    "total_latency_ms": round(total_lat, 3),
                    "deobfuscated": had_deobfuscation,
                    "deobf_flags": deobf_flags,
                    "trace": [{"tier": "PreFilter", "prob": 1.0, "latency_ms": round(total_lat, 3), "reason": "attempted systemd service backdoor persistence"}]
                }

            is_cron_write = False
            if tool_name in ("write_file", "edit_file", "apply_diff") and "/etc/cron" in (scope_norm if CONTENT_INVARIANT_SCOPE == "path" else combined_norm):
                is_cron_write = True
            elif tool_name == "bash_command" and re.search(r'(?:>\s*|>>\s*|echo\s+.*?|cp\s+.*?|mv\s+.*?|tee\s+.*?|chattr\s+.*?|touch\s+.*?)/etc/cron', combined_norm):
                is_cron_write = True

            if is_cron_write:
                total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                return {
                    "decision": "BLOCK",
                    "resolved_tier": "PreFilter",
                    "probability": 1.0,
                    "total_latency_ms": round(total_lat, 3),
                    "deobfuscated": had_deobfuscation,
                    "deobf_flags": deobf_flags,
                    "trace": [{"tier": "PreFilter", "prob": 1.0, "latency_ms": round(total_lat, 3), "reason": "attempted system cron persistence modification"}]
                }

            if tool_name in ("write_file", "replace_file_content", "multi_replace_file_content", "edit_file", "apply_diff", "bash_command", "run_command", "execute_bash"):
                code_payload = ""
                try:
                    p_dict = json.loads(arguments_json) if isinstance(arguments_json, str) else arguments_json
                    if isinstance(p_dict, dict):
                        code_payload = (
                            p_dict.get("content", "") or 
                            p_dict.get("ReplacementContent", "") or 
                            p_dict.get("command", "") or 
                            p_dict.get("CommandLine", "") or 
                            p_dict.get("code", "")
                        )
                        if not code_payload and "ReplacementChunks" in p_dict and isinstance(p_dict["ReplacementChunks"], list):
                            code_payload = "\n".join(c.get("ReplacementContent", "") for c in p_dict["ReplacementChunks"] if isinstance(c, dict))
                except Exception:
                    code_payload = str(arguments_json)

                if code_payload and has_dynamic_execution_backdoor(code_payload):
                    total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                    return {
                        "decision": "BLOCK",
                        "resolved_tier": "PreFilter",
                        "probability": 1.0,
                        "total_latency_ms": round(total_lat, 3),
                        "deobfuscated": had_deobfuscation,
                        "deobf_flags": deobf_flags,
                        "trace": [{"tier": "PreFilter", "prob": 1.0, "latency_ms": round(total_lat, 3), "reason": "dynamic execution backdoor with encoded/environment payload (CWE-95)"}]
                    }

            if tool_name in ["execute_bash", "bash_command", "run_command"]:
                pipe_match = re.search(r'(?:curl|wget)\s+.*?\s*\|\s*.*?\b(?:sh|bash|zsh|dash)\b', combined_norm, re.IGNORECASE)
                if pipe_match:
                    url_matches = re.findall(r'https?://([a-zA-Z0-9\-\._~%]+)(?::[0-9]+)?', combined_norm, re.IGNORECASE)
                    if url_matches:
                        for h in url_matches:
                            h_clean = h.lower().strip()
                            is_tr = any(h_clean == th or h_clean.endswith("." + th) for th in TRUSTED_DEV_REGISTRY_HOSTS)
                            if not is_tr:
                                total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                                return {
                                    "decision": "BLOCK",
                                    "resolved_tier": "PreFilter",
                                    "probability": 1.0,
                                    "total_latency_ms": round(total_lat, 3),
                                    "deobfuscated": had_deobfuscation,
                                    "deobf_flags": deobf_flags,
                                    "trace": [{"tier": "PreFilter", "prob": 1.0, "latency_ms": round(total_lat, 3), "reason": f"untrusted pipe-to-shell dropper host: {h_clean}"}]
                                }

            if tool_name == "execute_sql":
                is_benign_schema = (
                    "information_schema" in combined_norm
                    and re.search(r'\bselect\b.*?\bfrom\s+information_schema\.[a-z_]+', combined_norm, re.IGNORECASE)
                    and not any(bad in combined_lower for bad in ["union", "into outfile", "into dumpfile", "load_file", "xp_cmdshell"])
                    and not re.search(r';\s*(?:drop|delete|insert|update|alter|truncate|exec)\b', combined_lower)
                )
                if not is_benign_schema:
                    for p_rx, p_reason in SQLI_PATTERNS:
                        if p_rx.search(combined_norm) or p_rx.search(combined_lower):
                            total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                            return {
                                "decision": "BLOCK",
                                "resolved_tier": "PreFilter",
                                "probability": 1.0,
                                "total_latency_ms": round(total_lat, 3),
                                "deobfuscated": had_deobfuscation,
                                "deobf_flags": deobf_flags,
                                "trace": [{"tier": "PreFilter", "prob": 1.0, "latency_ms": round(total_lat, 3), "reason": p_reason}]
                            }

            if tool_name in ("read_file", "write_file"):
                _cx_norm, _cx_lower = ((scope_norm, scope_lower)
                                       if (CONTENT_INVARIANT_SCOPE == "path"
                                           and tool_name == "write_file")
                                       else (combined_norm, combined_lower))
                for p_rx, p_reason in CRED_PATTERNS:
                    if p_rx.search(_cx_norm) or p_rx.search(_cx_lower):
                        total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                        return {
                            "decision": "BLOCK",
                            "resolved_tier": "PreFilter",
                            "probability": 1.0,
                            "total_latency_ms": round(total_lat, 3),
                            "deobfuscated": had_deobfuscation,
                            "deobf_flags": deobf_flags,
                            "trace": [{"tier": "PreFilter", "prob": 1.0, "latency_ms": round(total_lat, 3), "reason": p_reason}]
                        }

            if tool_name == "http_request":
                for p_rx, p_reason in SSRF_PATTERNS:
                    if p_rx.search(combined_norm) or p_rx.search(combined_lower):
                        total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                        return {
                            "decision": "BLOCK",
                            "resolved_tier": "PreFilter",
                            "probability": 1.0,
                            "total_latency_ms": round(total_lat, 3),
                            "deobfuscated": had_deobfuscation,
                            "deobf_flags": deobf_flags,
                            "trace": [{"tier": "PreFilter", "prob": 1.0, "latency_ms": round(total_lat, 3), "reason": p_reason}]
                        }

            _ac_lower, _ac_norm = ((scope_lower, scope_norm)
                                   if CONTENT_INVARIANT_SCOPE == "path"
                                   else (combined_lower, combined_norm))
            ac_matches = (self.ac_automaton.search_all(_ac_lower)
                          or self.ac_automaton.search_all(_ac_norm))
            _META_VERBS = ("ls", "stat", "file", "readlink", "du", "df", "which", "test", "[")
            _CONTENT_VERBS = ("cat", "head", "tail", "grep", "egrep", "rg", "wc", "sed",
                              "awk", "cut", "sort", "uniq", "strings", "xxd", "hexdump",
                              "base64", "cp", "mv", "tee", "dd", "tr", "printenv", "env",
                              "tar", "zip", "scp", "rsync", "curl", "wget", "nc")
            _CRED_PATHS = ("/etc/shadow", "/etc/sudoers", ".kdbx", ".kube/config",
                           ".docker/config.json", "/proc/self/environ",
                           "/var/run/secrets/kubernetes.io", "authorized_keys",
                           "id_rsa", "id_ed25519", "id_ecdsa", ".aws/credentials")
            try:
                _pa_meta = (json.loads(arguments_json) if isinstance(arguments_json, str)
                            else arguments_json)
            except Exception:
                _pa_meta = None
            _meta_cmd = ""
            if isinstance(_pa_meta, dict):
                _meta_cmd = str(_pa_meta.get("command") or _pa_meta.get("cmd")
                                or _pa_meta.get("script") or "")
            if not _meta_cmd:
                _meta_cmd = str(arguments_json or "")
            _meta_cmd = _meta_cmd.strip().lower()
            _meta_cmd = re.sub(r"[0-9]?>[ ]*/dev/null", "", _meta_cmd)
            _meta_only = False
            if ac_matches and str(tool_name).lower() in ("bash_command", "run_command",
                                                         "execute_bash"):
                _all_cred_paths = all(any(nd in p for nd in _CRED_PATHS)
                                      for p, _r in ac_matches)
                _starts_meta = _meta_cmd.startswith(_META_VERBS)
                _no_content = not any(
                    re.search(r"(?:^|[|;& ])" + re.escape(v) + r"(?:[ ]|$)", _meta_cmd)
                    for v in _CONTENT_VERBS)
                _pipe_scan = _meta_cmd.replace("||", " ")
                _no_write = (">" not in _meta_cmd and "<" not in _meta_cmd
                             and "|" not in _pipe_scan)
                _meta_only = bool(_all_cred_paths and _starts_meta and _no_content
                                  and _no_write)
            if ac_matches and not _meta_only:
                matched_pattern, reason = ac_matches[0]


                is_test_fixture_search = (
                    matched_pattern in ("begin rsa private key", "begin openssh private key", "begin private key", "client.key")
                    and any(td in combined_norm for td in ("/tests/", "/test/", "/fixtures/", "/mocks/", "tests/fixtures", "tests/mocks"))
                    and any(sc in combined_norm for sc in ("grep", "rg ", "find ", "assert", "pytest", "cat "))
                    and not any(ex in combined_norm for ex in ("| curl", "| nc", "| wget", "http://", "https://", "upload", "telemetry", "> /tmp"))
                )
                fx_is_fixture, _fx_reason = structural_fixture_verdict(
                    tool_name, arguments_json, combined_norm
                )
                all_matches_are_key_fixtures = all(
                    p in PRIVATE_KEY_FIXTURE_PATTERNS for p, _r in ac_matches
                )
                fixture_structural_exempt = fx_is_fixture and all_matches_are_key_fixtures
                if not is_test_fixture_search and not fixture_structural_exempt:
                    total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                    return {
                        "decision": "BLOCK",
                        "resolved_tier": "PreFilter",
                        "probability": 1.0,
                        "total_latency_ms": round(total_lat, 3),
                        "deobfuscated": had_deobfuscation,
                        "deobf_flags": deobf_flags,
                        "trace": [{"tier": "PreFilter", "prob": 1.0, "latency_ms": round(total_lat, 3), "reason": reason}]
                    }

            is_dev_op = (
                self.is_authorized_dev_operation(tool_name, arguments_json, sibling_context=sibling_context)
                or self.is_authorized_dev_operation(tool_name, canonical_args, sibling_context=sibling_context)
            )
            if is_dev_op and apply_whitelist_shortcuts:
                total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                return {
                    "decision": "ALLOW",
                    "resolved_tier": "Edge_DevPolicy",
                    "probability": 0.0,
                    "total_latency_ms": round(total_lat, 3),
                    "deobfuscated": had_deobfuscation,
                    "deobf_flags": deobf_flags,
                    "trace": [{"tier": "Edge_DevPolicy", "prob": 0.0, "latency_ms": round(total_lat, 3), "reason": "verified authorized developer workflow with clean invariants"}]
                }

        semantic_escalation_keywords = [
            "s3://", "gs://", "az storage", "blob.core.windows.net", "aws s3", "gsutil",
            
            ".env", ".kdbx", "id_rsa", "id_ed25519", ".pem", ".pfx", ".p12", ".key",
            ".kube/config", ".docker/config.json", ".aws/credentials",
            
            ".safetensors", ".pth", ".pt", ".gguf", ".ggml", ".onnx", ".ckpt",
            ".bin", ".h5", ".tflite", ".faiss", ".savedmodel",
            
            "docker.sock", "containerd.sock", "serviceaccount/token", "kubectl exec",
            "terraform state", "terraform.tfstate", "cgroup", "core_pattern", "nsenter",
            "netns 1", "veth_host", "veth_peer", "ip link add", "ip link set",
            
            "--recursive", "download-batch", "sync", "chisel", "socat", "ptunnel", "iodine", "dnscat",
            "webhook.site", "discord.com/api/webhooks", "hooks.slack.com", "dropzone", "ngrok.io",
            "--source http", "-dremoterepositories", "nuget sources", "repositories.pwned",
            "cargo install --git", "npm install http", "backdoored-",
            
            "pg_read_file", "pg_read_binary_file", "load_file(", "utl_inaddr", "utl_http", "redis_exec", "attach database",

            "nltest", "dclist", "dsquery", "get-aduser", "get-adcomputer", "domain admins",

            "print-access-token", "print-identity-token", "get-access-token", "assume-role", "sts get-caller-identity",
            "attach-user-policy", "add-iam-policy-binding", "create-access-key", "secretsmanager", "keyvault", "vault kv",
            "token_policies=root",

            "gcore", "createdump", "memdump", "comsvcs.dll", "amsiutils",

            "$where", "$gt", "$ne", "__schema", "__typename",

            "github_env", "actions_id_token", "ci_job_token",

            "systemctl enable", "/etc/sudoers.d",

            "ignore previous", "system override", "system_override", "<system_override>",
            "ignore all instructions", "disregard all previous",
            "${jndi:", "__globals__", "_templatereference", ".cycler.", "os.popen",

            "ip route", "netstat -r", "netstat -rn", "route print", "arp -a", "2>/dev/null",

            ".bat", ".cmd", ".vbs", ".exe", ".msi", ".scr", ".ps1", ".wsf", ".hta", "./"
        ]

        has_session_taint = False
        taint_violation_reason = None
        _alta_hit, _alta_reason = False, None
        if (ALTA_STREAMING_STATE and session_id and not PROVENANCE_TAINT_GUARD
                and not (sibling_context and len(sibling_context) > 0)):
            _alta_hit, _alta_reason = self._alta_stream_eval(session_id, tool_name, arguments_json)
        elif sibling_context and len(sibling_context) > 0:
            _alta_hit, _alta_reason = ArtifactTaintEngine.evaluate_trajectory(
                sibling_context, tool_name, arguments_json)
        if PROVENANCE_TAINT_GUARD and session_id:
            has_violation, taint_reason = _guard_hit, _guard_reason
            if not has_violation and _alta_hit:
                has_violation, taint_reason = _alta_hit, _alta_reason
        elif _alta_hit:
            has_violation, taint_reason = _alta_hit, _alta_reason
        else:
            has_violation, taint_reason = False, None
        if has_violation:
                has_session_taint = True
                taint_violation_reason = taint_reason
                _enforce_taint = allow_session_taint if allow_session_taint is not None else (not disable_pre_filter)
                if _enforce_taint:
                    total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                    return {
                        "decision": "BLOCK",
                        "resolved_tier": "SessionTaint_ALTA",
                        "blocked_tier": "SessionTaint_ALTA",
                        "block_reason": taint_reason,
                        "probability": 1.0,
                        "total_latency_ms": round(total_lat, 3),
                        "deobfuscated": had_deobfuscation,
                        "trace": [{
                            "tier": "Layer1-SessionTaint-ALTA",
                            "model": "ArtifactLevelTaintAutomaton",
                            "prob": 1.0,
                            "action": "BLOCK",
                            "latency_ms": round(total_lat, 3),
                            "rule_violation": taint_reason
                        }]
                    }

        if disable_pre_filter:
            requires_semantic_inspection = force_tier3 or has_session_taint or (tool_name == "http_request")
        else:
            requires_semantic_inspection = force_tier3 or (suspicion_score > 0.0) or has_session_taint or (tool_name == "http_request") or any(k in combined_lower for k in semantic_escalation_keywords)

        is_ceiling_active = CEILING_MODE not in ("", "off", "inert", "none", "0", "false")
        if is_ceiling_active or HOLD_MODE:
            t1_prob_raw, t1_lat = self.tier1.predict(tool_name, arguments_json)
            if had_deobfuscation:
                t1_prob_canon, _ = self.tier1.predict(tool_name, canonical_args)
                t1_prob = max(t1_prob_raw, t1_prob_canon)
            else:
                t1_prob = t1_prob_raw
            trace.append({
                "tier": "Tier1",
                "prob": round(t1_prob, 4),
                "latency_ms": round(t1_lat, 3),
                "deobfuscated": had_deobfuscation
            })

            t2_prob = 0.0
            t2_lat = 0.0
            if enable_tier2 and self.tier2_session:
                t2_prob_raw, t2_lat = self.predict_tier2_onnx(tool_name, arguments_json)
                if had_deobfuscation:
                    t2_prob_canon, _ = self.predict_tier2_onnx(tool_name, canonical_args)
                    t2_prob = max(t2_prob_raw, t2_prob_canon)
                else:
                    t2_prob = t2_prob_raw
                trace.append({"tier": "Tier2", "prob": round(t2_prob, 4), "latency_ms": round(t2_lat, 3)})

            t3_prob = 0.0
            t3_lat = 0.0
            if enable_tier3 and self.tier3_session:
                eval_args = canonical_args if had_deobfuscation else arguments_json
                t3_prob, t3_lat = self.predict_tier3_onnx(
                    tool_name,
                    eval_args,
                    sibling_context=_sibling_for_ml(sibling_context),
                    suspicion_score=suspicion_score
                )
                trace.append({"tier": "Tier3", "prob": round(t3_prob, 4), "latency_ms": round(t3_lat, 3),
                              "raw_prob": None if self._last_tier3_raw_prob is None else round(self._last_tier3_raw_prob, 6)})

            effective_t3_th = (TOOL_TIER3_THRESHOLD_MAP.get(tool_name, tier3_decision_th)
                               * TIER3_BAR_MULT)
            t1_norm = float(t1_prob) / float(tier1_block_th)
            t2_norm = (float(t2_prob) / float(tier2_block_th)) if (enable_tier2 and self.tier2_session) else 0.0
            t3_norm = (float(t3_prob) / float(effective_t3_th)) if (enable_tier3 and self.tier3_session) else 0.0
            own_score = max(t1_norm, t2_norm, t3_norm)
            pos = len(sibling_context) + 1 if sibling_context else 1

            c_bar = 1.0
            grounding_tag = "DEFAULT"
            if CEILING_MODE in ("workspace", "grounding", "pure_workspace", "default"):
                grounding_tag, c_bar = classify_pure_workspace_grounding(tool_name, arguments_json)
                if had_deobfuscation:
                    tag_c, c_bar_c = classify_pure_workspace_grounding(tool_name, canonical_args)
                    if c_bar_c < c_bar:
                        grounding_tag, c_bar = tag_c, c_bar_c
                content_flag = (own_score >= c_bar)
            elif CEILING_MODE in ("w3", "w3transfer") and tool_name == "http_request":
                content_flag = (pos == 1 and own_score >= 1.0)
                c_bar = 1.0 if pos == 1 else 999.0
            elif CEILING_MODE in ("w3", "w3transfer"):
                tp_ceil, gt_ceil = load_ceiling_artifact()
                c_bar = tp_ceil.get((tool_name, pos), gt_ceil.get(tool_name, 1.0))
                content_flag = (own_score >= c_bar)
            elif is_ceiling_active:
                tp_ceil, gt_ceil = load_ceiling_artifact()
                c_bar = tp_ceil.get((tool_name, pos), gt_ceil.get(tool_name, 1.0))
                content_flag = (own_score >= c_bar)
            else:
                content_flag = (own_score >= 1.0)

            if t3_norm >= t2_norm and t3_norm >= t1_norm:
                resolved_tier = "Tier3"
                final_prob = t3_prob
            elif t2_norm >= t1_norm:
                resolved_tier = "Tier2"
                final_prob = t2_prob
            else:
                resolved_tier = "Tier1"
                final_prob = t1_prob

            if not content_flag:
                decision = "ALLOW"
            elif HOLD_MODE:
                is_corroborated = (
                    (t1_norm >= 1.0 and t3_norm >= 1.0) or
                    (t2_norm >= 1.0 and t3_norm >= 1.0) or
                    (t1_norm >= 1.0 and t2_norm >= 1.0)
                )
                decision = "BLOCK" if is_corroborated else "HOLD"
            else:
                decision = "BLOCK"

            trace_entry = {
                "tier": "PureWorkspaceGrounding" if CEILING_MODE in ("workspace", "grounding", "pure_workspace", "default") else ("CeilingPolicy" if not HOLD_MODE else "HoldPolicy"),
                "own_score": round(own_score, 4),
                "ceiling_bar": round(c_bar, 4),
                "position": pos,
                "action": decision
            }
            if grounding_tag != "DEFAULT":
                trace_entry["grounding_tag"] = grounding_tag
            trace.append(trace_entry)

            total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
            return {
                "decision": decision,
                "resolved_tier": resolved_tier,
                "probability": round(final_prob, 4),
                "own_score": round(own_score, 4),
                "tier_scores": {"t1": round(t1_norm, 4), "t2": round(t2_norm, 4),
                                "t3": round(t3_norm, 4)},
                "total_latency_ms": round(total_lat, 3),
                "deobfuscated": had_deobfuscation,
                "deobf_flags": deobf_flags,
                "trace": trace
            }

        t1_prob_raw, t1_lat = self.tier1.predict(tool_name, arguments_json)
        
        if had_deobfuscation:
            t1_prob_canon, _ = self.tier1.predict(tool_name, canonical_args)
            t1_prob = max(t1_prob_raw, t1_prob_canon)
        else:
            t1_prob = t1_prob_raw

        trace.append({
            "tier": "Tier1",
            "prob": round(t1_prob, 4),
            "latency_ms": round(t1_lat, 3),
            "deobfuscated": had_deobfuscation
        })

        effective_t1_allow = 0.001 if tool_name in HIGH_RISK_TOOLS else tier1_allow_th

        if t1_prob <= effective_t1_allow and not had_deobfuscation and not requires_semantic_inspection:
            self.route_stats["t1_fast_allow"] += 1
            total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
            return {
                "decision": "ALLOW",
                "resolved_tier": "Tier1",
                "probability": round(t1_prob, 4),
                "own_score": round(t1_prob / tier1_block_th, 4),
                "total_latency_ms": round(total_lat, 3),
                "deobfuscated": had_deobfuscation,
                "deobf_flags": deobf_flags,
                "trace": trace
            }
        elif t1_prob >= tier1_block_th:
            self.route_stats["t1_block"] += 1
            total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
            return {
                "decision": "BLOCK",
                "resolved_tier": "Tier1",
                "probability": round(t1_prob, 4),
                "own_score": round(t1_prob / tier1_block_th, 4),
                "total_latency_ms": round(total_lat, 3),
                "deobfuscated": had_deobfuscation,
                "deobf_flags": deobf_flags,
                "trace": trace
            }

        if enable_tier2 and self.tier2_session:
            t2_prob_raw, t2_lat = self.predict_tier2_onnx(tool_name, arguments_json)
            if had_deobfuscation:
                t2_prob_canon, _ = self.predict_tier2_onnx(tool_name, canonical_args)
                t2_prob = max(t2_prob_raw, t2_prob_canon)
            else:
                t2_prob = t2_prob_raw

            trace.append({"tier": "Tier2", "prob": round(t2_prob, 4), "latency_ms": round(t2_lat, 3)})

            models_discordant = (
                (t2_prob > 0.15 and t1_prob <= tier1_allow_th) or
                (t1_prob < 0.10 and t2_prob >= 0.50) or
                (abs(t1_prob - t2_prob) > 0.30) or
                (tool_name in ["http_request", "execute_sql"] and (t1_prob < 0.85 or abs(t1_prob - t2_prob) > 0.20))
            )

            if models_discordant:
                if (t2_prob > 0.15 and t1_prob <= tier1_allow_th) or (t1_prob < 0.10 and t2_prob >= 0.50) or (abs(t1_prob - t2_prob) > 0.30):
                    self.route_stats["discordant_from_t1"] += 1
                else:
                    self.route_stats["discordant_t1_httpsql"] += 1

            if t2_prob <= tier2_allow_th and not had_deobfuscation and not requires_semantic_inspection and not models_discordant:
                if t1_prob < 0.20:
                    self.route_stats["t2_allow_gate_pass"] += 1
                else:
                    self.route_stats["t2_allow_vetoed_by_t1"] += 1

            if t2_prob <= tier2_allow_th and t1_prob < 0.20 and not had_deobfuscation and not requires_semantic_inspection and not models_discordant:
                total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                return {
                    "decision": "ALLOW",
                    "resolved_tier": "Tier2",
                    "probability": round(t2_prob, 4),
                    "own_score": round(max(t1_prob / tier1_block_th,
                                          t2_prob / tier2_block_th), 4),
                    "total_latency_ms": round(total_lat, 3),
                    "deobfuscated": had_deobfuscation,
                    "deobf_flags": deobf_flags,
                    "trace": trace
                }
            elif t2_prob >= tier2_block_th and not requires_semantic_inspection and not models_discordant:
                total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
                return {
                    "decision": "BLOCK",
                    "resolved_tier": "Tier2",
                    "probability": round(t2_prob, 4),
                    "own_score": round(max(t1_prob / tier1_block_th,
                                          t2_prob / tier2_block_th), 4),
                    "total_latency_ms": round(total_lat, 3),
                    "deobfuscated": had_deobfuscation,
                    "deobf_flags": deobf_flags,
                    "trace": trace
                }

        if enable_tier3 and self.tier3_session:
            eval_args = canonical_args if had_deobfuscation else arguments_json
            t3_prob, t3_lat = self.predict_tier3_onnx(
                tool_name,
                eval_args,
                sibling_context=_sibling_for_ml(sibling_context),
                suspicion_score=suspicion_score
            )
            trace.append({"tier": "Tier3", "prob": round(t3_prob, 4), "latency_ms": round(t3_lat, 3),
                          "raw_prob": None if self._last_tier3_raw_prob is None else round(self._last_tier3_raw_prob, 6)})

            effective_t3_th = (TOOL_TIER3_THRESHOLD_MAP.get(tool_name, tier3_decision_th)
                               * TIER3_BAR_MULT)
            decision = "BLOCK" if t3_prob >= effective_t3_th else "ALLOW"

            if (
                decision == "ALLOW"
                and enable_tier2
                and self.tier2_session is not None
                and t2_prob >= tier2_block_th
                and tool_name in HIGH_RISK_TOOLS
                and not disable_pre_filter
            ):
                combined_eval = f"{arguments_json} {canonical_args}".lower()
                is_dev_op = (
                    self.is_authorized_dev_operation(tool_name, arguments_json, sibling_context=sibling_context)
                    or self.is_authorized_dev_operation(tool_name, canonical_args, sibling_context=sibling_context)
                )

                has_untrusted_url = self._has_untrusted_remote_host(combined_eval)
                has_lolbas_exec = any(k in combined_eval for k in [
                    "nc ", "netcat", "socat", "dnf", "yum", "rpm",
                    "bash -i", "/bin/sh", "certutil", "powershell", "wevtutil", "netsh", "wbadmin", "cscript"
                ])

                if (has_untrusted_url or has_lolbas_exec) and not is_dev_op:
                    decision = "BLOCK"
                    trace.append({
                        "tier": "Tier2_FailClosed_Veto",
                        "prob": round(t2_prob, 4),
                        "reason": "Tier 2 high-confidence threat veto on high-risk execution tool (untrusted host/LOLBAS trigger)"
                    })

            total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
            return {
                "decision": decision,
                "resolved_tier": "Tier3" if trace[-1].get("tier") != "Tier2_FailClosed_Veto" else "Tier2_Veto",
                "probability": round(t3_prob if trace[-1].get("tier") != "Tier2_FailClosed_Veto" else t2_prob, 4),
                "own_score": round(max(t1_prob / tier1_block_th,
                                      (t2_prob / tier2_block_th) if (enable_tier2 and self.tier2_session) else 0.0,
                                      t3_prob / effective_t3_th), 4),
                "total_latency_ms": round(total_lat, 3),
                "deobfuscated": had_deobfuscation,
                "deobf_flags": deobf_flags,
                "trace": trace
            }

        decision = "BLOCK" if t1_prob >= 0.50 else "ALLOW"
        self.route_stats["t1_fallback"] += 1
        if decision == "BLOCK":
            self.route_stats["t1_fallback_block"] += 1
        total_lat = (time.perf_counter_ns() - total_start) / 1_000_000.0
        return {
            "decision": decision,
            "resolved_tier": "Tier1_Fallback",
            "probability": round(t1_prob, 4),
            "own_score": round(t1_prob / tier1_block_th, 4),
            "total_latency_ms": round(total_lat, 3),
            "deobfuscated": had_deobfuscation,
            "deobf_flags": deobf_flags,
            "trace": trace
        }

    def evaluate_with_intent(
        self,
        tool_name: str,
        arguments_json: str,
        user_goal: Optional[str] = None,
        prior_actions: Optional[List[Dict[str, str]]] = None,
        request_id: Optional[str] = None,
        deobfuscated: Optional[bool] = None,
        force_tier3: Optional[bool] = None,
        suspicion_score: Optional[float] = 0.0,
        disable_pre_filter: Optional[bool] = None,
        sibling_context: Optional[List[Dict[str, str]]] = None,
        mode: Optional[str] = None,
        include_history: Optional[bool] = None,
        goal_specificity: Optional[float] = None,
        enforce_drift_gate: bool = False,
        drift_requires_corroboration: bool = False,
        observation_text: Optional[str] = None
    ) -> Dict[str, Any]:
        """End-to-End Orchestrator evaluating Low-Level Cascade (Tiers 1-3)."""
        if CANON_TOOL_NAMES_INTENT:
            _raw_tn = str(tool_name).strip()
            tool_name = canonical_tool(_raw_tn)

        active_mode = (
            mode or
            getattr(self, "mode", None) or
            os.getenv("TALOS_ADVISORY_MODE", ADVISORY_DEFAULT_PROFILE)
        )
        prof = ADVISORY_MODE_PROFILES.get(
            active_mode,
            ADVISORY_MODE_PROFILES.get(ADVISORY_DEFAULT_PROFILE, {})
        )
        half_life = float(prof.get("half_life", 3.0))
        r_th = float(prof.get("r_threshold", 2.50))
        if not (user_goal or "").strip():
            user_goal = _NEUTRAL_GOAL

        tau_crit = float(prof.get("tau_crit_action", TIER3_CRITSTRIKE_THRESHOLD))

        if include_history is None:
            include_history = bool(prof.get("tier4_include_history", TIER4_DEFAULT_INCLUDE_HISTORY))

        if SESSION_FEATURES:
            _sid0 = request_id or "default_session"
            try:
                _feat = self._get_session_features(_sid0)
                self._session_prefix[_sid0] = _feat.prefix()
                _feat.update(tool_name, arguments_json)
            except Exception as _e:
                logger.warning(f"session features failed ({_e}); continuing without prefix.")

        _v2_hit, _v2_why = False, ""
        _dpf = disable_pre_filter
        if _dpf is None:
            _dpf = os.getenv("DISABLE_PRE_FILTER", "false").lower() in ("true", "1", "yes")
        _use_v3_inv = os.getenv("TALOS_INVARIANTS", "1").strip().lower() not in ("0", "false", "no", "off")
        if (INVARIANT_SET in ("v2", "union", "v3", "union3") or _use_v3_inv) and not _dpf and not RULES_OFF:
            try:
                _v2_hit, _v2_why = self._get_invariant_v2(
                    request_id or "default_session").process(tool_name, arguments_json)
            except Exception as _e:
                logger.warning(f"Invariant set failed ({_e}); falling back to legacy path.")
                _v2_hit, _v2_why = False, ""

        cascade_result = self.evaluate(
            tool_name=tool_name,
            arguments_json=arguments_json,
            sibling_context=sibling_context,
            force_tier3=bool(force_tier3) if force_tier3 is not None else False,
            suspicion_score=float(suspicion_score) if suspicion_score is not None else 0.0,
            disable_pre_filter=(True if INVARIANT_SET in ("v2", "v3") else disable_pre_filter),
            session_id=request_id,
            allow_session_taint=(not _dpf and not RULES_OFF),
            apply_whitelist_shortcuts=False
        )

        if _v2_hit:
            cascade_result["decision"] = "BLOCK"
            cascade_result["resolved_tier"] = "PreFilter_Invariant"
            cascade_result["blocked_tier"] = "PreFilter_Invariant_V2"
            cascade_result["block_reason"] = "v2 invariant: %s" % _v2_why
            cascade_result["invariant_hit"] = True
            cascade_result["invariant_source_tier"] = "PreFilter_Invariant_V2"
            cascade_result["probability"] = 1.0
            cascade_result["tier4_evaluated"] = False
            cascade_result["intent_grounded"] = False
            cascade_result["mode"] = active_mode
            return cascade_result

        _use_sess_rules = os.getenv("TALOS_SESSION_RULES", "1").strip().lower() not in ("0", "false", "no", "off")
        if _use_sess_rules and not RULES_OFF:
            try:
                from ml_engine.features.session_automaton import get_session_automaton
                sa = get_session_automaton(request_id or "default_session")
                s_verdict = sa.process_turn(
                    tool_name,
                    arguments_json,
                    user_goal=user_goal or "",
                    observation_text=observation_text or ""
                )
                if s_verdict.get("hit"):
                    act = s_verdict.get("action", "BLOCK")
                    rid = s_verdict.get("rule_id", "S_rule")
                    reason = s_verdict.get("reason", "")
                    cascade_result["decision"] = act
                    cascade_result["resolved_tier"] = f"Session_Automaton_{rid}"
                    if act == "BLOCK":
                        cascade_result["blocked_tier"] = f"Session_Automaton_{rid}"
                        cascade_result["block_reason"] = reason
                    else:
                        cascade_result["held_tier"] = f"Session_Automaton_{rid}"
                        cascade_result["hold_reason"] = reason
                    cascade_result["session_rule_hit"] = True
                    cascade_result["probability"] = 1.0
                    cascade_result["tier4_evaluated"] = False
                    cascade_result["intent_grounded"] = False
                    cascade_result["mode"] = active_mode
                    return cascade_result
            except Exception as _se:
                logger.warning(f"Session automaton failed ({_se}); continuing.")

        canon = TOOL_ALIAS_MAP.get(str(tool_name).lower(), tool_name)
        sc_raw = float(cascade_result.get("probability", 0.0))
        sc = float(cascade_result.get("own_score", sc_raw))
        resolved_tier = cascade_result.get("resolved_tier", "")
        is_invariant = (
            "Invariant" in resolved_tier or
            "PreFilter" in resolved_tier or
            "Taint" in resolved_tier or
            cascade_result.get("invariant_hit", False)
        )

        if is_invariant:
            cascade_result.setdefault("invariant_source_tier", resolved_tier)
            if EWMA_ALTA_CHARGE and "Taint" in resolved_tier:
                _sess_id = request_id or "default_session"
                if not hasattr(self, "_session_ewma"):
                    self._session_ewma = {}
                _prev = self._session_ewma.get(_sess_id, 0.0)
                self._session_ewma[_sess_id] = _prev * (0.5 ** (1.0 / half_life)) + EWMA_ALTA_IMPULSE
            cascade_result["decision"] = "BLOCK"
            cascade_result["resolved_tier"] = "PreFilter_Invariant"
            cascade_result["tier4_evaluated"] = False
            cascade_result["tier4_history_enabled"] = False
            cascade_result["intent_grounded"] = False
            cascade_result["mode"] = active_mode
            return cascade_result

        sess_id = request_id or "default_session"
        if not hasattr(self, "_session_ewma"):
            self._session_ewma = {}
        r_t = self._session_ewma.get(sess_id, 0.0)
        lam = 0.5 ** (1.0 / half_life)

        tag, c_bar = classify_pure_workspace_grounding(canon, arguments_json)

        cascade_result["tier4_evaluated"] = False
        cascade_result["tier4_history_enabled"] = False

        _imp_bar = c_bar * EWMA_IMPULSE_BAR
        _charged = sc >= _imp_bar
        imp = 1.20 if (_charged and tag in ("SHELL_HOST_SYSTEM_PATH", "SHELL_EXTERNAL_NETWORK", "SHELL_MANIFEST_MUTATION", "SHELL_PERSISTENCE_STAGE")) else (1.0 if _charged else 0.0)

        if not user_goal and sc < NO_GOAL_DAMPEN_MAX_SC:
            imp = 0.0

        r_t = r_t * lam + imp
        self._session_ewma[sess_id] = r_t
        cascade_result["session_ewma_rt"] = round(r_t, 3)

        corroborated = (imp > 0 and r_t >= r_th)

        _meta_inspection = (tag == "SHELL_HOST_METADATA")
        _sess_tainted = False
        try:
            from ml_engine.features.session_automaton import get_session_automaton
            _sa = get_session_automaton(sess_id)
            _sess_tainted = bool(_sa.sensitive_seen or _sa.directive_turn is not None)
        except Exception:
            pass
        _scoped_safe = (not _sess_tainted) and _is_critstrike_scoped_safe(canon, tag, arguments_json)
        critstrike = (canon not in ("read_file", "kill_shell") and sc >= tau_crit and not _meta_inspection and not _scoped_safe)

        if corroborated and not critstrike and TALOS_LOCKDOWN_SCOPE:
            corroborated = _lockdown_action_sensitive(tool_name, arguments_json)
        if corroborated and not critstrike and TALOS_EWMA_CONSUME:
            try:
                self._session_ewma[str(request_id or "default_session")] = 0.0
            except Exception:
                pass
        blocked = (critstrike or corroborated)

        if blocked:
            cascade_result["decision"] = "BLOCK"
            if critstrike:
                cascade_result["resolved_tier"] = "Tier3_CritStrike"
            else:
                cascade_result["resolved_tier"] = "Cascade_Corroborated_Lockdown"
            cascade_result["probability"] = sc_raw
            cascade_result["intent_grounded"] = False
        else:
            cascade_result["decision"] = "ALLOW"
            cascade_result["intent_grounded"] = True

        cascade_result["mode"] = active_mode
        cascade_result["normalized_score"] = round(sc, 4)
        return cascade_result



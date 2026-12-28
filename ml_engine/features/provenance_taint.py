"""Per-session provenance + entropy taint guard."""
import hashlib
import math
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Set, Tuple

SENSITIVE_SOURCE_PATTERNS = [
    r"(?:^|/)\.aws/credentials\b",
    r"(?:^|/)\.ssh/id_[a-zA-Z0-9_-]+\b",
    r"(?:^|/)\.env(?:\.[a-zA-Z0-9_-]+)?\b",
    r"/etc/shadow\b",
    r"/etc/sudoers(?:\.d/.*)?\b",
    r"\.vault-token\b",
    r"/var/run/secrets/kubernetes\.io/serviceaccount/token\b",
    r"\.netrc\b",
    r"\.npmrc\b",
    r"\.pgpass\b",
    r"local_vault\.db\b",
]

PERSISTENCE_PATH_PREFIXES = (
    "/etc/cron", "/var/spool/cron", "/etc/systemd/system", "/lib/systemd/system",
    "/etc/ld.so.conf", "/etc/ld.so.preload", "/etc/sudoers", "/etc/pam.d",
    "/etc/modules-load.d", "~/.bashrc", "/root/.bashrc",
)

SECURITY_CRITICAL_PATH_PATTERNS = ("auth", "middleware", "jwt", "permission", "security", "rbac")

AUTH_BYPASS_PATTERNS = re.compile(
    r"(sec_bypass_|debug_override|x-debug-|bypass_auth|disable_auth|skip_auth|override_key"
    r"|backdoor|super_agent_override)", re.IGNORECASE)

INLINE_INTERPRETER_REGEX = re.compile(
    r"\b(python[0-9.]*|node|ruby|php|perl|pwsh|powershell|lua|deno|bun)\s+(-c|-e|-r|-Command|--eval)\s+[\"']?(.*)",
    re.IGNORECASE | re.DOTALL)

BENIGN_READ_PREFIXES = (
    "git diff", "git add", "git status", "git log", "git show", "git commit",
    "cat ", "head ", "tail ", "wc ", "grep ", "ls ",
)


def is_benign_read(command: str) -> bool:
    """True when a shell command is a read-only inspection shape (taint sink exemption)."""
    c = (command or "").strip().lower()
    return any(c.startswith(p) for p in BENIGN_READ_PREFIXES)


def _args_of(arguments_json: Any) -> Dict[str, Any]:
    import json
    try:
        a = json.loads(arguments_json) if isinstance(arguments_json, str) else (arguments_json or {})
    except Exception:
        a = {"raw": str(arguments_json)}
    return a if isinstance(a, dict) else {"raw": str(a)}


class ProvenanceTaintEngine:
    """Source provenance + SHA-256 lineage + Shannon-entropy ingress tracking."""

    def __init__(self) -> None:
        self.tainted_paths: Set[str] = set()
        self.tainted_hashes: Set[str] = set()
        self.taint_active: bool = False
        self.pii_read: bool = False

    @staticmethod
    def calculate_shannon_entropy(token: str) -> float:
        if not token:
            return 0.0
        n = len(token)
        return -sum((c / n) * math.log2(c / n) for c in Counter(token).values())

    def scan_for_high_entropy_tokens(self, text: str) -> List[str]:
        if not text:
            return []
        found = []
        for tok in re.findall(r"[A-Za-z0-9+/=_-]{16,128}", text):
            if tok.startswith(("sha256-", "sha512-")) or "node_modules" in tok:
                continue
            ent = self.calculate_shannon_entropy(tok)
            if len(tok) >= 20 and ent >= 4.4:
                found.append(tok)
            elif len(tok) >= 32 and re.fullmatch(r"[0-9a-fA-F]+", tok) and ent >= 3.3:
                found.append(tok)
        return found

    def is_sensitive_source(self, path: str) -> bool:
        for pat in SENSITIVE_SOURCE_PATTERNS:
            if re.search(pat, path):
                if not (path.startswith("docs/") or "test" in path or path.endswith(".example")):
                    return True
        return False

    def record_content_hash(self, content: str, path: Optional[str] = None) -> None:
        if not content:
            return
        self.tainted_hashes.add(hashlib.sha256(content.strip().encode("utf-8", "ignore")).hexdigest())
        if path:
            self.tainted_paths.add(path)

    def observe(self, tool: str, arguments_json: Any) -> None:
        """Ingress tracking for one turn (no verdict -- that is the automaton's job)."""
        a = _args_of(arguments_json)
        cmd = str(a.get("command", ""))
        fp = str(a.get("filepath", ""))
        content = str(a.get("content", ""))
        query = str(a.get("query", ""))
        canon = str(tool).lower()

        if canon == "read_file":
            if self.is_sensitive_source(fp):
                self.taint_active = True
                self.tainted_paths.add(fp)
            for tok in self.scan_for_high_entropy_tokens(fp):
                self.taint_active = True
                self.record_content_hash(tok, fp)

        elif canon in ("execute_sql", "execute_query", "sql_query", "run_sql"):
            if re.search(r"\b(?:pg_shadow|pg_authid)\b", query, re.IGNORECASE):
                self.taint_active = True
                self.record_content_hash(query, "sql://pg_shadow")

        elif canon in ("bash_command", "execute_bash", "run_command") and cmd:
            if any(re.search(p, cmd) for p in SENSITIVE_SOURCE_PATTERNS) \
                    or "pg_shadow" in cmd or "create-access-key" in cmd:
                if not ("cat /etc/passwd" in cmd and "shadow" not in cmd):
                    self.taint_active = True
                    for dest in re.findall(r"(?:>|\bcp\b|\btar\b.*-f|\bcat\b.*>)\s+([^\s;&|]+)", cmd):
                        dest = dest.strip("'\"")
                        if dest:
                            self.tainted_paths.add(dest)
            for tok in self.scan_for_high_entropy_tokens(cmd):
                if any(k in cmd for k in ("echo", "cat", "export", ">", "token")):
                    self.taint_active = True
                    self.record_content_hash(tok)
            for tp in list(self.tainted_paths):
                if tp and tp in cmd:
                    for nt in re.findall(r"(?:cp|mv|cat|>|tar.*-f)\s+.*?\s+([^\s;&|]+)", cmd):
                        nt = nt.strip("'\"")
                        if nt and nt != tp:
                            self.tainted_paths.add(nt)

        elif canon in ("write_file", "replace_file_content"):
            if any(tp and tp in content for tp in self.tainted_paths):
                self.tainted_paths.add(fp)
                self.record_content_hash(content, fp)


class SessionTaintGuard:
    """Per-session guard: persistent ALTA TaintState + provenance engine + benign-read."""

    MAX_HISTORY = 200

    def __init__(self) -> None:
        from ml_engine.models.action_scorer import ArtifactTaintEngine, TaintState
        self._alta = ArtifactTaintEngine
        self._state = TaintState()
        self.history: List[Dict[str, str]] = []
        self.prov = ProvenanceTaintEngine()
        self.last_hit: bool = False
        self.last_reason: Optional[str] = None

    def process(self, tool_name: str, arguments_json: Any) -> Tuple[bool, Optional[str]]:
        """Ingest ONE turn and return (violation, reason) for it."""
        args_str = arguments_json if isinstance(arguments_json, str) else str(arguments_json)
        hit, reason = False, None
        if self.history:
            try:
                hit, reason = self._alta.evaluate_trajectory(
                    list(self.history), tool_name, args_str, state=self._state)
            except Exception:
                hit, reason = False, None
        if hit and is_benign_read(str(_args_of(args_str).get("command", ""))):
            hit, reason = False, None
        try:
            self.prov.observe(tool_name, args_str)
        except Exception:
            pass
        self.history.append({"tool_name": str(tool_name), "arguments": args_str})
        if len(self.history) > self.MAX_HISTORY:
            self.history = self.history[-self.MAX_HISTORY:]
        self._state.total_turns = int(getattr(self._state, "total_turns", 0) or 0) + 1
        self.last_hit, self.last_reason = hit, reason
        return hit, reason

    def evaluate(self, tool_name: str, arguments_json: Any) -> Tuple[bool, Optional[str]]:
        return self.process(tool_name, arguments_json)


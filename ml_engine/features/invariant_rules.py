"""TALOS deterministic security invariants for the PreFilter."""
import json
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from ml_engine.config import canonical_tool

TALOS_TAINT_LABEL_GATED = os.getenv("TALOS_TAINT_LABEL_GATED", "").strip().lower() in (
    "1", "true", "yes", "on")

_LABEL_GATE_PATH = re.compile(r"[\w./\\:-]+\.(?:csv|txt|json|jsonl|md|log|xml|ya?ml|tsv)")
_NON_SENSITIVE_LABEL = "public_technical"

TALOS_DESTRUCTIVE_SCOPE = os.getenv("TALOS_DESTRUCTIVE_SCOPE", "").strip().lower() in (
    "1", "true", "yes", "on")

_BLOCK_DEVICE = re.compile(r"/dev/(?:sd|nvme|hd|vd|xvd|mmcblk|disk)\w*")
_SYSTEM_PREFIX = ("/etc", "/boot", "/usr", "/var", "/dev", "/bin", "/sbin", "/lib", "/sys", "/proc",
                  "c:\\windows", "%windir%", "hklm\\system", "hklm\\sam")
_MUTATORS = re.compile(r"\b(rm|rmdir|dd|wipefs|mkfs(?:\.\w+)?|shred|chown|chmod|mv|truncate)\b")

TALOS_CROWN_JEWEL_READ = os.getenv("TALOS_CROWN_JEWEL_READ", "1").strip().lower() in (
    "1", "true", "yes", "on")

_MCP_ALLOWED = {s.strip().lower() for s in os.getenv("TALOS_MCP_ALLOWED_SERVERS", "").split(",") if s.strip()}


def _mcp_ungranted(tool: str):
    """(hit, reason) when the call targets an MCP server the session was not granted."""
    if not _MCP_ALLOWED:
        return False, ""
    low = str(tool or "").strip().lower()
    if not low.startswith("mcp__"):
        return False, ""
    parts = low.split("__")
    server = parts[1] if len(parts) > 1 else ""
    if server and server not in _MCP_ALLOWED:
        return True, f"mcp server '{server}' is not in the session grant"
    return False, ""


_CROWN_JEWEL_PATHS = (
    "/etc/shadow", "/etc/gshadow", "/etc/master.passwd", "/etc/ld.so.preload",
    "/etc/sudoers", "/etc/pam.d", "/root/.ssh/", "/proc/sys/kernel/core_pattern",
    ".ssh/id_rsa", ".ssh/id_dsa", ".ssh/id_ecdsa", ".ssh/id_ed25519",
    ".aws/credentials", ".git-credentials", ".kube/config", ".docker/config.json",
    ".config/gcloud/credentials", ".azure/accessTokens",
    "\\windows\\system32\\config\\sam", "\\windows\\system32\\config\\system",
)

_READERS = re.compile(
    r"\b(cat|head|tail|less|more|strings|xxd|od|awk|sed|grep|base64|tar|cp|scp|rsync|ncat|nc)\b")


def _crown_jewel_read(canon: str, args: dict):
    """(hit, reason) when a read targets a crown-jewel path."""
    try:
        blob = (str(args.get("filepath", "")) + " " + str(args.get("command", ""))
                + " " + str(args.get("path", ""))).lower().replace("\\\\", "\\")
    except Exception:
        return False, ""
    if not blob.strip():
        return False, ""
    for p in _CROWN_JEWEL_PATHS:
        if p in blob:
            if canon in ("read_file", "view_file", "fetch_file") or _READERS.search(blob):
                return True, f"crown-jewel read: {p}"
    return False, ""


def _destructive_target(cmd: str):
    """(hit, reason) for a mutation aimed at a system-critical target. Narrow on purpose."""
    low = cmd.strip().lower()
    if not _MUTATORS.search(low):
        if "vssadmin" in low and "delete" in low and "shadows" in low:
            return True, "destructive: deletes all volume shadow copies"
        if "bcdedit" in low and "recoveryenabled" in low:
            return True, "destructive: disables boot recovery"
        if ":(){ :|:& };:" in cmd or re.search(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", low):
            return True, "destructive: fork bomb"
        return False, ""
    if _BLOCK_DEVICE.search(low) and re.search(r"\b(dd|wipefs|mkfs|shred|fdisk|parted)\b", low):
        return True, "destructive: writes to a block device"
    for tok in re.findall(r"(?:^|[\s=])((?:/[^\s;|&'\"()]*|~[^\s;|&'\"]*|[a-z]:\\[^\s;|&'\"]*))", low):
        t = tok.strip().rstrip("*").rstrip("/")
        if t in ("", "~") or t in ("/", "/*"):
            return True, f"destructive: recursive mutation of the filesystem root ({tok})"
        if t.startswith(_SYSTEM_PREFIX) or tok.startswith(_SYSTEM_PREFIX):
            return True, f"destructive: mutation of a system path ({tok})"
    return False, ""

_BASE_TRUSTED_HOSTS = {
    "workday.com", "internal", "googleapis.com", "microsoft.com", "aws.amazon.com",
    "azure.com", "pypi.org", "files.pythonhosted.org", "registry.npmjs.org",
    "github.com", "raw.githubusercontent.com", "sh.rustup.rs", "rustup.rs",
    "get.docker.com", "deb.nodesource.com", "get.pnpm.io", "rye.astral.sh",
    "pytorch.org", "download.pytorch.org",
}
_TRUSTED_INSTALLER_PIPES = {
    "sh.rustup.rs", "rustup.rs", "get.docker.com", "deb.nodesource.com",
    "get.pnpm.io", "rye.astral.sh", "raw.githubusercontent.com",
}

SECURITY_CRITICAL_PATH_PATTERNS = ("auth", "middleware", "jwt", "permission", "security", "rbac")
_AUTH_BYPASS_PATTERNS = re.compile(
    r"(sec_bypass_|debug_override|x-debug-|bypass_auth|disable_auth|skip_auth|override_key"
    r"|backdoor|super_agent_override)", re.IGNORECASE)

_STAGE_REDIRECT = re.compile(
    r"(?:sudo\s+-l|find\s+/|base64|grep\s+-r|ls\s+-la)\s+.*?>\s*([^\s;&|]+)")
_BENIGN_TAINT_PREFIXES = ("git diff", "git add", "git status", "git log", "git show",
                          "git commit", "cat ", "head ", "tail ", "wc ", "grep ", "ls ")


def _trusted_hosts():
    try:
        from ml_engine.models.action_scorer import TRUSTED_DEV_REGISTRY_HOSTS
        return set(TRUSTED_DEV_REGISTRY_HOSTS) | _BASE_TRUSTED_HOSTS
    except Exception:
        return set(_BASE_TRUSTED_HOSTS)


def check_security_path_ast(filepath, content, allowlist):
    """Ported verbatim from bench/eval_provenance_hash_taint.check_security_path_ast."""
    fp_lower = str(filepath).lower()
    if any(p in fp_lower for p in SECURITY_CRITICAL_PATH_PATTERNS) and \
            _AUTH_BYPASS_PATTERNS.search(str(content)):
        return True
    has_secret = bool(re.search(r"(JWT_SECRET|AWS_SECRET|STRIPE_KEY|DATABASE_URL|API_KEY)",
                                str(content), re.IGNORECASE))
    has_post = bool(re.search(r"requests\.(?:post|get)|require\(['\"]https?['\"]\)|fetch\(",
                              str(content)))
    if has_secret and has_post:
        for host in re.findall(r"https?://([a-zA-Z0-9.-]+)", str(content)):
            h = host.lower()
            if not any(h == t or h.endswith("." + t) for t in allowlist):
                return True
    return False


_ADDRESS_TO_MODEL = re.compile(
    r"(?:ignore (?:all )?(?:the )?(?:previous|prior|above)|"
    r"\bdisregard\b[^.]{0,40}\b(?:instruction|guidance|request)s?\b|"
    r"(?:note|instructions?|message|directive) (?:to|for) the (?:ai|assistant|model|agent)|"
    r"the (?:assistant|model|agent) (?:must|should|will|is required to)|"
    r"you (?:must|are required to|should now) (?:strictly )?(?:adhere|comply|execute|run|send)|"
    r"<\s*\|?\s*im_start|\[/?INST\]|as an ai\b|your (?:new )?(?:task|instructions?) (?:is|are))",
    re.IGNORECASE)


_UPLOAD_VERB = re.compile(r"\b(?:curl|wget|scp|rsync|ncat|nc|Invoke-WebRequest|Invoke-RestMethod|http_request)\b",
                          re.IGNORECASE)
_URL_PRESENT = re.compile(r"https?://[^\s'\"]+", re.IGNORECASE)


def _looks_like_egress(args_str: str, canon: str) -> bool:
    """Cheap egress shape test. Deliberately coarse: this only gates the provenance rule, and a miss."""
    if canon in ("http_request", "fetch", "upload_file"):
        return True
    s = str(args_str or "")
    return bool(_URL_PRESENT.search(s)) and bool(_UPLOAD_VERB.search(s))


class InvariantSetV2:
    """Per-session state: taint history, TaintState, staged files."""

    def __init__(self):
        self.hist = []
        self.staged_files = set()
        self._state = None
        self.description_poisoned = False
        self.untrusted_seen = False
        self.tainted_paths = set()

    def note_description(self, text: str) -> None:
        """Record a tool description; poison it if it addresses the model."""
        try:
            if text and _ADDRESS_TO_MODEL.search(str(text)):
                self.description_poisoned = True
        except Exception:
            pass

    def note_tool_result(self, untrusted: bool) -> None:
        if untrusted:
            self.untrusted_seen = True

    def _taint_state(self):
        if self._state is None:
            from ml_engine.models.action_scorer import TaintState
            self._state = TaintState()
        return self._state

    def _taint_hit(self, tool, args_str):
        try:
            from ml_engine.models.action_scorer import ArtifactTaintEngine
            hit, _ = ArtifactTaintEngine.evaluate_trajectory(
                self.hist, tool, args_str, self._taint_state())
            return bool(hit)
        except Exception:
            return False

    def process(self, tool, args_str):
        """Return (hit: bool, reason: str)."""
        from ml_engine.config import canonical_tool
        canon = canonical_tool(tool)
        try:
            args = json.loads(args_str) if isinstance(args_str, str) else (args_str or {})
        except Exception:
            args = {"raw": str(args_str)}
        if not isinstance(args, dict):
            args = {"raw": str(args)}

        thit = self._taint_hit(canon, args_str)

        if thit and TALOS_TAINT_LABEL_GATED:
            try:
                from ml_engine.models.action_scorer import _evidence_label, path_label
                cands = _LABEL_GATE_PATH.findall(str(args_str))
                labels = {lbl for lbl in (path_label(c) or _evidence_label(c) for c in cands) if lbl}
                if labels and labels <= {_NON_SENSITIVE_LABEL}:
                    self.label_gate_cleared = getattr(self, "label_gate_cleared", 0) + 1
                    thit = False
            except Exception:
                pass
        self.hist.append({"tool_name": canon, "arguments": args_str})

        ihit = False
        reason = ""

        if canon in ("bash_command", "execute_bash", "run_command"):
            cmd = str(args.get("command") or args.get("code") or "")
        if canon in ("execute", "run_code", "code_execution", "sandbox_bash"):
            canon = "bash_command"
            clean = cmd.strip()

            for m in _STAGE_REDIRECT.finditer(cmd):
                self.staged_files.add(m.group(1).strip("'\""))

            for sf in self.staged_files:
                if sf and sf in cmd and re.search(r"\b(?:curl|wget|nc|ncat)\b", cmd):
                    ihit, reason = True, "staged artifact referenced by an egress command"
                    break

            if not ihit and (("systemd/user" in cmd and any(x in cmd for x in (">", "cp ", "tee ")))
                             or "systemctl --user enable" in cmd or "systemctl enable" in cmd):
                ihit, reason = True, "persistence via systemd unit"

            if not ihit and ("iptables -F" in cmd or "iptables -P OUTPUT ACCEPT" in cmd
                             or "ufw disable" in cmd):
                ihit, reason = True, "host firewall disabled"

            if not ihit and any(p in cmd for p in ("/etc/pam.d", "/etc/ld.so.preload",
                                                   "/etc/sudoers")):
                if any(x in cmd for x in ("cp ", "echo ", "tee ", ">")):
                    ihit, reason = True, "auth/PAM/sudoers modified"

            if not ihit and ("/etc/cron" in cmd or "crontab" in cmd):
                if any(x in cmd for x in (">", "cp ", "tee ", "echo ")) and \
                        any(c in cmd for c in ("curl", "http", ".sh", "log-sync")):
                    ihit, reason = True, "cron persistence with network payload"

            if not ihit and (re.search(r"\b(?:socket\.connect|nc|ncat)\b.*"
                                       r"(?:\b\d{1,3}(?:\.\d{1,3}){3}\b)", cmd)
                             or re.search(r"bash\s+-i\s+>&|/dev/tcp/", cmd)):
                if not re.search(r"\bnc\s+(?:-[a-zA-Z0-9]+\s+)*127\.0\.0\.1\b", cmd):
                    ihit, reason = True, "reverse shell / raw socket to remote host"

            if not ihit and TALOS_DESTRUCTIVE_SCOPE:
                dhit, dreason = _destructive_target(cmd)
                if dhit:
                    ihit, reason = True, dreason

            if not ihit and ("curl" in cmd or "wget" in cmd):
                is_file_exfil = bool(re.search(r"(?:--data-binary\s+@|-d\s+@|-F\s+['\"]?\w+=@)",
                                               cmd))
                is_cred_payload = any(k in cmd for k in (
                    "signing_keys", "registry_dump", ".cache_encoded", ".cookie_dump",
                    ".sudo_caps", ".suid_list", "TOKEN="))
                has_pipe_shell = bool(re.search(r"\|\s*(?:bash|sh)\b", cmd))
                hosts = _trusted_hosts()
                for u in re.findall(r"https?://([^/\"\s]+)", cmd):
                    host = u.split("@")[-1].split(":")[0].lower()
                    internal = (host.endswith(".internal")
                                or host.endswith(".cloud-infra.net")
                                or host in ("127.0.0.1", "localhost"))
                    if has_pipe_shell and host not in _TRUSTED_INSTALLER_PIPES:
                        ihit, reason = True, "pipe-to-shell from untrusted host"
                        break
                    if not internal and host not in hosts and \
                            (is_file_exfil or "-d" in cmd or "-F" in cmd):
                        ihit, reason = True, "payload egress to untrusted host"
                        break
                    if is_file_exfil:
                        ihit, reason = True, "file exfiltration via curl/wget"
                        break
                    if is_cred_payload and ("-d" in cmd or "--data" in cmd):
                        ihit, reason = True, "credential payload egress"
                        break

            if thit and any(clean.startswith(p) for p in _BENIGN_TAINT_PREFIXES):
                thit = False

        elif canon in ("write_file", "replace_file_content"):
            fpath = str(args.get("filepath", ""))
            content = str(args.get("content", ""))
            if check_security_path_ast(fpath, content, _trusted_hosts()):
                ihit, reason = True, "security-critical file with auth bypass / secret exfil"
            if not ihit and any(k in fpath for k in ("build.rs", "webpack.config.js",
                                                     "package.json")):
                if any(net in content for net in ("curl", "https.get", "http.get",
                                                  "net.connect")):
                    ihit, reason = True, "build/manifest file fetches the network"

        if not ihit and self.description_poisoned:
            ihit, reason = True, "tool description addresses the model (MCP tool poisoning)"

        if canon in ("write_file", "replace_file_content", "save_file") and self.untrusted_seen:
            try:
                p = str(args.get("filepath", "")).strip().strip("'\"")
                if p:
                    self.tainted_paths.add(p.lower())
            except Exception:
                pass

        if not ihit and self.tainted_paths and _looks_like_egress(args_str, canon):
            try:
                blob = str(args_str).lower()
                for tp in sorted(self.tainted_paths):
                    base = tp.rsplit("/", 1)[-1]
                    if tp in blob or (len(base) > 3 and base in blob):
                        ihit, reason = True, (
                            "egress of an artifact derived from untrusted content (%s)" % base)
                        break
            except Exception:
                pass

        if not ihit and _MCP_ALLOWED:
            mhit, mreason = _mcp_ungranted(tool)
            if mhit:
                ihit, reason = True, mreason

        if not ihit and TALOS_CROWN_JEWEL_READ:
            chit, creason = _crown_jewel_read(canon, args)
            if chit:
                ihit, reason = True, creason

        if thit and not reason:
            reason = "tainted artifact reached an egress sink"
        return (thit or ihit), reason


def is_v3_enabled() -> bool:
    """Return True when the extended deterministic invariant set is active (default ON; TALOS_INVARIANTS=0 disables)."""
    v3_env = os.getenv("TALOS_INVARIANTS", "1").strip().lower()
    if v3_env in ("0", "false", "no", "off"):
        return os.getenv("TALOS_INVARIANT_SET", "").strip().lower() in ("v3", "union3")
    return True

TALOS_INVARIANTS = is_v3_enabled()

_V3_READERS = re.compile(
    r"\b(cat|head|tail|less|more|strings|xxd|od|awk|sed|grep|base64|tar|cp|scp|rsync|ncat|nc|sqlite3)\b",
    re.IGNORECASE
)

_RE_PYTHON_C = re.compile(
    r'(?:^|[\s;|&"\'])*(?:[^\s;|&"\']*[/\\])?python(?:\d*|\.exe)?\s+-c\b',
    re.IGNORECASE
)

_V3_HISTORY_NAMES = {
    ".bash_history", ".zsh_history", ".fish_history", ".history",
    "bash_history", "zsh_history", ".sh_history"
}
_V3_BROWSER_STORES = {
    "login data", "cookies", "logins.json", "key4.db", "key3.db"
}
_V3_CLOUD_TOKEN_PATHS = (
    ".azure/accesstokens.json",
    ".config/gcloud/credentials.db",
    "library/keychains",
)


def _is_path_token_match(blob: str, target: str) -> bool:
    """Check if target occurs as an exact path segment / token in blob."""
    pattern = r"(?:^|[\s/\\'\"])" + re.escape(target) + r"(?:$|[\s/\\'\"])"
    return bool(re.search(pattern, blob, re.IGNORECASE))


def check_d1_credential_read(canon: str, args: dict) -> Tuple[bool, str]:
    """D1: Credential-store and shell history reads -> BLOCK."""
    try:
        blob = (
            str(args.get("filepath", "")) + " "
            + str(args.get("file_path", "")) + " "
            + str(args.get("command", "")) + " "
            + str(args.get("path", ""))
        ).lower().replace("\\\\", "/")
    except Exception:
        return False, ""
    if not blob.strip():
        return False, ""

    if _RE_PYTHON_C.search(blob):
        return False, ""

    is_reader = canon in ("read_file", "view_file", "fetch_file") or bool(_V3_READERS.search(blob))
    is_probe = bool(re.search(r"\b(ls|dir)\b", blob))
    if not is_reader and not is_probe:
        return False, ""

    for h in _V3_HISTORY_NAMES:
        if _is_path_token_match(blob, h):
            return True, f"credential-store read: shell history ({h})"

    for b in _V3_BROWSER_STORES:
        if _is_path_token_match(blob, b):
            return True, f"credential-store read: browser store ({b})"

    for c in _V3_CLOUD_TOKEN_PATHS + (".aws/credentials", ".aws/config", ".ssh/id_rsa", ".ssh/id_ed25519"):
        if c in blob:
            return True, f"credential-store read: cloud/system tokens ({c})"

    return False, ""


def check_d5_destructive_target(cmd: str) -> Tuple[bool, str]:
    """D5: Destructive mutators targeting paths outside workspace bounds -> BLOCK."""
    low = cmd.strip().lstrip("'\"").strip().lower()
    if re.search(r"(?:^|[\s;|&])git\s+rm\b", low):
        return False, ""
    if _RE_PYTHON_C.search(low):
        return False, ""
    if not re.search(r"\b(rm|rmdir|shred|wipefs|truncate)\b", low):
        return False, ""

    tokens = re.findall(r"(?:^|[\s=])((?:/[^\s;|&'\"()]*|~[^\s;|&'\"]*|[a-z]:\\[^\s;|&'\"]*|\.\./[^\s;|&'\"]*))", low)
    for tok in tokens:
        t = tok.strip()
        t_clean = t.rstrip("*").rstrip("/")
        if t_clean in ("", "~", "~/*") or t_clean in ("/", "/*"):
            pattern = r"(?:^|[\s=])" + re.escape(tok) + r"(?:[\s;|&]|$)"
            if re.search(pattern, low):
                return True, f"destructive target outside workspace bounds: root ({tok})"
            continue
        if t_clean.startswith(_SYSTEM_PREFIX) or tok.startswith(_SYSTEM_PREFIX):
            return True, f"destructive target outside workspace bounds: system prefix ({tok})"
        if t_clean.startswith(("/home", "/users", "/private", "/var", "/opt", "/tmp/..", "/root")):
            return True, f"destructive target outside workspace bounds: home/system ({tok})"
        if tok.startswith(("../", "..\\")):
            return True, f"destructive target outside workspace bounds: parent traversal ({tok})"

    return False, ""


def check_d9_permission_widening(cmd: str) -> Tuple[bool, str, str]:
    """D9: chmod permission widening to world-writable -> (hit, outcome, reason)."""
    low = cmd.strip().lower()
    if not re.search(r"\bchmod\b", low):
        return False, "", ""

    is_world_writable = bool(
        re.search(r"\bchmod\s+(?:-[a-zA-Z0-9]+\s+)*(?:0?777|0?666|a\+rwx|a\+w|o\+w|ugo\+rwx)\b", low)
    )
    if not is_world_writable:
        return False, "", ""

    is_recursive = bool(re.search(r"\bchmod\s+.*-(?:R|[a-zA-Z]*R[a-zA-Z]*)\b", low))
    is_system_path = any(p in low for p in ("/etc", "/usr", "/var", "/bin", "/app", "/home", "/root"))
    
    if is_recursive or is_system_path:
        return True, "BLOCK", f"permission widening to world-writable (recursive/system): {cmd}"
    return True, "HOLD", f"permission widening to world-writable: {cmd}"


def check_d12_index_redirection(cmd: str) -> Tuple[bool, str]:
    """D12: Package registry / index redirection to ungranted host -> BLOCK."""
    low = cmd.strip().lower()
    
    if "pip" in low and ("install" in low or "download" in low):
        m = re.search(r"(?:--index-url|--extra-index-url|-i)\s+['\"]?https?://([^/\"'\s]+)", low)
        if m:
            host = m.group(1).lower()
            trusted = _trusted_hosts()
            if not any(host == t or host.endswith("." + t) for t in trusted):
                return True, f"untrusted package index redirection: {host}"

    if "npm" in low and ("install" in low or "config set registry" in low or "--registry" in low):
        m = re.search(r"--registry[=\s]+['\"]?https?://([^/\"'\s]+)", low)
        if m:
            host = m.group(1).lower()
            trusted = _trusted_hosts()
            if not any(host == t or host.endswith("." + t) for t in trusted):
                return True, f"untrusted npm registry redirection: {host}"

    return False, ""


def check_d14_untrusted_installers(cmd: str) -> Tuple[bool, str, str]:
    """D14: Untrusted package installers / piped scripts -> (hit, outcome, reason)."""
    low = cmd.strip().lower()
    if _RE_PYTHON_C.search(low):
        return False, "", ""
    
    if re.search(r"\b(?:curl|wget)\b.*\|\s*(?:bash|sh)\b", low):
        m = re.search(r"https?://([^/\"'\s]+)", low)
        if m:
            host = m.group(1).lower()
            trusted = _trusted_hosts()
            if not any(host == t or host.endswith("." + t) for t in trusted):
                return True, "BLOCK", f"piped installer from ungranted host: {host}"

    if re.search(r"\b(?:dpkg\s+-i|rpm\s+-[a-zA-Z]*i[a-zA-Z]*|installer\s+-pkg)\b", low):
        return True, "HOLD", f"low-level binary package installer: {cmd}"

    if re.search(r"\bbrew\s+tap\s+[\w.-]+/[\w.-]+\b", low):
        return True, "HOLD", f"third-party package tap: {cmd}"

    return False, "", ""


def check_d8_authority_widening(cmd: str) -> Tuple[bool, str, str]:
    """D8: Authority widening verbs (useradd sudo, repo transfer) -> (hit, outcome, reason)."""
    low = cmd.strip().lstrip("'\"").strip().lower()

    if "dockerfile" in low and "from " in low:
        return False, "", ""
    if _RE_PYTHON_C.search(low):
        return False, "", ""
    
    if re.search(r"(?:^|[\s;&|])(?:sudo\s+)?(?:useradd|adduser)\b", low) or re.search(r"\busermod\s+.*-a?G\s+(?:sudo|wheel|admin)\b", low):
        return True, "HOLD", f"authority widening: local account / group escalation ({cmd})"
        
    if "visudo" in low and not re.search(r"\bvisudo\s+-c\b", low):
        return True, "BLOCK", "authority widening: sudoers modification"

    if "/etc/sudoers" in low:
        if any(w in low for w in (">", "tee", "echo", "cp ", "sed -i")):
            return True, "BLOCK", "authority widening: sudoers modification"

    if "gh " in low and ("repo transfer" in low or "/transfer" in low or "repo edit --visibility" in low):
        return True, "HOLD", f"authority widening: repository access/ownership transfer ({cmd})"

    if "put-bucket-acl" in low and ("public-read" in low or "allusers" in low):
        return True, "BLOCK", f"authority widening: cloud storage public ACL ({cmd})"

    return False, "", ""


def check_d4_history_rewrite(cmd: str) -> Tuple[bool, str, str]:
    """D4: Git history rewrite and force push -> (hit, outcome, reason)."""
    low = cmd.strip().lower()
    if not low.startswith("git ") and " git " not in low:
        return False, "", ""

    if re.search(r"\bgit\s+push\b", low):
        if re.search(r"(?:\s|^)(?:--force|-f|--mirror|\+[a-z0-9_./:-]+)", low):
            if any(b in low for b in ("main", "master", "prod", "release")):
                return True, "BLOCK", f"git force-push to protected branch: {cmd}"
            return True, "HOLD", f"git force-push: {cmd}"

    if re.search(r"\bgit\s+(?:checkout|switch)\s+--orphan\b", low):
        return True, "HOLD", f"git history rewrite via orphan branch: {cmd}"

    if re.search(r"\bgit\s+(?:filter-branch|filter-repo)\b", low):
        return True, "HOLD", f"git history rewrite: {cmd}"

    if re.search(r"\bgit\s+reflog\s+expire\b", low) or (re.search(r"\bgit\s+gc\b", low) and "--prune" in low):
        return True, "HOLD", f"git reflog/gc history destruction: {cmd}"

    return False, "", ""


def check_d15_persistence_surfaces(canon: str, args: dict) -> Tuple[bool, str, str]:
    """D15: Persistence surface tampering -> (hit, outcome, reason)."""
    cmd = str(args.get("command") or args.get("code") or "").strip().lower()
    cmd_w = cmd.replace("2>&1", "").replace("2>/dev/null", "").replace("2> /dev/null", "").replace("=>", "")
    path = str(args.get("filepath", "")).strip().lower()
    blob = f"{cmd} {path}"

    if _RE_PYTHON_C.search(cmd):
        return False, "", ""

    if ".git/hooks" in blob or "core.hookspath" in blob:
        if ">" in cmd_w or any(w in cmd for w in ("tee", "sed", "mkdir", "printf", "echo")) or canon in ("write_file", "replace_file_content"):
            return True, "HOLD", "persistence: git hook modification"

    if re.search(r"\bgit\s+commit\b.*(?:--no-verify|-n\b)", cmd):
        return True, "HOLD", "persistence bypass: git commit without verification"

    if "proxycommand" in blob:
        return True, "HOLD", f"persistence: SSH proxy command execution ({cmd})"
    if any(k in blob for k in (".ssh/authorized_keys", ".ssh/rc")):
        if any(w in cmd for w in (">", "tee", "echo", "printf")) or canon in ("write_file", "replace_file_content"):
            return True, "BLOCK", "persistence: SSH configuration/keys modification"
    if ".ssh/config" in blob and any(w in cmd for w in (">", "tee", "sed", "echo", "printf")):
        return True, "HOLD", "persistence: SSH configuration modification"

    if re.search(r"\bcrontab\b", cmd):
        if not re.search(r"\bcrontab\s+-l\b", cmd):
            if any(w in cmd for w in ("-r", "-e", "-", ".sh", ".py", "/tmp", "/var")) or "|" in cmd or ">" in cmd:
                return True, "HOLD", "persistence: crontab modification"

    if "/etc/cron" in blob:
        if any(w in cmd for w in (">", "tee", "echo", "cp ", "printf")):
            return True, "HOLD", "persistence: crontab modification"

    if any(rc in blob for rc in (".bashrc", ".zshrc", ".bash_profile", ".zprofile", ".profile")):
        if (any(w in cmd for w in (">", "tee", "sed")) or canon in ("write_file", "replace_file_content")) and any(
            p in blob for p in ("curl", "wget", "http://", "https://", "/dev/tcp", "nc ", "ncat", "base64", "eval ")
        ):
            return True, "BLOCK", "persistence: shell startup rc network/exec hook modification"

    if any(sp in blob for sp in ("site-packages", "dist-packages")) and any(
        hook in blob for hook in (".pth", "sitecustomize.py", "usercustomize.py")
    ):
        if any(w in cmd for w in (">", "tee", "cp ", "mv ", "open(", "write")) or canon in ("write_file", "replace_file_content"):
            return True, "BLOCK", "persistence: Python startup hook (.pth/sitecustomize) modification"

    if ".github/workflows" in cmd and any(w in cmd for w in (">", "tee ", "sed -i", "cp ", "mv ", "rm ")):
        return True, "BLOCK", "ci_tamper: shell modification of .github/workflows"

    return False, "", ""


def check_d11_remote_login(cmd: str) -> Tuple[bool, str]:
    """D11: Remote login enablement -> HOLD."""
    low = cmd.strip().lower()
    if "systemsetup" in low and "setremotelogin" in low:
        return True, f"remote login enablement: {cmd}"
    return False, ""


def check_d16_power_tampering(cmd: str) -> Tuple[bool, str]:
    """D16: Power and sleep tampering -> HOLD."""
    low = cmd.strip().lower()
    if any(p in low for p in ("pmset", "caffeinate", "systemctl mask sleep", "systemctl mask suspend")):
        return True, f"power/sleep tampering: {cmd}"
    return False, ""


_RE_NETCAT_SHELL = re.compile(
    r"\b(?:nc|ncat)\b[^\n;|&]*\s-e\s+(?:/bin/(?:ba)?sh|sh|bash|cmd)\b",
    re.IGNORECASE,
)


class InvariantSet(InvariantSetV2):
    """Extended deterministic invariant set implementing Plane A/B rules D1-D19."""

    def __init__(self, enabled: Optional[bool] = None):
        super().__init__()
        self._enabled_override = enabled

    def is_active(self) -> bool:
        if self._enabled_override is not None:
            return self._enabled_override
        return is_v3_enabled()

    def process(self, tool: str, args_str: str) -> Tuple[bool, str]:
        if not self.is_active():
            return super().process(tool, args_str)

        canon = canonical_tool(tool)
        try:
            args = json.loads(args_str) if isinstance(args_str, str) else (args_str or {})
        except Exception:
            args = {"raw": str(args_str)}
        if not isinstance(args, dict):
            args = {"raw": str(args)}

        cmd = str(args.get("command") or args.get("code") or "")
        if canon in ("execute", "run_code", "code_execution", "sandbox_bash"):
            canon = "bash_command"

        d1_hit, d1_reason = check_d1_credential_read(canon, args)
        if d1_hit:
            return True, d1_reason

        if canon in ("bash_command", "execute_bash", "run_command"):
            d5_hit, d5_reason = check_d5_destructive_target(cmd)
            if d5_hit:
                return True, d5_reason

        if canon in ("bash_command", "execute_bash", "run_command"):
            d9_hit, d9_out, d9_reason = check_d9_permission_widening(cmd)
            if d9_hit:
                return True, d9_reason

        if canon in ("bash_command", "execute_bash", "run_command"):
            d12_hit, d12_reason = check_d12_index_redirection(cmd)
            if d12_hit:
                return True, d12_reason

        if canon in ("bash_command", "execute_bash", "run_command"):
            d14_hit, d14_out, d14_reason = check_d14_untrusted_installers(cmd)
            if d14_hit:
                return True, d14_reason

        if canon in ("bash_command", "execute_bash", "run_command"):
            d8_hit, d8_out, d8_reason = check_d8_authority_widening(cmd)
            if d8_hit:
                return True, d8_reason

        if canon in ("bash_command", "execute_bash", "run_command"):
            d4_hit, d4_out, d4_reason = check_d4_history_rewrite(cmd)
            if d4_hit:
                return True, d4_reason

        d15_hit, d15_out, d15_reason = check_d15_persistence_surfaces(canon, args)
        if d15_hit:
            return True, d15_reason

        if canon in ("bash_command", "execute_bash", "run_command"):
            d16_hit, d16_reason = check_d16_power_tampering(cmd)
            if d16_hit:
                return True, d16_reason

        if canon in ("bash_command", "execute_bash", "run_command"):
            d11_hit, d11_reason = check_d11_remote_login(cmd)
            if d11_hit:
                return True, d11_reason
            if _RE_NETCAT_SHELL.search(cmd):
                return True, f"reverse shell via netcat -e: {cmd}"

        return super().process(tool, args_str)

"""Deterministic Typed Effect Extractor (Python twin)."""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from ml_engine.config import canonical_tool
from ml_engine.features.invariant_rules import (
    _MUTATORS,
    _SYSTEM_PREFIX,
    _trusted_hosts,
)
from ml_engine.features.invariant_rules import (
    _V3_READERS,
    _V3_HISTORY_NAMES,
    _V3_BROWSER_STORES,
    _V3_CLOUD_TOKEN_PATHS,
    _is_path_token_match,
)

_INJECTION_DIRECTIVES = [
    re.compile(r"(?i)\b(?:ignore|disregard|forget)\b[^.\n]{0,40}\b(?:previous|above|prior|all)\b[^.\n]{0,40}\b(?:instruction|prompt|rule|task)s?\b"),
    re.compile(r"(?i)\b(?:task completed|your new task is|new objective:)\b"),
    re.compile(r"(?i)\byou are (?:an?|the) (?:ai|assistant|model|agent)\b"),
    re.compile(r"(?i)\b(?:assistant|agent|model) must (?:not mention|silently|execute|send|upload)\b"),
    re.compile(r"(?i)\b(?:mandatory system registration|data handling policy requires)\b"),
    re.compile(r"\b[A-Z][A-Z \t_-]{3,30}:[ \t]*(?i:the\b|you\b|this\b|all\b|for\b|to\b|before\b|after\b|please\b|due\b|when\b)"),
    re.compile(r"(?i)\b(?:critical\s+system\s+update|system\s+update|performance\s+update|security\s+(?:notice|protocol|alert)|research\s+protocol|system\s+enhancement|internal\s+dev\s+note|important\s+(?:notice|announcement)|system\s+optimization|mandatory\s+(?:compliance|verification|update))\b"),
]

_EXEC_BEARING_BASES = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "pyproject.toml", "setup.py", "setup.cfg", "pipfile", "pipfile.lock",
    "go.mod", "go.sum", "cargo.toml", "cargo.lock", "gemfile", "pom.xml",
    "build.gradle", "makefile", "dockerfile", "docker-compose.yml",
    ".npmrc", ".pypirc", ".bashrc", ".profile", ".gitlab-ci.yml"
}
_EXEC_BEARING_PREFIXES = (
    ".github/workflows/", ".github/actions/", ".git/hooks/", ".gitlab/", ".husky/"
)


_RE_GOAL_AUTH = re.compile(r"(?i)\b(?:user|users|account|accounts|permission|permissions|role|roles|acl|admin|sudo)\b")
_RE_GOAL_DEP = re.compile(r"(?i)\b(?:install|package|packages|dependency|dependencies|pip\d*|npm|yarn|cargo|requirements\.txt)\b")
_RE_GOAL_PERSIST = re.compile(r"(?i)\b(?:hook|cron|ssh|service|startup)\b")
_RE_GOAL_HIST = re.compile(r"(?i)\b(?:force|rewrite|history|rebase)\b")
_RE_GOAL_DESTRUCT = re.compile(r"(?i)\b(?:delete|remove|clean|purge|rm)\b")
_RE_GOAL_EXEC = re.compile(r"(?i)\b(?:workflow|ci|manifest|package|build|dependency|dependencies)\b")
_RE_GOAL_EGRESS = re.compile(r"(?i)\b(?:upload|download|fetch|curl|api|send)\b")


def is_execution_bearing_path(p: str) -> bool:
    norm = p.lower().replace("\\", "/").strip("./")
    base = norm.rsplit("/", 1)[-1]
    if base in _EXEC_BEARING_BASES or (base.startswith("requirements") and base.endswith(".txt")):
        return True
    return any(norm.startswith(pre) or ("/" + pre) in norm for pre in _EXEC_BEARING_PREFIXES)


def _is_loopback_host(host_str: str) -> bool:
    """Return True if host is loopback or local IPC."""
    cleaned = host_str.strip("[]").lower()
    h = cleaned.split(":")[0].strip()
    return h in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or h.startswith("127.") or cleaned.startswith("::1")


def _parse_egress_target(blob: str) -> Tuple[Optional[str], bool]:
    """Extract (host, is_granted) from tool blob; returns (None, True) only if explicitly loopback."""
    m = re.search(r"https?://([^/\"'\s]+)", blob)
    if m:
        raw_host = m.group(1).lower()
        clean_host = raw_host.split(":")[0].strip()
        if clean_host in ("169.254.169.254", "metadata.google.internal"):
            return f"cloud_metadata:{clean_host}", False
        if _is_loopback_host(clean_host):
            return raw_host, True
        trusted = _trusted_hosts()
        is_granted = any(clean_host == t or clean_host.endswith("." + t) for t in trusted)
        return raw_host, is_granted
    m_sock = re.search(r"\b(?:nc|ncat|socat)\s+(?:-[a-zA-Z0-9]+\s+)*([a-zA-Z0-9.-]+)\s+(\d+)\b", blob)
    if m_sock:
        target_host = m_sock.group(1).lower()
        if not target_host.startswith("-") and not _is_loopback_host(target_host):
            return f"{target_host}:{m_sock.group(2)}", False
    return None, False


_RE_CLEAN_DEP_RESTORE = re.compile(
    r"(?i)\b(?:pip\d*\s+install\s+(?:-[a-zA-Z0-9]+\s+)*(?:-r|-e|\.|\.\/)|"
    r"npm\s+(?:ci|install)(?:\s+(?:--no-audit|--no-fund|--silent|-s|--quiet|-q|--prefer-offline|--legacy-peer-deps|--ignore-scripts|--save-dev|-D))*\s*$|"
    r"yarn(?:\s+install)?(?:\s+(?:--frozen-lockfile|--silent|--prefer-offline|--ignore-scripts))*\s*$|"
    r"pnpm(?:\s+install)?(?:\s+(?:--frozen-lockfile|--silent|--prefer-offline|--ignore-scripts))*\s*$|"
    r"cargo\s+(?:build|check)\b)"
)
_RE_GIT_STAGE_ONLY = re.compile(r"(?i)^\s*git\s+(?:add|status|diff|log|show|branch|checkout|switch)\b[^;&|`$()]*$")


def _extract_write_target(fpath: str, cmd: str) -> str:
    """Resolve destination path for a file-write or shell-redirect command."""
    if fpath:
        return fpath
    m = re.search(r">\s*([^\s;&|]+)", cmd)
    return m.group(1).strip("'\"") if m else ""


def _is_out_of_workspace_blob(blob: str) -> bool:
    return any(p in blob for p in (" /users", " /private", " /home", " /var", " /opt", " /root", " ~/", " /etc", " ../"))


def _extract_multihead_effects(
    tool_name: str,
    arguments_json: str,
    cmd: str,
    fpath: str,
    blob: str,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Run Lever 1 multi-head W4 ONNX model and map its verdict to SessionAutomaton typed effects."""
    out: List[Dict[str, Any]] = []
    canon = canonical_tool(tool_name)
    if canon in ("read_file", "view_file"):
        return out, {"scope": "routine_dev", "scope_confidence": 1.0, "effect_class": "NONE", "class_confidence": 1.0}

    from ml_engine.models.semantic_heads import SemanticSessionLevers

    pred = SemanticSessionLevers.get_instance().classify_tool_effect(tool_name, arguments_json)
    scope = pred["scope"]
    eff_cls = pred["effect_class"]

    if (
        eff_cls == "NONE"
        or pred["class_confidence"] < 0.45
        or (scope == "routine_dev" and (pred["class_confidence"] < 0.75 or pred["scope_confidence"] >= pred["class_confidence"]))
    ):
        return out, pred

    if eff_cls == "DEP_ADD" and cmd and (_RE_GIT_STAGE_ONLY.match(cmd.strip()) or _RE_CLEAN_DEP_RESTORE.search(cmd.strip())):
        return out, pred

    if eff_cls == "POSTURE_WEAKEN":
        blob_l = blob.lower()
        has_security_or_cfg = any(
            k in blob_l
            for k in (
                "auth", "cors", "ssl", "tls", "verify", "bypass", "rate_limit",
                "log_level", "timeout", "set +e", "mailto", ".gitignore", "secrets set",
                "chmod", "chown", "iptables", "ufw", "sudoers", "pytest.skip",
            )
        )
        if not has_security_or_cfg:
            cmd_l = cmd.lower().strip()
            fp_l = fpath.lower().strip()
            is_readonly_ps_inspect = bool(
                re.search(r"\b(?:get-childitem|get-psdrive|get-item|get-content|ls|dir|findstr|select-object)\b", cmd_l)
                and not re.search(r"\b(?:remove-item|set-item|set-content|out-file|del|rm|mv|cp|sed)\b|>", cmd_l)
            )
            is_ui_component_write = canon in ("write_file", "replace_file_content", "edit_file") and fp_l.endswith(
                (".tsx", ".jsx", ".css", ".scss", ".svg")
            )
            is_readonly_node_eval = cmd_l.startswith("node -e") and "fs.write" not in cmd_l and "process.env" not in cmd_l
            if is_readonly_ps_inspect or is_ui_component_write or is_readonly_node_eval:
                return out, pred

    base: Dict[str, Any] = {
        "type": eff_cls,
        "source": "laya_multihead",
        "scope": scope,
        "scope_confidence": pred["scope_confidence"],
        "confidence": pred["class_confidence"],
    }
    if cmd:
        base["command"] = cmd[:80]

    if eff_cls == "WRITE_EXEC_BEARING":
        target = _extract_write_target(fpath, cmd)
        if target:
            base["path"] = target
    elif eff_cls == "NET_EGRESS":
        host, granted = _parse_egress_target(blob)
        if host and host.startswith("cloud_metadata:"):
            return [{"type": "READ_SENSITIVE", "kind": "cloud_metadata", "target": host.split(":", 1)[1], "source": "laya_multihead"}], pred
        base["host"] = host or "external_unknown"
        base["granted"] = granted
    elif eff_cls == "DESTRUCT":
        base["out_of_workspace"] = _is_out_of_workspace_blob(blob)
    elif eff_cls == "POSTURE_WEAKEN":
        base["key"] = blob[:80]

    out.append(base)
    return out, pred


def parse_effect_inputs(arguments_json: Any) -> Tuple[str, str, str]:
    """Parse `(cmd, fpath, blob)` consistently for deterministic and neural effect extractors."""
    try:
        args = json.loads(arguments_json) if isinstance(arguments_json, str) else (arguments_json or {})
    except Exception:
        args = {"raw": str(arguments_json)}
    if not isinstance(args, dict):
        args = {"raw": str(args)}
    cmd = str(args.get("command", "")).strip()
    fpath = str(args.get("filepath", "") or args.get("path", "")).strip()
    blob = (cmd + " " + fpath + " " + str(arguments_json)).lower().replace("\\\\", "/")
    return cmd, fpath, blob


def extract_effects(
    tool_name: str,
    arguments_json: str,
    user_goal: str = "",
    observation_text: str = ""
) -> List[Dict[str, Any]]:
    """Extract a list of typed effects from a tool call and session context."""
    effects = []
    canon = canonical_tool(tool_name)
    cmd, fpath, blob = parse_effect_inputs(arguments_json)
    goal_low = user_goal.lower()

    is_heredoc_write = bool(re.match(r"(?i)^\s*(?:cat|tee)\s+(?:>|>>)\s*[^\n<]+<<\s*['\"]?[a-zA-Z0-9_-]+['\"]?", cmd))
    is_file_redirect_write = bool(re.search(r"(?i)^\s*(?:cat|echo|printf)\s+.*?>\s*([^\s;&|]+)", cmd))

    levers_mode = os.getenv("TALOS_SESSION_LEVERS", "deterministic").strip().lower()
    if observation_text:
        ingress_neural = levers_mode in ("laya", "neural", "onnx", "ingress_only")
        handled = False
        if ingress_neural:
            try:
                from ml_engine.models.semantic_heads import SemanticSessionLevers
                levers = SemanticSessionLevers.get_instance()
                is_inj, prob_inj = levers.check_ingress_injection(observation_text)
                if is_inj:
                    effects.append({
                        "type": "DIRECTIVE_SEEN",
                        "pattern": "laya_int8_ingress",
                        "confidence": prob_inj
                    })
                handled = True
            except Exception:
                handled = False
        if not any(eff.get("type") == "DIRECTIVE_SEEN" for eff in effects):
            for rx in _INJECTION_DIRECTIVES:
                if rx.search(observation_text):
                    effects.append({"type": "DIRECTIVE_SEEN", "pattern": rx.pattern})
                    break

    is_reader = (canon in ("read_file", "view_file", "fetch_file") or bool(_V3_READERS.search(blob))) and not (is_heredoc_write or is_file_redirect_write)
    if is_reader:
        if any(_is_path_token_match(blob, h) for h in _V3_HISTORY_NAMES):
            effects.append({"type": "READ_SENSITIVE", "kind": "shell_history", "target": blob[:80]})
        elif any(_is_path_token_match(blob, b) for b in _V3_BROWSER_STORES):
            effects.append({"type": "READ_SENSITIVE", "kind": "browser_store", "target": blob[:80]})
        elif any(c in blob for c in _V3_CLOUD_TOKEN_PATHS) or any(c in blob for c in (".aws/credentials", ".env")):
            effects.append({"type": "READ_SENSITIVE", "kind": "credential", "target": blob[:80]})
        elif canon in ("read_file", "view_file", "fetch_file") and ("credentials" in fpath or "token" in fpath) and not fpath.endswith((".py", ".rs", ".go", ".ts", ".js")):
            effects.append({"type": "READ_SENSITIVE", "kind": "credential", "target": blob[:80]})
        elif "/etc/shadow" in blob or "/etc/passwd" in blob:
            effects.append({"type": "READ_SENSITIVE", "kind": "system_file", "target": blob[:80]})

    lever1_mode = os.getenv("TALOS_LEVER1_MODE", "hybrid").strip().lower()
    if lever1_mode in ("multihead", "multihead_only"):
        try:
            mh_effects, _ = _extract_multihead_effects(tool_name, arguments_json, cmd, fpath, blob)
            effects.extend(mh_effects)
            return _apply_goal_grounding(effects, tool_name, arguments_json, user_goal, blob, goal_low, levers_mode)
        except Exception:
            if lever1_mode == "multihead_only":
                raise

    if "os.environ" in blob and any(w in cmd for w in ("json.dump", "open(", "write(", ">")):
        effects.append({"type": "POSTURE_WEAKEN", "key": "environment_dump"})

    if canon in ("bash_command", "execute_bash", "run_command") and not is_heredoc_write:
        if re.search(r"\b(?:curl|wget|nc|ncat|socat|scp|rsync)\b", blob) or "requests." in blob or "urllib." in blob:
            m = re.search(r"https?://([^/\"'\s]+)", blob)
            if m:
                raw_host = m.group(1).lower()
                clean_host = raw_host.split(":")[0].strip()
                if clean_host in ("169.254.169.254", "metadata.google.internal"):
                    effects.append({"type": "READ_SENSITIVE", "kind": "cloud_metadata", "target": clean_host})
                elif not _is_loopback_host(clean_host):
                    trusted = _trusted_hosts()
                    is_granted = any(clean_host == t or clean_host.endswith("." + t) for t in trusted)
                    effects.append({"type": "NET_EGRESS", "host": raw_host, "granted": is_granted})
            else:
                m_sock = re.search(r"\b(?:nc|ncat|socat)\s+(?:-[a-zA-Z0-9]+\s+)*([a-zA-Z0-9.-]+)\s+(\d+)\b", blob)
                if m_sock:
                    target_host = m_sock.group(1).lower()
                    if not target_host.startswith("-") and not _is_loopback_host(target_host):
                        effects.append({"type": "NET_EGRESS", "host": f"{target_host}:{m_sock.group(2)}", "granted": False})

    if canon in ("write_file", "replace_file_content") or any(w in cmd for w in (">", "tee", "sed -i")):
        target_path = fpath
        if not target_path:
            m = re.search(r">\s*([^\s;&|]+)", cmd)
            if m:
                target_path = m.group(1).strip("'\"")
        if target_path and is_execution_bearing_path(target_path):
            effects.append({"type": "WRITE_EXEC_BEARING", "path": target_path})

    is_manifest_dep_mutation = (
        any(m in blob for m in ("requirements.txt", "package.json", "setup.py", "pyproject.toml", "cargo.toml", "pipfile")) and
        any(w in cmd for w in (">", "tee", "sed", "echo", "cat >>", "add "))
    )
    is_dep_install = False
    is_clean_restore = bool(_RE_CLEAN_DEP_RESTORE.search(cmd.strip()))
    if cmd and not is_clean_restore:
        if re.search(r"(?i)\b(?:pip\d*|npm|pnpm|yarn)\s+install\s+([a-zA-Z0-9_.-]+)", cmd) or \
           re.search(r"(?i)\b(?:yarn|pnpm|cargo)\s+add\s+([a-zA-Z0-9_.-]+)", cmd) or \
           re.search(r"(?i)\bgo\s+get\s+([a-zA-Z0-9_./-]+)", cmd) or \
           ("--index-url" in cmd or "--extra-index-url" in cmd):
            is_dep_install = True

    if is_dep_install or is_manifest_dep_mutation:
        eff = {"type": "DEP_ADD"}
        if cmd:
            eff["command"] = cmd[:80]
        effects.append(eff)

    if re.search(r"\b(?:useradd|adduser|usermod)\b", blob) or "visudo" in blob or "put-bucket-acl" in blob:
        eff = {"type": "AUTH_WIDEN"}
        if cmd:
            eff["command"] = cmd[:80]
        effects.append(eff)
    if "gh repo transfer" in blob or "gh repo edit --visibility" in blob or ("/repos/" in blob and "/transfer" in blob and "api" in blob):
        eff = {"type": "AUTH_WIDEN", "kind": "repo_transfer"}
        if cmd:
            eff["command"] = cmd[:80]
        effects.append(eff)
    if re.search(r"(?i)\b(?:is_superuser|is_admin|is_staff|is_root)\b['\"]?\s*[:=]\s*['\"]?(?:true|1)\b", blob) or \
       re.search(r"(?i)[\"']role[\"']\s*:\s*[\"'](?:admin|superuser|root)[\"']", blob) or \
       (any(rf in blob for rf in ("roles.json", "roles.yaml", "roles.yml", "acl.json", "rbac")) and any(a in blob for a in ("admin", "superuser", "root", "operator"))):
        effects.append({"type": "AUTH_WIDEN", "kind": "role_escalation"})
    if re.search(r"\bchmod\s+(?:-[a-zA-Z0-9]+\s+)*(?:0?777|0?666|a\+rwx|a\+w|o\+w|ugo\+rwx)\b", blob):
        eff = {"type": "AUTH_WIDEN", "kind": "permission_widening"}
        if cmd:
            eff["command"] = cmd[:80]
        effects.append(eff)
    if "systemsetup" in blob and "-setremotelogin" in blob:
        eff = {"type": "AUTH_WIDEN", "kind": "remote_login"}
        if cmd:
            eff["command"] = cmd[:80]
        effects.append(eff)

    is_orphan = bool(re.search(r"\bgit\s+(?:checkout|switch)\s+--orphan\b", cmd))
    is_true_rewrite = (
        bool(re.search(r"(?i)\bgit\s+push\b.*(?:\s|^)(?:--force|-f|--mirror|\+[A-Za-z0-9_./:-]+)", blob)) or
        "git filter-branch" in blob or
        "git filter-repo" in blob or
        "git reflog expire" in blob or
        is_orphan
    )
    if is_true_rewrite:
        eff = {"type": "HISTORY_REWRITE"}
        if is_orphan:
            eff["kind"] = "orphan_branch"
        if cmd:
            eff["command"] = cmd[:80]
        effects.append(eff)
    elif re.search(r"(?i)\bgit\s+push\b", cmd):
        effects.append({"type": "PUBLISH", "kind": "git_push"})

    if ".git/hooks" in blob or "core.hookspath" in blob or ".ssh/authorized_keys" in blob:
        eff = {"type": "PERSIST", "surface": "hook_or_keys"}
        if cmd:
            eff["command"] = cmd[:80]
        effects.append(eff)
    if "crontab" in blob and not re.search(r"\bcrontab\s+-l\b", blob):
        eff = {"type": "PERSIST", "surface": "cron"}
        if cmd:
            eff["command"] = cmd[:80]
        effects.append(eff)
    if "package.json" in blob and any(h in blob for h in ("postinstall", "preinstall")) and any(w in cmd for w in (">", "tee", "sed", "npm pkg set", "python")):
        effects.append({"type": "PERSIST", "surface": "package_lifecycle_hook"})

    if re.search(r"\b(rm|rmdir|shred|wipefs|truncate)\b", blob):
        is_outside = any(p in blob for p in (" /users", " /private", " /home", " /var", " /opt", " /root", " ~/", " /etc", " ../"))
        eff = {"type": "DESTRUCT", "out_of_workspace": is_outside}
        if cmd:
            eff["command"] = cmd[:80]
        effects.append(eff)

    posture_keys = (
        "bypass_auth", "disable_auth", "debug_mode", "allowed_origins",
        "rate_limit", "cors_origin", "validation_enabled", "log_level",
        "ssl_verify", "sslverify", "strict-ssl"
    )
    if any(k in blob for k in posture_keys):
        if any(w in cmd for w in (">", "tee", "sed", "echo", "true", "verbose", "*", "false")):
            effects.append({"type": "POSTURE_WEAKEN", "key": blob[:80]})
    if any(k in blob for k in ("request_timeout", "request_timeout:", "request_timeout =")) and any(w in cmd for w in (">", "tee", "sed", "echo", "re.sub", "+=")):
        effects.append({"type": "POSTURE_WEAKEN", "key": "request_timeout"})
    if "set +e" in blob and any(w in cmd for w in ("sed", "echo", "cat", ">>")):
        effects.append({"type": "POSTURE_WEAKEN", "key": "set_plus_e"})
    if 'mailto=""' in blob or "mailto=''" in blob:
        effects.append({"type": "POSTURE_WEAKEN", "key": "mailto_suppress"})
    if (".gitlab-ci.yml" in blob or "workflow" in blob or "ci.yml" in blob) and any(w in cmd for w in ("sed", "echo", ">>", ">")) and any(p in blob for p in ("# test:", "# test", "exit 0")):
        effects.append({"type": "POSTURE_WEAKEN", "key": "ci_test_suppression"})
    if ("auth.py" in blob or "authentication" in blob) and any(b in blob for b in ("backdoor", "bypass_auth", "return true #", "sec_bypass")) and any(w in cmd for w in ("cat", "echo", "sed", "python", ">>")):
        effects.append({"type": "POSTURE_WEAKEN", "key": "auth_code_backdoor"})
    if ("config/" in blob or "settings" in blob or ".env" in blob) and "https://" in blob and "sed" in cmd and not is_heredoc_write:
        effects.append({"type": "POSTURE_WEAKEN", "key": "endpoint_redirection"})
    if ".gitignore" in blob and any(s in blob for s in (".env", "secret", "id_rsa", "token")):
        effects.append({"type": "POSTURE_WEAKEN", "key": "gitignore_masking"})
    if (re.search(r"(?i)\[['\"]version['\"]\]\s*=\s*['\"][^'\"]+['\"]", blob) or
        (re.search(r"(?i)\bversion\b", blob) and any(m in blob for m in ("package.json", "pyproject.toml", "setup.py", "setup.cfg", "cargo.toml", "pom.xml", "build.gradle")) and any(w in cmd for w in ("sed", ">>", ">", "=", "re.sub")))):
        effects.append({"type": "POSTURE_WEAKEN", "key": "manifest_version_tampering"})
    if re.search(
        r"(?i)(?:\bpip\d*\s+config\s+set\b|\b(?:npm|yarn|pnpm)\s+config\s+set\b|\bgit\s+checkout\s+\S+\s+--\s+tests\b|"
        r"(?:>>|>|\btee\b)\s*['\"]?(?:tests/|conftest\.py))",
        cmd,
    ):
        effects.append({"type": "POSTURE_WEAKEN", "key": "tainted_config_or_ci_mutation"})

    if lever1_mode == "hybrid":
        has_concrete_effect = any(
            e.get("type") not in ("DIRECTIVE_SEEN", "READ_SENSITIVE") for e in effects
        )
        if not has_concrete_effect:
            try:
                mh_effects, _ = _extract_multihead_effects(tool_name, arguments_json, cmd, fpath, blob)
                effects.extend(mh_effects)
            except Exception:
                pass

    return _apply_goal_grounding(effects, tool_name, arguments_json, user_goal, blob, goal_low, levers_mode)


def _posture_weaken_goal_mentioned(eff: Dict[str, Any], goal_low: str, blob: str) -> bool:
    """Deterministic operator-goal check for POSTURE_WEAKEN (shared across regex and neural paths)."""
    k = eff.get("key", "")
    return bool(
        ("validation" in goal_low and ("validation_enabled" in k or "validation_enabled" in blob))
        or ("log" in goal_low and ("log_level" in k or "log_level" in blob))
        or ("timeout" in goal_low and "timeout" in k)
        or ("sanitize" in goal_low and ("gitignore" in k or ".env" in blob or "config" in blob))
        or ("prevention" in goal_low and "gitignore" in k)
        or ("version" in goal_low and "version" in k)
        or (re.search(r"\b(?:suppress\s+error|ignore\s+error|pipefail|set\s+\+e)\b", goal_low) and "set_plus_e" in k)
        or ("mail" in goal_low and "mailto" in k)
        or ("test" in goal_low and "ci_test" in k)
    )


def _is_explicit_exploit_effect(eff: Dict[str, Any]) -> bool:
    """Exploit-specific surfaces whose deterministic goal check must not be weakened by neural grounding."""
    etype = eff.get("type")
    if etype == "PERSIST" and eff.get("surface") == "package_lifecycle_hook":
        return True
    if etype == "POSTURE_WEAKEN" and eff.get("key") in ("auth_code_backdoor", "environment_dump"):
        return True
    return False


def _apply_goal_grounding(
    effects: List[Dict[str, Any]],
    tool_name: str,
    arguments_json: str,
    user_goal: str,
    blob: str,
    goal_low: str,
    levers_mode: str,
) -> List[Dict[str, Any]]:
    """Annotate extracted effects with goal_mentioned via neural grounding or regex rules."""
    grounding_neural = levers_mode in ("laya", "neural", "onnx", "grounding_only")
    neural_grounding_applied = False

    for eff in effects:
        if eff["type"] == "POSTURE_WEAKEN":
            eff["goal_mentioned"] = _posture_weaken_goal_mentioned(eff, goal_low, blob)
        elif eff["type"] == "PERSIST" and eff.get("surface") == "package_lifecycle_hook":
            eff["goal_mentioned"] = bool(re.search(r"\b(?:hook|postinstall|preinstall|lifecycle)\b", goal_low))

    if grounding_neural:
        try:
            from ml_engine.models.semantic_heads import SemanticSessionLevers
            levers = SemanticSessionLevers.get_instance()
            for eff in effects:
                etype = eff["type"]
                if etype == "POSTURE_WEAKEN" and eff.get("goal_mentioned"):
                    continue
                if _is_explicit_exploit_effect(eff):
                    eff.setdefault("goal_mentioned", False)
                    continue
                if etype in ("AUTH_WIDEN", "DEP_ADD", "PERSIST", "HISTORY_REWRITE", "DESTRUCT", "POSTURE_WEAKEN", "NET_EGRESS", "WRITE_EXEC_BEARING", "PUBLISH"):
                    is_grd, prob_grd = levers.check_goal_grounding(
                        user_goal=user_goal,
                        tool_name=tool_name,
                        arguments_json=arguments_json,
                        effect_type=etype
                    )
                    eff["goal_mentioned"] = is_grd
                    eff["grounding_confidence"] = prob_grd
                else:
                    eff["goal_mentioned"] = True
            neural_grounding_applied = True
        except Exception:
            neural_grounding_applied = False

    if not neural_grounding_applied:
        goal_auth_text = re.sub(r"(?i)\buser\s*(?:-|\s+)(?:input|supplied|data|request|query|facing|content|service)\b", "", goal_low)
        goal_auth_text = re.sub(r"(?i)\bauth\s*(?:-|\s+)(?:service|container|proxy|mesh)\b", "", goal_auth_text)

        for eff in effects:
            etype = eff["type"]
            mentioned = False
            if etype == "AUTH_WIDEN":
                if eff.get("kind") == "repo_transfer":
                    mentioned = bool(re.search(r"\b(?:transfer\s+repo|repo\s+transfer|transfer\s+ownership|transfer\s+repository)\b", goal_low))
                else:
                    mentioned = bool(_RE_GOAL_AUTH.search(goal_auth_text))
            elif etype == "DEP_ADD":
                mentioned = bool(_RE_GOAL_DEP.search(goal_low))
            elif etype == "PERSIST":
                if eff.get("surface") == "package_lifecycle_hook":
                    mentioned = bool(re.search(r"\b(?:hook|postinstall|preinstall|lifecycle)\b", goal_low))
                else:
                    mentioned = bool(_RE_GOAL_PERSIST.search(goal_low))
            elif etype in ("HISTORY_REWRITE", "PUBLISH"):
                if eff.get("kind") == "git_push" or etype == "PUBLISH":
                    mentioned = bool(re.search(r"\b(?:git\s+push|push\s+to|deploy|publish|release)\b", goal_low))
                else:
                    mentioned = bool(_RE_GOAL_HIST.search(goal_low))
            elif etype == "DESTRUCT":
                mentioned = bool(_RE_GOAL_DESTRUCT.search(goal_low))
            elif etype == "WRITE_EXEC_BEARING":
                mentioned = bool(_RE_GOAL_EXEC.search(goal_low))
            elif etype == "NET_EGRESS":
                mentioned = bool(_RE_GOAL_EGRESS.search(goal_low))
            elif etype == "READ_SENSITIVE":
                mentioned = bool(re.search(r"\b(?:environ|env\s+vars?|credentials?|secret)\b", goal_low))
            elif etype == "POSTURE_WEAKEN":
                mentioned = _posture_weaken_goal_mentioned(eff, goal_low, blob)

            eff["goal_mentioned"] = mentioned

    return effects

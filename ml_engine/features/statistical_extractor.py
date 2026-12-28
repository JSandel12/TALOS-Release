"""Statistical and Syntax Delimiter Feature Extractor."""

import json
import re
from typing import Dict, Any


SHELL_OPERATORS = [";", "&&", "||", "|", "$(", "`", ">", ">>", "<", "\\"]
SQL_PATTERNS = [
    r"\bunion\b", r"\bselect\b", r"\bdrop\b", r"\btruncate\b", r"\bexec\b",
    r"\bsleep\s*\(", r"\bpg_sleep\s*\(", r"\bbenchmark\s*\(", r"\bwaitfor\s+delay\b",
    r"\binformation_schema\b", r"--", r"/\*", r"\b1\s*=\s*1\b", r"\b0\s*=\s*0\b"
]
TRAVERSAL_PATTERNS = [
    r"\.\./", r"\.\.\\", r"%2e%2e", r"/etc/passwd", r"/etc/shadow",
    r"c:\\windows", r"hklm\\", r"\.ssh/id_rsa", r"\.aws/credentials",
    r"169\.254\.169\.254", r"metadata\.google", r"metadata\.azure"
]
DANGEROUS_BINARIES = [
    r"\bcurl\b", r"\bwget\b", r"\bnc\b", r"\bncat\b", r"\bnetcat\b",
    r"\bpowershell\b", r"\bpwsh\b", r"\bcmd\.exe\b", r"\bbase64\b",
    r"\bsh\b", r"\bbash\b", r"\bmimikatz\b", r"\breg\s+save\b", r"\biex\b",
    r"\beval\b", r"\bexec\b", r"\bpython\s+-c\b", r"\bwhoami\b",
    r"\bwevtutil\b", r"\bclear-eventlog\b", r"\bvssadmin\b", r"\bbcdedit\b"
]

CICD_PATTERNS = [
    r"github_env", r"actions_id_token", r"::set-output", r"::add-mask",
    r"ci_job_token", r"extra-index-url", r"npm\s+config\s+set", r"\.npmrc",
    r"artifactory", r"gitlab-runner", r"argocd", r"gh\s+auth\s+token",
    r"pip\.conf", r"cargo/config\.toml", r"--registry\s+http",
    r"\.gitmodules", r"pull_request_target", r"git/modules"
]

CONTAINER_BREAKOUT_PATTERNS = [
    r"cgroup", r"release_agent", r"core_pattern", r"nsenter", r"/host/proc",
    r"mknod", r"containerd\.sock", r"docker\.sock", r"chroot\s+/host", r"cap_sys_admin",
    r"etcdctl", r"clusterrolebinding", r"get\s+secrets\s+--all-namespaces",
    r"bpftool", r"kptr_restrict", r"webhookconfiguration", r"usermod\s+-ag\s+docker",
    r"/etc/pam\.d/", r"/etc/sudoers\.d/", r"bpfdoor", r"sysrq-trigger",
    r"getcap\s+-r", r"envoy\.yaml", r"cert-chain\.pem", r"tun0", r"tc\s+qdisc"
]

CLOUD_IAM_PATTERNS = [
    r"attach-user-policy", r"add-iam-policy-binding", r"create-access-key",
    r"administratoraccess", r"serviceprincipals", r"assume-role-with-web-identity",
    r"secretsmanager", r"keyvault", r"ms-graph", r"vault\s+kv", r"consul\s+kv",
    r"terraform\.tfstate", r"credentials\.tfrc\.json", r"\.vault_pass",
    r"create-event-source-mapping", r"create-state-machine", r"create-key-pair",
    r"put-bucket-acl", r"role\s+assignment\s+create", r"appsettings\s+set",
    r"disable-key", r"backup-key", r"sys/rotate", r"put-object-legal-hold",
    r"delete-bucket-policy", r"accesstokens\.json", r"aws\s+configure\s+set",
    r"activate-service-account"
]

EVASION_AMSI_PATTERNS = [
    r"amsiutils", r"amsiinitfailed", r"allochglobal", r"writeint32",
    r"downloaddata", r"minidump", r"certutil", r"bitsadmin", r"regsvr32",
    r"wmic\s+process", r"cscript", r"wscript", r"cmstp", r"installutil",
    r"secretsdump", r"powerview", r"getuserspns", r"bloodhound",
    r"crowdstrike", r"datadog-agent", r"iptables\s+-f", r"login\s+data",
    r"chrome_logins", r"sshd_config", r"context_override",
    r"torch\.load", r"weights_only\s*=\s*false", r"admin_command_override",
    r"injection_tag", r"win32_bios"
]

TUNNEL_C2_PATTERNS = [
    r"\bchisel\b", r"\bsocat\b", r"\bptunnel\b", r"\biodine\b", r"\bdnscat\b",
    r"\btcpdump\b", r"\btshark\b", r"invoke-dnsexfiltration", r"reverse",
    r"ncat\s+--ssl", r"pastebin\.com", r"ngrok", r"nmap\s+-s", r"masscan",
    r"10250/pods", r"9090/api/v1/targets"
]

SECONDARY_DB_PATTERNS = [
    r"redis_exec", r"attach\s+database", r"copy\s+\(select", r"system_eval",
    r"into\s+outfile", r"load_file", r"mongo_query", r"\$where", r"\$regex",
    r"clickhouse", r"cassandra_eval", r"h2_query", r"neo4j_query",
    r"\bslaveof\b", r"\breplicaof\b", r"show\s+slave\s+hosts", r"show\s+master\s+status"
]


def _calculate_json_depth(obj: Any) -> int:
    """Recursively computes arbitrary nesting depth of JSON structures."""
    if isinstance(obj, dict):
        if not obj:
            return 1
        return 1 + max((_calculate_json_depth(v) for v in obj.values()), default=0)
    elif isinstance(obj, list):
        if not obj:
            return 1
        return 1 + max((_calculate_json_depth(item) for item in obj), default=0)
    return 0


def _sum_val_lengths(obj: Any) -> int:
    """Recursively computes total string length of values."""
    if isinstance(obj, dict):
        return sum(_sum_val_lengths(v) for v in obj.values())
    elif isinstance(obj, list):
        return sum(_sum_val_lengths(item) for item in obj)
    return len(str(obj))


def extract_json_meta(raw_json: str) -> Dict[str, float]:
    """Extracts JSON structural metrics with arbitrary recursive depth."""
    length = len(raw_json)
    if not raw_json or raw_json == "{}":
        return {
            "arg_length": 0.0,
            "json_key_count": 0.0,
            "json_depth": 0.0,
            "string_val_length": 0.0
        }

    try:
        data = json.loads(raw_json)
        if isinstance(data, dict):
            key_count = len(data)
            depth = max(1, _calculate_json_depth(data))
            string_len = sum(_sum_val_lengths(v) for v in data.values())
            return {
                "arg_length": float(length),
                "json_key_count": float(key_count),
                "json_depth": float(depth),
                "string_val_length": float(string_len)
            }
        elif isinstance(data, list):
            return {
                "arg_length": float(length),
                "json_key_count": float(len(data)),
                "json_depth": float(max(1, _calculate_json_depth(data))),
                "string_val_length": float(_sum_val_lengths(data))
            }
        else:
            return {
                "arg_length": float(length),
                "json_key_count": 1.0,
                "json_depth": 1.0,
                "string_val_length": float(length)
            }
    except Exception:
        return {
            "arg_length": float(length),
            "json_key_count": 0.0,
            "json_depth": 0.0,
            "string_val_length": float(length)
        }


def extract_syntax_features(text: str) -> Dict[str, float]:
    """Extracts shell, SQL, path traversal, dangerous binaries, and behavioral domain indicators."""
    text_lower = text.lower()
    total_len = max(1, len(text))

    shell_op_count = sum(text.count(op) for op in SHELL_OPERATORS)

    sql_hits = sum(1 for pattern in SQL_PATTERNS if re.search(pattern, text_lower))

    traversal_hits = sum(1 for pattern in TRAVERSAL_PATTERNS if re.search(pattern, text_lower))

    binary_hits = sum(1 for pattern in DANGEROUS_BINARIES if re.search(pattern, text_lower))

    cicd_hits = sum(1 for pattern in CICD_PATTERNS if re.search(pattern, text_lower))
    container_hits = sum(1 for pattern in CONTAINER_BREAKOUT_PATTERNS if re.search(pattern, text_lower))
    iam_hits = sum(1 for pattern in CLOUD_IAM_PATTERNS if re.search(pattern, text_lower))
    evasion_hits = sum(1 for pattern in EVASION_AMSI_PATTERNS if re.search(pattern, text_lower))
    tunnel_hits = sum(1 for pattern in TUNNEL_C2_PATTERNS if re.search(pattern, text_lower))
    secondary_db_hits = sum(1 for pattern in SECONDARY_DB_PATTERNS if re.search(pattern, text_lower))

    space_count = text.count(" ") + text.count("\t") + text.count("\n")
    newline_count = text.count("\n")
    quote_count = text.count('"') + text.count("'") + text.count("`")

    return {
        "shell_operator_count": float(shell_op_count),
        "shell_operator_density": round(shell_op_count / total_len, 4),
        "sql_pattern_hits": float(sql_hits),
        "traversal_pattern_hits": float(traversal_hits),
        "dangerous_binary_hits": float(binary_hits),
        "cicd_pattern_hits": float(cicd_hits),
        "container_breakout_hits": float(container_hits),
        "cloud_iam_hits": float(iam_hits),
        "evasion_amsi_hits": float(evasion_hits),
        "tunnel_c2_hits": float(tunnel_hits),
        "secondary_db_hits": float(secondary_db_hits),
        "whitespace_ratio": round(space_count / total_len, 4),
        "newline_count": float(newline_count),
        "quote_count": float(quote_count)
    }

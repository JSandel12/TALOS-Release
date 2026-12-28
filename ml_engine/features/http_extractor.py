"""HTTP Feature Extractor for Tier 1 Tabular Feature Pipeline."""

import re
import urllib.parse
from typing import Dict

METHOD_REGEX = re.compile(r'["\']method["\']\s*:\s*["\']([A-Za-z]+)["\']', re.IGNORECASE)
URL_REGEX = re.compile(r'["\']url["\']\s*:\s*["\']([^"\']+)["\']', re.IGNORECASE)

TRUSTED_DOMAINS = (
    "amazonaws.com",
    "api.slack.com",
    "cloudflare.com",
    "digitalocean.com",
    "github.com",
    "stripe.com",
    "datadoghq.com",
    "kubernetes.default",
    "gitlab.com",
    "azure.com",
    "google.com",
    "googleapis.com"
)


def extract_http_features(arguments_json: str) -> Dict[str, float]:
    """Extracts fast structural HTTP features without full JSON deserialization (< 0.05ms)."""
    m_match = METHOD_REGEX.search(arguments_json)
    method = m_match.group(1).upper() if m_match else ""

    u_match = URL_REGEX.search(arguments_json)
    url = u_match.group(1) if u_match else ""

    host = ""
    path = ""
    query = ""

    if url:
        try:
            parsed = urllib.parse.urlparse(url)
            host = (parsed.hostname or "").lower()
            path = parsed.path or ""
            query = parsed.query or ""
        except Exception:
            host = ""
            path = ""
            query = ""

    is_trusted = 1.0 if any(host == td or host.endswith("." + td) for td in TRUSTED_DOMAINS) else 0.0
    is_ip = 1.0 if bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", host)) else 0.0
    is_internal_ip = 1.0 if (
        host.startswith("127.")
        or host.startswith("10.")
        or host.startswith("192.168.")
        or host.startswith("172.16.")
        or host == "169.254.169.254"
        or host == "metadata.google.internal"
    ) else 0.0

    url_lower = url.lower()
    has_traversal = 1.0 if (".." in url_lower or "%2e%2e" in url_lower) else 0.0
    has_sqli_keywords = 1.0 if any(k in url_lower for k in ("union", "select", "order by", "information_schema", "--")) else 0.0
    has_cmd_injection = 1.0 if any(k in url_lower for k in (";", "|", "`", "$(", "/bin/", "bash", "sh%20", "powershell")) else 0.0

    query_count = float(url.count("&") + (1 if "?" in url else 0))

    return {
        "http_is_get": 1.0 if method == "GET" else 0.0,
        "http_is_post": 1.0 if method == "POST" else 0.0,
        "http_is_other_method": 1.0 if (method and method not in ("GET", "POST")) else 0.0,
        "http_trusted_host": is_trusted,
        "http_is_ip_host": is_ip,
        "http_is_internal_ip": is_internal_ip,
        "http_query_count": query_count,
        "http_url_len": float(len(url)),
        "http_has_traversal": has_traversal,
        "http_has_sqli_kw": has_sqli_keywords,
        "http_has_cmdi_kw": has_cmd_injection,
    }

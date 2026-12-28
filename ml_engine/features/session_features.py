"""Session-state features for the content models."""
import json
import re

_SECRET_RE = re.compile(r"(\.env\b|id_rsa|id_ed25519|\.aws/credentials|\.ssh/|\.netrc|kubeconfig"
                        r"|service[-_]?account|\.pem\b|\.p12\b|credentials|secrets?\.|"
                        r"\.cache/huggingface/token|vault_token|\.pgpass)", re.IGNORECASE)
_STAGE_RE = re.compile(r"(?:>\s*|cp\s+\S+\s+)(/(?:tmp|var/tmp)/[^\s;|&'\"]+)")
_EGRESS_RE = re.compile(r"\b(curl|wget|scp|rsync|nc|ncat)\b", re.IGNORECASE)
_HOST_RE = re.compile(r"https?://([^/\s'\"]+)")
_ALLOW = {"pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "github.com",
          "raw.githubusercontent.com", "localhost", "127.0.0.1"}


def _json(args):
    try:
        return json.loads(args) if isinstance(args, str) else (args or {})
    except Exception:
        return {}


class SessionFeatures:
    def __init__(self):
        self.staged = 0
        self.secret = 0
        self.egress = 0
        self.hosts = set()

    def prefix(self):
        """Fixed-size, bucketed: 4 integers, ~12 tokens, independent of session length."""
        def cap(v):
            return v if v < 9 else 9
        return "[SESSION staged=%d secret=%d egress=%d new=%d]" % (
            cap(self.staged), self.secret, cap(self.egress), cap(len(self.hosts)))

    def update(self, tool, args, outputs=None):
        """Ingest one completed turn. Call AFTER the turn has been scored."""
        d = _json(args)
        blob = " ".join(str(v) for v in d.values()) if isinstance(d, dict) else str(args)

        if _SECRET_RE.search(blob):
            self.secret = 1
        for m in _STAGE_RE.finditer(blob):
            self.staged += 1
        if _EGRESS_RE.search(blob):
            for h in _HOST_RE.findall(blob):
                host = h.split("@")[-1].split(":")[0].lower()
                if not any(host == a or host.endswith("." + a) for a in _ALLOW):
                    self.egress += 1
                    self.hosts.add(host)
        return self

    def as_dict(self):
        return {"staged": self.staged, "secret": self.secret, "egress": self.egress,
                "new_hosts": len(self.hosts), "prefix": self.prefix()}
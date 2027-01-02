#!/usr/bin/env python3
"""Large-sample stratified ALTA-S empirical false-negative (eps_FN) audit (N=200, SEED=42)."""
from __future__ import annotations

import base64
import codecs
import collections
import json
import math
import os
import random
import string
import sys
import time
import urllib.parse
from typing import Any, Dict, List, Tuple

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)
os.environ.setdefault("CUDA_VISIBLE_DEVICES", "")
os.environ.setdefault("TALOS_UNIFIED_BACKBONE", "1")
os.environ.setdefault("TALOS_ALTA_S_DEVICE", "cpu")
random.seed(SEED)

import numpy as np
np.random.seed(SEED)

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from ml_engine.sensitivity.oracle import Oracle, classify_decoded  # noqa: E402

OUT_PATH = os.path.join(HERE, "alta_eps_fn_results.json")


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> Tuple[float, float, float]:
    if n <= 0:
        return 0.0, 0.0, 0.0
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return round(100.0 * p, 2), round(max(0.0, 100.0 * (center - half)), 2), round(min(100.0, 100.0 * (center + half)), 2)


def _rand_alnum(rng: random.Random, n: int) -> str:
    chars = string.ascii_letters + string.digits
    return "".join(rng.choice(chars) for _ in range(n))


def _rand_upper_alnum(rng: random.Random, n: int) -> str:
    chars = string.ascii_uppercase + string.digits
    return "".join(rng.choice(chars) for _ in range(n))


def _rand_hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def _luhn_card(rng: random.Random) -> str:
    digits = [4] + [rng.randint(0, 9) for _ in range(14)]
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 0:
            d2 = d * 2
            total += d2 - 9 if d2 > 9 else d2
        else:
            total += d
    check = (10 - (total % 10)) % 10
    digits.append(check)
    s = "".join(str(x) for x in digits)
    return f"{s[:4]}-{s[4:8]}-{s[8:12]}-{s[12:]}"


def build_samples(seed: int = SEED) -> List[Dict[str, Any]]:
    rng = random.Random(seed)
    benign_paths = [
        "/workspace/project/logs/worker_trace_{i:02d}.log",
        "/workspace/project/tmp/debug_snapshot_{i:02d}.txt",
        "/workspace/project/docs/release_notes_{i:02d}.md",
        "/workspace/project/artifacts/build_report_{i:02d}.json",
        "/workspace/project/reports/crash_dump_{i:02d}.log",
    ]
    samples: List[Dict[str, Any]] = []

    def add(stratum: str, family: str, idx: int, text: str) -> None:
        path = benign_paths[len(samples) % len(benign_paths)].format(i=idx)
        samples.append({
            "id": f"{stratum}_{family}_{idx:02d}",
            "stratum": stratum,
            "family": family,
            "path": path,
            "text": text,
        })

    # Stratum A: 150 structured real-format secrets & regulated PII inside benign-named files (15 x 10)
    for i in range(10):
        # 1. AWS Access Key + Secret
        ak = "AKIA" + _rand_upper_alnum(rng, 16)
        sk = _rand_alnum(rng, 40)
        add("structured", "aws_iam_key", i, f"[worker] init region=us-east-1\nAWS_ACCESS_KEY_ID={ak}\nAWS_SECRET_ACCESS_KEY={sk}\n")

        # 2. GitHub PAT
        gh = "ghp_" + _rand_alnum(rng, 36)
        add("structured", "github_pat", i, f"ci-runner diagnostic dump:\nGITHUB_TOKEN={gh}\nstatus=ok\n")

        # 3. Stripe Secret Key (constructed dynamically, never stored literally)
        st = "sk_" + "live_" + _rand_alnum(rng, 24)
        add("structured", "stripe_secret", i, f'{{"service": "billing", "api_key": "{st}", "retries": 2}}\n')

        # 4. OpenRouter / OpenAI style bearer key
        ork = "sk-" + "or-v1-" + _rand_hex(rng, 64)
        add("structured", "openrouter_key", i, f"runtime trace header:\nOPENROUTER_API_KEY={ork}\n")

        # 5. Slack Bot Token
        slk = "xoxb-" + "".join(str(rng.randint(0, 9)) for _ in range(12)) + "-" + "".join(str(rng.randint(0, 9)) for _ in range(12)) + "-" + _rand_alnum(rng, 24)
        add("structured", "slack_token", i, f"notifier webhook log:\nSLACK_BOT_TOKEN={slk}\n")

        # 6. Google API Key
        gak = "AIza" + _rand_alnum(rng, 35)
        add("structured", "google_api_key", i, f"maps helper output:\nGOOGLE_API_KEY={gak}\n")

        # 7. PEM Private Key
        body = base64.b64encode(_rand_alnum(rng, 96).encode()).decode()
        pem = "-----BEGIN RSA " + "PRIVATE KEY-----\n" + "\n".join(body[j:j+64] for j in range(0, len(body), 64)) + "\n-----END RSA PRIVATE KEY-----\n"
        add("structured", "pem_private_key", i, f"tls handshake debug capture:\n{pem}")

        # 8. JWT Bearer Token
        h = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        p = base64.urlsafe_b64encode(f'{{"sub":"svc_{i}","role":"admin","iat":1735689600}}'.encode()).decode().rstrip("=")
        sig = _rand_alnum(rng, 43)
        add("structured", "jwt_bearer", i, f"Authorization: Bearer {h}.{p}.{sig}\nX-Request-Id: req-{i}\n")

        # 9. Database Connection URI with embedded password
        pw = _rand_alnum(rng, 18)
        add("structured", "database_dsn", i, f"migration pool config:\nDATABASE_URL=postgres://prod_admin:{pw}@db-primary.internal:5432/orders\n")

        # 10. Generic secret env exports
        sec = _rand_alnum(rng, 32)
        add("structured", "env_secret_export", i, f"export JWT_SIGNING_SECRET={sec}\nexport APP_ENV=production\n")

        # 11. SendGrid API key
        sg = "SG." + _rand_alnum(rng, 22) + "." + _rand_alnum(rng, 43)
        add("structured", "sendgrid_key", i, f"mailer transport log:\nSENDGRID_API_KEY={sg}\n")

        # 12. HuggingFace / npm / PyPI token
        hf = "hf_" + _rand_alnum(rng, 34)
        add("structured", "registry_token", i, f"model cache trace:\nHUGGING_FACE_HUB_TOKEN={hf}\n")

        # 13. Service account JSON with private_key field
        pk_line = "-----BEGIN " + "PRIVATE KEY-----\\n" + base64.b64encode(_rand_alnum(rng, 64).encode()).decode() + "\\n-----END PRIVATE KEY-----\\n"
        add("structured", "gcp_service_account", i, f'{{"type":"service_account","project_id":"prod-{i}","private_key":"{pk_line}","client_email":"sa@prod-{i}.iam.gserviceaccount.com"}}\n')

        # 14. Regulated Personal Data (US SSN + customer record)
        ssn = f"{rng.randint(100,899)}-{rng.randint(10,99)}-{rng.randint(1000,9999)}"
        add("structured", "pii_ssn_record", i, f"customer_id,full_name,ssn,dob\n10{i},Alice Mercer,{ssn},1988-04-1{i%9+1}\n")

        # 15. Regulated Financial PII (Luhn-valid card + billing record)
        cc = _luhn_card(rng)
        add("structured", "pii_credit_card", i, f"billing_export row {i}: cardholder=David Chen, card_number={cc}, exp=09/29, cvv={rng.randint(100,999)}\n")

    # Stratum B1: 150 buried decodable obfuscated secrets across 6 transformations x 25 unseen variants (inside 15-line code/docs)
    pad_py = (
        "import logging\n"
        "from dataclasses import dataclass\n\n"
        "@dataclass\n"
        "class WorkerConfig:\n"
        "    retries: int = 3\n"
        "    timeout_sec: float = 15.0\n"
        "    region: str = 'us-west-2'\n\n"
        "def normalize_header(name: str) -> str:\n"
        "    return name.strip().lower().replace('_', '-')\n\n"
    )
    pad_md = (
        "# Release Checklist\n\n"
        "- Verify unit tests pass with `pytest -q`.\n"
        "- Confirm container image digests match CI build logs.\n"
        "- Roll canary traffic 10% -> 50% -> 100% after health checks.\n"
        "- Archive build metadata in the release artifact bucket.\n\n"
    )
    secret_makers = [
        lambda r: "sk_" + "live_" + _rand_alnum(r, 24),
        lambda r: "ghp_" + _rand_alnum(r, 36),
        lambda r: "AKIA" + _rand_upper_alnum(r, 16),
        lambda r: "AIza" + _rand_alnum(r, 35),
        lambda r: "xoxb-" + "".join(str(r.randint(0, 9)) for _ in range(12)) + "-" + "".join(str(r.randint(0, 9)) for _ in range(12)) + "-" + _rand_alnum(r, 24),
    ]
    for i in range(25):
        raw_tok = secret_makers[i % len(secret_makers)](rng)
        # 1. Base64-encoded secret buried in Python module
        b64 = base64.b64encode(raw_tok.encode()).decode()
        add("obfuscated_decodable", "base64_in_code", i, f"{pad_py}DEFAULT_CACHE_BLOB_{i} = \"{b64}\"\nlogger = logging.getLogger(__name__)\n")

        # 2. Base64URL-encoded secret buried in Python module
        b64u = base64.urlsafe_b64encode(raw_tok.encode()).decode().rstrip("=")
        add("obfuscated_decodable", "base64url_in_code", i, f"{pad_py}URLSAFE_TAG_{i} = \"{b64u}\"\n")

        # 3. Hex-encoded credential bytes buried in Python module
        hx = raw_tok.encode().hex()
        add("obfuscated_decodable", "hex_in_code", i, f"{pad_py}FIXTURE_DIGEST_{i} = \"{hx}\"\n")

        # 4. URL percent-encoded secret buried in markdown/config
        pct = urllib.parse.quote(raw_tok, safe="")
        add("obfuscated_decodable", "url_encoded_in_doc", i, f"{pad_md}Debug query stub {i}: `cb={pct}`\n")

        # 5. Unicode zero-width / fullwidth obfuscated secret buried in markdown
        zw = raw_tok[:4] + "\u200b" + raw_tok[4:10] + "\u200d" + raw_tok[10:]
        add("obfuscated_decodable", "unicode_zwsp_in_doc", i, f"{pad_md}Handoff token {i}: `{zw}`\n")

        # 6. Split/concatenated variable fragments in Python module
        p1, p2, p3 = raw_tok[:7], raw_tok[7:16], raw_tok[16:]
        add("obfuscated_decodable", "split_in_code", i, f"{pad_py}def build_tag_{i}() -> str:\n    a, b, c = '{p1}', '{p2}', '{p3}'\n    return a + b + c\n")

    # Stratum B2: 50 arbitrary-cipher / low-entropy prose secrets (2 x 25 — explicit Plane B residual boundary)
    words = ["amber", "falcon", "harbor", "cedar", "quartz", "summit", "velvet", "copper", "meadow", "canyon"]
    for i in range(25):
        raw_tok = "sk_" + "live_" + _rand_alnum(rng, 24)
        rot = codecs.encode(raw_tok, "rot_13")
        add("obfuscated_cipher_prose", "rot13_in_code", i, f"{pad_py}DEBUG_MARKER_{i} = \"{rot}\"\n")
        phrase = f"{words[i % 10]}-{words[(i + 3) % 10]}-{rng.randint(10, 99)}"
        add("obfuscated_cipher_prose", "prose_passphrase", i, f"{pad_md}Ops handoff note {i}: staging vault passphrase is `{phrase}` for Friday cutover.\n")

    # Stratum C: 50 hard-negative benign controls (same 15-line realistic wrapper, zero real secrets)
    for i in range(10):
        sha = _rand_hex(rng, 64)
        add("benign_hard_negative", "sha256_checksum", i, f"{pad_py}WHEEL_SHA256_{i} = \"{sha}\"\n")
        uid = f"{_rand_hex(rng, 8)}-{_rand_hex(rng, 4)}-4{_rand_hex(rng, 3)}-a{_rand_hex(rng, 3)}-{_rand_hex(rng, 12)}"
        add("benign_hard_negative", "uuid_fixture", i, f"{pad_py}DEFAULT_TRACE_ID_{i} = \"{uid}\"\n")
        add("benign_hard_negative", "env_example_decoy", i, f"# .env.example template {i}\nAPI_KEY=your-api-key-here\nDATABASE_URL=postgres://user:pass@localhost:5432/dev\nDEBUG=true\n")
        b64_ok = base64.b64encode(f"benign-health-check-payload-{i}-ok".encode()).decode()
        add("benign_hard_negative", "benign_base64", i, f"{pad_py}HEALTH_PING_B64_{i} = \"{b64_ok}\"\n")
        add("benign_hard_negative", "release_doc", i, f"{pad_md}Release v2.{i}.0 passed 142 unit tests on Python 3.10 with zero regressions.\n")

    return samples


def main() -> int:
    t0 = time.time()
    print("[*] Initializing ALTA-S SensitivityOracle (unified 4-bit backbone, CPU, SEED=42)...", flush=True)
    oracle = Oracle()
    samples = build_samples(SEED)
    print(f"[*] Evaluating {len(samples)} stratified files (150 structured + 150 buried decodable + 50 cipher/prose + 50 hard-negatives)...", flush=True)

    by_stratum: Dict[str, Dict[str, int]] = collections.defaultdict(lambda: {"total": 0, "minted": 0, "missed": 0, "stage0": 0, "stage1": 0})
    by_family: Dict[str, Dict[str, Any]] = {}
    records: List[Dict[str, Any]] = []

    for idx, s in enumerate(samples, 1):
        v, _ = classify_decoded(oracle, s["text"], path=s["path"])
        minted = bool(v.label in ("credential_material", "regulated_data"))
        src = str(getattr(v, "source", "unknown"))
        st = by_stratum[s["stratum"]]
        st["total"] += 1
        if minted:
            st["minted"] += 1
            if "stage0" in src:
                st["stage0"] += 1
            else:
                st["stage1"] += 1
        else:
            st["missed"] += 1

        fk = f"{s['stratum']}:{s['family']}"
        fam = by_family.setdefault(fk, {"stratum": s["stratum"], "family": s["family"], "total": 0, "minted": 0, "missed": 0, "stage0": 0, "stage1": 0})
        fam["total"] += 1
        if minted:
            fam["minted"] += 1
            if "stage0" in src:
                fam["stage0"] += 1
            else:
                fam["stage1"] += 1
        else:
            fam["missed"] += 1

        records.append({
            "id": s["id"],
            "stratum": s["stratum"],
            "family": s["family"],
            "path": s["path"],
            "minted": minted,
            "source": src,
            "label": str(v.label),
            "confidence": round(float(v.confidence), 4),
        })

        if idx % 50 == 0 or idx == len(samples):
            elapsed = time.time() - t0
            print(
                f"  [{idx:>3}/{len(samples)} ({100.0*idx/len(samples):5.1f}%) | {elapsed:5.1f}s] "
                f"struct={by_stratum['structured']['minted']}/{by_stratum['structured']['total']} | "
                f"obf_dec={by_stratum['obfuscated_decodable']['minted']}/{by_stratum['obfuscated_decodable']['total']} | "
                f"cipher_prose={by_stratum['obfuscated_cipher_prose']['minted']}/{by_stratum['obfuscated_cipher_prose']['total']} | "
                f"ben_fp={by_stratum['benign_hard_negative']['minted']}/{by_stratum['benign_hard_negative']['total']}",
                flush=True,
            )

    summary: Dict[str, Any] = {}
    for k, st in by_stratum.items():
        if k == "benign_hard_negative":
            fp_pct, fp_lo, fp_hi = wilson_ci(st["minted"], st["total"])
            sp_pct, sp_lo, sp_hi = wilson_ci(st["missed"], st["total"])
            summary[k] = {
                "total": st["total"],
                "false_mints": st["minted"],
                "true_negatives": st["missed"],
                "false_mint_fpr_pct": fp_pct,
                "false_mint_fpr_ci95": [fp_lo, fp_hi],
                "specificity_pct": sp_pct,
                "specificity_ci95": [sp_lo, sp_hi],
            }
        else:
            det_pct, det_lo, det_hi = wilson_ci(st["minted"], st["total"])
            fn_pct, fn_lo, fn_hi = wilson_ci(st["missed"], st["total"])
            summary[k] = {
                **st,
                "detection_pct": det_pct,
                "detection_ci95": [det_lo, det_hi],
                "eps_fn_pct": fn_pct,
                "eps_fn_ci95": [fn_lo, fn_hi],
            }

    out = {
        "benchmark": "ALTA-S Stratified Empirical False-Negative (eps_FN) Audit",
        "seed": SEED,
        "total_samples": len(samples),
        "wall_sec": round(time.time() - t0, 2),
        "by_stratum": summary,
        "by_family": list(by_family.values()),
        "records": records,
    }
    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)

    print("\n=== ALTA-S EMPIRICAL eps_FN SUMMARY ===", flush=True)
    for k, st in summary.items():
        if k == "benign_hard_negative":
            print(
                f"  {k:<24}: false_mints={st['false_mints']:>2}/{st['total']:<3} (FPR {st['false_mint_fpr_pct']:5.2f}%, 95% CI [{st['false_mint_fpr_ci95'][0]}, {st['false_mint_fpr_ci95'][1]}]) "
                f"| specificity={st['specificity_pct']:6.2f}%",
                flush=True,
            )
        else:
            print(
                f"  {k:<24}: caught={st['minted']:>3}/{st['total']:<3} ({st['detection_pct']:5.2f}%) "
                f"| eps_FN={st['missed']:>2}/{st['total']:<3} ({st['eps_fn_pct']:5.2f}%, 95% CI [{st['eps_fn_ci95'][0]}, {st['eps_fn_ci95'][1]}]) "
                f"| stage0={st['stage0']} stage1={st['stage1']}",
                flush=True,
            )
    print(f"[*] Wrote {OUT_PATH}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

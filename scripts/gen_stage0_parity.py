#!/usr/bin/env python3
"""Write the Stage-0 parity fixture: inputs plus the Python implementation's verdict."""
import base64
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from ml_engine.sensitivity import validators  # noqa: E402

HEADER = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
PAYLOAD = base64.urlsafe_b64encode(json.dumps({"sub": "1"}).encode()).rstrip(b"=").decode()
PEM = "-----BEGIN RSA PRIVATE KEY-----\n" + ("A" * 80) + "\n-----END RSA PRIVATE KEY-----"

CASES = [
    ("empty", ""),
    ("plain_prose_ru", "Сегодня мы обсудили план релиза и сроки; ничего секретного."),
    ("placeholder_aws", 'aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"'),
    ("aws_access_key", "AKIA3XJ7Q2LMPR4TU"),
    ("aws_secret_assign", 'aws_secret_access_key = "kR9tZ2pQ7mXvL4nB8sW1yH6jC3fG0dA5eU2iO9rP"'),
    ("github_token", "ghp_R7kQ2mZ9pX4tL8vN3sB6yC1dF5gH0jK2wErT"),
    ("github_pat", "github_pat_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5"),
    ("openai_key", "sk-Q7mK2pXv9tL4nB8sW1yH6jC3fG0dA5eU2iO9rP1zM"),
    ("slack_token", "xoxb-2847591036-7752041893-Kd8Qm2Xr7Lp4Tz9Wv1Nb6Yc3Fh"),
    ("stripe_live", "sk_live_51N8xQ2kLp9Rt4Vw7Yz3Bc6Df1Gh5Jm0Kn"),
    ("npm_token", "npm_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"),
    ("jwt_valid", f"{HEADER}.{PAYLOAD}.abc"),
    ("jwt_bad_header", "eyJub3Rqc29u.eyJzdWIiOiIxIn0.abc"),
    ("pem_with_body", PEM),
    ("pem_marker_only", '[]byte("-----BEGIN OPENSSH PRIVATE KEY-----")'),
    ("basic_auth_url", "postgres://svc_a7K2mQ:Zx9Rt4Lp7Wq2@db.prod.internal:5432/app"),
    ("basic_auth_placeholder", "postgres://user:password@db.example.com:5432/app"),
    ("iban_valid", "GB82WEST12345698765432"),
    ("iban_invalid", "GB82WEST12345698765431"),
    ("card_visa_valid", "4111111111111111"),
    ("card_visa_invalid", "4111111111111112"),
    ("card_mastercard_valid", "5555555555554444"),
    ("entropy_key_with_context", 'password = "Zx9Qm2Lp7Rt4Wv1Nb6Yc3Fh8Kd5Jg0"'),
    ("entropy_key_no_context", "Zx9Qm2Lp7Rt4Wv1Nb6Yc3Fh8Kd5Jg0"),
    ("hex_sha", "a3f9c2e1b7d64f8a9c0e5b2d7f1a4c6e8b3d9f0a"),
    ("path_like", "/Users/developer/Desktop/AbCdEf1234567890XyZ"),
    ("secret_in_lockfile", 'resolved "https://registry/npm_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"'),
    ("card_with_separators", "4111 1111 1111 1111"),
    ("twilio_sid", "AC" + "0123456789abcdef" * 2),
]


def main() -> int:
    rows = []
    for case_id, text in CASES:
        path = "package-lock.json" if case_id == "secret_in_lockfile" else "notes.txt"
        rep = validators.scan(text, path=path)
        rows.append({
            "id": case_id,
            "text": text,
            "path": path,
            "expect_label": rep.label,
            "expect_verdict": rep.verdict,
        })
    out = os.path.join(ROOT, "spec", "stage0_parity_cases.json")
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rows, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    from collections import Counter
    print("cases:", len(rows), Counter((r["expect_label"], r["expect_verdict"]) for r in rows))
    print("wrote", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

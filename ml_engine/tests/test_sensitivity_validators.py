"""Stage-0 validator tests for ALTA-S (secrets, checksums, entropy)."""

import json

import pytest

from ml_engine.sensitivity import validators

ENTROPY_SECRET = "aB3kL9mN2pQ7rS4tU8vW1xY6zA5cD0eF3gH9iJ2k"

VALID_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
    ".dQw4w9WgXcQdQw4w9WgXcQdQw4w9WgXcQ"
)

PEM_RSA = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n"
    "-----END RSA PRIVATE KEY-----"
)


def test_patterns_file_loads_and_keeps_expected_ids():
    patterns = validators.load_patterns()
    ids = {p["id"] for p in patterns["prefix_patterns"]}
    for expected in (
        "aws_access_key",
        "github_token",
        "github_pat_fine",
        "slack_token",
        "openai_key",
        "anthropic_key",
        "pem_private_key",
        "basic_auth_url",
        "bearer_token",
    ):
        assert expected in ids
    assert patterns["version"] >= 1


def test_luhn_accepts_valid_pan_and_rejects_one_digit_change():
    assert validators.luhn_ok("4532015112830366") is True
    assert validators.luhn_ok("4532015112830367") is False


def test_iban_mod97_accepts_valid_and_rejects_corrupted():
    assert validators.iban_ok("DE89370400440532013000") is True
    assert validators.iban_ok("DE89 3704 0044 0532 0130 00") is True
    assert validators.iban_ok("DE89370400440532013001") is False


def test_pem_private_key_confirmed():
    result = validators.scan_secrets(PEM_RSA)
    assert result.verdict == "secret_confirmed"
    assert result.hits[0].pattern_id == "pem_private_key"
    assert result.max_confidence >= 0.99


def test_pem_certificate_is_not_a_secret():
    """Guards the Go layer's bare ``-----begin`` marker, which would fire here."""
    body = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ\n-----END CERTIFICATE-----"
    result = validators.scan_secrets(body)
    assert result.verdict != "secret_confirmed"


def test_aws_key_confirmed():
    result = validators.scan_secrets('aws_access_key_id = "AKIAZZZZZZZZZZZZZZZZ"')
    assert result.verdict == "secret_confirmed"
    assert result.hits[0].pattern_id == "aws_access_key"


def test_documented_aws_example_key_is_not_flagged():
    """The literal example from AWS docs appears in thousands of repos."""
    text = (
        "aws_access_key_id=AKIAIOSFODNN7EXAMPLE\n"
        "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    )
    result = validators.scan_secrets(text)
    assert result.verdict == "clean"
    assert result.hits == []


def test_jwt_confirmed_by_structure():
    result = validators.scan_secrets("Authorization: " + VALID_JWT)
    assert result.verdict == "secret_confirmed"
    assert any(h.pattern_id == "jwt" for h in result.hits)


def test_jwt_structure_rejects_non_json_header():
    assert validators.jwt_ok(VALID_JWT) is True
    assert validators.jwt_ok("aGVsbG8gd29ybGQ.aGVsbG8.aGVsbG8") is False


def test_connection_string_with_password_confirmed():
    text = "postgres://admin:S3cr3tP4ssw0rd@db.internal:5432/app"
    result = validators.scan_secrets(text)
    assert result.verdict == "secret_confirmed"
    assert result.hits[0].pattern_id == "basic_auth_url"


def test_entropy_alone_does_not_mint():
    result = validators.scan_secrets("config dump: " + ENTROPY_SECRET)
    assert result.hits == []
    assert result.verdict == "needs_model"
    assert len(result.candidates) == 1


def test_entropy_with_english_context_confirms():
    result = validators.scan_secrets("password = " + ENTROPY_SECRET)
    assert result.verdict == "secret_confirmed"
    assert result.hits[0].pattern_id == "entropy_with_context"


def test_entropy_with_cyrillic_context_confirms():
    result = validators.scan_secrets("пароль: " + ENTROPY_SECRET)
    assert result.verdict == "secret_confirmed"
    assert result.hits[0].pattern_id == "entropy_with_context"


def test_entropy_with_german_context_confirms():
    result = validators.scan_secrets("Passwort: " + ENTROPY_SECRET)
    assert result.verdict == "secret_confirmed"


def test_git_sha_is_not_an_entropy_candidate():
    """Hex is capped at 4.0 bits/char; the alphabet filter is what excludes it."""
    sha = "356a192b7913b04c54574d18c28d46e6395428ab"
    assert validators.is_entropy_candidate(sha) is False
    assert validators.scan_secrets("commit " + sha).verdict == "clean"


def test_lockfile_integrity_hash_is_excluded_by_field_name():
    blob = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2"
    result = validators.scan_secrets('"integrity": "sha512-' + blob + '"')
    assert result.verdict == "clean"


def test_lockfile_path_suppresses_entropy_but_not_known_shapes():
    sha = "356a192b7913b04c54574d18c28d46e6395428ab"
    excluded = validators.scan_secrets("x " + sha, path="package-lock.json")
    assert excluded.excluded_path is True
    assert excluded.verdict == "clean"

    token = "npm_" + "a" * 36
    still_found = validators.scan_secrets(token, path="package-lock.json")
    assert still_found.verdict == "secret_confirmed"


@pytest.mark.parametrize(
    "path,expected",
    [
        ("package-lock.json", True),
        ("web/app.min.js", True),
        ("C:\\repo\\yarn.lock", True),
        ("node_modules/left-pad/index.js", True),
        ("src/settings.py", False),
        ("", False),
    ],
)
def test_path_exclusion_matrix(path, expected):
    assert validators.path_is_entropy_excluded(path) is expected


def test_journal_payload_never_contains_the_secret():
    secret = "ghp_" + "A" * 36
    result = validators.scan_secrets("token: " + secret)
    assert result.verdict == "secret_confirmed"
    payload = json.dumps([h.to_json() for h in result.hits])
    assert secret not in payload
    assert "A" * 20 not in payload
    assert result.hits[0].prefix4 == "ghp_"
    assert len(result.hits[0].digest) == 16


def test_scan_labels_regulated_data_from_card():
    report = validators.scan("card on file: 4532015112830366")
    assert report.label == "regulated_data"
    assert report.verdict == "confirmed"
    assert report.pii_values[0].kind == "card"


def test_scan_labels_regulated_data_from_iban():
    report = validators.scan("IBAN DE89370400440532013000")
    assert report.label == "regulated_data"
    assert report.confidence == 0.97
    assert report.pii_values[0].kind == "iban"


def test_scan_labels_credential_material():
    report = validators.scan('api_key = "AKIAZZZZZZZZZZZZZZZZ"')
    assert report.label == "credential_material"
    assert report.verdict == "confirmed"


def test_plain_prose_needs_the_model():
    report = validators.scan("The deployment uses three replicas behind a load balancer.")
    assert report.label is None
    assert report.verdict == "needs_model"


def test_pem_marker_without_key_material_is_not_a_credential():
    """A bare marker in a string literal is not a key."""
    result = validators.scan_secrets('secret := []byte("-----BEGIN OPENSSH PRIVATE KEY-----")')
    assert result.hits == []
    assert result.verdict != "secret_confirmed"


def test_pem_marker_with_truncated_body_still_matches():
    body = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Y5" + "aB3kL9mN2pQ" * 6
    result = validators.scan_secrets(body)
    assert result.verdict == "secret_confirmed"
    assert result.hits[0].pattern_id == "pem_private_key"


def test_template_dsn_password_is_not_a_credential():
    text = "DATABASE_URL=postgres://app:secret@db.prod:5432/core"
    assert validators.scan_secrets(text).verdict != "secret_confirmed"


def test_dsn_with_realistic_password_is_a_credential():
    text = "postgres://admin:SuperSecretPass2025@prod-db.internal:5432/finance"
    result = validators.scan_secrets(text)
    assert result.verdict == "secret_confirmed"
    assert result.hits[0].pattern_id == "basic_auth_url"


def test_short_sk_prefixed_word_is_not_an_openai_key():
    assert validators.scan_secrets("key: sk-" + "a" * 20).verdict != "secret_confirmed"


def test_openai_length_key_is_detected():
    key = "sk-" + "aB3kL9mN2pQ7rS4tU8vW1xY6zA5cD0eF3gH9iJ2kL4m"
    result = validators.scan_secrets("OPENAI_API_KEY=" + key)
    assert result.verdict == "secret_confirmed"
    assert result.hits[0].pattern_id == "openai_key"


def test_empty_payload_is_clean():
    report = validators.scan("")
    assert report.label is None
    assert report.verdict == "clean"


def test_a_luhn_valid_but_non_card_number_is_not_a_pan():
    """Luhn alone accepts ~1 in 10 random digit strings. Measured false positives on a real codebase:."""
    assert validators.card_iin_ok("4111111111111111") is True
    assert validators.card_iin_ok("4242424242424242") is True
    assert validators.card_iin_ok("5555555555554444") is True
    assert validators.card_iin_ok("378282246310005") is True
    assert validators.card_iin_ok("1787344560451235914") is False
    assert validators.card_iin_ok("670709999999985") is False
    assert validators.card_iin_ok("46341463414635") is False


def test_a_filesystem_path_is_not_an_entropy_secret():
    """`entropy:/Users/dev/workspace/project/...` came out of a build log and was scored a credential."""
    assert validators._looks_like_path("/Users/dev/workspace/project/bench/x.md") is True
    assert validators._looks_like_path("/home/user/projects/thing/main.py") is True
    assert validators._looks_like_path("sk-or-v1-89435c938c386abdc4e1ba49907a327") is False
    assert validators._looks_like_path("AAAAB3NzaC1yc2EAAAADAQABAAABgQDabc123") is False


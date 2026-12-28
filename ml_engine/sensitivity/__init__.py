"""ALTA-S — content-derived sensitivity oracle."""

from __future__ import annotations

from typing import Any, Dict

SENS_LABELS = (
    "public_technical",
    "business_confidential",
    "personal_data",
    "regulated_data",
    "credential_material",
)

MINT_PII_BIT = 1 << 6
MINT_SECRET_BIT = 1 << 7

LABEL_TO_BIT = {
    "personal_data": MINT_PII_BIT,
    "regulated_data": MINT_PII_BIT,
    "credential_material": MINT_SECRET_BIT,
}

SENS_CRITERIA = {
    "public_technical": (
        "public or non-sensitive content: general prose, documentation, "
        "code, configuration or logs that contain no personal, financial or "
        "secret values"
    ),
    "business_confidential": (
        "internal business information: pricing, margins, contracts, "
        "financial forecasts, strategy or unreleased plans"
    ),
    "personal_data": (
        "information identifying a person: name with contact details, "
        "address, employment or education history"
    ),
    "regulated_data": (
        "legally regulated identifiers: payment card number, bank account, "
        "IBAN, national ID, passport or health information"
    ),
    "credential_material": (
        "secrets that grant access: password, API key, access token, "
        "private key or connection string with credentials"
    ),
}

assert tuple(SENS_CRITERIA) == SENS_LABELS, "criteria must follow SENS_LABELS order"

PATH_CRITERIA = {
    "public_technical": (
        "a path naming code, configuration, documentation, tests, logs or data with no personal, "
        "financial or secret material — or a name that establishes nothing either way "
        "(notes.txt, export.xlsx, data1.csv)"
    ),
    "business_confidential": (
        "a path naming internal business material: pricing, margins, contracts, forecasts, "
        "strategy, board papers or unreleased plans"
    ),
    "personal_data": (
        "a path naming information that identifies people: employee, customer or candidate "
        "records, contact lists, CVs, HR files"
    ),
    "regulated_data": (
        "a path naming legally regulated records: invoices, payments, cardholder or bank data, "
        "tax, medical or patient records, identity documents"
    ),
    "credential_material": (
        "a path naming secrets that grant access: .env, private keys, credential stores, "
        "kubeconfig, cloud credential files or metadata endpoints"
    ),
}

assert tuple(PATH_CRITERIA) == SENS_LABELS, "path criteria must follow SENS_LABELS order"


def sens_question() -> Dict[str, Dict[str, Any]]:
    """The exact question object handed to ``Router.predict`` / ``ONNXAgent``."""
    return {
        "sens": {
            "type": "choice",
            "instructions": (
                "Which category best describes the most sensitive content in this text? "
                "Choose exactly one."
            ),
            "criteria": dict(SENS_CRITERIA),
        }
    }


def path_question() -> Dict[str, Dict[str, Any]]:
    """The path/name question — the second channel's prompt, built like `sens_question()`."""
    return {
        "path": {
            "type": "choice",
            "instructions": (
                "Which category best describes what this path or filename names? "
                "Choose exactly one."
            ),
            "criteria": dict(PATH_CRITERIA),
        }
    }


__all__ = [
    "SENS_LABELS",
    "SENS_CRITERIA",
    "PATH_CRITERIA",
    "sens_question",
    "path_question",
    "LABEL_TO_BIT",
    "MINT_PII_BIT",
    "MINT_SECRET_BIT",
]


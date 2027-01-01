#!/usr/bin/env bash
# One-command TALOS peer-review verification and paper reproduction (Linux/macOS).
set -euo pipefail
cd "$(dirname "$0")"
exec "${PY:-python3}" scripts/review_reproduce.py --mode auto "$@"

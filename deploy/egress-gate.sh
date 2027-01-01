#!/usr/bin/env bash
# Production launcher for talos-egress with SHA-256 supply-chain verification enforced against spec/supply_chain.lock.json.
# Usage: deploy/egress-gate.sh [-h] [talos-egress flags]
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
LOCK="$ROOT/spec/supply_chain.lock.json"

if [ ! -f "$LOCK" ]; then
  echo "[egress] no supply-chain lock at $LOCK; refusing to start" >&2
  exit 1
fi

# 1) Is the pinned set complete here? 0 = yes, 3 = no, 2 = lock unreadable.
PY=python3
command -v python3 >/dev/null 2>&1 || PY=python
set +e
"$PY" "$ROOT/scripts/pinned_artefacts_present.py" --root "$ROOT"
rc=$?
set -e
case "$rc" in
  0) ;;
  3) echo "[egress] refusing to start: the pinned artefact set is not complete on this host." >&2
     echo "[egress] Provision the artefacts first, or run talos-egress directly and accept that it is unverified." >&2
     exit 3 ;;
  2) echo "[egress] refusing to start: the supply-chain lock cannot be read." >&2
     exit 2 ;;
  *) echo "[egress] refusing to start: the artefact-presence check failed." >&2
     exit 1 ;;
esac

# 2) Turn the gate on. talos-egress verifies the hashes before it parses a flag.
export TALOS_SUPPLY_CHAIN_LOCK="$LOCK"
export TALOS_SUPPLY_CHAIN_ROOT="$ROOT"
echo "[egress] supply-chain gate ON: $LOCK"

# 3) Exec. `go run` keeps the launcher from depending on a prebuilt binary.
cd "$ROOT/proxy"
exec go run ./cmd/talos-egress "$@"

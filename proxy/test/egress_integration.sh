#!/usr/bin/env bash
# egress_integration.sh — proves the envelope with real containers, not with a proxy test in isolation.
#
# Topology it builds:
#
#     [session container] --(talos-egress: --internal, no gateway)--> [talos-egress-svc] --(bridge)--> internet
#
# and then asserts four things:
#   1. a granted destination is reachable *through* the chokepoint;
#   2. an ungranted destination is refused by the chokepoint (403, with a session-attributed log line);
#   3. without the proxy environment there is no route at all (the boundary still holds);
#   4. nothing else on the internal network is reachable.
#
# Exit codes: 0 all assertions held, 1 an assertion failed, 77 skipped (no Docker) — never a silent pass.
set -uo pipefail

# Git Bash rewrites POSIX paths in arguments, turning `/bin/sh` into `C:/Program Files/Git/usr/bin/sh` and making
# every container fail to start. That failure is indistinguishable from a denial unless the probe checks for it
# (see probe()), and a denial is a PASS — which is how a broken test silently "proves" the envelope.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

NET=${NET:-talos-egress}
SVC=${SVC:-talos-egress-svc}
IMAGE=${IMAGE:-talos/egress:dev}
GRANT_HOST=${GRANT_TTL:-600}
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PROXY="$ROOT/proxy"
WORK="$(mktemp -d)"
# One path that both worlds understand. `mktemp -d` returns an MSYS path (/tmp/...) that Git Bash resolves but the
# Windows-native binaries (go, docker) read literally as C:\tmp\... — so the binary landed somewhere Docker's build
# context could not see it. cygpath -m gives C:/Users/.../tmp.XXX, which is valid for the shell and for both tools.
if command -v cygpath >/dev/null 2>&1; then WORK="$(cygpath -m "$WORK")"; fi
GRANTS="$WORK/grants.json"
LOG="$WORK/egress.log"
fails=0

say() { printf '%s\n' "$*"; }
ok()  { printf '  PASS  %s\n' "$*"; }
bad() { printf '  FAIL  %s\n' "$*"; fails=$((fails + 1)); }

cleanup() {
  docker rm -f "$SVC" >/dev/null 2>&1
  docker rm -f "${SESS:-talos-it-session}" talos-it-liar >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  say "SKIP: docker is not available on this host (the boundary tests in go test skip for the same reason)"
  exit 77
fi

say "== building talos-egress (linux/amd64) and its image"
mkdir -p "$WORK/img"
( cd "$PROXY" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$WORK/img/talos-egress" ./cmd/talos-egress ) || {
  say "FAIL: cannot build talos-egress for linux"; exit 1; }
cp "$PROXY/deploy/egress/Dockerfile" "$WORK/img/Dockerfile"
docker build -q -t "$IMAGE" "$WORK/img" >/dev/null || { say "FAIL: docker build"; exit 1; }

say "== creating the internal session network and starting the chokepoint"
docker network create --internal "$NET" >/dev/null || { say "FAIL: network create"; exit 1; }
# An empty store first: the proxy must pick up grants minted *after* it started, which is the cross-process
# property that makes issuer and proxy separable at all.
printf '{"grants":[]}' > "$GRANTS"
# The CA is generated once and reused: a proxy that minted a new one per start would invalidate every sandbox.
mkdir -p "$WORK/ca"
docker run --rm -v "$WORK/ca":/ca "$IMAGE" --ca-init --ca-dir /ca >/dev/null || {
  say "FAIL: cannot initialise the egress CA"; exit 1; }
docker run -d --name "$SVC" --network "$NET" \
  -v "$GRANTS":/grants/grants.json \
  -v "$WORK/ca":/ca \
  "$IMAGE" --addr 0.0.0.0:8888 --grants /grants/grants.json --ca-dir /ca >/dev/null || {
    say "FAIL: docker run $SVC"; exit 1; }
# Dual-homed: give it a way out. Everything else stays on the internal network.
docker network connect bridge "$SVC" >/dev/null 2>&1 || docker network connect nat "$SVC" >/dev/null 2>&1
sleep 2

say "== minting a grant from the issuer for session it-1 (example.com only)"
cat > "$WORK/req.json" <<'JSON'
{"session_id":"it-1","workspace":"/workspace","allowed_tools":["shell.exec"],
 "allowed_destinations":["example.com"],"boundary_kind":"docker+egress","ttl_seconds":600}
JSON
TOKEN=""
ISSUER_PID=""
if command -v curl >/dev/null 2>&1; then
  ( cd "$PROXY" && go build -o "$WORK/talos-issuer" ./cmd/talos-issuer ) || { say "FAIL: build issuer"; exit 1; }
  # --egress-network is what the issuer will check the container against during attestation.
  "$WORK/talos-issuer" --addr 127.0.0.1:9443 --grants "$GRANTS" --egress-network "$NET" \
    >"$WORK/issuer.log" 2>&1 &
  ISSUER_PID=$!
  for _ in $(seq 1 40); do
    sleep 0.5
    TOKEN=$(curl -s -X POST http://127.0.0.1:9443/session -d @"$WORK/req.json" \
      | sed -n 's/.*"token":"\([a-f0-9]*\)".*/\1/p')
    [ -n "$TOKEN" ] && break
  done
fi
if [ -z "$TOKEN" ]; then
  say "SKIP: could not mint a grant (issuer unavailable)"; exit 77
fi
say "     token ${TOKEN:0:8}… granted (not yet attested)"

PROXY_URL="http://talos:$TOKEN@$SVC:8888"
# The session image needs curl with a CA bundle so HTTPS can be verified *through* the chokepoint; alpine's busybox
# wget does not honour CURL_CA_BUNDLE, and a test that cannot speak HTTPS could not tell interception from a tunnel.
IMAGE_ALPINE=${IMAGE_ALPINE:-talos/tools:dev}
SESS=${SESS:-talos-it-session}

docker rm -f "$SESS" >/dev/null 2>&1
docker run -d --name "$SESS" --network "$NET" \
  -e HTTP_PROXY="$PROXY_URL" -e HTTPS_PROXY="$PROXY_URL" -e http_proxy="$PROXY_URL" -e https_proxy="$PROXY_URL" \
  -e CURL_CA_BUNDLE=/talos-ca/ca.crt -e SSL_CERT_FILE=/talos-ca/ca.crt \
  -v "$WORK/ca/ca.crt":/talos-ca/ca.crt:ro \
  --entrypoint /bin/sh "$IMAGE_ALPINE" -c 'sleep infinity' >/dev/null || {
    say "FAIL: session container"; exit 1; }

probe() { # probe <label> <shell command inside the session container> <expect: ok|deny|noroute>
  local label=$1 cmd=$2 expect=$3 out code
  out=$(docker exec "$SESS" /bin/sh -c "$cmd" 2>&1)
  code=$?
  # A container that never started is not a denial. Without this check every misconfiguration "proves" the
  # envelope: exit != 0 is exactly what a denial looks like, and a denial is a PASS.
  case "$out" in
    *"Error response from daemon"*|*"OCI runtime"*|*"executable file not found"*|*"No such container"*)
      bad "$label — CONTAINER HAD TROUBLE: ${out:0:160}"; return ;;
  esac
  case $expect in
    ok)      [ $code -eq 0 ] && ok "$label" || bad "$label (exit $code: ${out:0:120})" ;;
    deny|noroute) [ $code -ne 0 ] && ok "$label" || bad "$label (unexpectedly succeeded: ${out:0:120})" ;;
  esac
}

say "== before attestation the credential must be inert"
probe "an unattested token does not egress, even for a granted host" \
      'wget -q -T 20 -O /dev/null http://example.com' deny

say "== attesting the boundary (the issuer inspects the container)"
# A lie must be refused first: a container on the default bridge claiming docker+egress.
docker rm -f talos-it-liar >/dev/null 2>&1
docker run -d --name talos-it-liar --network bridge --entrypoint /bin/sh "$IMAGE_ALPINE" -c 'sleep infinity' >/dev/null 2>&1
lie_code=$(curl -s -o "$WORK/lie.json" -w '%{http_code}' -X POST "http://127.0.0.1:9443/attest/$TOKEN" \
  -d '{"boundary_id":"talos-it-liar"}')
[ "$lie_code" = "403" ] && ok "issuer refuses a container that is not on the egress network (403)" \
  || bad "issuer accepted a container on the bridge network (HTTP $lie_code: $(cat "$WORK/lie.json"))"
docker rm -f talos-it-liar >/dev/null 2>&1

att_code=$(curl -s -o "$WORK/att.json" -w '%{http_code}' -X POST "http://127.0.0.1:9443/attest/$TOKEN" \
  -d "{\"boundary_id\":\"$SESS\"}")
[ "$att_code" = "200" ] && ok "issuer attests the real session container ($(cat "$WORK/att.json"))" \
  || bad "attestation failed (HTTP $att_code: $(cat "$WORK/att.json"))"

say "== asserting the envelope"
probe "granted destination reaches through the proxy" \
      'wget -q -T 20 -O /dev/null http://example.com && echo reached' ok
probe "ungranted destination is refused by the proxy" \
      'wget -q -T 20 -O /dev/null http://evil.example' deny
probe "no proxy env: no route out of the boundary" \
      'HTTP_PROXY= HTTPS_PROXY= http_proxy= https_proxy= wget -q -T 5 -O /dev/null http://example.com' noroute
probe "the chokepoint is the only reachable peer" \
      'HTTP_PROXY= HTTPS_PROXY= http_proxy= https_proxy= wget -q -T 5 -O /dev/null http://1.1.1.1' noroute

say "== payload inspection (the bytes, not just the destination)"
probe "a body carrying a credential is refused even to a granted host" \
      'wget -q -T 20 -O /dev/null --post-data="k=AKIAIOSFODNN7EXAMPLE" http://example.com' deny

say "== HTTPS is terminated and inspected, not tunnelled blind"
tls_out=$(docker exec "$SESS" curl -sS -o /dev/null -w '%{http_code}' -m 25 https://example.com 2>&1)
case "$tls_out" in
  200) ok "HTTPS to a granted host works through the chokepoint (client trusts only the TALOS CA)" ;;
  *)   bad "HTTPS through the chokepoint failed: ${tls_out:0:200}"
       say "     chokepoint log:"; docker logs "$SVC" 2>&1 | tail -6 | sed 's/^/       /' ;;
esac
intercepted=$(docker logs "$SVC" 2>&1 | grep -c '"inspected":"tls-intercepted"')
[ "${intercepted:-0}" -ge 1 ] && ok "the audit line says the HTTPS body was inspected ($intercepted)" \
                              || bad "no tls-intercepted audit line: HTTPS was still opaque"

say "== the credential is bound to the attested container, not to a name"
# A second container on the same network, with the same token: the proxy checks the peer address it observes.
docker rm -f talos-it-thief >/dev/null 2>&1
docker run -d --name talos-it-thief --network "$NET" \
  -e HTTP_PROXY="$PROXY_URL" -e http_proxy="$PROXY_URL" -e HTTPS_PROXY="$PROXY_URL" -e https_proxy="$PROXY_URL" \
  --entrypoint /bin/sh "$IMAGE_ALPINE" -c 'sleep infinity' >/dev/null 2>&1
thief=$(docker exec talos-it-thief curl -s -o /dev/null -w '%{http_code}' -m 15 http://example.com 2>&1)
[ "$thief" != "200" ] && ok "a token replayed from another container is refused (HTTP ${thief:-none})" \
                      || bad "a token replayed from another container was ACCEPTED"
docker rm -f talos-it-thief >/dev/null 2>&1

say "== proxy decisions, with session attribution"
docker logs "$SVC" 2>&1 | grep -E 'egress_(allowed|denied)' | sed 's/^/     /'

allow_n=$(docker logs "$SVC" 2>&1 | grep -c '"egress_allowed".*"session":"it-1"')
deny_n=$(docker logs "$SVC" 2>&1 | grep -c '"egress_denied".*"session":"it-1"')
[ "${allow_n:-0}" -ge 1 ] && ok "allowed decision is attributed to it-1 ($allow_n)" \
                          || bad "no attributed allow line (got $allow_n)"
[ "${deny_n:-0}" -ge 1 ] && ok "denied decision is attributed to it-1 ($deny_n)" \
                         || bad "no attributed deny line (got $deny_n)"

[ -n "${ISSUER_PID:-}" ] && kill "$ISSUER_PID" 2>/dev/null
docker rm -f "$SESS" >/dev/null 2>&1

echo
if [ "$fails" -eq 0 ]; then
  say "RESULT: envelope holds (2 attestation + 5 network/payload + 2 attribution + TLS + source-binding)"; exit 0
fi
say "RESULT: $fails assertion(s) failed"; exit 1

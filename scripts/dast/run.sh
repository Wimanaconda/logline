#!/usr/bin/env bash
# The dynamic scan of docs/SECURITY-SCANNING.md ("Dynamic scan"), run by
# hand before a release and recorded in docs/review/:
#
#   1. a throwaway systemd container (as TODO.md's installer recipe) with
#      the build installed, unless DAST_TARGET names an engine already
#      running in a lab container of this machine's Docker, or on
#      127.0.0.1;
#   2. three accounts seeded through the API: dast-admin (admin),
#      dast-power (power, searching only the index web) and
#      dast-readonly (readonly), with a full API token for the first two
#      (readonly may not make tokens) and a session for the third;
#   3. OWASP ZAP's API scan of /api/v1/openapi.json as each of them, with
#      a job of the account's own in place of the job paths' {id}, and
#      its baseline scan of the UI (as dast-readonly on an engine that is
#      not the recipe's own), from ZAP's image pinned by digest;
#   4. nuclei's generic templates for headers and TLS.
#
# The reports land in DAST_OUT (default dast-out/): ZAP's HTML, JSON and
# Markdown reports per account, nuclei's JSON lines, and summary.md.
# Copy what the release review needs into docs/review/.
#
# It never scans anything but a container of this machine's Docker or
# this machine's loopback: never a customer's host, never the website.
# Seeding writes three accounts and two tokens into the target, and the
# scans submit a few hundred search jobs as each account; on an engine
# that is not the recipe's own they stay until removed (DAST_CLEAN=1
# deletes the jobs, then the accounts with their tokens and sessions, at
# the end). The API scans' only writes are those jobs, their share links
# and tokens of the scanning account's own: the document describes the
# job and token endpoints and nothing else.
#
#   DAST_BINARY=dist/logline-linux-amd64  the build to install (own container)
#   DAST_CACHE=dir                        ClickHouse and Vector tarballs, to skip the downloads
#   DAST_CONTAINER=logline-dast           the throwaway container's name
#   DAST_KEEP=1                           keep it afterwards
#   DAST_TARGET=logline-ubuntu | 127.0.0.1:8443   scan an engine already running instead
#   DAST_ADMIN_USER / DAST_ADMIN_PASSWORD an admin of that engine (DAST_TARGET only)
#   DAST_MINUTES=5                        the API scans' active-scan limit, each
#   DAST_SPEC=internal/server/openapi.json  the OpenAPI document to scan from (default: the target's own)
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash on Windows would rewrite the container paths

ZAP_IMAGE=zaproxy/zap-stable:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af
NUCLEI_IMAGE=projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb
SYSTEMD_IMAGE=jrei/systemd-ubuntu:24.04

BIN=${DAST_BINARY:-dist/logline-linux-amd64}
CACHE=${DAST_CACHE:-}
NAME=${DAST_CONTAINER:-logline-dast}
KEEP=${DAST_KEEP:-0}
TARGET=${DAST_TARGET:-}
OUT=${DAST_OUT:-dast-out}
MINUTES=${DAST_MINUTES:-5}
CLEAN=${DAST_CLEAN:-0}
SPEC=${DAST_SPEC:-}
PASS=$(head -c 18 /dev/urandom | base64 | tr -d '/+=' | head -c 24)x9

say() { printf '\n== %s\n' "$*"; }
die() { echo "dast: $*" >&2; exit 2; }

# Where the scanners connect from: the target container's own network
# namespace (so the engine is https://127.0.0.1:443 to them), or this
# machine's loopback through the host network.
own=0
if [ -z "$TARGET" ]; then
  own=1
  TARGET=$NAME
fi
case "$TARGET" in
  127.0.0.1:[0-9]* | localhost:[0-9]*)
    NET=(--network host)
    BASE="https://$TARGET"
    in_target() { "$@"; }
    ;;
  *)
    [[ $TARGET =~ ^(logline-[a-z0-9-]+|r17-[a-z0-9-]+)$ ]] || die "$TARGET: a target is 127.0.0.1:PORT or a lab container's name (logline-*, r17-*)"
    if [ "$own" = 0 ]; then
      docker inspect -f '{{.State.Running}}' "$TARGET" 2>/dev/null | grep -q true || die "$TARGET is not a running container of this machine's Docker"
    fi
    NET=(--network "container:$TARGET")
    BASE="https://127.0.0.1:443"
    in_target() { docker exec -i "$TARGET" "$@"; }
    ;;
esac
mkdir -p "$OUT"
OUT=$(cd "$OUT" && { pwd -W 2> /dev/null || pwd; }) # pwd -W: the C:/ form Docker Desktop mounts

cleanup() {
  status=$?
  if [ "$own" = 1 ]; then
    if [ "$KEEP" = 1 ]; then echo "container $NAME kept (DAST_KEEP=1)"; else docker rm -f "$NAME" > /dev/null 2>&1 || true; fi
  fi
  exit $status
}
trap cleanup EXIT

if [ "$own" = 1 ]; then
  [ -f "$BIN" ] || die "no binary at $BIN: GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $BIN ./cmd/logline"
  say "a throwaway container, $NAME"
  docker rm -f "$NAME" > /dev/null 2>&1 || true
  docker run -d --name "$NAME" --privileged --cgroupns=host --tmpfs /run --tmpfs /run/lock \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw "$SYSTEMD_IMAGE" > /dev/null
  for _ in $(seq 30); do docker exec "$NAME" systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break; sleep 1; done
  docker exec "$NAME" sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates > /dev/null'
  docker cp "$BIN" "$NAME:/usr/local/bin/logline"
  if [ -n "$CACHE" ]; then
    docker exec "$NAME" mkdir -p /var/cache/logline
    for f in "$CACHE"/*; do docker cp "$f" "$NAME:/var/cache/logline/"; done
  fi
  say "install"
  # As the nightly bench installs (scripts/bench-ci.sh): unattended, with
  # the first admin's password given, so the scan signs in without the
  # must-change step.
  ADMIN_USER=admin
  ADMIN_PASSWORD=$PASS
  printf '%s' "$ADMIN_PASSWORD" | docker exec -i "$NAME" logline install --yes --accept-license --admin-password-stdin > "$OUT/install.log" 2>&1 ||
    { tail -30 "$OUT/install.log"; die "the install failed"; }
  for _ in $(seq 60); do in_target curl -sk -o /dev/null -w '%{http_code}' "$BASE/healthz" 2>/dev/null | grep -q 200 && break; sleep 2; done
else
  ADMIN_USER=${DAST_ADMIN_USER:?an admin of $TARGET: DAST_ADMIN_USER and DAST_ADMIN_PASSWORD}
  ADMIN_PASSWORD=${DAST_ADMIN_PASSWORD:?DAST_ADMIN_PASSWORD}
fi

# api METHOD PATH [JSON] [COOKIE]: a request to the engine as the
# account whose session cookie is given. Bodies go on stdin, so no
# password or token is on a command line.
api() {
  local method=$1 path=$2 body=${3:-} cookie=${4:-}
  local args=(-sk -X "$method" -H 'Content-Type: application/json' -H 'X-Logline-Client: dast')
  [ -n "$cookie" ] && args+=(-H "Cookie: logline_session=$cookie")
  printf '%s' "$body" | in_target curl "${args[@]}" --data-binary @- "$BASE$path"
}
# login USER PASSWORD: the session cookie's value.
login() {
  printf '{"username":"%s","password":"%s"}' "$1" "$2" |
    in_target curl -sk -D - -o /dev/null -H 'Content-Type: application/json' -H 'X-Logline-Client: dast' --data-binary @- "$BASE/api/auth/login" |
    tr -d '\r' | sed -n 's/^[Ss]et-[Cc]ookie: logline_session=\([^;]*\).*/\1/p' | head -1
}
field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }

say "accounts"
ADMIN_SESSION=$(login "$ADMIN_USER" "$ADMIN_PASSWORD")
[ -n "$ADMIN_SESSION" ] || die "cannot sign in as $ADMIN_USER"
for u in dast-admin:admin dast-power:power dast-readonly:readonly; do
  name=${u%%:*} role=${u#*:}
  api DELETE "/api/users/$name" "" "$ADMIN_SESSION" > /dev/null || true
  api POST /api/users "{\"name\":\"$name\",\"role\":\"$role\",\"password\":\"$PASS\"}" "$ADMIN_SESSION" > /dev/null
done
api PATCH /api/users/dast-power '{"indexes":["web"]}' "$ADMIN_SESSION" > /dev/null
declare -A SESSION TOKEN
for name in dast-admin dast-power dast-readonly; do
  SESSION[$name]=$(login "$name" "$PASS")
  [ -n "${SESSION[$name]}" ] || die "cannot sign in as $name"
done
for name in dast-admin dast-power; do
  # Full tokens, so the scans reach the token endpoints the document
  # describes as well as the search ones.
  TOKEN[$name]=$(api POST /api/tokens '{"name":"dast","ttl_hours":4,"scope":"full"}' "${SESSION[$name]}" | field secret)
  [ -n "${TOKEN[$name]}" ] || die "no token for $name"
done

# zap ARGS...: ZAP in the target's network, writing to $OUT. The
# replacer adds the account's credentials to every request ZAP sends.
zap() {
  docker run --rm "${NET[@]}" -v "$OUT:/zap/wrk:rw" -u 0 "$ZAP_IMAGE" "$@"
}
auth_header() { # NAME VALUE -> ZAP options that add one request header
  printf -- '-config replacer.full_list(%d).description=%s -config replacer.full_list(%d).enabled=true -config replacer.full_list(%d).matchtype=REQ_HEADER -config replacer.full_list(%d).matchstr=%s -config replacer.full_list(%d).regex=false -config replacer.full_list(%d).replacement="%s"' \
    "$3" "$1" "$3" "$3" "$3" "$1" "$3" "$3" "$2"
}

say "ZAP API scan as each account"
if [ -n "$SPEC" ]; then
  cp "$SPEC" "$OUT/openapi.json"
else
  in_target curl -sk -H "Authorization: Bearer ${TOKEN[dast-admin]}" "$BASE/api/v1/openapi.json" > "$OUT/openapi.json"
fi
for name in dast-admin dast-power dast-readonly; do
  # A job of the account's own, whose id takes the place of the job
  # paths' {id} (ZAP sends a path parameter it reads through a $ref as
  # the text {id}), so the scan reaches a job's pages and results rather
  # than only their 404. The job's DELETE is left out of the account's
  # copy of the document: ZAP sends every operation once before it
  # scans, and the job would be gone for the rest.
  id=$(api POST /api/v1/jobs '{"query":"index=web | head 5","earliest":"-15m","wait_s":5}' "${SESSION[$name]}" |
    { grep -o '"id":"[^"]*"' || true; } | head -1 | sed 's/"id":"\([^"]*\)"/\1/')
  [ -n "$id" ] || die "no job for $name"
  docker run --rm -v "$OUT:/zap/wrk:rw" -u 0 --entrypoint python3 "$ZAP_IMAGE" -c '
import json, sys
name, job = sys.argv[1], sys.argv[2]
with open("/zap/wrk/openapi.json") as f:
    doc = json.load(f)
paths = {}
for path, item in doc["paths"].items():
    if path == "/api/v1/jobs/{id}":
        item.pop("delete", None)
    paths[path.replace("/api/v1/jobs/{id}", "/api/v1/jobs/" + job)] = item
doc["paths"] = paths
with open("/zap/wrk/openapi-" + name + ".json", "w") as f:
    json.dump(doc, f, indent=1)
' "$name" "$id"
  if [ -n "${TOKEN[$name]:-}" ]; then
    opts="$(auth_header Authorization "Bearer ${TOKEN[$name]}" 0)"
  else
    opts="$(auth_header Cookie "logline_session=${SESSION[$name]}" 0) $(auth_header X-Logline-Client dast 1)"
  fi
  zap zap-api-scan.py -t "/zap/wrk/openapi-$name.json" -f openapi -O "$BASE" -I -m "$MINUTES" \
    -r "zap-api-$name.html" -J "zap-api-$name.json" -w "zap-api-$name.md" -z "$opts" > "$OUT/zap-api-$name.log" 2>&1 || true
  tail -3 "$OUT/zap-api-$name.log"
done

# The UI signed in, so the spiders see the pages behind the sign-in; a
# passive scan, as the baseline is. The AJAX spider clicks what it finds
# and fills in forms, so on an engine that is not the recipe's own it
# signs in as dast-readonly, which can change nothing but itself.
say "ZAP baseline scan of the UI"
ui=dast-admin
[ "$own" = 1 ] || ui=dast-readonly
opts="$(auth_header Cookie "logline_session=${SESSION[$ui]}" 0) $(auth_header X-Logline-Client dast 1)"
zap zap-baseline.py -t "$BASE/" -I -j -r zap-baseline.html -J zap-baseline.json -w zap-baseline.md -z "$opts" > "$OUT/zap-baseline.log" 2>&1 || true
tail -3 "$OUT/zap-baseline.log"

# nuclei fetches the current templates as it starts (only the binary is
# pinned), so the target's network needs to reach GitHub.
say "nuclei: headers and TLS"
docker run --rm "${NET[@]}" -v "$OUT:/out" "$NUCLEI_IMAGE" -u "$BASE" -tags headers,ssl,tls,misconfig -severity info,low,medium,high,critical \
  -jsonl -o /out/nuclei.jsonl -silent > "$OUT/nuclei.log" 2>&1 || true
wc -l < "$OUT/nuclei.jsonl" 2>/dev/null | sed 's/^/nuclei findings: /' || true

# The scans' search jobs first (kept jobs outlive their account), then
# the accounts, which takes their sessions and tokens with them. The
# job list holds at most 200 kept jobs, and a scan makes more, so the
# list is read again until it has none of the account's. dast-admin's
# list holds everyone's jobs, newest first, so it goes last, once the
# other two accounts' newer jobs are gone.
own_jobs() { # NAME: the ids of the jobs the account's list shows as its own
  { api GET /api/v1/jobs "" "${SESSION[$1]}" | grep -o "\"id\":\"[^\"]*\",\"state\":\"[^\"]*\",\"user\":\"$1\"" || true; } |
    sed 's/^"id":"\([^"]*\)".*/\1/' | sort -u
}
if [ "$CLEAN" = 1 ] || [ "$own" = 1 ]; then
  for name in dast-readonly dast-power dast-admin; do
    for _ in $(seq 50); do
      ids=$(own_jobs "$name")
      [ -n "$ids" ] || break
      for id in $ids; do api DELETE "/api/v1/jobs/$id" "" "${SESSION[$name]}" > /dev/null || true; done
    done
    api DELETE "/api/users/$name" "" "$ADMIN_SESSION" > /dev/null || true
  done
fi
# The administrator's session the recipe signed in with.
api POST /api/auth/logout "" "$ADMIN_SESSION" > /dev/null || true

{
  echo "# DAST run $(date -u +%Y-%m-%dT%H:%MZ)"
  echo
  echo "Target: $TARGET ($BASE). ZAP ${ZAP_IMAGE%%@*}, nuclei ${NUCLEI_IMAGE%%@*}."
  echo
  for f in "$OUT"/zap-*.md; do [ -f "$f" ] && { echo "## $(basename "$f" .md)"; echo; grep -E '^\| |^## |^### ' "$f" | head -60; echo; }; done
} > "$OUT/summary.md"
say "reports in $OUT (summary.md)"

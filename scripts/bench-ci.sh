#!/usr/bin/env bash
# The short load run of docs/BENCH.md in a throwaway systemd container:
# install Logline from the built binary, add the bench inputs, send
# $BENCH_RATE events a second for $BENCH_DURATION with bursts, measure,
# and judge the run with `logline bench check`. The nightly workflow
# (.github/workflows/nightly-bench.yml) runs it; it runs the same on a
# machine with Docker (Docker Desktop included). Nothing touches the
# host: everything happens in the container, which is removed at the
# end unless BENCH_KEEP=1. The reports and logs land in $BENCH_OUT.
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash on Windows would rewrite the container paths

NAME=${BENCH_CONTAINER:-logline-bench}
IMAGE=${BENCH_IMAGE:-jrei/systemd-ubuntu:24.04}
BIN=${BENCH_BINARY:-dist/logline-linux-amd64}
RATE=${BENCH_RATE:-2800}
DURATION=${BENCH_DURATION:-3m}
OUT=${BENCH_OUT:-bench-out}
KEEP=${BENCH_KEEP:-0}

[ -f "$BIN" ] || { echo "no binary at $BIN: GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $BIN ./cmd/logline" >&2; exit 2; }
mkdir -p "$OUT"

cleanup() {
  status=$?
  docker cp "$NAME:/var/log/logline/install.log" "$OUT/install.log" 2>/dev/null || true
  docker exec "$NAME" journalctl -u logline -u logline-vector -u logline-clickhouse --no-pager -n 300 > "$OUT/journal.log" 2>/dev/null || true
  docker cp "$NAME:/var/log/logline/clickhouse/clickhouse-server.err.log" "$OUT/clickhouse-server.err.log" 2>/dev/null || true
  if [ "$KEEP" = 1 ]; then echo "container $NAME kept (BENCH_KEEP=1)"; else docker rm -f "$NAME" > /dev/null 2>&1 || true; fi
  exit $status
}
trap cleanup EXIT

docker rm -f "$NAME" > /dev/null 2>&1 || true
docker run -d --name "$NAME" --privileged --cgroupns=host --tmpfs /run --tmpfs /run/lock \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw "$IMAGE" > /dev/null
for i in $(seq 1 60); do
  state=$(docker exec "$NAME" systemctl is-system-running 2>/dev/null || true)
  case "$state" in running|degraded) break ;; esac
  sleep 2
done
echo "systemd is $state in $NAME"
docker cp "$BIN" "$NAME:/tmp/logline"

# Inside the container: install, inputs, load, measure. The admin
# password is a throwaway the CLI never needs (it runs as root).
docker exec -i -e RATE="$RATE" -e DURATION="$DURATION" "$NAME" bash -s <<'EOF'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
chmod 755 /tmp/logline
apt-get update -qq > /dev/null
apt-get install -y -qq --no-install-recommends ca-certificates python3 > /dev/null
head -c 24 /dev/urandom | base64 | /tmp/logline install --yes --accept-license --admin-password-stdin > /tmp/install.out 2>&1 || { tail -40 /tmp/install.out; exit 1; }
tail -3 /tmp/install.out
logline doctor || true
logline inputs add --id bench-secure --type syslog --protocol tcp --port 5516 --index os --sourcetype linux_secure
logline inputs add --id bench-json --type tcp --port 5515 --index app --sourcetype json
logline inputs tokens add hec --name bench --index web --sourcetype nginx:access > /tmp/token.out
TOKEN=$(grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' /tmp/token.out | head -1)
logline vector apply
sleep 5
echo "== load: $RATE a second for $DURATION"
LOGLINE_HEC_TOKEN="$TOKEN" logline bench load --syslog-udp 127.0.0.1:514 --syslog-tcp 127.0.0.1:5516 \
  --tcp-json 127.0.0.1:5515 --hec http://127.0.0.1:8088 \
  --rate "$RATE" --duration "$DURATION" --burst 2 --burst-every 1m --burst-for 15s 2>&1 | tee /tmp/load.log | tail -4
sleep 5
echo "== measure"
logline bench measure --window "$DURATION" --json > /tmp/bench.json
logline bench measure --window "$DURATION" > /tmp/bench.txt
cat /tmp/bench.txt
systemctl show -p NRestarts logline logline-vector logline-clickhouse | tr '\n' ' '; echo
EOF

docker cp "$NAME:/tmp/bench.json" "$OUT/bench.json"
docker cp "$NAME:/tmp/bench.txt" "$OUT/bench.txt"
docker cp "$NAME:/tmp/load.log" "$OUT/load.log"
echo "== check"
docker exec "$NAME" logline bench check --rate "$RATE" /tmp/bench.json

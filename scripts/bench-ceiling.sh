#!/usr/bin/env bash
# The ceiling run of docs/BENCH.md, on an installed host: the bench load
# at one, four and ten times the rate (BENCH_STEPS), each for
# BENCH_STEP_DURATION (24h for a sizing row; shorter to find where a
# host gives), with `bench measure --every` recording the pipeline
# throughout and one `logline backup` taken halfway through each step
# so its cost to the lag and the searches is in the reports. Each step
# lands in its own directory under BENCH_OUT (step.json, run.jsonl,
# load.log, backup.json, check.txt, restarts.txt), and `logline bench
# report` turns them into the sizing rows and the verdict at the end.
#
# Run as root on the host (the backup needs it); the bench commands run
# as the logline user, whose engine.env names the ClickHouse accounts.
# The inputs are the installer's and the bench's (docs/BENCH.md says
# how to add them); BENCH_HEC_TOKEN is a token of the HEC input, or the
# script adds one named bench-ceiling on the input named hec.
# LOGLINE_BIN names the binary to run the bench commands with (the
# installed one by default), so a newer bench can measure an older host.
set -euo pipefail

BIN=${LOGLINE_BIN:-logline}
BASE_RATE=${BENCH_RATE:-2800}
STEPS=${BENCH_STEPS:-"1 4 10"}
STEP_DURATION=${BENCH_STEP_DURATION:-24h}
EVERY=${BENCH_EVERY:-5m}
SETTLE=${BENCH_SETTLE:-2m}
OUT=${BENCH_OUT:-/var/tmp/bench-ceiling}
HOST_DESC=${BENCH_HOST:-"$(nproc) cores, $(awk '/MemTotal/ {printf "%d GiB", $2/1048576}' /proc/meminfo), $(df -h /var/lib/logline | awk 'NR==2 {print $2}') disk"}
# The installer's profile follows the host's RAM (INSTALL.md, "Sizing");
# BENCH_PROFILE names it when the install forced another.
PROFILE=${BENCH_PROFILE:-$(awk '/MemTotal/ {g=$2/1048576; print (g<6 ? "small" : (g<24 ? "medium" : "large"))}' /proc/meminfo)}
SYSLOG_UDP=${BENCH_SYSLOG_UDP:-127.0.0.1:514}
SYSLOG_TCP=${BENCH_SYSLOG_TCP:-127.0.0.1:5516}
TCP_JSON=${BENCH_TCP_JSON:-127.0.0.1:5515}
HEC_URL=${BENCH_HEC_URL:-http://127.0.0.1:8088}
BURST=${BENCH_BURST:-2}
BURST_EVERY=${BENCH_BURST_EVERY:-5m}
BURST_FOR=${BENCH_BURST_FOR:-30s}

[ "$(id -u)" = 0 ] || { echo "run as root: the backup halfway needs it" >&2; exit 2; }
command -v "$BIN" > /dev/null || { echo "no logline binary at $BIN" >&2; exit 2; }
# The background bench commands call sudo directly rather than through
# a function, so $! is sudo's pid and a signal to it reaches the command.

# Seconds of a duration like 24h, 90m, 30s, 1h30m.
seconds() {
  local d=$1 total=0 n
  while [ -n "$d" ]; do
    n=${d%%[hms]*}; d=${d#"$n"}
    case ${d:0:1} in h) total=$((total + n*3600));; m) total=$((total + n*60));; s) total=$((total + n));; *) echo "bad duration $1" >&2; exit 2;; esac
    d=${d:1}
  done
  echo "$total"
}
STEP_SECONDS=$(seconds "$STEP_DURATION")
EVERY_SECONDS=$(seconds "$EVERY")

TOKEN=${BENCH_HEC_TOKEN:-}
if [ -z "$TOKEN" ]; then
  if ! "$BIN" inputs tokens list hec 2>/dev/null | grep -q bench-ceiling; then
    "$BIN" inputs tokens add hec --name bench-ceiling --index web --sourcetype nginx:access > "$OUT.token.out" 2>&1 || { cat "$OUT.token.out" >&2; exit 1; }
    TOKEN=$(grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' "$OUT.token.out" | head -1)
    rm -f "$OUT.token.out"
    "$BIN" vector apply > /dev/null
    sleep 5
  else
    echo "the hec input has a bench-ceiling token but BENCH_HEC_TOKEN is not set: pass the token" >&2; exit 2
  fi
fi

mkdir -p "$OUT"
MEASURE_PID=""
LOAD_PID=""
# stop sends TERM, gives the process half a minute, then KILL.
stop() {
  kill -TERM "$1" 2>/dev/null || true
  for _ in $(seq 30); do kill -0 "$1" 2>/dev/null || return 0; sleep 1; done
  kill -KILL "$1" 2>/dev/null || true
}
cleanup() { [ -n "$LOAD_PID" ] && stop "$LOAD_PID"; [ -n "$MEASURE_PID" ] && stop "$MEASURE_PID"; return 0; }
trap cleanup EXIT

STEP_DIRS=()
for m in $STEPS; do
  rate=$((BASE_RATE * m))
  dir="$OUT/${m}x"
  mkdir -p "$dir"
  STEP_DIRS+=("$dir")
  printf '{"name":"%sx","rate":%d,"burst":%s,"burst_every":"%s","burst_for":"%s","step_duration":"%s","started":"%s"}\n' \
    "$m" "$rate" "$BURST" "$BURST_EVERY" "$BURST_FOR" "$STEP_DURATION" "$(date -u +%FT%TZ)" > "$dir/step.json"
  echo "== ${m}x: $rate a second for $STEP_DURATION (reports every $EVERY, a backup halfway) -> $dir"

  sudo -u logline "$BIN" bench measure --window "$EVERY" --every "$EVERY" --json > "$dir/run.jsonl" 2> "$dir/measure.err" &
  MEASURE_PID=$!
  sudo -u logline "$BIN" bench load --syslog-udp "$SYSLOG_UDP" --syslog-tcp "$SYSLOG_TCP" --tcp-json "$TCP_JSON" \
    --hec "$HEC_URL" --hec-token "$TOKEN" --rate "$rate" --duration "$STEP_DURATION" \
    --burst "$BURST" --burst-every "$BURST_EVERY" --burst-for "$BURST_FOR" > "$dir/load.log" 2>&1 &
  LOAD_PID=$!

  sleep $((STEP_SECONDS / 2))
  start=$(date -u +%FT%TZ); t0=$(date +%s)
  if "$BIN" backup --json > "$dir/backup.out" 2>&1; then ok=true; err=""; else ok=false; err=$(tail -1 "$dir/backup.out" | sed 's/"/\\"/g'); fi
  end=$(date -u +%FT%TZ); t1=$(date +%s)
  printf '{"start":"%s","end":"%s","seconds":%d,"ok":%s,"error":"%s"}\n' "$start" "$end" $((t1 - t0)) "$ok" "$err" > "$dir/backup.json"
  echo "   backup halfway: $((t1 - t0)) s, ok=$ok"

  wait "$LOAD_PID" || echo "   load ended with status $? (see load.log)"
  LOAD_PID=""
  tail -1 "$dir/load.log"
  # One more report after the load, so the last window shows the drain;
  # the minute on top lets that report finish its searches before the
  # measurer is stopped (a measurement cut short is not written).
  sleep $((EVERY_SECONDS + 60))
  stop "$MEASURE_PID"
  wait "$MEASURE_PID" 2>/dev/null || true
  MEASURE_PID=""
  pgrep -f "bench measure" > /dev/null && { echo "a bench measure outlived the step; stopping before the next" >&2; pkill -KILL -f "bench measure" || true; }
  for u in logline logline-vector logline-clickhouse; do
    printf '%s %s\n' "$u" "$(systemctl show -p NRestarts --value "$u" 2>/dev/null || echo 0)"
  done > "$dir/restarts.txt"
  "$BIN" bench check --rate "$rate" "$dir/run.jsonl" > "$dir/check.txt" 2>&1 || true
  tail -1 "$dir/check.txt"
  sleep "$(seconds "$SETTLE")"
done

echo
"$BIN" bench report --host "$HOST_DESC" --profile "${PROFILE:-unknown}" "${STEP_DIRS[@]}" | tee "$OUT/report.md"

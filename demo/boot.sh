#!/usr/bin/env bash
# Start a fresh pyscan console for the demo, with two sensors reporting to it
# and its alarms forwarded to stand-in receivers (demo/receivers.py).
#
# A new data folder each run, so every take starts from the same empty plant.
# The console prints a sign-in link carrying a token made for this launch; it
# is saved to demo/out/launch-url.txt for the recorder, and never committed.
#
# The two sensors run on this machine and replay the lab's normal shift at
# capture speed, repeated for 40 minutes (longer than any take). They protect
# only an address no device has, so they show up healthy in the fleet and add
# no alarm to the story. Their tokens, the SIEM destination and the webhook
# are set up through the console's own displays (demo/setup.cjs).
#
#   bash demo/boot.sh          # start (stops a previous demo first)
#   bash demo/boot.sh stop     # stop it
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="$HERE/out"
DATA="$OUT/data"
PORT="${DEMO_PORT:-8750}"
SENSOR_PORT="${DEMO_SENSOR_PORT:-8765}"
PIDS="$OUT/pids"
LOG="$OUT/server.log"
URLFILE="$OUT/launch-url.txt"
SENSORS=("pump-house:north-plant" "substation-b:south-grid")
SYSLOG_PORT="${DEMO_SYSLOG_PORT:-5514}"
HOOK_PORT="${DEMO_HOOK_PORT:-8799}"

stop() {
  if [[ -f "$PIDS" ]]; then
    while read -r pid; do kill "$pid" 2>/dev/null || true; done <"$PIDS"
    rm -f "$PIDS"
  fi
}

if [[ "${1:-}" == "stop" ]]; then
  stop
  exit 0
fi

stop
mkdir -p "$OUT"
rm -rf "$DATA" "$URLFILE" "$OUT/sensors" "$OUT/lab"

if [[ -x "$ROOT/.venv/Scripts/pyscan.exe" ]]; then
  PYSCAN="$ROOT/.venv/Scripts/pyscan.exe"
elif [[ -x "$ROOT/.venv/bin/pyscan" ]]; then
  PYSCAN="$ROOT/.venv/bin/pyscan"
else
  PYSCAN="pyscan"
fi
export COLUMNS=400 NO_COLOR=1 TERM=dumb  # plain one-line output, easy to read back

"$PYSCAN" server --port "$PORT" --data-dir "$DATA" \
  --sensors "127.0.0.1:${SENSOR_PORT}" --sensor-address 127.0.0.1 >"$LOG" 2>&1 &
echo $! >>"$PIDS"

ready=""
for _ in $(seq 1 60); do
  url="$(grep -oE "http://127\.0\.0\.1:$PORT/auth\?token=[A-Za-z0-9_-]+" "$LOG" | head -1 || true)"
  if [[ -n "$url" ]] && curl -fsS -o /dev/null "http://127.0.0.1:$PORT/login" 2>/dev/null; then
    printf '%s\n' "$url" >"$URLFILE"
    ready=1
    break
  fi
  if ! kill -0 "$(head -1 "$PIDS")" 2>/dev/null; then
    echo "The console exited during start-up; see $LOG" >&2
    exit 1
  fi
  sleep 1
done
if [[ -z "$ready" ]]; then
  echo "The console did not become ready within 60 s; see $LOG" >&2
  stop
  exit 1
fi

# The sensors' traffic: the lab's normal shift.
mkdir -p "$OUT/lab"
"$PYSCAN" lab "$OUT/lab/attack.pcap" --normal "$OUT/lab/normal.pcap" >/dev/null
PY="$ROOT/.venv/Scripts/python.exe"; [[ -x "$PY" ]] || PY="$ROOT/.venv/bin/python"; [[ -x "$PY" ]] || PY=python
"$PY" "$HERE/long_shift.py" "$OUT/lab/normal.pcap" "$OUT/lab/long-shift.pcap" 40 >/dev/null

# Stand-ins for the SOC's SIEM and a ticketing system, on this computer.
"$PY" "$HERE/receivers.py" "$SYSLOG_PORT" "$HOOK_PORT" >"$OUT/receivers.log" 2>&1 &
echo $! >>"$PIDS"

node "$HERE/setup.cjs" "$URLFILE" "udp://127.0.0.1:$SYSLOG_PORT" "http://127.0.0.1:$HOOK_PORT/tickets" \
  "${SENSORS[@]}" | while read -r name token; do
  dir="$OUT/sensors/$name"
  "$PYSCAN" sensor enroll --dir "$dir" "$token" >"$OUT/sensor-$name.log" 2>&1
  "$PYSCAN" sensor run --dir "$dir" --replay "$OUT/lab/long-shift.pcap" --speed 1 \
    --hmi 10.10.30.10 --plc 10.255.255.254 --min-severity critical >>"$OUT/sensor-$name.log" 2>&1 &
  echo $! >>"$PIDS"
done

echo "pyscan console ready on http://127.0.0.1:$PORT with ${#SENSORS[@]} sensors (sign-in link in demo/out/launch-url.txt)"

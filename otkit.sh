#!/usr/bin/env bash
# otkit.sh — one command, a menu, and everything the exercise needs.
#   chmod +x otkit.sh && ./otkit.sh
set -uo pipefail
cd "$(dirname "$0")"

if docker compose version >/dev/null 2>&1; then DC="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then DC="docker-compose"
else echo "Docker with Compose is required (docker compose)."; exit 1; fi
RUN="$DC run --rm otkit"

pause(){ read -rp $'\nPress Enter to return to the menu... ' _; }
have_img(){ docker image inspect pyscan-otkit:latest >/dev/null 2>&1; }

# The same rule as pyscan's own screens: grey for everything normal, colour
# only for what needs attention. Plain text when the output is not a terminal.
if [ -t 1 ]; then
  B=$'\e[1m'; G=$'\e[38;2;151;161;171m'; S=$'\e[38;2;106;166;222m'
  W=$'\e[38;2;227;195;65m'; R=$'\e[0m'
else
  B=""; G=""; S=""; W=""; R=""
fi
item(){ printf "  %s%s%s  %-34s%s%s%s\n" "$S" "$1" "$R" "$2" "$G" "${3:-}" "$R"; }
group(){ printf "  %s%s%s\n" "$G" "$1" "$R"; }

while true; do
  clear
  printf "\n  %sOT command centre%s\n" "$B" "$R"
  printf "  %spyscan exercise kit: detection, capture and inventory for an ICS exercise%s\n\n" "$G" "$R"
  if have_img; then printf "  %sImage ready%s\n\n" "$G" "$R"
  else printf "  %sImage not built yet. Press b first.%s\n\n" "$W" "$R"; fi
  item b "Build or refresh the Docker image"
  echo
  group "Detect"
  item 1 "Command centre, watch interface" "live capture off the NIC"
  item 2 "Command centre, replay capture" "practise against capture.pcap"
  item 3 "Write a practice capture" "an attack inside it, for option 2"
  item 4 "Alarms in the terminal, live" "no TUI"
  echo
  group "Inventory and capture"
  item 5 "Sweep a network" "throttled to 5 probes per second"
  item 6 "Identify one host or PLC" "read-only, throttled"
  item 7 "Packet sniffer, live"
  echo
  group "Kit"
  item 8 "Run the test suite"
  item 9 "Shell inside the container"
  item 0 "Quit"
  echo
  read -rp "  Option: " opt
  case "${opt:-}" in
    b) $DC build; pause;;
    1) read -rp "Interface [eth0]: " i; i=${i:-eth0}
       read -rp "HMI [10.10.30.10]: " h; h=${h:-10.10.30.10}
       read -rp "PLC/RTU [10.10.30.21,10.10.40.7]: " p; p=${p:-10.10.30.21,10.10.40.7}
       $RUN pyscan monitor --live --iface "$i" --hmi "$h" --plc "$p" --tui || true;;
    2) $RUN pyscan monitor capture.pcap --hmi 10.10.30.10 --plc 10.10.30.21,10.10.40.7 --tui || true;;
    3) $RUN pyscan lab capture.pcap || true; pause;;
    4) read -rp "Interface [eth0]: " i; i=${i:-eth0}
       read -rp "HMI [10.10.30.10]: " h; h=${h:-10.10.30.10}
       read -rp "PLC/RTU [10.10.30.21,10.10.40.7]: " p; p=${p:-10.10.30.21,10.10.40.7}
       $RUN pyscan monitor --live --iface "$i" --hmi "$h" --plc "$p" || true;;
    5) read -rp "Network CIDR [10.10.30.0/24]: " c; c=${c:-10.10.30.0/24}
       $RUN pyscan sweep "$c" --max-rate 5 || true; pause;;
    6) read -rp "Host / IP: " host
       read -rp "Port [502]: " pt; pt=${pt:-502}
       read -rp "Type (modbus/iec104/s7comm/tcp-connect) [modbus]: " ty; ty=${ty:-modbus}
       $RUN pyscan scan "$host" -p "$pt" --type "$ty" --max-rate 5 || true; pause;;
    7) read -rp "Interface [eth0]: " i; i=${i:-eth0}
       $RUN pyscan sniff --live --iface "$i" --tui || true;;
    8) $DC run --rm -v "$(pwd)":/repo -w /repo otkit sh -c "pip install -e '.[dev]' -q && pytest -q" || true; pause;;
    9) $RUN bash || true;;
    0) exit 0;;
    *) printf "  %s'%s' is not an option. Pick one of the keys on the left.%s\n" "$W" "${opt:-}" "$R"; sleep 1;;
  esac
done

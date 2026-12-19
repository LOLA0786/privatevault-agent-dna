#!/usr/bin/env bash
# Start, stop and inspect the demo services as local processes.
#
#   demos/live_checkout/services.sh up        # privatevault, checkout-gate, payments-api,
#                                             # log-witness, publisher
#   demos/live_checkout/services.sh status
#   demos/live_checkout/services.sh logs      # tail all the logs
#   demos/live_checkout/services.sh down
#
# Logs go to $RUN_DIR/logs/<service>.log, pids to $RUN_DIR/pids/. The run
# directory is demos/live_checkout/.run unless PV_LIVE_RUN_DIR is set.
# Ports: PV_LIVE_PORT_PRIVATEVAULT, _GATE, _PAYMENTS, _LOG_WITNESS (defaults
# 8702-8705); the publisher serves nothing. Run from anywhere; the script
# finds the repository root.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
RUN_DIR="${PV_LIVE_RUN_DIR:-$HERE/.run}"
PY="${PYTHON:-uv run python}"
HOST="${PV_LIVE_HOST:-127.0.0.1}"
P_PV="${PV_LIVE_PORT_PRIVATEVAULT:-8702}"
P_GATE="${PV_LIVE_PORT_GATE:-8703}"
P_PAYMENTS="${PV_LIVE_PORT_PAYMENTS:-8704}"
P_WITNESS="${PV_LIVE_PORT_LOG_WITNESS:-8705}"
SERVICES=(privatevault gate payments_api log_witness publisher)

port_of() {
  case "$1" in
    privatevault) echo "$P_PV" ;;
    gate) echo "$P_GATE" ;;
    payments_api) echo "$P_PAYMENTS" ;;
    log_witness) echo "$P_WITNESS" ;;
    publisher) echo "" ;;
  esac
}

health_of() {
  case "$1" in
    privatevault) echo "http://$HOST:$P_PV/ready" ;;
    gate) echo "http://$HOST:$P_GATE/_health" ;;
    payments_api) echo "http://$HOST:$P_PAYMENTS/_health" ;;
    log_witness) echo "http://$HOST:$P_WITNESS/" ;;
    publisher) echo "" ;;
  esac
}

args_of() {
  case "$1" in
    publisher) echo "--log-url http://$HOST:$P_PV --witness-url http://$HOST:$P_WITNESS" ;;
    *) echo "--host $HOST --port $(port_of "$1")" ;;
  esac
}

alive() { [ -f "$RUN_DIR/pids/$1.pid" ] && kill -0 "$(cat "$RUN_DIR/pids/$1.pid")" 2>/dev/null; }

# Something already listens on this port.
port_busy() { (exec 3<>"/dev/tcp/$HOST/$1") 2>/dev/null; }

up() {
  if [ ! -f "$RUN_DIR/READY" ]; then
    (cd "$REPO" && $PY demos/live_checkout/bootstrap.py --run-dir "$RUN_DIR")
  fi
  mkdir -p "$RUN_DIR/logs" "$RUN_DIR/pids"
  # A port another process holds would let it answer the health checks of
  # the service that could not bind there: an earlier run's API with older
  # keys then refuses the agent (401). Refuse to start instead.
  for svc in "${SERVICES[@]}"; do
    port="$(port_of "$svc")"
    if [ -n "$port" ] && ! alive "$svc" && port_busy "$port"; then
      echo "port $port ($svc) is taken by another process, perhaps an earlier run" >&2
      echo "whose pid file is gone. See it with: lsof -nP -iTCP:$port -sTCP:LISTEN" >&2
      exit 1
    fi
  done
  # The gate must reach the payments API on the port chosen here.
  export PV_LIVE_RUN_DIR="$RUN_DIR"
  export PV_UPSTREAM="http://$HOST:$P_PAYMENTS"
  for svc in "${SERVICES[@]}"; do
    if alive "$svc"; then
      echo "$svc already running (pid $(cat "$RUN_DIR/pids/$svc.pid"))"
      continue
    fi
    (
      cd "$REPO"
      # shellcheck disable=SC2046  # args_of yields separate words on purpose
      nohup $PY -m "demos.live_checkout.services.$svc" $(args_of "$svc") \
        >"$RUN_DIR/logs/$svc.log" 2>&1 &
      echo $! >"$RUN_DIR/pids/$svc.pid"
    )
    echo "started $svc (log $RUN_DIR/logs/$svc.log)"
  done
  for svc in "${SERVICES[@]}"; do
    url="$(health_of "$svc")"
    if [ -z "$url" ]; then
      sleep 1
      if alive "$svc"; then echo "running $svc"; else
        echo "NOT RUNNING $svc  (see $RUN_DIR/logs/$svc.log)" >&2
        exit 1
      fi
      continue
    fi
    for _ in $(seq 1 60); do
      if curl -fsS -o /dev/null "$url" 2>/dev/null; then break; fi
      sleep 0.5
    done
    if curl -fsS -o /dev/null "$url" 2>/dev/null; then
      echo "ready   $svc  $url"
    else
      echo "NOT READY $svc  $url  (see $RUN_DIR/logs/$svc.log)" >&2
      exit 1
    fi
  done
}

down() {
  for svc in "${SERVICES[@]}"; do
    if alive "$svc"; then
      kill "$(cat "$RUN_DIR/pids/$svc.pid")" 2>/dev/null || true
      echo "stopped $svc"
    fi
    rm -f "$RUN_DIR/pids/$svc.pid"
  done
}

status() {
  for svc in "${SERVICES[@]}"; do
    port="$(port_of "$svc")"
    if alive "$svc"; then echo "running  $svc  ${port:+:$port}"; else echo "stopped  $svc"; fi
  done
}

logs() {
  tail -n "${1:-40}" -F "$RUN_DIR"/logs/*.log
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  status) status ;;
  logs) logs "${2:-40}" ;;
  *) echo "usage: $0 {up|down|status|logs [lines]}" >&2; exit 2 ;;
esac

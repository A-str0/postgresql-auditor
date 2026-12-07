#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
compose=(docker compose -f compose.demo.yml)
if [[ ${DEMO_ISOLATED:-0} == 1 ]]; then compose+=(-f demo/compose.isolated.yml); fi
if (( $# > 1 )) || [[ ${1:-} != '' && $1 != --full ]]; then echo "Usage: $0 [--full]" >&2; exit 2; fi
export NO_PROXY="127.0.0.1,localhost,${NO_PROXY:-}"
export no_proxy="$NO_PROXY"
auditor=http://127.0.0.1:${DEMO_AUDITOR_PORT:-18080}
loki=http://127.0.0.1:${DEMO_LOKI_PORT:-13100}
grafana=http://127.0.0.1:${DEMO_GRAFANA_PORT:-13000}
wait_for() {
  local title=$1; shift
  local deadline=$((SECONDS + ${SMOKE_TIMEOUT:-90}))
  until "$@"; do
    if (( SECONDS >= deadline )); then echo "Timed out: $title" >&2; return 1; fi
    sleep 1
  done
}
get() { curl -fsS --max-time 5 "$@"; }
psql_demo() { "${compose[@]}" exec -T postgres psql -X -v ON_ERROR_STOP=1 -U demo_admin -d demo "$@"; }
health() {
  get "$auditor/health/sources" 2>/dev/null | python3 -c 'import json,sys; s=json.load(sys.stdin); sys.exit(not all(s[k]["status"] == "available" for k in ("postgres", "loki")))' 2>/dev/null
}
wait_for 'PostgreSQL and Loki available in Auditor health' health
marker="smoke_$(date +%s%N)"
psql_demo -q -c "CREATE TEMP TABLE $marker (id integer); INSERT INTO $marker VALUES (1);"
query="{job=\"postgres-audit\",source=\"demo\"} |= \"$marker\""
start=$(( $(date +%s) - 30 ))000000000
loki_event() {
  get -G --data-urlencode "query=$query" --data-urlencode "start=$start" "$loki/loki/api/v1/query_range" 2>/dev/null | grep -F "$marker" >/dev/null
}
grafana_event() {
  get -u admin:demo-grafana -G --data-urlencode "query=$query" --data-urlencode "start=$start" "$grafana/api/datasources/proxy/uid/demo-loki/loki/api/v1/query_range" 2>/dev/null | grep -F "$marker" >/dev/null
}
wait_for 'marker in PostgreSQL → Alloy → Loki' loki_event
get -u admin:demo-grafana "$grafana/api/datasources/uid/demo-loki" | grep -q '"type":"loki"'
wait_for 'same marker in Grafana datasource (Explore backend)' grafana_event
grafana_dashboard() { get -u admin:demo-grafana "$grafana/api/dashboards/uid/postgres-audit-demo" >/dev/null 2>&1; }
wait_for 'provisioned PostgreSQL Audit Demo dashboard' grafana_dashboard
auditor_event() { get "$auditor/History" 2>/dev/null | grep -F "$marker" >/dev/null; }
wait_for 'same marker in normalized Auditor history' auditor_event
printf 'PASS PostgreSQL → Alloy → Loki → Grafana and Auditor history; dashboard provisioned (%s)\n' "$marker"
if [[ ${1:-} == --full ]]; then python3 demo/acceptance.py; fi

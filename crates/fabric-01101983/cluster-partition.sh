#!/usr/bin/env bash
set -euo pipefail
compose=(docker compose -f "$(dirname "$0")/docker-compose.cluster.yml")
action="${1:-status}"; node="${2:-node-b}"
case "$action" in
  isolate) "${compose[@]}" exec -T "$node" sh -lc 'true' >/dev/null 2>&1 || true; docker network disconnect fabric-01101983_fabric "${COMPOSE_PROJECT_NAME:-fabric-01101983}-${node}-1" ;;
  heal) docker network connect fabric-01101983_fabric "${COMPOSE_PROJECT_NAME:-fabric-01101983}-${node}-1" ;;
  status) docker network inspect fabric-01101983_fabric ;;
  *) echo "usage: $0 {isolate|heal|status} [node-a|node-b|node-c]" >&2; exit 2 ;;
esac

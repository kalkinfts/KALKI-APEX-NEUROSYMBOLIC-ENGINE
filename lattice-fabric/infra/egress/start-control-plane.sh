#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-/opt/kalki/egress/compose.yaml}"
WAIT_SECONDS="${WAIT_SECONDS:-120}"

if ! docker compose -f "$COMPOSE_FILE" up -d; then
    docker compose -f "$COMPOSE_FILE" ps >&2 || true
    docker compose -f "$COMPOSE_FILE" logs --tail=100 >&2 || true
    exit 1
fi

deadline=$((SECONDS + WAIT_SECONDS))
while (( SECONDS < deadline )); do
    if curl --fail --silent --show-error --max-time 2 \
        "http://172.30.250.10:8181/health?plugins" >/dev/null 2>&1 \
        && timeout 2 bash -c '</dev/tcp/172.30.250.11/8081' >/dev/null 2>&1; then
        echo "KALKI egress control plane healthy: OPA ext_authz + rate-limit service"
        exit 0
    fi
    sleep 2
done

docker compose -f "$COMPOSE_FILE" ps >&2 || true
docker compose -f "$COMPOSE_FILE" logs --tail=100 >&2 || true
echo "KALKI egress control plane failed readiness gate" >&2
exit 1

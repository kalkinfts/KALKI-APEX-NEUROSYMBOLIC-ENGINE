#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SPEC="${ROOT}/lattice-fabric/spec/SettlementBuffer.tla"
JAR="${TLA2TOOLS_JAR:?Set TLA2TOOLS_JAR to a verified tla2tools.jar path}"
test -s "${JAR}"
java -jar "${JAR}" -workers auto -config "${ROOT}/lattice-fabric/spec/SettlementBuffer.cfg" "${SPEC}"

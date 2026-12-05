#!/usr/bin/env bash
# Copies the client library into the build context, then runs the 4-container demo.
#   ./run-containers.sh            stub agents
#   DEMO_MODE=copilot ./run-containers.sh   real Copilot (see README; needs COPILOT_GITHUB_TOKEN)
set -euo pipefail
cd "$(dirname "$0")"
[ -f .env ] || { echo "missing .env (see .env.example)"; exit 1; }
rm -rf vendor && mkdir -p vendor/auth51-client-python state-containers
tar -C "${AUTH51_CLIENT_SRC:-../auth51-client-python}" --exclude=.venv --exclude=.git --exclude=tests --exclude=__pycache__ --exclude=examples -cf - . | tar -C vendor/auth51-client-python -xf -
docker compose -f compose.yml build
trap 'docker compose -f compose.yml down --remove-orphans >/dev/null 2>&1' EXIT
docker compose -f compose.yml up -d --wait resource reviewer      # also runs init first
docker compose -f compose.yml ps --format 'table {{.Service}}\t{{.Name}}\t{{.Status}}'
# stream the other containers live so the reviewer's lines appear where the handoff happens
docker compose -f compose.yml logs -f --tail 0 resource reviewer 2>/dev/null &
LOGS=$!
sleep 1
docker compose -f compose.yml run --rm planner
sleep 1; kill $LOGS 2>/dev/null || true

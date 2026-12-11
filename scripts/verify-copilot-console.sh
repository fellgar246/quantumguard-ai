#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

project="qg-copilot-test-$$"
port="${QG_COPILOT_CONSOLE_PORT:-53182}"
fixture_module="${QG_CONSOLE_FIXTURE_MODULE:-integration.copilot_console_fixture}"
policy_file="${QG_CONSOLE_POLICY_FILE:-tests/fixtures/migration_plans/reviewed-policy.v1.json}"
export QG_TEST_URL="http://127.0.0.1:$port"
export QG_COPILOT_PASSWORD QG_COPILOT_VIEWER_PASSWORD QG_RUNTIME_DB_PASSWORD
export QG_SCAN_WORKER_DB_PASSWORD
QG_COPILOT_PASSWORD="$(openssl rand -hex 24)"
QG_COPILOT_VIEWER_PASSWORD="$(openssl rand -hex 24)"
QG_RUNTIME_DB_PASSWORD="$(openssl rand -hex 24)"
QG_SCAN_WORKER_DB_PASSWORD="$(openssl rand -hex 24)"

compose=(docker compose -p "$project" --profile integration)
test_network="${project}_test-database"
browser_network="${project}_browser"
cleanup() {
  docker rm -f "$project-web" "$project-api" >/dev/null 2>&1 || true
  docker network rm "$browser_network" >/dev/null 2>&1 || true
  "${compose[@]}" down --timeout 5
}
trap cleanup EXIT

"${compose[@]}" up --detach --wait --wait-timeout 90 --pull never db-test
export QG_COPILOT_FIXTURE
QG_COPILOT_FIXTURE="$("${compose[@]}" run -T --rm --no-deps --pull never \
  -e QG_COPILOT_PASSWORD -e QG_COPILOT_VIEWER_PASSWORD -e QG_RUNTIME_DB_PASSWORD \
  -e QG_SCAN_WORKER_DB_PASSWORD \
  -e "QG_MIGRATION_PLAN_POLICY_FILE=/workspace/$policy_file" \
  api-db-test sh -ec "alembic upgrade head && python -m $fixture_module")"

QG_DB_PASSWORD="$QG_RUNTIME_DB_PASSWORD" docker run --rm -d --pull never --name "$project-api" \
  --network "$test_network" --network-alias api \
  -e QG_DB_HOST=db-test -e QG_DB_NAME=quantumguard_test -e QG_DB_USER=quantumguard_api \
  -e QG_DB_PASSWORD -e "QG_BROWSER_ORIGIN=$QG_TEST_URL" -e PYTHONDONTWRITEBYTECODE=1 \
  -e "QG_MIGRATION_PLAN_POLICY_FILE=/workspace/$policy_file" -e QG_REMEDIATION_LAB_ROOT=/labs \
  --mount "type=bind,src=$PWD/apps/api,dst=/workspace,readonly" \
  --mount "type=bind,src=$PWD/labs,dst=/labs,readonly" --workdir /workspace quantumguard-api:local \
  uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8000 --no-access-log --no-proxy-headers >/dev/null
docker network create "$browser_network" >/dev/null
docker run --rm -d --pull never --name "$project-web" --network "$browser_network" \
  -p "127.0.0.1:$port:3000" -e QG_API_ORIGIN=http://api:8000 quantumguard-web:local \
  npm run start -- --hostname 0.0.0.0 --port 3000 >/dev/null
docker network connect "$test_network" "$project-web"

ready=false
for _ in {1..40}; do
  if curl --noproxy '*' -fsS --max-time 2 "$QG_TEST_URL/api/health" >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 1
done
if [[ "$ready" != true ]]; then
  docker logs "$project-api"
  docker logs "$project-web"
  exit 1
fi
if [[ "$#" -eq 0 ]]; then
  set -- copilot.spec.ts
fi
(cd apps/web && npm run test:e2e -- "$@")

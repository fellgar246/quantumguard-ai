#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

project="qg-console-test-$$"
port="${QG_SCAN_CONSOLE_PORT:-53180}"
export QG_TEST_URL="http://127.0.0.1:$port"
export QG_SCAN_CONSOLE_PROJECT="$project"
export QG_SCAN_CONSOLE_PASSWORD QG_RUNTIME_DB_PASSWORD QG_SCAN_WORKER_DB_PASSWORD
QG_SCAN_CONSOLE_PASSWORD="$(openssl rand -hex 24)"
QG_RUNTIME_DB_PASSWORD="$(openssl rand -hex 24)"
QG_SCAN_WORKER_DB_PASSWORD="$(openssl rand -hex 24)"
export QG_TEST_SCANNER_IMAGE
QG_TEST_SCANNER_IMAGE="$(docker image inspect --format '{{.Id}}' quantumguard-dispatch-fixture:local)"

compose=(docker compose -p "$project" --profile integration --profile dispatch)
test_network="${project}_test-database"
browser_network="${project}_browser"
cleanup() {
  docker rm -f "$project-web" "$project-api" >/dev/null 2>&1 || true
  docker network rm "$browser_network" >/dev/null 2>&1 || true
  "${compose[@]}" down --timeout 5
}
trap cleanup EXIT

"${compose[@]}" up --detach --wait --wait-timeout 90 --pull never db-test
"${compose[@]}" run -T --rm --no-deps --pull never api-db-test alembic upgrade head
seed_output="$("${compose[@]}" run -T --rm --no-deps --pull never \
  -e QG_SCAN_CONSOLE_PASSWORD -e QG_RUNTIME_DB_PASSWORD -e QG_SCAN_WORKER_DB_PASSWORD \
  api-dispatch-test python -m integration.scan_console_fixture seed)"
export QG_DEMO_ADMIN_PASSWORD QG_DEMO_VIEWER_PASSWORD
QG_DEMO_ADMIN_PASSWORD="$(awk '/^Disposable local demo admin / {print $NF}' <<< "$seed_output")"
QG_DEMO_VIEWER_PASSWORD="$(awk '/^Disposable local demo viewer / {print $NF}' <<< "$seed_output")"
test -n "$QG_DEMO_ADMIN_PASSWORD"
test -n "$QG_DEMO_VIEWER_PASSWORD"

QG_DB_PASSWORD="$QG_RUNTIME_DB_PASSWORD" docker run --rm -d --pull never --name "$project-api" \
  --network "$test_network" --network-alias api \
  -e QG_DB_HOST=db-test -e QG_DB_NAME=quantumguard_test -e QG_DB_USER=quantumguard_api \
  -e QG_DB_PASSWORD -e "QG_BROWSER_ORIGIN=$QG_TEST_URL" -e PYTHONDONTWRITEBYTECODE=1 \
  --mount "type=bind,src=$PWD/apps/api,dst=/workspace,readonly" --workdir /workspace quantumguard-api:local \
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
  set -- scans.spec.ts workspace.spec.ts cbom.spec.ts dashboard.spec.ts inventory.spec.ts findings.spec.ts
fi
(cd apps/web && npm run test:e2e -- "$@")

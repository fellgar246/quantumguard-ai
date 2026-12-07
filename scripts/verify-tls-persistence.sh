#!/usr/bin/env bash
set -euo pipefail

fixture_dir=$(mktemp -d)
project="qg-tls-test-$$"
compose=(docker compose -p "$project" --profile integration)
cleanup() {
  "${compose[@]}" down --timeout 5
  rm -f "$fixture_dir/tls-go-events.jsonl"
  rmdir "$fixture_dir"
}
trap cleanup EXIT

"${compose[@]}" run -T --rm --no-deps --pull never scanner \
  go test -json -count=1 ./internal/tlscontract > "$fixture_dir/tls-go-events.jsonl"
"${compose[@]}" up --detach --wait --wait-timeout 90 --pull never db-test
"${compose[@]}" run -T --rm --no-deps --pull never \
  --volume "$fixture_dir/tls-go-events.jsonl:/tls-go-events.jsonl:ro" \
  --env QG_TLS_FIXTURE_EVENTS=/tls-go-events.jsonl \
  api-db-test python -m unittest -v integration.test_tls_scans integration.test_postgresql

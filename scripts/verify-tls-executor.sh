#!/usr/bin/env bash
set -euo pipefail

artifacts=$(mktemp -d)
project="qg-tls-executor-$$"
lab="$project-lab"
ipc="$project-ipc"
image=quantumguard-scanner-tools:local
compose=(docker compose -p "$project" --profile integration)

cleanup() {
  "${compose[@]}" down --timeout 5
  docker rm -f "$lab" >/dev/null 2>&1 || true
  docker volume rm "$ipc" >/dev/null 2>&1 || true
  rm -f "$artifacts/tls-lab-executor" "$artifacts/lab-fixtures" "$artifacts/nsswitch.conf"
  rmdir "$artifacts"
}
trap cleanup EXIT

chmod 0755 "$artifacts"
printf 'hosts: dns\n' > "$artifacts/nsswitch.conf"
"${compose[@]}" run -T --rm --no-deps --pull never \
  --volume "$artifacts:/artifacts" scanner sh -ec '
    CGO_ENABLED=0 go build -trimpath -o /artifacts/tls-lab-executor ./cmd/tls-lab-executor
    CGO_ENABLED=0 go test -c -o /artifacts/lab-fixtures ./internal/tlscontract
  '
docker volume create "$ipc" >/dev/null
docker run --rm --pull never --network none --volume "$ipc:/ipc" --entrypoint sh "$image" -ec '
  chown 65532:65532 /ipc
  chmod 0770 /ipc
'
docker run --detach --pull never --name "$lab" --network none --read-only \
  --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges:true \
  --cpus 1.0 --memory 96m --pids-limit 64 --env QG_TLS_LIVE_FIXTURE=/ipc \
  --volume "$ipc:/ipc" --volume "$artifacts:/lab:ro" \
  --volume "$artifacts/nsswitch.conf:/etc/nsswitch.conf:ro" \
  --entrypoint /lab/lab-fixtures "$image" -test.run '^TestServeExecutorFixtures$' -test.v >/dev/null

test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$lab")" = none
for _ in {1..40}; do
  if docker exec "$lab" test -f /ipc/manifest.json 2>/dev/null; then
    break
  fi
  if [[ $(docker inspect --format '{{.State.Running}}' "$lab") != true ]]; then
    break
  fi
  sleep 0.2
done
if ! docker exec "$lab" test -f /ipc/manifest.json 2>/dev/null; then
  docker logs "$lab"
  exit 1
fi

"${compose[@]}" up --detach --wait --wait-timeout 90 --pull never db-test
"${compose[@]}" run -T --rm --no-deps --pull never \
  --volume "$ipc:/tls-lab:ro" --env QG_TLS_EXECUTOR_FIXTURES=/tls-lab \
  api-db-test python -m unittest -v integration.test_tls_executor integration.test_postgresql
docker exec "$lab" touch /ipc/stop
test "$(docker wait "$lab")" = 0
docker logs "$lab"

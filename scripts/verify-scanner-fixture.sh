#!/usr/bin/env bash
set -euo pipefail

scratch="$(mktemp -d)"
runner="qg-scanner-proof-${scratch##*/}"
cleanup() {
    docker rm "$runner" >/dev/null 2>&1 || true
    rm -f "$scratch/first.json" "$scratch/second.json"
    rmdir "$scratch"
}
trap cleanup EXIT

docker compose run --no-deps --pull never -T --name "$runner" scanner-fixture >"$scratch/first.json"
properties="$(docker inspect --format '{{.Config.User}} {{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Privileged}} {{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.HostConfig.PidsLimit}}' "$runner")"
[[ "$properties" == '65532:65532 none true false 1000000000 201326592 64' ]]
[[ "$(docker inspect --format '{{range .Mounts}}{{.Destination}} {{.RW}}{{end}}' "$runner")" == '/snapshot false' ]]
[[ "$(docker inspect --format '{{json .HostConfig.CapDrop}}' "$runner")" == '["ALL"]' ]]
[[ "$(docker inspect --format '{{json .HostConfig.SecurityOpt}}' "$runner")" == '["no-new-privileges:true"]' ]]
[[ "$(docker inspect --format '{{len .Config.Env}} {{index .Config.Env 0}}' "$runner")" == '1 PATH='* ]]
docker rm "$runner" >/dev/null
printf '%s\n' 'Verified the non-root, read-only, resource-bounded scanner container with network mode none.'

docker compose run --rm --no-deps --pull never -T scanner-fixture >"$scratch/second.json"
cat "$scratch/first.json" "$scratch/second.json" |
    docker compose run --rm --no-deps --pull never -T api-tools python -m app.scanner_contract verify-fixture

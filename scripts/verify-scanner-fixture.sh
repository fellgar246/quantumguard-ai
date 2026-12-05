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

verify_fixture() {
    local service="$1" command="$2" properties
    docker compose run --no-deps --pull never -T --name "$runner" "$service" >"$scratch/first.json"
    properties="$(docker inspect --format '{{.Config.User}} {{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Privileged}} {{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.HostConfig.PidsLimit}}' "$runner")"
    [[ "$properties" == '65532:65532 none true false 1000000000 201326592 64' ]]
    [[ "$(docker inspect --format '{{range .Mounts}}{{.Destination}} {{.RW}}{{end}}' "$runner")" == '/snapshot false' ]]
    [[ "$(docker inspect --format '{{json .HostConfig.CapDrop}}' "$runner")" == '["ALL"]' ]]
    [[ "$(docker inspect --format '{{json .HostConfig.SecurityOpt}}' "$runner")" == '["no-new-privileges:true"]' ]]
    [[ "$(docker inspect --format '{{len .Config.Env}} {{index .Config.Env 0}}' "$runner")" == '1 PATH='* ]]
    docker rm "$runner" >/dev/null
    printf 'Verified the non-root, read-only, resource-bounded %s container with network mode none.\n' "$service"

    docker compose run --rm --no-deps --pull never -T "$service" >"$scratch/second.json"
    cat "$scratch/first.json" "$scratch/second.json" |
        docker compose run --rm --no-deps --pull never -T api-tools python -m app.scanner_contract "$command"
}

verify_fixture scanner-fixture verify-fixture
verify_fixture scanner-python-fixture verify-python-fixture
verify_fixture scanner-discovery-fixture verify-discovery-fixture

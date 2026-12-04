#!/usr/bin/env bash
set -euo pipefail

address="$(docker compose port api 8000)"
if [[ ! "$address" =~ ^127\.0\.0\.1:[0-9]+$ ]]; then
    printf '%s\n' 'Expected a running API published on loopback.' >&2
    exit 1
fi
base_url="http://$address/health"

http_status() {
    curl --noproxy '*' --silent --show-error --max-time 8 --output /dev/null \
        --write-out '%{http_code}' "$base_url/$1"
}

expect_status() {
    local route="$1" expected="$2" observed=''
    for (( attempt=1; attempt<=15; attempt++ )); do
        if observed="$(http_status "$route")" && [[ "$observed" == "$expected" ]]; then
            printf '%s %s\n' "$route" "$observed"
            return 0
        fi
        sleep 1
    done
    printf 'Expected %s to return %s, got %s.\n' "$route" "$expected" "$observed" >&2
    return 1
}

expect_status ready 200
trap 'docker compose start db >/dev/null' EXIT
docker compose stop db
expect_status ready 503
expect_status live 200
docker compose start db
expect_status ready 200
trap - EXIT

#!/usr/bin/env bash
set -euo pipefail

platform=${LAB_PLATFORM:-$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')}
case "$platform" in
  linux/arm64|linux/amd64) ;;
  *) printf 'Unsupported lab platform: %s\n' "$platform" >&2; exit 2 ;;
esac

arch=${platform#linux/}
image="quantumguard-tls-lab:$arch"
container="quantumguard-tls-lab-$arch"
label='org.quantumguard.tls-lab=synthetic'

case "${1:-}" in
  build)
    docker buildx build --load --platform "$platform" --network none \
      --file labs/tls/Dockerfile --tag "$image" .
    ;;
  run)
    if ! actual=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image"); then
      printf 'Build the pinned image with make lab-build LAB_PLATFORM=%s.\n' "$platform" >&2
      exit 1
    fi
    if [[ "$actual" != "$platform" ]]; then
      printf 'Lab image platform %s does not match %s. Rebuild the image.\n' "$actual" "$platform" >&2
      exit 1
    fi
    docker run --rm --init --pull never --platform "$platform" --name "$container" --label "$label" \
      --network none --read-only --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges:true \
      --cpus 1 --memory 128m --pids-limit 64 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777 "$image"
    ;;
  clean)
    id=$(docker container ls --all --quiet --no-trunc --filter "name=^/$container$" --filter "label=$label")
    if [[ -n "$id" ]]; then
      docker container rm --force "$id" >/dev/null
    fi
    ;;
  *) printf 'Usage: %s {build|run|clean}\n' "$0" >&2; exit 2 ;;
esac

#!/usr/bin/env bash
set -euo pipefail

gitleaks_image='zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f'
trivy_image='aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36'
trivy_cache='quantumguard-trivy-cache'
mode=${1:-scan}

if [[ "$mode" == bootstrap ]]; then
    docker pull "$gitleaks_image"
    docker pull "$trivy_image"
    docker run --rm --pull never --volume "$trivy_cache:/cache" "$trivy_image" \
        --cache-dir /cache image --download-db-only --no-progress
    exit
fi

if [[ "$mode" == negative ]]; then
    # Construct a synthetic token away from the source scanner and redact all diagnostics.
    result=0
    printf 'GITHUB_TOKEN=%s%s\n' 'ghp_' 'A1b2C3d4E5f6G7h8J9k0L1m2N3p4Q5r6S7t8' |
        docker run --rm --pull never --network none -i "$gitleaks_image" \
            stdin --no-banner --redact=100 --exit-code=17 || result=$?
    if [[ "$result" != 17 ]]; then
        printf 'Expected the synthetic secret gate to fail with exit 17, got %s.\n' "$result" >&2
        exit 1
    fi
    printf '%s\n' 'The synthetic credential was blocked.'
    exit
fi

cd "$(git rev-parse --show-toplevel)"
if [[ -n "$(git ls-files -- .planning)" ]]; then
    printf '%s\n' 'Remove private planning paths from the Git index before continuing.' >&2
    exit 1
fi

if [[ "$mode" == staged ]]; then
    git diff --cached --no-ext-diff --no-textconv |
        docker run --rm --pull never --network none -i "$gitleaks_image" stdin --no-banner --redact=100
    exit
fi

if [[ "$mode" != scan ]]; then
    printf '%s\n' 'Usage: security.sh [bootstrap|scan|negative|staged]' >&2
    exit 2
fi

scratch="$(mktemp -d /private/tmp/quantumguard-security.XXXXXX 2>/dev/null || mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/public"
git ls-files --cached --others --exclude-standard --deduplicate -z > "$scratch/paths"
while IFS= read -r -d '' file; do
    if [[ ! -e "$file" && ! -L "$file" ]]; then
        continue
    fi
    ancestor="$file"
    while [[ "$ancestor" != . ]]; do
        if [[ -L "$ancestor" ]]; then
            printf 'Review symlink before scanning: %s\n' "$file" >&2
            exit 1
        fi
        ancestor="$(dirname -- "$ancestor")"
    done
    if [[ ! -f "$file" ]]; then
        printf 'Cannot scan nonregular source path: %s\n' "$file" >&2
        exit 1
    fi
    mkdir -p "$scratch/public/$(dirname -- "$file")"
    cp -- "$file" "$scratch/public/$file"
done < "$scratch/paths"
snapshot="$(cd "$scratch/public" && pwd -P)"

docker run --rm --pull never --network none --volume "$snapshot:/source:ro" "$gitleaks_image" \
    dir /source --no-banner --redact=100
docker run --rm --pull never --network none --volume "$snapshot:/source:ro" \
    --volume "$trivy_cache:/cache" "$trivy_image" --cache-dir /cache fs \
    --scanners vuln --include-dev-deps --offline-scan --skip-db-update --skip-java-db-update \
    --severity HIGH,CRITICAL --exit-code 1 --no-progress /source

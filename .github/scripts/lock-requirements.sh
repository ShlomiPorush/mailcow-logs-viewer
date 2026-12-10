#!/usr/bin/env bash
set -euo pipefail

# Settings
#   UV_VERSION     the uv release that generates the lock files; CI installs the same one.
#   EXCLUDE_NEWER  only package files uploaded before this time are used. To refresh
#                  the locks, set it to a time at least 7 days ago and run this script.
#   LOCKS          <directory> <input> <lock file> <Python version>; the dev lock reads
#                  the runtime lock (-c requirements.txt), so it comes after it.
UV_VERSION="0.13.10"
EXCLUDE_NEWER="2026-11-26T04:55:00Z"
LOCKS=(
    "backend requirements.in requirements.txt 3.14"
    "backend requirements-dev.in requirements-dev.txt 3.14"
    "website requirements.in requirements.txt 3.12"
)

usage() {
    echo "usage: $0 [--check]" >&2
    echo "  no option  regenerate every lock file from its input" >&2
    echo "  --check    fail when a lock file differs from a fresh regeneration" >&2
    exit 2
}

case "${1:-}" in
    "") mode="write" ;;
    --check) mode="check" ;;
    *) usage ;;
esac

root="$(cd "$(dirname "$0")/../.." && pwd)"

if [ "$(uv --version 2>/dev/null | cut -d' ' -f2)" != "${UV_VERSION}" ]; then
    echo "uv ${UV_VERSION} is required on PATH: https://github.com/astral-sh/uv/releases/tag/${UV_VERSION}" >&2
    exit 1
fi

generate_in() {
    local tree="$1" dir input lock python
    for entry in "${LOCKS[@]}"; do
        read -r dir input lock python <<< "${entry}"
        rm -f "${tree}/${dir}/${lock}"
        (cd "${tree}/${dir}" && uv pip compile "${input}" \
            --output-file "${lock}" \
            --universal \
            --python-version "${python}" \
            --only-binary :all: \
            --generate-hashes \
            --exclude-newer "${EXCLUDE_NEWER}" \
            --quiet)
    done
}

if [ "${mode}" = "write" ]; then
    generate_in "${root}"
    exit 0
fi

fresh="$(mktemp -d)"
trap 'rm -rf "${fresh}"' EXIT
for entry in "${LOCKS[@]}"; do
    read -r dir input _ _ <<< "${entry}"
    mkdir -p "${fresh}/${dir}"
    cp "${root}/${dir}/${input}" "${fresh}/${dir}/"
done
generate_in "${fresh}"

status=0
for entry in "${LOCKS[@]}"; do
    read -r dir _ lock _ <<< "${entry}"
    if ! diff -u "${root}/${dir}/${lock}" "${fresh}/${dir}/${lock}"; then
        echo "::error file=${dir}/${lock}::${dir}/${lock} is not what its input generates. Run: bash .github/scripts/lock-requirements.sh"
        status=1
    fi
done
exit "${status}"

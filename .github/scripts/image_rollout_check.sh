#!/usr/bin/env bash
set -euo pipefail

IMAGE="${1:?usage: image_rollout_check.sh <image>}"

health=$(docker image inspect --format '{{with .Config.Healthcheck}}{{join .Test " "}}{{end}}' "${IMAGE}")
hook=$(docker image inspect --format '{{index .Config.Labels "docker-rollout.pre-stop-hook"}}' "${IMAGE}")

case "${health}" in
    "" | NONE*) echo "::error::${IMAGE} has no health check"; exit 1 ;;
esac
if [ -z "${hook}" ] || [ "${hook}" = "<no value>" ]; then
    echo "::error::${IMAGE} has no docker-rollout.pre-stop-hook label"
    exit 1
fi
echo "health check: ${health}"
echo "pre-stop hook: ${hook}"

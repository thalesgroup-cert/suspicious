#!/usr/bin/env bash
# build-analyzers.sh — Build the images Cortex runs the custom analyzers from.
#
# analyzers.json points at mailheaderanalyzer:local, which no registry serves,
# so a deploy that does not rebuild it keeps running whatever image was built last.
set -euo pipefail
source .env

# These are the analyzers Cortex runs: nothing to build without it.
services="$(docker compose --env-file .env config --services)"
grep -qx cortex <<<"$services" || { echo "Cortex profile is off: no analyzer image to build"; exit 0; }

SRC="${CUSTOM_ANALYZERS_PATH:-../Analyzers}"
PROXY_ARGS=(--build-arg "HTTP_PROXY=${HTTP_PROXY:-}" --build-arg "HTTPS_PROXY=${HTTPS_PROXY:-}")

docker build "${PROXY_ARGS[@]}" -t mailheaderanalyzer:local "${SRC}/MailHeaderAnalyzer"

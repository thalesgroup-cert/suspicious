#!/usr/bin/env bash
# Stop before `up` or `deploy` would leave a service behind: Compose older than 2.20
# (no `depends_on ... required: false`), or an .env from before the profiles existed.
set -euo pipefail
env_file="${1:-.env}"

v=$(docker compose version --short); v=${v#v}
if [ "$(printf '2.20.0\n%s\n' "$v" | sort -V | head -n1)" != "2.20.0" ]; then
  echo "ERROR: Docker Compose 2.20 or newer is required (found $v)." >&2
  exit 1
fi

if ! grep -qE '^COMPOSE_PROFILES=' "$env_file"; then
  cat >&2 <<MSG
ERROR: $env_file has no COMPOSE_PROFILES line.
       Cortex, Elasticsearch, ChromaDB, the AI server and the feeder are now optional.
       To keep every service you run today, add this line:

         COMPOSE_PROFILES=cortex,search,chromadb,feeder,ai

       Leave out what you do not use. An empty value starts the platform alone.
MSG
  exit 1
fi

#!/usr/bin/env bash
# The feeder starts with the stack, with a generated token and no config file.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
value() { grep -E "^FEEDER_API_TOKEN=" "$work/.env" | cut -d= -f2-; }

bash "$here/new-env.sh" "$here/../.env.example" "$work/.env" >/dev/null
bash "$here/gen-service-secrets.sh" "$work/.env" "$work/.env.data" >/dev/null
first="$(value)"
[ "${#first}" -ge 32 ] || fail "no feeder token generated"
bash "$here/gen-service-secrets.sh" "$work/.env" "$work/.env.data" >/dev/null
[ "$(value)" = "$first" ] || fail "the token was replaced"

cp "$here/../docker-compose.yml" "$here/../compose_apps.yaml" "$here/../compose_databases.yaml" \
   "$here/../compose_reverse_proxy.yaml" "$work/"
services="$(docker compose -f "$work/docker-compose.yml" --env-file "$work/.env" config --services)"
grep -qx feeder <<<"$services" || fail "the feeder is not started without a profile"
config="$(docker compose -f "$work/docker-compose.yml" --env-file "$work/.env" config feeder)"
grep -q "config.json" <<<"$config" && fail "the feeder still mounts config.json"
grep -q "BACKEND_URL: http://suspicious:9020" <<<"$config" || fail "the feeder has no backend address"
echo "PASS"

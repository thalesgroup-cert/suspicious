#!/usr/bin/env bash
# Which services each COMPOSE_PROFILES value starts, and the upgrade guard. No containers are run.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
cp -r docker-compose.yml compose_*.yaml .env.example scripts "$tmp/"
cp "$tmp/.env.example" "$tmp/.env"; : > "$tmp/.env.data"
export REDIS_BROKER_PASSWORD=x REDIS_CACHE_PASSWORD=x CHROMA_TOKEN=x ES_CORTEX_USER=x ES_CORTEX_PASSWORD=x
fail=0
eq() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1"; echo "      want: $2"; echo "      got:  $3"; fail=1; fi; }
services() {  # services PROFILES -> sorted service names on one line
  COMPOSE_PROFILES="$1" docker compose -f "$tmp/docker-compose.yml" --env-file "$tmp/.env" config --services 2>&1 | sort | tr '\n' ' '
}
sorted() { printf '%s\n' "$@" | sort | tr '\n' ' '; }

core="suspicious suspicious_ui suspicious_celery suspicious_celery_beat db_suspicious redis_broker redis_cache rustfs mail_renderer vault traefik feeder"
eq "no profile is the platform alone" "$(sorted $core)" "$(services '')"
eq "cortex"   "$(sorted $core cortex elasticsearch docker_proxy_cortex docker_policy_cortex)" "$(services cortex)"
eq "search"   "$(sorted $core elasticsearch)"            "$(services search)"
eq "chromadb" "$(sorted $core chromadb chromadb_proxy)"  "$(services chromadb)"
eq "ai"       "$(sorted $core ai_inference)"             "$(services ai)"
eq "an old .env may still name feeder" "$(sorted $core)"     "$(services feeder)"
eq ".env.example ships cortex" "COMPOSE_PROFILES=cortex" "$(grep '^COMPOSE_PROFILES=' .env.example)"

# The CI overlay must keep switching off what a runner cannot start.
cp compose.ci.yaml "$tmp/"
ci=$(COMPOSE_PROFILES=cortex,search,chromadb,feeder docker compose -f "$tmp/docker-compose.yml" -f "$tmp/compose.ci.yaml" --env-file "$tmp/.env" config --services 2>&1 | grep -c '^docker_policy_cortex$')
eq "CI never starts the Docker policy service" "0" "$ci"

# Plain `docker compose` must not quietly drop services for an .env from before the profiles.
grep -v '^COMPOSE_PROFILES=' .env.example > "$tmp/noline.env"
out=$(env -u COMPOSE_PROFILES docker compose -f "$tmp/docker-compose.yml" --env-file "$tmp/noline.env" config --services 2>&1); rc=$?
eq "compose itself stops without the line" "1 yes" "$((rc != 0)) $(grep -q 'add COMPOSE_PROFILES' <<<"$out" && echo yes)"

guard() { bash scripts/check-profiles.sh "$1" 2>&1; echo "rc=$?"; }
grep -v '^COMPOSE_PROFILES=' .env.example > "$tmp/old.env"
out=$(guard "$tmp/old.env")
eq "an .env without the line stops" "rc=1" "$(tail -n1 <<<"$out")"
eq "and names today's services" "1" "$(grep -c '^ *COMPOSE_PROFILES=cortex,search,chromadb,ai$' <<<"$out")"
printf 'COMPOSE_PROFILES=\n' >> "$tmp/old.env"
eq "an empty line is a choice" "rc=0" "$(guard "$tmp/old.env" | tail -n1)"
# `--profile` on a command line replaces COMPOSE_PROFILES, so no script may pass it.
eq "no script passes --profile ai" "" "$(grep -l -- '--profile ai' Makefile scripts/*.sh install.py 2>/dev/null | tr '\n' ' ')"
# A connector guide names only profiles that exist.
guides="../Suspicious/Suspicious/connectors/contrib/*/SETUP.md"
known=" $(grep -ho 'profiles: \[[^]]*\]' docker-compose.yml compose_*.yaml | grep -o '"[a-z_]*"' | tr -d '"' | sort -u | tr '\n' ' ')"
named=$(grep -ho '[Aa]dd `[a-z_]*` to `COMPOSE_PROFILES`\|the `[a-z_]*` profile' $guides | cut -d'`' -f2 | sort -u)
eq "the guides name profiles" "ai chromadb cortex search " "$(tr '\n' ' ' <<<"$named")"
eq "every profile a guide names exists" "" "$(for p in $named; do grep -q " $p " <<<"$known" || echo -n "$p "; done)"
exit $fail

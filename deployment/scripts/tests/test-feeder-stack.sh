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
# upgrading: only the feeder's own secrets are added; the data services' stay for check-secrets to refuse
printf 'MYSQL_PASSWORD=x\n' >"$work/old.env"
ONLY=FEEDER_API_TOKEN bash "$here/gen-service-secrets.sh" "$work/old.env" "$work/old.env.data" >/dev/null
[ "$(cut -d= -f1 "$work/old.env" | paste -sd,)" = "MYSQL_PASSWORD,FEEDER_API_TOKEN" ] || fail "more than the token was added"
[ ! -s "$work/old.env.data" ] || fail "a data service secret was added"
grep -A2 '^feeder-keys:' "$here/../Makefile" | grep -q 'ONLY=FEEDER_API_TOKEN bash' || fail "make feeder-keys generates more"

# config.json is piped through the feeder container (certificate files) into the backend (import)
cat >"$work/compose" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$(dirname "$0")/calls"
case "$*" in
  *inline_certificates.py*) sed 's/plain/inlined/' ;;
  *import_feeder_config*) cat >"$(dirname "$0")/imported" ;;
esac
EOF
chmod +x "$work/compose"
echo plain >"$work/config.json"
bash "$here/import-feeder-config.sh" "$work/config.json" "$work/compose" >/dev/null
[ "$(cat "$work/imported")" = inlined ] || fail "the certificates step is not in the pipe"
grep -q -- "run --rm --no-deps -T feeder python3 inline_certificates.py" "$work/calls" || fail "not run in the feeder"
rm "$work/calls"
bash "$here/import-feeder-config.sh" "$work/none.json" "$work/compose"
[ ! -e "$work/calls" ] || fail "ran without a config.json"
for f in "$here/../Makefile" "$here/deploy.sh" "$here/demo.sh"; do
    grep -q "import-feeder-config.sh" "$f" || fail "$f does not import through the script"
done
echo "PASS"

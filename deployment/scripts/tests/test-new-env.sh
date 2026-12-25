#!/usr/bin/env bash
# new-env.sh: a new .env needs no edit; an existing one is left alone.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
value() { grep -E "^$1=" "$work/.env" | head -1 | cut -d= -f2-; }

bash "$here/new-env.sh" "$here/../.env.example" "$work/.env" >/dev/null
bash "$here/gen-service-secrets.sh" "$work/.env" "$work/.env.data" >/dev/null   # as init.sh does next
for key in DJANGO_SECRET_KEY SECRETS_MASTER_KEY MYSQL_PASSWORD MYSQL_ROOT_PASSWORD REPL_PASSWORD MINIO_ROOT_PASSWORD; do
    [ "$(value $key | wc -c)" -ge 33 ] || fail "$key not generated"
done
[ "$(value SECRETS_MASTER_KEY | tr '_-' '/+' | base64 -d | wc -c)" = 32 ] || fail "SECRETS_MASTER_KEY is not a Fernet key"
[ "$(value MYSQL_PASSWORD)" != "$(value MYSQL_ROOT_PASSWORD)" ] || fail "passwords repeat"
[ "$(value DOMAIN_CORP)" = suspicious.localhost ] || fail "DOMAIN_CORP"
grep -qE "^COMPOSE_PROFILES=$" "$work/.env" || fail "optional services are on"
[ "$(stat -c %a "$work/.env")" = 600 ] || fail ".env readable by others"
bash "$here/check-secrets.sh" "$work/.env" >/dev/null || fail "check-secrets refuses the new .env"

printf 'MYSQL_PASSWORD=CHANGE_ME_db_password\n' > "$work/old"
bash "$here/new-env.sh" "$here/../.env.example" "$work/old" >/dev/null
[ "$(cat "$work/old")" = "MYSQL_PASSWORD=CHANGE_ME_db_password" ] || fail "an existing .env was changed"
echo "PASS"

#!/usr/bin/env bash
# new-env.sh EXAMPLE ENV: create ENV from EXAMPLE with random passwords, so nothing has to be edited.
# An existing ENV is never touched: its passwords are the ones the data was created with.
set -euo pipefail
example="$1" env="$2"
[ -e "$env" ] && exit 0
umask 077
work="$(mktemp "$env.XXXXXX")"; trap 'rm -f "$work"' EXIT
cp "$example" "$work"
set_value() {  # set_value KEY VALUE
    if grep -q "^$1=" "$work"; then sed -i "s|^$1=.*|$1=$2|" "$work"
    else printf '%s=%s\n' "$1" "$2" >> "$work"; fi
}
for key in DJANGO_SECRET_KEY MYSQL_PASSWORD MYSQL_ROOT_PASSWORD REPL_PASSWORD MINIO_ROOT_PASSWORD; do
    value="$(openssl rand -hex 32)"; set_value "$key" "$value"
done
value="$(openssl rand -base64 32 | tr '+/' '-_')"; set_value SECRETS_MASTER_KEY "$value"
set_value DOMAIN_CORP suspicious.localhost
set_value COMPOSE_PROFILES ""
mv "$work" "$env"
echo "-> $env created with new random passwords"

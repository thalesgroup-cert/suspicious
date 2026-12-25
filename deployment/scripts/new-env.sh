#!/usr/bin/env bash
# new-env.sh EXAMPLE ENV: create ENV from EXAMPLE with random passwords, so nothing has to be edited.
# An existing ENV is never touched: its passwords are the ones the data was created with.
# new-env.sh --keys ENV: add the two application keys ENV lacks (an ENV copied by hand, with no settings.json).
set -euo pipefail
fill_keys() {  # fill_keys FILE: only keys that are absent or empty
    local file="$1" key value
    for key in DJANGO_SECRET_KEY SECRETS_MASTER_KEY; do
        grep -q "^$key=." "$file" && continue
        if [ "$key" = DJANGO_SECRET_KEY ]; then value="$(openssl rand -hex 32)"
        else value="$(openssl rand -base64 32 | tr '+/' '-_')"; fi
        if grep -q "^$key=" "$file"; then sed -i "s|^$key=.*|$key=$value|" "$file"
        else printf '%s=%s\n' "$key" "$value" >> "$file"; fi
    done
}
if [ "$1" = --keys ]; then fill_keys "$2"; exit 0; fi
example="$1" env="$2"
[ -e "$env" ] && exit 0
umask 077
work="$(mktemp "$env.XXXXXX")"; trap 'rm -f "$work"' EXIT
cp "$example" "$work"
set_value() {  # set_value KEY VALUE
    local escaped
    escaped="$(printf '%s' "$2" | sed 's/[\\&|]/\\&/g')"
    if grep -q "^$1=" "$work"; then sed -i "s|^$1=.*|$1=$escaped|" "$work"
    else printf '%s=%s\n' "$1" "$2" >> "$work"; fi
}
fill_keys "$work"
for key in MYSQL_PASSWORD MYSQL_ROOT_PASSWORD REPL_PASSWORD MINIO_ROOT_PASSWORD; do
    value="$(openssl rand -hex 32)"; set_value "$key" "$value"
done
set_value DOMAIN_CORP "${DOMAIN_CORP:-suspicious.localhost}"
for key in HTTP_PROXY HTTPS_PROXY; do  # what the shell uses to reach the internet, if anything
    if [ -n "${!key:-}" ]; then set_value "$key" "${!key}"; fi
done
set_value COMPOSE_PROFILES ""
mv "$work" "$env"
echo "-> $env created with new random passwords"

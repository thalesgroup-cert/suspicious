#!/usr/bin/env bash
# Tests for gen-vault-tls.sh, unseal-vault.sh and the Vault steps of the
# Makefile. No container is started: `docker` and `sleep` are stubs on PATH that
# record their calls and play a Vault whose listener and seal state live in
# files. openssl is the real one.
#
#   bash deployment/scripts/tests/test-vault-scripts.sh
#
# SCRIPTS_SRC points at another copy of the scripts (to run the tests against
# an older version).
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPTS_SRC="${SCRIPTS_SRC:-$HERE/..}"
MAKEFILE="${MAKEFILE:-$HERE/../../Makefile}"
ROOT="$(mktemp -d)"
trap 'chmod -R u+w "$ROOT" 2>/dev/null; rm -rf "$ROOT"' EXIT
pass=0 fail=0

ok()  { pass=$((pass + 1)); echo "  ok   $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL $1"; }
check() { local name="$1"; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

# A fresh deployment dir with copies of the scripts, a TLS config.hcl, an .env
# on plain HTTP and the stubs. Sets D (deployment dir), S (stub state).
setup() {
  local t; t="$(mktemp -d "$ROOT/case.XXXX")"
  D="$t/deployment"; S="$t/state"
  mkdir -p "$D/scripts" "$D/vault/tls" "$D/vault/ca" "$S" "$t/bin"
  cp "$SCRIPTS_SRC"/gen-vault-tls.sh "$SCRIPTS_SRC"/unseal-vault.sh "$D/scripts/"
  [ -f "$SCRIPTS_SRC/vault-path.sh" ] && cp "$SCRIPTS_SRC/vault-path.sh" "$D/scripts/"
  printf 'listener "tcp" {\n  tls_cert_file = "/vault/tls/vault.pem"\n}\n' > "$D/vault/config.hcl"
  printf 'NETWORK_NAME=n\nVAULT_ADDR=http://vault:8200\n' > "$D/.env"
  echo tls > "$S/listener"; echo unsealed > "$S/seal"; : > "$S/calls.log"
  cat > "$t/bin/sleep" <<'EOF'
#!/bin/sh
exit 0
EOF
  cat > "$t/bin/docker" <<'EOF'
#!/usr/bin/env bash
# Stub docker: logs the call, plays one Vault container.
S="$STUB_STATE"
echo "docker $*" >> "$S/calls.log"
st() { cat "$S/$1" 2>/dev/null; }
args=" $* "
case "$args" in
  *" compose "*" config --images vault "*)
    [ -n "${STUB_CONFIG_FAIL:-}" ] && { echo "required variable X is missing a value" >&2; exit 1; }
    echo hashicorp/vault:compose-tag; exit 0 ;;
  *" compose "*" up "*--force-recreate*)
    echo "$(st after_recreate || true)" | grep -q down && { echo down > "$S/listener"; exit 0; }
    echo tls > "$S/listener"
    [ "$(st seal)" = uninit ] || echo sealed > "$S/seal"
    exit 0 ;;
  *" compose "*" up "*) exit 0 ;;
  *" compose "*" exec "*)
    addr=""; cacert=""; prev=""
    for a in "$@"; do
      [ "$prev" = -e ] && case "$a" in
        VAULT_ADDR=*) addr="${a#VAULT_ADDR=}" ;;
        VAULT_CACERT=*) cacert="${a#VAULT_CACERT=}" ;;
      esac
      prev="$a"
    done
    l="$(st listener)"
    [ "$l" = down ] && exit 1
    # A container from before TLS has no /vault/ca mount: a CLI given a CA file fails.
    [ "$l" = plain ] && [ -n "$cacert" ] && exit 1
    case "$addr" in https:*) [ "$l" = tls ] || exit 1 ;; http:*) [ "$l" = plain ] || exit 1 ;; esac
    case "$args" in
      *" status "*)
        case "$(st seal)" in
          unsealed) echo '{"initialized": true, "sealed": false}'; exit 0 ;;
          sealed)   echo '{"initialized": true, "sealed": true}'; exit 2 ;;
          uninit)   echo '{"initialized": false, "sealed": true}'; exit 2 ;;
        esac ;;
      *" operator unseal ")   echo PROMPT >> "$S/calls.log"; exit 1 ;;   # interactive prompt
      *" operator unseal "*)
        [ "${*: -1}" = good-key ] && echo unsealed > "$S/seal"; exit 0 ;;
    esac
    exit 0 ;;
  *" run "*)
    [ -n "${STUB_RUN_FAIL:-}" ] && exit 1
    host=""; prev=""
    for a in "$@"; do [ "$prev" = -v ] && host="${a%%:/t}"; prev="$a"; done
    cmd="${*: -1}"
    # The real container is root and chowns to uid 100; here chown is a no-op.
    sh -c "chown() { :; }; ${cmd//\/t/$host}"
    exit $? ;;
esac
exit 0
EOF
  chmod +x "$t/bin/docker" "$t/bin/sleep"
  export PATH="$t/bin:$BASE_PATH" STUB_STATE="$S"
  unset VAULT_PATH VAULT_TLS_FORCE STUB_RUN_FAIL STUB_CONFIG_FAIL
}
BASE_PATH="$PATH"

gen()    { bash "$D/scripts/gen-vault-tls.sh" >"$S/out" 2>&1; }
unseal() { bash "$D/scripts/unseal-vault.sh" >"$S/out" 2>&1 </dev/null; }
# Run unseal-vault.sh with a terminal on stdin/stdout.
unseal_tty() { script -qec "bash '$D/scripts/unseal-vault.sh'" /dev/null >"$S/out" 2>&1 </dev/null; }
recreates() { grep -c -- '--force-recreate' "$S/calls.log"; }
pair_ok() {   # $1 = vault dir: cert signed by the CA and matching the key
  openssl verify -CAfile "$1/ca/ca.pem" "$1/tls/vault.pem" >/dev/null 2>&1 &&
  [ "$(openssl x509 -noout -pubkey -in "$1/tls/vault.pem")" = \
    "$(openssl pkey -pubout -in "$1/tls/vault.key" 2>/dev/null)" ]
}
sum() { sha256sum "$@" | cut -d' ' -f1 | tr '\n' ' '; }

echo "G1 upgrade of a running plain-HTTP Vault"
setup
echo plain > "$S/listener"; echo sealed > "$S/seal"; echo good-key > "$D/vault/unseal.keys"
gen; unseal; rc=$?
check "deploy sequence recreates the plain-HTTP vault once" [ "$(recreates)" = 1 ]
check "and unseals it afterwards" [ "$(cat "$S/listener") $(cat "$S/seal")" = "tls unsealed" ]
check "exit 0" [ "$rc" = 0 ]
: > "$S/calls.log"; gen; unseal
check "second run: TLS Vault already unsealed is not recreated" [ "$(recreates)" = 0 ]
echo sealed > "$S/seal"; : > "$S/calls.log"; unseal
check "sealed TLS Vault: unsealed without a recreate" [ "$(recreates) $(cat "$S/seal")" = "0 unsealed" ]

setup
echo plain > "$S/listener"; rm -f "$D/vault/config.hcl"; echo 'listener "tcp" { tls_disable = 1 }' > "$D/vault/config.hcl"
gen; unseal; rc=$?
check "plain-HTTP config kept by the operator: no recreate, exit 0" [ "$(recreates) $rc" = "0 0" ]

setup
echo plain > "$S/listener"; echo sealed > "$S/seal"
gen; unseal; rc=$?
check "no keys file, no terminal: plain-HTTP Vault not recreated, exit 0" [ "$(recreates) $rc" = "0 0" ]
check "and the warning names make unseal" grep -q 'make unseal' "$S/out"
echo 'seal "transit" {}' >> "$D/vault/config.hcl"; : > "$S/calls.log"; unseal
check "auto-unseal configured: recreated without keys or terminal" [ "$(recreates)" = 1 ]

setup
echo plain > "$S/listener"; echo sealed > "$S/seal"; echo good-key > "$D/vault/unseal.keys"
echo down > "$S/after_recreate"
gen; unseal; rc=$?
check "still down after a recreate: says it was recreated and to run make unseal" \
  grep -q 'recreated.*make unseal' "$S/out"

echo "G2 forced rotation by a non-root host user"
setup
gen
pair_ok "$D/vault" && ok "first run writes a matching pair" || bad "first run writes a matching pair"
check "the chown container uses the image of the compose file" grep -q 'hashicorp/vault:compose-tag' "$S/calls.log"
check "the throwaway container chowns the key only" \
  bash -c "grep ' run ' '$S/calls.log' | grep -q 'chown 100:' && ! grep ' run ' '$S/calls.log' | grep 'chown 100:' | grep -q '/t &&'"
# What the first run of the earlier script left: directory owned by uid 100,
# mode 750, so the host user only had group read on it. The stub cannot chown
# to 100, so take away the host user's write permission instead.
chmod 550 "$D/vault/tls"
for run in 2 3; do
  before="$(sum "$D/vault/ca/ca.pem" "$D/vault/tls/vault.pem")"
  VAULT_TLS_FORCE=1 gen; rc=$?
  check "forced run $run exits 0" [ "$rc" = 0 ]
  check "forced run $run replaced the pair" [ "$(sum "$D/vault/ca/ca.pem" "$D/vault/tls/vault.pem")" != "$before" ]
  pair_ok "$D/vault" && ok "forced run $run leaves a matching pair" || bad "forced run $run leaves a matching pair"
  check "forced run $run: key mode 640" [ "$(stat -c %a "$D/vault/tls/vault.key")" = 640 ]
done
before="$(sum "$D/vault/ca/ca.pem" "$D/vault/tls/vault.pem" "$D/vault/tls/vault.key")"
STUB_RUN_FAIL=1 VAULT_TLS_FORCE=1 gen; rc=$?
check "a failed rotation exits non-zero" [ "$rc" != 0 ]
check "and leaves the old pair in place" [ "$(sum "$D/vault/ca/ca.pem" "$D/vault/tls/vault.pem" "$D/vault/tls/vault.key")" = "$before" ]
check "and no staged file behind" [ -z "$(find "$D/vault" -name '.*.new*')" ]

setup
STUB_CONFIG_FAIL=1 gen; rc=$?
check "compose config fails: falls back to the default image, exit 0" [ "$rc" = 0 ]
check "and the fallback image is used" grep -q ' run .*hashicorp/vault:1.18 ' "$S/calls.log"
setup
chmod 555 "$D/vault/ca"   # stand-in for a root-owned dir that Docker created
gen; rc=$?
check "non-writable vault/ca: taken back with the container, exit 0" [ "$rc" = 0 ]
check "the container got vault/ca" grep -q -- "-v $D/vault/ca:/t" "$S/calls.log"
setup
rm -rf "$D/vault/ca"; chmod 555 "$D/vault"
gen; rc=$?; chmod 755 "$D/vault"
check "vault/ca cannot be created: exit 1 with a message naming it" \
  test "$rc" != 0 -a -n "$(grep "$D/vault/ca" "$S/out")"

echo "G3 make redeploy generates the Vault certificate before starting Vault"
for target in "redeploy" "redeploy s=vault"; do
  # shellcheck disable=SC2086
  plan="$(make -n -f "$MAKEFILE" -C "$(dirname "$MAKEFILE")" $target 2>/dev/null)"
  tls_line="$(grep -n 'gen-vault-tls.sh' <<<"$plan" | head -1 | cut -d: -f1)"
  up_line="$(grep -n -E 'up -d (--force-recreate --no-deps )?(vault|\$)' <<<"$plan" | head -1 | cut -d: -f1)"
  [ -n "$tls_line" ] && [ -n "$up_line" ] && [ "$tls_line" -lt "$up_line" ]
  check "make $target runs gen-vault-tls.sh before it starts Vault" [ $? = 0 ]
done

echo "G4 VAULT_PATH read like Compose reads it"
setup
custom="$(dirname "$D")/custom-vault"
printf 'VAULT_PATH=/nowhere\nVAULT_PATH="%s"\n' "$custom" >> "$D/.env"
( cd / && gen )
check "VAULT_PATH from .env (last line, quotes stripped)" test -f "$custom/tls/vault.pem" -a -f "$custom/ca/ca.pem"
check "nothing written to the default vault dir" [ ! -f "$D/vault/tls/vault.pem" ]
VAULT_PATH="$(dirname "$D")/shell-vault" gen
check "VAULT_PATH from the shell wins over .env" [ -f "$(dirname "$D")/shell-vault/tls/vault.pem" ]
setup
echo "VAULT_PATH=./rel-vault" >> "$D/.env"
( cd / && gen )
check "relative VAULT_PATH resolves from deployment/, not the cwd" [ -f "$D/rel-vault/tls/vault.pem" ]
setup
mkdir -p "$(dirname "$D")/kv"; echo good-key > "$(dirname "$D")/kv/unseal.keys"
echo "VAULT_PATH=$(dirname "$D")/kv" >> "$D/.env"
echo sealed > "$S/seal"; unseal
check "unseal-vault.sh finds the keys file under VAULT_PATH" [ "$(cat "$S/seal")" = unsealed ]

# Every .env form Compose reads (export prefix, inline comment, text after a
# closing quote, trailing blanks, CR, ~ and ${HOME}); checked against
# `docker compose config` (v5.3) by hand.
setup
check_form() {
  printf '%s\n' "$1" > "$D/.env"
  local got; got="$(. "$D/scripts/vault-path.sh"; vault_dir "$D" 2>/dev/null)"
  check ".env form: $1" [ "$got" = "$2" ]
}
check_form 'export VAULT_PATH=/srv/v' /srv/v
check_form 'VAULT_PATH=/srv/v # custom' /srv/v
check_form 'VAULT_PATH=/srv/v#x' '/srv/v#x'
check_form 'VAULT_PATH="/srv/my v" # quoted' '/srv/my v'
check_form "VAULT_PATH='/srv/v'x" /srv/v
check_form 'VAULT_PATH=/srv/v   ' /srv/v
check_form $'VAULT_PATH=/srv/v\r' /srv/v
check_form 'VAULT_PATH=~/v' "$HOME/v"
check_form 'VAULT_PATH=${HOME}/v' "$HOME/v"
check_form 'VAULT_PATH=$OTHER/v' ''   # refused: vault_dir fails, prints nothing

echo "G5 uninitialised Vault at make up from a terminal"
setup
echo uninit > "$S/seal"
unseal_tty; rc=$?
check "exit 0" [ "$rc" = 0 ]
check "no unseal prompt" [ "$(grep -c PROMPT "$S/calls.log")" = 0 ]
check "prints the init instruction" grep -q 'operator init' "$S/out"
setup
echo sealed > "$S/seal"
unseal_tty; rc=$?
check "sealed Vault from a terminal still prompts (10 tries, then exit 1)" \
  [ "$(grep -c PROMPT "$S/calls.log") $rc" = "10 1" ]
setup
echo uninit > "$S/seal"; unseal; rc=$?
check "uninitialised, no terminal: exit 0" [ "$rc" = 0 ]

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]

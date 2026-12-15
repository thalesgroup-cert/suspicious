#!/usr/bin/env bash
# Unseal the Vault container.
#
# Default: the operator types the unseal keys when asked. Vault's own hidden
# prompt reads them, so a key never reaches a command line, a file or a log:
# `make unseal`, from a terminal, once per Vault restart.
#
# Idempotent and safe to run at every boot: it no-ops when Vault is already
# unsealed, unreachable or not initialised yet, and when there is no terminal
# to ask on (make up, make deploy from CI or cron) it leaves Vault sealed with a
# clear message instead of blocking.
#
# A Vault container started before its listener moved to TLS still serves plain
# HTTP; when the TLS certificate and config are in place it is recreated (it
# comes back sealed) and then unsealed, but only if something can unseal it: a
# keys file, a terminal or a `seal` stanza (auto-unseal). A Vault that already
# serves TLS is never restarted here.
#
# Legacy: if a keys file exists (vault/unseal.keys, or VAULT_UNSEAL_KEYS_FILE) it
# is still used, one key per line. That keeps the keys on the same host as
# Vault, so whoever can read the file can unseal it; delete it and unseal by
# hand, or use Vault auto-unseal (cloud KMS / transit Vault) in production —
# see VAULT.md.
set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$DEPLOY_DIR"           # so `docker compose` resolves .env + COMPOSE_FILE
# shellcheck source=vault-path.sh
. "$DEPLOY_DIR/scripts/vault-path.sh"
VAULT_DIR="$(vault_dir "$DEPLOY_DIR")"
KEYS_FILE="${VAULT_UNSEAL_KEYS_FILE:-$VAULT_DIR/unseal.keys}"
VAULT_SVC="${VAULT_SVC:-vault}"

# Run the vault CLI inside the running Vault container (no host CLI required).
# stdin is tied to /dev/null: `docker compose exec` would otherwise swallow the
# caller's stdin — inside the unseal `while read` loop that ate the remaining
# keys after the first, stalling unseal at 1/3.
vault() {
  docker compose --env-file .env exec -T \
    -e VAULT_ADDR=https://127.0.0.1:8200 -e VAULT_CACERT=/vault/ca/ca.pem "$VAULT_SVC" vault "$@" </dev/null
}

# Echo the state: unsealed | sealed | uninitialized | plain-http | down.
# `vault status` exits 0 when unsealed, 2 when sealed (a Vault not initialised
# yet is sealed too, its JSON says "initialized": false), other when
# unreachable; then a plain-HTTP probe tells an old listener from a dead one.
seal_state() {
  local out rc=0
  out="$(vault status -format=json 2>/dev/null)" || rc=$?
  case $rc in
    0) echo unsealed ;;
    2) if grep -q '"initialized": *false' <<<"$out"; then echo uninitialized; else echo sealed; fi ;;
    *) if docker compose --env-file .env exec -T -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_CACERT= \
          "$VAULT_SVC" vault status >/dev/null 2>&1 </dev/null || [ $? -eq 2 ]; then
         echo plain-http
       else
         echo down
       fi ;;
  esac
}

# Wait up to ~30s for the container to answer at all (it may still be booting).
wait_up() {
  for _ in $(seq 1 30); do
    [ "$(seal_state)" != down ] && break
    sleep 1
  done
}

wait_up
state="$(seal_state)"
recreated=0
if [ "$state" = plain-http ] && [ -f "$VAULT_DIR/tls/vault.pem" ] && [ -f "$VAULT_DIR/tls/vault.key" ] \
   && [ -f "$VAULT_DIR/ca/ca.pem" ] && grep -q '^[[:space:]]*tls_cert_file' "$VAULT_DIR/config.hcl" 2>/dev/null; then
  if [ ! -f "$KEYS_FILE" ] && { [ ! -t 0 ] || [ ! -t 1 ]; } \
     && ! grep -q '^[[:space:]]*seal[[:space:]]' "$VAULT_DIR/config.hcl"; then
    echo "WARN: Vault still serves plain HTTP from before its TLS config, and with no terminal and no keys file" >&2
    echo "      nothing could unseal it after a restart, so it is left as is. Run 'make unseal' from a" >&2
    echo "      terminal: it recreates Vault on TLS and asks for the unseal keys." >&2
    exit 0
  fi
  echo "Vault still serves plain HTTP from before its TLS config; recreating it (it restarts sealed)."
  docker compose --env-file .env up -d --force-recreate --no-deps "$VAULT_SVC"
  recreated=1
  wait_up
  state="$(seal_state)"
fi

case "$state" in
  unsealed)
    echo "Vault already unsealed."
    exit 0 ;;
  uninitialized)
    echo "Vault is not initialised: run 'docker compose --env-file .env exec vault vault operator init' (VAULT.md, step 3); skipping unseal."
    exit 0 ;;
  plain-http)
    echo "WARN: Vault serves plain HTTP but this deployment expects TLS (vault/config.hcl, vault/tls); skipping unseal." >&2
    exit 0 ;;
  down)
    if [ "$recreated" = 1 ]; then
      echo "WARN: Vault was just recreated and is sealed but does not answer yet; run 'make unseal' once it is up." >&2
    else
      echo "WARN: Vault not reachable; skipping unseal." >&2
    fi
    exit 0 ;;
esac

if [ ! -f "$KEYS_FILE" ]; then
  if [ ! -t 0 ] || [ ! -t 1 ]; then
    echo "Vault is sealed and there is no terminal to ask for the unseal keys." >&2
    echo "      Run 'make unseal' from a terminal and type them in." >&2
    exit 0
  fi
  echo "Vault is sealed. Enter unseal keys (hidden) until it opens; Ctrl-C to stop."
  attempts=0
  while [ "$(seal_state)" = sealed ] && [ "$attempts" -lt 10 ]; do
    attempts=$((attempts + 1))
    # A TTY exec (no -T, stdout left on the terminal, or no TTY is allocated):
    # Vault reads the key from its own hidden prompt and prints only the seal
    # progress, never the key.
    docker compose --env-file .env exec \
      -e VAULT_ADDR=https://127.0.0.1:8200 -e VAULT_CACERT=/vault/ca/ca.pem \
      "$VAULT_SVC" vault operator unseal || echo "  key rejected." >&2
  done
  if [ "$(seal_state)" = unsealed ]; then
    echo "Vault unsealed."
    exit 0
  fi
  echo "ERROR: Vault still sealed." >&2
  exit 1
fi

echo "WARN: using unseal keys stored on this host ($KEYS_FILE); see VAULT.md for the alternatives." >&2

# Emit one unseal key per line. Tolerates both a bare "<key>" per line and the
# verbose `vault operator init` layout ("Unseal Key 1: <key>"); strips inline
# comments and ignores the root-token line.
read_keys() {
  sed 's/#.*//' "$KEYS_FILE" | awk '
    /[Rr]oot [Tt]oken/ { next }            # never treat the root token as a key
    {
      line = $0
      sub(/^.*:[[:space:]]*/, "", line)    # drop a "Label:" prefix if present
      gsub(/[[:space:]]/, "", line)        # drop all whitespace (incl. CR)
      if (line != "") print line
    }
  '
}

echo "Unsealing Vault with keys from $KEYS_FILE …"
applied=0
while IFS= read -r key; do
  [ -z "$key" ] && continue
  applied=$((applied + 1))
  if ! out=$(vault operator unseal "$key" 2>&1); then
    echo "  key #$applied rejected: ${out##*$'\n'}" >&2
  fi
  [ "$(seal_state)" = unsealed ] && break
done < <(read_keys)

if [ "$(seal_state)" = unsealed ]; then
  echo "Vault unsealed."
else
  echo "ERROR: Vault still sealed after applying $applied key(s) from $KEYS_FILE" >&2
  echo "       Check the file holds enough distinct unseal keys (see Threshold below)," >&2
  echo "       one key per line. Current status:" >&2
  vault status 2>&1 | sed 's/^/       /' >&2 || true
  exit 1
fi

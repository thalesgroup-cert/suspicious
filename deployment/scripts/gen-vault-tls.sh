#!/usr/bin/env bash
# Generate the TLS material for the Vault listener (idempotent; no-op when it
# already exists).
#
#   vault/tls/vault.pem + vault.key   server certificate and key, mounted into
#                                     the Vault container only
#   vault/ca/ca.pem                   the CA that signed it, public, mounted into
#                                     the app containers as VAULT_CACERT
#
# The certificate carries SANs (vault, localhost, 127.0.0.1): hvac and the Go
# Vault CLI ignore the CN and reject a certificate without them. It is signed by
# a Vault-only CA so trusting it does not trust anything else in the stack.
# The key is handed to the container's `vault` user (uid 100) with mode 640, so
# it is not world-readable on the host. The directories stay owned by the host
# user, so a rotation can write to them.
#
# Set VAULT_TLS_FORCE=1 to regenerate (rotation); restart Vault afterwards and
# unseal it. VAULT_TLS_DAYS (default 825) sets the server certificate lifetime.
# The files are staged next to the old ones and renamed into place once all of
# them are ready, so a run that fails before the renames keeps the old pair (the
# three renames themselves are separate steps).
set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=vault-path.sh
. "$DEPLOY_DIR/scripts/vault-path.sh"
VAULT_DIR="$(vault_dir "$DEPLOY_DIR")"   # where Compose mounts it from
TLS_DIR="$VAULT_DIR/tls"
CA_DIR="$VAULT_DIR/ca"
DAYS="${VAULT_TLS_DAYS:-825}"
VAULT_UID=100   # `vault` in the hashicorp/vault image; also the owner of vault/data

if [ -f "$TLS_DIR/vault.pem" ] && [ -f "$TLS_DIR/vault.key" ] && [ -f "$CA_DIR/ca.pem" ] \
   && [ "${VAULT_TLS_FORCE:-0}" != 1 ]; then
  echo "Vault TLS material already present."
else
  # Root shell (as_root <dir> <command>, <dir> mounted at /t) in a throwaway
  # container of the compose file's Vault image, so no sudo is needed on the
  # host. The default tag is used when Compose cannot read its config.
  image="$(cd "$DEPLOY_DIR" && docker compose --env-file .env config --images vault 2>/dev/null | head -n 1)" || true
  image="${image:-hashicorp/vault:1.18}"
  as_root() { docker run --rm -v "$1:/t" --entrypoint sh "$image" -c "$2"; }
  for d in "$TLS_DIR" "$CA_DIR"; do
    mkdir -p "$d" 2>/dev/null || { echo "ERROR: cannot create $d; create it as $(id -un) and re-run." >&2; exit 1; }
    # Docker creates a missing mount source as root, and earlier versions gave
    # vault/tls to uid 100 (mode 750): take the directory back.
    if [ ! -w "$d" ] || [ ! -O "$d" ]; then
      as_root "$d" "chown $(id -u):$(id -g) /t" \
        || { echo "ERROR: $d is not writable by $(id -un); chown it to $(id -u):$(id -g) and re-run." >&2; exit 1; }
    fi
    chmod 755 "$d"
  done
  work="$(mktemp -d)"
  trap 'rm -rf "$work" "$TLS_DIR/.vault.key.new" "$TLS_DIR/.vault.pem.new" "$CA_DIR/.ca.pem.new"' EXIT

  openssl genrsa -out "$work/ca.key" 4096 2>/dev/null
  openssl req -x509 -new -nodes -key "$work/ca.key" -sha256 -days 3650 \
    -subj "/O=Suspicious/CN=Suspicious Vault CA" -out "$work/ca.pem"

  openssl genrsa -out "$work/vault.key" 2048 2>/dev/null
  openssl req -new -key "$work/vault.key" -subj "/O=Suspicious/CN=vault" -out "$work/vault.csr"
  printf 'subjectAltName=DNS:vault,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$work/ext.cnf"
  openssl x509 -req -in "$work/vault.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
    -CAcreateserial -days "$DAYS" -sha256 -extfile "$work/ext.cnf" -out "$work/vault.pem" 2>/dev/null

  # The CA key is not kept: a certificate is re-issued by regenerating the pair.
  install -m 644 "$work/ca.pem" "$CA_DIR/.ca.pem.new"
  install -m 644 "$work/vault.pem" "$TLS_DIR/.vault.pem.new"
  install -m 640 "$work/vault.key" "$TLS_DIR/.vault.key.new"
  # Hand the server key to the container user; the host user keeps group read.
  as_root "$TLS_DIR" "chown $VAULT_UID:$(id -g) /t/.vault.key.new"
  # Everything is staged: renames in the same directories, which do not fail
  # half-way the way a copy can.
  mv -f "$TLS_DIR/.vault.key.new" "$TLS_DIR/vault.key"
  mv -f "$TLS_DIR/.vault.pem.new" "$TLS_DIR/vault.pem"
  mv -f "$CA_DIR/.ca.pem.new" "$CA_DIR/ca.pem"
  echo "Vault TLS material written to $TLS_DIR and $CA_DIR (valid ${DAYS} days)."
fi

# An existing deployment points VAULT_ADDR at http://vault:8200; the listener
# now speaks TLS, so move it to https (the env file is backed up first).
ENV_FILE="$DEPLOY_DIR/.env"
if [ -f "$ENV_FILE" ] && grep -q '^VAULT_ADDR=http://' "$ENV_FILE"; then
  cp "$ENV_FILE" "$ENV_FILE.bak-vault-tls"
  sed -i 's#^VAULT_ADDR=http://#VAULT_ADDR=https://#' "$ENV_FILE"
  echo "VAULT_ADDR in .env now uses https (backup: .env.bak-vault-tls)."
fi

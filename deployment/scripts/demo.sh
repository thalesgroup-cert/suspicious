#!/usr/bin/env bash
# One command from a fresh checkout to a stack with sample mails (`make demo`). Plain HTTP on localhost, no Vault, no Traefik.
#
# Stages: 1 config files  2 init + truststore  3 network  4 build and start  5 wait  6 migrate, seed, demo admin  7 sample mails.
# Every stage is skipped when it is already done, so the script can be run again. For a stack that is already up:
#   DEMO_SKIP_UP=1 make demo      # stages 5-7 only
# Needs: Docker with Compose v2, outbound internet (Cortex catalogs, base images), about 10 GB free for the images.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
ROOT="$(cd .. && pwd)"
EX="$ROOT/docs/getting-started/examples"
log() { echo "[demo] $*"; }
COMPOSE=(docker compose --env-file .env)

# --- 1. config files (git-ignored): copy the Meridian example set, never overwrite -----------------------------------
copy_example() {  # <example> <target>
  if [ -f "$2" ]; then return 0; fi
  cp "$EX/$1" "$2" && log "created $2 from $1"
}
if [ -z "${DEMO_SKIP_UP:-}" ]; then
  copy_example deployment-env.example .env
  copy_example Suspicious-settings.example.json ../Suspicious/settings.json
  copy_example email-feeder-config.example.json ../email-feeder/config.json
  copy_example suspicious-ui-env.example ../suspicious-ui/.env
  # Cortex's mount path must be absolute, and the example's /opt/suspicious/cortex needs root to create: keep it in the checkout.
  if grep -qE '^CORTEX_PATH=(\.|/opt/suspicious/cortex$)' .env && [ ! -d /opt/suspicious/cortex ]; then
    sed -i "s#^CORTEX_PATH=.*#CORTEX_PATH=$PWD/cortex#" .env
    log "CORTEX_PATH set to $PWD/cortex"
  fi
fi
[ -f .env ] || { log "no deployment/.env: run without DEMO_SKIP_UP, or create it from docs/getting-started/examples"; exit 1; }
set -a; . ./.env; set +a
WEB="${WEB_CONTAINER:-suspicious}"
PORT="${SUSPICIOUS_PORT:-9020}"

if [ -z "${DEMO_SKIP_UP:-}" ]; then
  # --- 2. init (Cortex catalogs, certificates, service secrets). Its truststore step needs keytool (a JDK): without one,
  #        init stops after it made the certificates, we build the truststore in a container and run init again.
  if [ ! -s certificates/keystore.jks ] || [ ! -d cortex ]; then
    if command -v keytool >/dev/null 2>&1; then
      bash scripts/init.sh
    else
      log "no keytool on this host: init, then the truststore in a throwaway container, then init again"
      bash scripts/init.sh || true
      [ -f certificates/rootcafile.pem ] || { log "init did not produce certificates/rootcafile.pem: see its output above"; exit 1; }
      [ -s certificates/keystore.jks ] || docker run --rm -v "$PWD/certificates:/certs" eclipse-temurin:17-jre keytool -importcert \
        -noprompt -alias rootca -file /certs/rootcafile.pem -keystore /certs/keystore.jks -storepass changeit -storetype JKS >/dev/null
      bash scripts/init.sh
    fi
  else
    log "init already done"
  fi
  [ -d ../Suspicious/logs ] || mkdir -p ../Suspicious/logs   # else Docker creates it as root and the app cannot log
  [ -d ../email-feeder/logs ] || mkdir -p ../email-feeder/logs

  # --- 3. network
  make network

  # --- 4. build and start the services a demo needs (the same set as CLAUDE.md "Full E2E Dev Deployment")
  log "building images (the first time takes a while)"
  # Naming a service starts it even when its profile is off, so ask first.
  bash scripts/check-profiles.sh .env
  active="$("${COMPOSE[@]}" config --services)"
  only_on() { local s; for s in "$@"; do if grep -qx "$s" <<<"$active"; then echo "$s"; fi; done; }
  "${COMPOSE[@]}" build $(only_on suspicious suspicious_ui feeder mail_renderer)
  "${COMPOSE[@]}" up -d $(only_on db_suspicious redis_cache redis_broker rustfs chromadb chromadb_proxy)
  if grep -qx elasticsearch <<<"$active"; then
    "${COMPOSE[@]}" up -d elasticsearch
    bash scripts/es-security-bootstrap.sh
  fi
  "${COMPOSE[@]}" up -d $(only_on suspicious suspicious_celery suspicious_celery_beat suspicious_ui feeder)
fi

# --- 5. wait for the API
log "waiting for the API on http://localhost:$PORT/api/health/ (up to 10 minutes)"
for _ in $(seq 1 120); do
  if curl -fsS --noproxy '*' "http://localhost:$PORT/api/health/" >/dev/null 2>&1; then ready=1; break; fi
  sleep 5
done
[ "${ready:-}" = 1 ] || { log "the API did not answer: see '${COMPOSE[*]} logs $WEB'"; exit 1; }

# --- 6. database, runtime config, a demo administrator
"${COMPOSE[@]}" exec -T "$WEB" python manage.py migrate --no-input >/dev/null
"${COMPOSE[@]}" exec -T "$WEB" python manage.py seed_config >/dev/null
"${COMPOSE[@]}" exec -T "$WEB" python manage.py register_feeder_token >/dev/null
[ ! -f ../email-feeder/config.json ] || "${COMPOSE[@]}" exec -T "$WEB" python manage.py import_feeder_config < ../email-feeder/config.json
DEMO_USER="${DEMO_USER:-elena.voss@meridian.example}"
DEMO_PASSWORD="${DEMO_PASSWORD:-}"
created=$("${COMPOSE[@]}" exec -T -e DEMO_USER="$DEMO_USER" -e DEMO_PASSWORD="$DEMO_PASSWORD" "$WEB" python manage.py shell -c '
import os, secrets
from django.contrib.auth import get_user_model
U = get_user_model()
user, new = U.objects.get_or_create(username=os.environ["DEMO_USER"], defaults={"email": os.environ["DEMO_USER"], "is_staff": True, "is_superuser": True})
if new:
    pw = os.environ["DEMO_PASSWORD"] or secrets.token_urlsafe(12)
    user.set_password(pw); user.save()
    print("CREATED " + pw)
else:
    print("EXISTS")
' 2>/dev/null | grep -E '^(CREATED|EXISTS)' | tail -1)

# --- 7. the sample mails
"${COMPOSE[@]}" exec -T "$WEB" python manage.py load_demo_mails

echo
log "Ready. Open  http://localhost:${SUSPICIOUS_UI_PORT:-9021}  (API: http://localhost:$PORT)"
case "$created" in
  CREATED*) log "Sign in as $DEMO_USER with password: ${created#CREATED }  (shown once)";;
  *)        log "Sign in as $DEMO_USER (the account already existed; its password is unchanged)";;
esac
log "Cases leave 'Analysing' within a few minutes. Without the AI model (off in this set-up) most settle at Inconclusive; the signals and findings are the point. See docs/getting-started/demo-mails.md"

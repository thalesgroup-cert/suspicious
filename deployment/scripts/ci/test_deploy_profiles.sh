#!/usr/bin/env bash
# deploy.sh against a stub `docker`: it must not name a service whose profile is off,
# because naming one starts it. No containers are run.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/scripts" "$tmp/bin"
cp scripts/deploy.sh "$tmp/scripts/"
for f in scripts/*.sh; do [ -e "$tmp/$f" ] || echo 'exit 0' > "$tmp/$f"; done
echo 'echo "wait $1" >> "$LOG"' > "$tmp/scripts/health-wait.sh"
echo 'WEB_CONTAINER=suspicious' > "$tmp/.env"
cat > "$tmp/bin/docker" <<'STUB'
#!/usr/bin/env bash
case " $* " in
  *" config --services "*) printf '%s\n' $STUB_SERVICES ;;
  *" ps -q "*) echo 0123 ;;
  *) echo "$*" >> "$LOG" ;;
esac
STUB
chmod +x "$tmp/bin/docker"
export LOG="$tmp/log"
core="suspicious suspicious_ui suspicious_celery suspicious_celery_beat db_suspicious redis_broker redis_cache rustfs mail_renderer vault traefik"
optional="cortex elasticsearch docker_proxy_cortex docker_policy_cortex chromadb chromadb_proxy ai_inference feeder"
fail=0
run() {  # run SERVICES -> the optional services deploy.sh named or waited for
  : > "$LOG"
  (cd "$tmp" && STUB_SERVICES="$1" PATH="$tmp/bin:$PATH" bash scripts/deploy.sh > "$tmp/out" 2>&1) || { echo "deploy.sh failed"; tail -5 "$tmp/out"; return; }
  for s in $optional; do grep -Eq "(^| )$s( |\$)" "$LOG" && printf '%s ' "$s"; done
}
eq() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1"; echo "      want: $2"; echo "      got:  $3"; fail=1; fi; }
eq "platform alone names no optional service" "" "$(run "$core")"
eq "search names Elasticsearch only"          "" "$(run "$core elasticsearch")"
eq "everything on is deployed as before" "cortex docker_proxy_cortex docker_policy_cortex ai_inference feeder " "$(run "$core $optional")"
exit $fail

#!/usr/bin/env bash
# Exit 0 only if every service sits on exactly the networks it needs and the
# paths it needs still work. Membership is read from Docker (isolation between
# bridge networks is what stops a compromised peer); reachability is probed from
# the containers that must keep working.
set -uo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"
ENV_FILE="$(realpath "${ENV_FILE:-.env}")"
DATA_ENV_FILE="$(realpath "${DATA_ENV_FILE:-$(dirname "$ENV_FILE")/.env.data}")"
COMPOSE="${COMPOSE:-docker compose --env-file $ENV_FILE}"
set -a; . "$ENV_FILE"; [ -f "$DATA_ENV_FILE" ] && . "$DATA_ENV_FILE"; set +a
P="$($COMPOSE config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')"
ACTIVE="$($COMPOSE config --services)" || exit 1   # a service whose profile is off is not a target
fail=0
check() { if eval "$2" >/dev/null 2>&1; then echo "ok    $1"; else echo "FAIL  $1"; fail=1; fi; }

running() { [ -n "$($COMPOSE ps -q --status running "$1" 2>/dev/null)" ]; }   # a service that is not up is not judged
nets() { docker inspect "$($COMPOSE ps -q "$1")" --format '{{range $k, $_ := .NetworkSettings.Networks}}{{$k}} {{end}}'; }
# exactly: the service's networks are the listed ones (suspicious_network is $NETWORK_NAME)
exactly() {
  local svc=$1; shift
  running "$svc" || { echo "      $svc not running, skipped" >&2; return 0; }
  local want; want=$(for n in "$@"; do [ "$n" = suspicious_network ] && echo "$NETWORK_NAME" || echo "${P}_$n"; done | sort | tr '\n' ' ')
  local have; have=$(nets "$svc" | tr ' ' '\n' | sed '/^$/d' | sort | tr '\n' ' ')
  [ "$want" = "$have" ] || { echo "      $svc is on: $have (want: $want)" >&2; return 1; }
}
check "db_suspicious only on data"           "exactly db_suspicious data"
check "redis_broker only on data"            "exactly redis_broker data"
check "redis_cache only on data"             "exactly redis_cache data"
check "chromadb_proxy on data and its backend link" "exactly chromadb_proxy data chroma_internal"
check "chromadb only on its backend link"    "exactly chromadb chroma_internal"
check "elasticsearch only on cortex"         "exactly elasticsearch cortex"
check "rustfs only on storage"               "exactly rustfs storage"
check "cortex on cortex and its Docker proxy link" "exactly cortex cortex docker_cortex"
check "raw Docker socket proxy only on the policy link" "exactly docker_proxy_cortex docker_upstream"
check "Docker policy service on the cortex and upstream links" "exactly docker_policy_cortex docker_cortex docker_upstream"
check "cortex cannot reach the raw Docker socket proxy" "! running cortex || ! $COMPOSE exec -T cortex curl -s -m 4 -o /dev/null http://docker_proxy_cortex:2375/_ping"
check "cortex cannot reach the proxy by its upstream name" "! running cortex || ! $COMPOSE exec -T cortex curl -s -m 4 -o /dev/null http://docker-proxy-upstream:2375/_ping"
check "Docker policy service is up and reaches the socket proxy" "! running docker_policy_cortex || $COMPOSE exec -T docker_policy_cortex python -c \"import http.client,sys; c=http.client.HTTPConnection('127.0.0.1',2375,timeout=4); c.request('GET','/_ping'); sys.exit(0 if c.getresponse().status==200 else 1)\""
check "traefik on edge and app, no Docker access" "exactly traefik suspicious_network reverse_network"
check "feeder on app and storage, not data"  "exactly feeder suspicious_network storage"
check "suspicious_ui off the data tier"      "! running suspicious_ui || ! nets suspicious_ui | grep -qE '${P}_(data|storage|cortex)'"
check "mail_renderer only on its internal network" "exactly mail_renderer renderer"
check "ai_inference on app and storage, not data" "exactly ai_inference suspicious_network storage"
check "django on all tiers and the renderer"  "exactly suspicious suspicious_network data storage cortex renderer"
check "celery on all tiers and the renderer"  "exactly suspicious_celery suspicious_network data storage cortex renderer"
check "beat on app and data"                 "exactly suspicious_celery_beat suspicious_network data"

py_reach() {  # py_reach service host port
  running "$1" || return 0
  grep -qx "$2" <<<"$ACTIVE" || return 0
  $COMPOSE exec -T "$1" python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 3)' "$2" "$3"
}
for hp in db_suspicious:3306 redis_broker:6379 redis_cache:6379 elasticsearch:9200 rustfs:9000 chromadb:8000 cortex:9001; do
  check "django reaches ${hp%%:*}"   "py_reach suspicious ${hp%%:*} ${hp##*:}"
done
for hp in db_suspicious:3306 redis_broker:6379 elasticsearch:9200 rustfs:9000 chromadb:8000 cortex:9001; do
  check "celery reaches ${hp%%:*}"   "py_reach suspicious_celery ${hp%%:*} ${hp##*:}"
done
check "beat reaches db and redis"    "py_reach suspicious_celery_beat db_suspicious 3306 && py_reach suspicious_celery_beat redis_broker 6379"
check "feeder reaches django and rustfs" "py_reach feeder suspicious 9020 && py_reach feeder rustfs 9000"
check "ai_inference reaches rustfs, celery reaches ai_inference" \
  "py_reach ai_inference rustfs 9000 && { ! running ai_inference || py_reach suspicious_celery ai_inference 8090; }"
check "django and celery reach the mail renderer" "py_reach suspicious mail_renderer 8080 && py_reach suspicious_celery mail_renderer 8080"
check "mail_renderer has no route out" "! running mail_renderer || ! $COMPOSE exec -T mail_renderer python -c 'import socket; socket.create_connection((\"1.1.1.1\", 80), 3)'"
check "mail_renderer cannot resolve django or the database" "! running mail_renderer || ! $COMPOSE exec -T mail_renderer python -c 'import socket; [socket.gethostbyname(h) for h in (\"suspicious\", \"db_suspicious\")]'"
check "cortex reaches its Docker proxy"      "! running cortex || $COMPOSE exec -T cortex curl -sf http://docker-proxy-cortex:2375/_ping"
check "cortex proxy refuses what a job does not need" "! running cortex || [ \"\$($COMPOSE exec -T cortex curl -s -o /dev/null -w '%{http_code}' http://docker-proxy-cortex:2375/volumes)\" = 403 ]"
check "cortex reaches elasticsearch and django" \
  "! running cortex || $COMPOSE exec -T cortex bash -c 'exec 3<>/dev/tcp/elasticsearch/9200 && exec 4<>/dev/tcp/suspicious/9020'"
# what must NOT resolve: Docker DNS only answers for names on a shared network
nores() { ! running "$1" || ! $COMPOSE exec -T "$1" python3 -c 'import socket,sys; socket.gethostbyname(sys.argv[1])' "$2"; }
check "feeder cannot resolve redis_broker or db_suspicious" "nores feeder redis_broker && nores feeder db_suspicious"
exit $fail

# Full E2E dev deployment

Step-by-step build of the local dev stack with a fictional company and personas. Moved out of CLAUDE.md so it is read only when needed.

Trigger phrase for this section: "deploy full e2e", "redo the full deploy", "stand up the full stack", `/deploy-full-e2e`. Follow it step by step instead of re-deriving the process — every step below encodes a gotcha that cost real time to find the first time. This builds a *local, dev-only* full stack (12 services — `db_suspicious`, `redis_cache`, `redis_broker`, `rustfs`, `chromadb`, `suspicious`, `suspicious_celery`, `suspicious_celery_beat`, `suspicious_ui`, `feeder`, plus `cortex`/`elasticsearch` as automatic dependencies of `suspicious` — real Cortex, no Vault/Traefik — plain HTTP on `localhost:9020`) seeded with a fictional company ("Meridian Group") and a handful of named personas, suitable for exercising the whole submit → analyze → finalize → notify pipeline end to end.

Assumes: Docker + Compose v2 working, outbound internet, a user in the `docker` group. No JDK/keytool needed on the host — worked around below. No sudo needed.

### 1. Config files (all four are git-ignored — create fresh each time)

Base them on `docs/getting-started/examples/*.example` (already a coherent "Meridian Group" example set) and layer in:
- `deployment/.env` — copy `deployment/.env.example`, fill in the `DOMAIN_CORP`/passwords from the docs example, and set `CORTEX_PATH` to an **absolute** path (e.g. `$(pwd)/cortex` under `deployment/`) — a relative path fails Cortex's mount with "mount path must be absolute".
- `Suspicious/settings.json` — copy `docs/getting-started/examples/Suspicious-settings.example.json`. Keep `app.debug: true` (plain HTTP, no Traefik). `database.password` **must equal** `.env`'s `MYSQL_PASSWORD`. If `storage.backend` is set to `s3` (mail attachments, uploaded avatar photos), also set `storage.s3.public_endpoint` to `localhost:${MINIO_API_PORT:-35002}` — `storage.s3.endpoint` (`rustfs:9000`) is Docker-internal and unresolvable from the browser, so presigned URLs built from it 404/NXDOMAIN client-side (avatar photo silently falls back to initials, no error shown). `compose_databases.yaml`'s `rustfs` service publishes that port to the host for exactly this; see CONFIG.md § 2.6.
- `email-feeder/config.json` — copy `docs/getting-started/examples/email-feeder-config.example.json`.
- `suspicious-ui/.env` — copy `docs/getting-started/examples/suspicious-ui-env.example` verbatim.

### 2. `make init` and the keytool gap

Run `cd deployment && bash scripts/init.sh` (or `make init`). It downloads Cortex's `application.conf` + analyzer/responder catalogs (needs internet) and generates TLS certs — but will fail at the JVM truststore step if `keytool` (JDK) isn't on the host. Don't install a JDK — build the keystore in a throwaway container instead, then re-run init.sh so it sees the keystore already present and continues past it:
```bash
cd deployment/certificates
docker run --rm -v "$(pwd):/certs" eclipse-temurin:17-jre keytool \
  -importcert -noprompt -alias rootca -file /certs/rootcafile.pem \
  -keystore /certs/keystore.jks -storepass changeit -storetype JKS
cd .. && bash scripts/init.sh   # now completes: downloads Cortex catalogs too
```

### 3. Optional dev SMTP + LDAP

`deployment/docker-compose.dev-extras.yml` carries `greenmail` (SMTP :3025 / IMAP :3143, same image `email-feeder/docker-compose.e2e.yaml` uses for its e2e test) and `openldap` (`osixia/openldap`) as of this session — **opt-in only**, pass `-f docker-compose.dev-extras.yml` explicitly (it is deliberately not `docker-compose.override.yml`, which *is* auto-loaded, so a plain `make up`/`docker compose up` never starts these). If the file's gone, re-add it. Two non-obvious traps already worked around there:
- **SMTP AUTH is required.** `email.smtp.password` in `settings.json` can't be empty or greenmail disconnects the login. Use the same password as the IMAP user(s) in `GREENMAIL_OPTS`.
- **openldap seed data must NOT go through the image's own bootstrap-ldif volume.** That entrypoint chown/sed/rm's paths under `/container/service/slapd/assets/config/bootstrap/ldif/` in place, which fails ("Device or resource busy") against any bind mount at that exact path. Seed with `ldapadd` after the container is healthy instead:
  ```bash
  docker cp docker/openldap/custom/50-meridian.ldif openldap:/tmp/seed.ldif
  docker compose -f docker-compose.yml -f docker-compose.dev-extras.yml \
    exec openldap ldapadd -x -D "cn=admin,dc=meridian,dc=example" \
    -w "$LDAP_ADMIN_PASSWORD" -f /tmp/seed.ldif
  ```
  See `CONFIG.md` § 2.8 for why `profiles/profiles_utils/ldap.py`'s own search silently returns zero results against a plain-schema test directory like this one (hardcoded `Tpresent`/`TpreferredFirstName` attribute filter, not a standard schema).

### 4. Build and bring up

```bash
cd deployment
docker network create --driver bridge --subnet 172.20.0.0/16 \
  --gateway 172.20.0.1 --ip-range 172.20.0.0/24 suspicious_net   # or `make network`
bash scripts/gen-service-secrets.sh .env .env.data   # Redis/ES/Chroma passwords (make init does this too)
docker compose --env-file .env build suspicious suspicious_ui feeder mail_renderer
docker compose --env-file .env up -d db_suspicious redis_cache redis_broker rustfs chromadb chromadb_proxy
# AI verdicts need the model server (weights in Analyzers/AIMailAnalyzer/models/, git-ignored) and the ai_model connector enabled:
docker compose --env-file .env --profile ai up -d --build ai_inference
docker compose --env-file .env -f docker-compose.yml -f docker-compose.dev-extras.yml \
  up -d greenmail openldap
```
**Gotcha:** if `Suspicious/logs/` or `email-feeder/logs/` don't exist yet, Docker auto-creates them as `root:root` on first bind mount, and the container's non-root app user then can't write its log file (`PermissionError`). Fix before running anything that writes logs:
```bash
rmdir Suspicious/logs 2>/dev/null; mkdir Suspicious/logs   # now owned by your host user = uid 1000 = container's app user
```

### 5. Migrate, seed, create users

```bash
docker compose --env-file .env run --rm --no-deps suspicious python manage.py migrate --no-input
docker compose --env-file .env run --rm --no-deps suspicious python manage.py seed_config
docker compose --env-file .env run --rm --no-deps \
  -e DJANGO_SUPERUSER_USERNAME=elena.voss@meridian.example \
  -e DJANGO_SUPERUSER_PASSWORD='MeridianDev!2026' \
  -e DJANGO_SUPERUSER_EMAIL=elena.voss@meridian.example \
  suspicious python manage.py createsuperuser --noinput
```
For the rest of the "Meridian Group" cast — spread across NORAM/LATAM/APAC/EMEA to exercise the `REGION_DICT` logic, one deliberately carrying an LDAP `businessCategory: Admin` to test the reserved-RBAC-group guard in `profiles/profiles_utils/ldap.py` — pipe this into `docker compose --env-file .env exec -T suspicious python manage.py shell -c "$(cat script.py)"`:
```python
from django.contrib.auth.models import User, Group
PERSONAS = [
    ("adaeze.okafor@meridian.example", "Adaeze", "Okafor", ["CISO"]),
    ("jordan.kim@meridian.example", "Jordan", "Kim", []),        # Marketing, US / NORAM
    ("camila.reyes@meridian.example", "Camila", "Reyes", []),    # Finance, BR / LATAM
    ("haruto.sato@meridian.example", "Haruto", "Sato", []),      # Sales, JP / APAC
    ("sam.whitfield@meridian.example", "Sam", "Whitfield", []),  # IT, GB / EMEA
]
for username, first, last, groups in PERSONAS:
    user, created = User.objects.get_or_create(
        username=username,
        defaults={"email": username, "first_name": first, "last_name": last, "is_active": True},
    )
    if created:
        user.set_password("MeridianDev!2026")
        user.save()
    for gname in groups:
        g, _ = Group.objects.get_or_create(name=gname)
        user.groups.add(g)
```

```bash
docker compose --env-file .env up -d elasticsearch
bash scripts/es-security-bootstrap.sh   # creates the ES service accounts
docker compose --env-file .env up -d suspicious suspicious_celery suspicious_celery_beat suspicious_ui feeder
```
`suspicious_celery_beat` is a separate container from the worker — omitting it (as this walkthrough used to) leaves the stack running with no periodic tasks at all: no email polling, no stale-job cleanup, no connector sync. `cortex` and `elasticsearch` come up automatically as dependencies of `suspicious`. Confirm everything: `docker compose --env-file .env ps` (all healthy) and `curl --noproxy '*' http://localhost:9020/api/health/` → `{"status": "ok", "checks": {"db": true, "redis": true, "cortex": true}, ...}`.

### 6. Edited a config file after containers are already running?

**Recreate, don't just wait.** `docker compose up -d --force-recreate --no-deps suspicious suspicious_celery suspicious_celery_beat` — a plain bind-mounted-file edit (most editors write-temp + rename, replacing the inode) can leave a running container looking at the old file even though it's mounted "live". If a config change doesn't seem to take effect, this is why.

### 7. Verify

```bash
docker compose --env-file .env run --rm --no-deps suspicious python manage.py test
```
For a real pipeline smoke test: build a multipart email with a `message/rfc822` attachment (the phishing sample) using Python's `email` module, `smtplib.SMTP('127.0.0.1', 3025).send_message(...)` it to `suspicious@meridian.example`, wait ~10–20s for `email_feeder`'s IMAP poll, then check `Case.objects.all()` via `manage.py shell` — a case should appear and finalize automatically.

Optional: to run the pipeline without Cortex's analyzers, use the dev-only `fixture_engine` connector (see "Running without Cortex (dev)" in `docs/components/backend/connectors.md`). The compose file still starts the `cortex` container as a dependency of `suspicious`; never enable the fixture engine in production.


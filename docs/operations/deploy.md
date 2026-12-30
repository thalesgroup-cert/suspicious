# Deploy & Rollback

Updates are applied with a zero-downtime rolling update from `deployment/`:

```bash
make deploy   # pull new images → run migrations → restart services in order
```

Individual steps are also available: `make migrate`, `make collectstatic`,
`make build`. Check health afterwards with `make status` and tail logs with
`make logs s=<service>`.

Upgrading across releases: read [Upgrading from 1.11.0](upgrading-from-1.11.0.md), and from an older release
[Upgrading from 1.9.0](upgrading-from-1.9.0.md) before it (what changes at once, what to switch on and in which order).

To roll back, redeploy the previous image tags (set in `deployment/.env`) and
run `make deploy` again.

`deployment/.env` needs a `COMPOSE_PROFILES` line listing the optional services to run
([CONFIG.md 1.2a](../../CONFIG.md#12a-optional-services)); `make deploy` stops without it.

`make deploy` stops until the data services enforce authentication, so an
existing stack must run `make db-auth-migrate` once first (next section).
`make db-auth-check` verifies the result at any time.

## AI model (ai_model connector)

The Cortex AI analyzer is removed. The AI vote comes from `ai_inference`, which
`make deploy` builds and starts when `ai` is in `COMPOSE_PROFILES`, called by the `ai_model` connector. The
connector is **off by default**, so an upgraded instance has no AI vote until
you do this once:

1. Create a token (`openssl rand -hex 24`) and set it as `AI_INFERENCE_TOKEN` in
   `deployment/.env`. Nothing generates it for you; empty makes the `/v2`
   routes answer 503.
2. Set the same value as `integrations.ai_model.token` (`settings.json` or the
   Settings tile). A mismatch shows as `rejected the token (HTTP 401)`.
3. Check the weights in `Analyzers/AIMailAnalyzer/models/`, then recreate the
   app tier: `docker compose --env-file .env up -d --force-recreate --no-deps suspicious suspicious_celery suspicious_celery_beat`.
4. Enable the `ai_model` connector and set the `chromadb` `collection_name`.
5. Keep `integrations.cortex.analyzers.ai` in `settings.json`.

Until step 4 is done, mail verdicts that need the AI vote end `Inconclusive`.
Full procedure: [AI inference](../getting-started/ai-inference.md#10-upgrading-an-existing-instance).

## Authenticated data services

Redis, Elasticsearch and ChromaDB require credentials (see
[Internal service authentication](../../CONFIG.md#internal-service-authentication)).
New installs get them from `make init`.

### Upgrading an existing deployment (one time)

`make deploy` refuses to run until the data services enforce authentication.
Back up first (`make backup-db`), then:

```bash
make db-auth-migrate
```

Maintenance window of about 1-2 minutes: the app tier stops (Celery gets a warm
shutdown), the data tier restarts with authentication, the Elasticsearch service
accounts are created, then the app tier starts with credentials. Users are
logged out and the Redis cache is dropped.

Before you run it:

- **Queued Celery tasks are discarded** by the Redis recreate (Redis has no
  volume), so migrate when the queue is quiet. Ongoing cases are re-synced by
  `update_ongoing_cases` within about 5 minutes; Cortex jobs in flight are lost
  and restarted by that sweep.
- With `cortex` in `COMPOSE_PROFILES`, the Elasticsearch and Cortex containers are
  part of this path (Cortex stores its data in Elasticsearch).
- If the script dies after stopping the app tier, the app stays down. Re-run
  `make db-auth-migrate`: every step is idempotent. If everything is already
  authenticated it prints "already migrated" and exits (`--force` reruns).

The script ends with `make db-auth-check`.

Order of operations: back up `.env` / `.env.data` -> generate secrets -> stop app
tier -> recreate redis, elasticsearch, chromadb, chromadb_proxy -> wait for them
to be healthy -> create ES accounts -> start app tier -> verify.

### Rollback

Before changing anything the script copies `.env` and `.env.data` (if present)
to `<file>.pre-db-auth.<epoch>`. To roll back, restore those copies **and** check
out the previous release (older compose files do not load `.env.data`), then
`docker compose up -d --force-recreate` the data tier. Redis held only
cache/queue data; Elasticsearch and Chroma volumes are untouched.

### Rotating a secret

All commands run from `deployment/` after editing the value.

| Secret | Steps |
|---|---|
| Redis broker | `docker compose --env-file .env up -d --force-recreate --no-deps redis_broker suspicious suspicious_celery suspicious_celery_beat` (about 30 s, users logged out) |
| Redis cache | same with `redis_cache` instead of `redis_broker` |
| ES app / Cortex users | `bash scripts/es-security-bootstrap.sh`, then `up -d --force-recreate --no-deps suspicious suspicious_celery cortex` |
| `ELASTIC_PASSWORD` | Send the change through the security API with a curl config on stdin, so neither password appears in argv: `printf 'user = "elastic:OLD"\ndata = "{\"password\":\"NEW\"}"\n' \| docker compose exec -T elasticsearch curl -sS -K - -X POST -H 'Content-Type: application/json' http://localhost:9200/_security/user/elastic/_password` (run it with history disabled). Then update `.env.data` and `up -d --force-recreate --no-deps elasticsearch` (its healthcheck reads the container's `$ELASTIC_PASSWORD`) |
| `CHROMA_TOKEN` | recreate `chromadb_proxy suspicious suspicious_celery` |

## Database binary logs

The MariaDB primary writes a binary log (`--log-bin`, row format) so that the read replica and point-in-time recovery
work. Without an expiry the log is never removed and grows with every write until the data disk is full.

- `DB_BINLOG_EXPIRE_SECONDS` (default `604800`, 7 days) sets `binlog_expire_logs_seconds` on the primary and on the
  replica. **Keep it longer than the largest replica lag**, and longer than the interval between your backups if you
  restore with point-in-time recovery.
- `DB_BINLOG_PURGE_MIN_REPLICAS` (default `0`) sets `slave_connections_needed_for_purge`. MariaDB's own default is
  `1`: a primary with **no replica connected never purges**, whatever the expiry says (measured on `mariadb:11.4` with a
  5-second expiry: with the default six log files stayed, with `0` two remained). Set `1` only if you want logs kept
  until a replica is attached.
- Logs are checked when the server starts and when the log rotates; on a quiet server `FLUSH BINARY LOGS` forces a
  check.

Check it:

```sql
SHOW VARIABLES LIKE 'binlog_expire_logs_seconds';
SHOW VARIABLES LIKE 'slave_connections_needed_for_purge';
SHOW BINARY LOGS;   -- the oldest file should be younger than the expiry
```

On an existing deployment the change takes effect at the next restart of `db_suspicious`; logs older than the expiry
go at the next rotation. To free space at once: `PURGE BINARY LOGS BEFORE NOW() - INTERVAL 7 DAY;` (never delete the
files by hand). The Helm chart's MariaDB does not enable the binary log, so it needs no change.

## Network segmentation

The stack no longer runs on one flat network. The shared network (Compose key
`suspicious_network`, real name `${NETWORK_NAME}`, default `suspicious_net`,
created by `make network`) stays the shared network for the reverse proxy, the UI, the
feeder, Vault and integrations such as TheHive, MISP or monitoring. Three
networks managed by Compose sit behind it, so a compromised front-end service
cannot connect to a database:

| Network | Members | Reachable by |
|---|---|---|
| `data` (internal, no outbound traffic) | MariaDB (and replica), Redis broker, Redis cache, Chroma proxy | Django, Celery worker, Celery beat |
| `storage` | RustFS | Django, Celery worker, feeder, `ai_inference` (presigned training dataset and bundle URLs) |
| `cortex` | Cortex, Elasticsearch | Django, Celery worker |

The Chroma server itself sits on its own internal link behind the proxy. The UI,
the reverse proxy and Vault are not on any of the three networks; the feeder
reaches only the Django API and RustFS; Cortex reaches only Elasticsearch and
the Django webhook. Cortex still needs the Docker socket to start analyzers.

`make network-check` verifies that every service is on exactly the networks it
needs and that the paths it needs work (Django and Celery reach every data
service, the feeder reaches Django and RustFS, Cortex reaches Elasticsearch and
the webhook, and the feeder cannot resolve Redis or MariaDB). `make deploy`
runs it at the end.

### Upgrading an existing deployment

`make deploy` handles it. As the last step it recreates MariaDB and RustFS so
they join their own networks and leave the shared one. Compose only recreates a
service whose configuration changed, so this is a no-op on an up-to-date stack
and a single restart of MariaDB and RustFS (a few seconds of database errors,
once) on the first run. Run it in a quiet period. Tools that connected to
MariaDB, Elasticsearch or Redis through `suspicious_net` from outside the
stack (a backup container, a monitoring exporter) must be attached to the
network they need or use `docker compose exec`.

## Docker socket and container hardening

Only Cortex reaches the Docker daemon, and not by mounting the socket: it goes
through a `tecnativa/docker-socket-proxy` container (`docker_proxy_cortex`) on a
private network that only the two of them share. It allows containers, images
and daemon info, with writes, which is what Cortex's Docker job runner calls.

Traefik has no Docker access at all. Routes come from the file provider
(`traefik/dynamic`), and nothing in the stack uses Traefik container labels, so
the Docker provider and its proxy were removed. A Traefik with the socket, or a
read-only proxy, still exposes every container's environment variables (secrets
included) to a compromised Traefik.

The socket proxy alone is a narrower surface, not a complete fix: it filters by path and
method, not by request body, so a compromised Cortex could still ask for a privileged container.
A second service, `docker_policy_cortex` (`deployment/docker/docker-policy-proxy/`), sits between
Cortex and that proxy and reads the body of container create and image pull requests. It refuses:

- an image that is not in the analyzer catalogs (`analyzers.json` of the public and custom
  catalogs, plus `DOCKER_POLICY_EXTRA_IMAGES`, comma separated, for anything else);
- `Privileged`, added capabilities, devices, device requests, `Mounts`, `VolumesFrom`, port
  bindings, host PID, IPC, user or UTS namespaces, any network except the default, `bridge` or `none`
  (a container on a user network could reach the socket proxy itself), `unconfined` or
  `label=disable` security options, a non-default runtime;
- a bind whose source is not a directory inside the Cortex job directory (`${CORTEX_PATH}/jobs`; the
  directory itself is refused), including named volumes and `..` escapes;
- any endpoint an analyzer run does not use (exec, update, archive, volumes, networks, build), connection upgrades, and any second request on a connection (one request is
  forwarded per connection, the rest is never read). Docker decodes JSON keys case-insensitively, so
  the body is parsed strictly: a key repeated in any case is refused.

Beyond the create body, the policy also:

- sits alone between Cortex and the raw socket proxy: the proxy is on its own internal network
  (`docker_upstream`) shared only with the policy, so Cortex cannot skip the policy by using another
  hostname (`make network-check` asserts it);
- adds the label `org.thalesgroup.suspicious.cortex-analyzer=1` to every container it lets Cortex create,
  and lets start, stop, kill, wait, logs, inspect and delete reach only containers with that label, so a
  compromised Cortex cannot read the environment of, or stop, the stack's own containers. Containers made
  before the label existed are refused after `enforce`: switch while no analyzer is running. The verdict for
  a labelled container is remembered (labels never change); a container id that does not exist is let
  through, so the daemon answers 404. `create` is also a legal container name: only `POST
  /containers/create` is exempt from the check;
- allows only the `HostConfig` fields an analyzer run sends (binds, network mode, resource limits,
  `CapDrop`, `AutoRemove`) and refuses `NetworkingConfig.EndpointsConfig`, `MaskedPaths` and
  `ReadonlyPaths`, non-ASCII JSON keys, and any security option except `no-new-privileges`;
- refuses a body on every request except container create, and a create sent as a form;
- reads the request head strictly, because Go's parser and HAProxy accept looser framing: a control
  character (including a bare line feed), a folded or repeated header, a malformed request line or an HTTP
  version other than 1.0 and 1.1 is answered 400 in both modes (these cannot be forwarded safely). `Expect:
  100-continue` is answered by the policy and not forwarded;
- allows only the top-level create fields Cortex sends with a value (`Image`, `Cmd`, `Entrypoint`, `Env`,
  `User`, `WorkingDir`, `Labels`, the attach and tty flags, `HostConfig`): `Volumes`, `Healthcheck`,
  `ExposedPorts` and the like are refused. The dev run showed Cortex sends only `Env`, `HostConfig` and
  `Image`; the create log line lists the non-empty top-level fields (`NonEmptyTopLevel`);
- turns any error while judging a request into a refusal (logged as `would_deny` in log mode), never a
  dropped connection;
- cuts off a client that stalls while sending a request (15 s), and closes the Docker connection when
  Cortex drops a long wait or logs call;
- re-reads the catalogs when a file changes in place (as `make init` does when it downloads over them). A
  catalog replaced by rename stays the old file inside a single-file bind mount, for Cortex as well: run
  `docker compose up -d --force-recreate docker_policy_cortex cortex` after replacing catalogs that way.
  The analyzer and responder catalogs are both read.
- the socket proxy behind it also drops every capability (haproxy needs none).

It exits at start if a catalog cannot be read, or holds no image, instead of running with an empty
allow-list. Bind sources are resolved through symlinks (the job directory is mounted read-only into the
policy container), and a path the policy cannot inspect is refused. On an SELinux host Cortex's `:Z` mount
is private to Cortex: label the job directory mounts of both services `:z` so the policy can read it, or it
will refuse every bind. Known limits: a symlink swapped between the check and the daemon's mount is not
caught, and an allowed analyzer still runs as root in its own container with outbound network access on
the default bridge.

The service has a healthcheck (`GET /_ping` through the whole path) and Cortex waits for it; `make deploy`
starts it before Cortex. The Python image is pinned by digest.

For a Cortex that runs on its own host, outside this compose stack, see [Docker policy proxy on a Cortex host](docker-policy-proxy.md).

`DOCKER_POLICY_MODE` selects `log` (the default: everything is forwarded, and what would have been
refused is logged as `would_deny`) or `enforce` (answers 403). Run in `log` first, run a few of
each analyzer you use, then check
`docker logs docker_policy_cortex | grep -E '"verdict": "(would_deny|deny)"'`. When that is empty,
set `DOCKER_POLICY_MODE=enforce` in `.env` and recreate the service. Recreating `docker_policy_cortex` drops its connections for a
couple of seconds: any analyzer job being started, waited on or collected at that moment fails with
"Connection refused" (seen on the dev stack when switching to `enforce`). Switch modes while no
analyzers are running; jobs lost anyway are failed by the stale-job rescue (`fail_stale_jobs`, after
`STALE_JOB_TIMEOUT_SECONDS`) or can be redone from the case. On the dev stack a run of 14
analyzers sent only a bind of the job directory in `HostConfig`; nothing was flagged. The policy is
not a sandbox: an allowed analyzer image still runs as root in its own container with network
access. Rootless Docker or a dedicated analyzer host remain the stronger options.

Every service in the stack drops all Linux capabilities (`cap_drop: ALL`) and adds back only what its
image needs, each tested on the dev stack with the capability set it ships with:

| Service | Added back | Why |
|---|---|---|
| `elasticsearch`, `rustfs`, `ai_inference`, `chromadb`, both Valkey instances | none | run as a non-root user, or as root without needing a privilege |
| `db_suspicious` (and the replica) | `CHOWN`, `DAC_OVERRIDE`, `SETGID`, `SETUID`, `SYS_NICE` | the entrypoint walks and chowns the data directory (mode 700 subdirectories need `DAC_OVERRIDE`), then runs MariaDB as `mysql` |
| `chromadb_proxy` (nginx) | `CHOWN`, `SETGID`, `SETUID` | chowns its temp directories, runs workers as `nginx` |
| `vault` | `IPC_LOCK`, `CHOWN`, `SETGID`, `SETUID`, `SETFCAP` | mlock, chown of its directories, `su-exec`, and the file capability the entrypoint sets on the binary (so no `no-new-privileges` here) |
| `traefik` | `DAC_OVERRIDE` | reads the TLS key (mode 600, operator-owned) and writes the access log in the bind mounts |

Traefik binds ports 80 and 443 inside its container with no capability, which relies on Docker's default
`net.ipv4.ip_unprivileged_port_start=0` for containers (Docker 20.10 and later); on a runtime that does not
set it, add `NET_BIND_SERVICE` to Traefik. `db_suspicious`, `db_suspicious_replica` and the databases now
also set `no-new-privileges`. If you override one of these services with your own compose file, keep the
list of what it needs: MariaDB fails to start on an existing data directory without `DAC_OVERRIDE`.

**Required when you upgrade:** if your `traefik.yaml` defines a `providers.docker`
section, remove it and declare those routes under `traefik/dynamic`. `make deploy`
stops with a message if the section is present (`scripts/check-traefik-provider.sh`).
Cortex needs no change: the compose file passes `docker.host` as a Java option,
and `DOCKER_SOCK_GID` is no longer used by Cortex.

The Django, Celery, beat and feeder containers also run with every Linux
capability dropped and `no-new-privileges`. The UI and Cortex start as root and
then drop to their own user, so they keep only `CHOWN`, `DAC_OVERRIDE`, `SETGID`
and `SETUID`. Vault is unchanged.

### Mail preview renderer

The PNG preview of a reported mail is drawn by `mail_renderer`, a separate
headless-Chromium container (`mail-renderer/`), not by a binary inside the Django
image. It replaces `wkhtmltoimage`, an unmaintained 2020 WebKit, and removes
`wkhtmltopdf` and `imgkit` from the Django image.

- **Isolation.** It sits on its own `internal` network with only Django and
  Celery. It has no route to the internet or to any other service, which
  `make network-check` verifies. Inside it: JavaScript off, every request the page
  makes aborted, no DNS, a non-root user, all capabilities dropped, a read-only
  root, 1 GB of memory, 512 processes.
- **Sandbox.** Chromium's own sandbox stays on. As Playwright documents for
  untrusted content, that needs a non-root user and its seccomp profile,
  vendored as `mail-renderer/seccomp_profile.json` and applied by the compose
  file. It uses `shm_size` instead of sharing the host IPC namespace.
- **Output.** The screenshot is clipped to the content, at most 4000 px tall, as a
  compressed PNG (about 20 KB for a typical mail). The old renderer wrote a fixed
  900 x 4000 canvas of about 14 MB for every mail.
- **Upgrading.** `make deploy` builds and starts the service. Previews stored by
  the old renderer keep working; shrink them with
  `docker compose exec suspicious python manage.py regenerate_mail_previews --all`
  (add `--limit N` to do it in batches). If the renderer is down, new previews are
  skipped and retried by the existing sweeper; analysis is not affected.
- **Pinning.** The image tag and the `playwright` pip package must be the same
  version (`PLAYWRIGHT_VERSION` in `mail-renderer/Dockerfile`).

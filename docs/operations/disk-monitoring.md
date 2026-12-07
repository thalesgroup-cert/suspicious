# Disk monitoring and health checks

A full disk stops MariaDB, the object store and Celery in ways that look like unrelated failures. Two things now watch for it.

## Container health

Every service of the compose stack reports a health status (`make status`, `docker ps`): the application containers, the databases, Redis, Elasticsearch, Cortex, RustFS, the policy proxy and, new, the UI (nginx answers `/healthz`), the Docker socket proxy (`/_ping`) and ChromaDB (its port accepts a connection; `chromadb_proxy` checks the heartbeat end to end). Left without one: `mail_renderer`, whose image carries its own check, and Traefik, which needs `ping` enabled in its static configuration: add `ping: {}` to `traefik.yaml` and a `healthcheck` running `traefik healthcheck --ping` to your override if you want it.

## Free disk space

The beat task `check_disk_space` (every 10 minutes) measures the filesystems named in `observability.disk.paths` (CONFIG.md, 2.11). It logs each one at or above the warning (`WARNING`) or critical (`ERROR`) threshold and, when `alert_email` is set, mails what changed:

| Mail | When |
|---|---|
| Disk space warning / critical | the level went up |
| Disk space still low | still at or above the warning after `reminder_hours` |
| Disk space back to normal | it came back below the warning (once) |

`GET /api/health/` carries the same figures under `disk` (`status` ok, warn or critical, and each path's label, share used, free bytes and level; never the path itself, since the answer is unauthenticated). It does not change the HTTP status: a full disk is an alert, not a reason for the orchestrator to restart the container.

## What it can see

A container sees only the filesystems mounted into it. By default that is its logs and case work directory. To watch the database and the object store, mount their volumes read-only into the Celery beat container with a compose override, then list the mount points in `paths`:

```yaml
# deployment/docker-compose.override.yml (your own override)
services:
  suspicious_celery_beat:
    volumes:
      - "db_suspicious_data:/watch/db:ro"
      - "rustfs_data:/watch/objects:ro"
```

```json
"observability": {"disk": {"paths": [{"label": "database", "path": "/watch/db"}, {"label": "object store", "path": "/watch/objects"}], "alert_email": "soc@meridian.example"}}
```

(Use the volume names of your compose project: `docker volume ls`.) A mount shows the filesystem that holds the volume, so two volumes on one disk report the same figure. On Kubernetes the application cannot see the nodes' disks: watch the persistent volume claims with your cluster's monitoring (kubelet volume stats).

## Not covered

Inodes, the Docker image store and the host's root filesystem are not measured, and there is no trend or time-to-full estimate: a threshold crossing is the whole signal.

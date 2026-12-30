## What it needs

A Cortex server (the analysis engine) with the analyzers you want, and Elasticsearch behind it. Cortex starts analyzer containers through Docker.

## Get it

The compose stack includes it, as the `cortex` profile (Cortex, Elasticsearch and the Docker proxies).

First set `CORTEX_PATH` in `deployment/.env` to an absolute path. `make init` writes it into Cortex's `application.conf` and does not rewrite it later. Then add `cortex` to `COMPOSE_PROFILES` in the same file, for example `COMPOSE_PROFILES=cortex`, and from the `deployment` folder:

```
make init
make build
make up
```

`make init` also downloads the analyzer catalogues. `make up` creates the Elasticsearch account Cortex signs in with.

A Cortex you host elsewhere also works: use its address below. It must be able to reach Suspicious for its webhook.

## Settings

- url: `http://cortex:9001` for the stack's Cortex.
- api_key: in the Cortex web page (port 9001, open only on the Docker host itself), create an organisation. Give it an `orgadmin` user, who enables the analyzers, and a user with the `read` and `analyze` roles, whose API key goes here.
- webhook_secret: a long random value (`openssl rand -hex 32`). A sender must present it as a bearer token to `/api/cortex/webhook/`. The stack does not set Cortex up to call it, so results arrive by polling.
- stale_job_timeout_seconds: how long to wait for a job before giving up. 3600 is a good value: Cortex stops a job after 30 minutes.
- analyzers.yara, analyzers.sandbox, analyzers.header, analyzers.file_info: the analyzer names exactly as Cortex shows them.

## Check it

Press Test connection, then submit a URL and open the case: its analysis tab should list Cortex analyzers.

- A refused or timed out connection: the url is wrong or Cortex is not running.
- 401 or 403: the API key is wrong or the user lacks a role.
- No analyzer runs: none is enabled for your Cortex organisation.

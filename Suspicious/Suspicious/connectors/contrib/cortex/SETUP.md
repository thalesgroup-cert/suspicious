## What it needs

A Cortex server (the analysis engine) with the analyzers you want, and Elasticsearch behind it. Cortex starts analyzer containers through Docker.

## Get it

The compose stack includes it. From the `deployment` folder:

```
make init
docker compose --env-file .env up -d cortex
```

`make init` downloads Cortex's `application.conf` and the analyzer catalogues. `CORTEX_PATH` in `deployment/.env` must be an absolute path.

A Cortex you host elsewhere also works: use its address below. It must be able to reach Suspicious for its webhook.

## Settings

- url: `http://cortex:9001` for the stack's Cortex.
- api_key: in the Cortex web page (port 9001), create an organisation and a user with the `read` and `analyze` roles, then create that user's API key. Enable the analyzers for the organisation.
- webhook_secret: a long random value (`openssl rand -hex 32`). Cortex must send it as a bearer token to `/api/cortex/webhook/`. Left empty, the webhook answers 503 and results only arrive by polling.
- stale_job_timeout_seconds: how long to wait for a job before giving up. 3600 is a good value: Cortex stops a job after 30 minutes.
- analyzers.yara, analyzers.sandbox, analyzers.header, analyzers.file_info: the analyzer names exactly as Cortex shows them.

## Check it

Press Test connection, then submit a URL and open the case: its analysis tab should list Cortex analyzers.

- A refused or timed out connection: the url is wrong or Cortex is not running.
- 401 or 403: the API key is wrong or the user lacks a role.
- No analyzer runs: none is enabled for your Cortex organisation.

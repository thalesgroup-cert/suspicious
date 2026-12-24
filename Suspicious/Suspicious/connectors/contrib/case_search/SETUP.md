## What it needs

Elasticsearch. It makes the case search box fast. Without it the search still works from the database.

## Get it

The compose stack includes it. From the `deployment` folder:

```
docker compose --env-file .env up -d elasticsearch
bash scripts/es-security-bootstrap.sh
```

The second command creates the service account `suspicious_app`.

## Settings

- url: the Elasticsearch address. The default points at the stack's server.
- username and password: leave blank to use the stack's service account.
- index: keep the default unless several instances share one server, and keep the `suspicious-` prefix: the service account can use no other name.

## Check it

Run this once before enabling, to index the cases you already have:

```
docker compose --env-file .env exec suspicious python manage.py reindex_cases
```

Then press Test connection and search for a known case. `401` means the account or password is wrong.

## What it needs

An Elasticsearch server used by your SIEM (Elastic Security).

## Get it

Use your SIEM's Elasticsearch. It can be any reachable server; it does not need to be the one in this stack.

## Settings

- url: the server, such as `https://siem.internal:9200`.
- api_key: an Elasticsearch API key, the base64 `encoded` value, allowed to create and write the index.
- index and create_index: keep the defaults unless your SIEM team names the index.
- min_verdict: the lowest verdict to forward.
- ui_base_url: the address of this Suspicious, so documents link back to the case.
- verify_tls: keep on.

## Check it

Press Test connection and enable it. To send the cases that are already finished:

```
docker compose --env-file .env exec suspicious python manage.py reindex_siem
```

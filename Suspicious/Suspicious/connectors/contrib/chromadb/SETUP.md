## What it needs

ChromaDB, the store of mail similarity used by campaign detection. This connector removes expired entries each night.

## Get it

The compose stack includes it, as the `chromadb` profile. With `CHROMA_TOKEN` set, add `chromadb` to `COMPOSE_PROFILES` in `deployment/.env`, then from the `deployment` folder:

```
make up
```

## Settings

Nothing to fill in here. The address is `integrations.chromadb` in the configuration. Its `collection_name` must match the one campaign detection writes to (`suspicious_mails`).

## Check it

Press Test connection: it should say reachable. If not, check that `chromadb_proxy` is healthy and that the token matches.

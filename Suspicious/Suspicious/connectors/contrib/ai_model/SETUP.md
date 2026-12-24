## What it needs

The AI inference server (`ai_inference`) with its model files. It classifies the mail text. Without it a mail gets no AI vote and often ends Inconclusive.

## Get it

From the `deployment` folder. Set `AI_INFERENCE_TOKEN` in `.env` first (`openssl rand -hex 24`), and add `ai` to `COMPOSE_PROFILES` in the same file.

```
make build
make up
```

The model files and the full setup are described in `docs/getting-started/ai-inference.md`.

## Settings

- url: `http://ai_inference:8090` for the stack's server.
- token: the same value as `AI_INFERENCE_TOKEN`.
- imap_host and the other imap settings: only if analysts file reviewed mails into mailbox folders that should become training labels. Leave imap_host empty otherwise.
- retrain_enabled: leave off until the model has been reviewed once.

## Check it

Press Test connection, then submit a mail: the case should show an AI verdict.

- `token rejected (HTTP 401)`: the two token values differ.
- `HTTP 503`: `AI_INFERENCE_TOKEN` is empty on the server.
- `not ready`: a model or vectorizer file is missing. The server's `/health` names it.
- `HTTP 403`: an HTTP proxy sits between the app and the server. Add `ai_inference` to the proxy exceptions.

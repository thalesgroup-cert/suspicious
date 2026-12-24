## What it needs

A language model: an Ollama server, or an OpenAI-compatible endpoint. **Case text is sent to that model.** With a hosted provider it leaves your platform. Without it, cases keep the standard written explanation.

## Get it

For a model that stays local, run Ollama. The development extras file has one, which needs an NVIDIA GPU and the NVIDIA container runtime; without them, run your own Ollama.

```
docker compose --env-file .env -f docker-compose.yml -f docker-compose.dev-extras.yml up -d ollama
docker compose --env-file .env -f docker-compose.yml -f docker-compose.dev-extras.yml exec ollama ollama pull qwen2.5:7b-instruct
```

In production, run Ollama on a host of your own, or use an OpenAI-compatible endpoint.

## Settings

- narration_provider: `ollama` or `openai_compatible`.
- ollama_url: `http://ollama:11434` for the container above. The default, `localhost`, means the app container itself and will not work.
- ollama_model: the model you pulled.
- openai_compatible_base_url, openai_compatible_model, openai_compatible_api_key: for your own endpoint. The URL includes the version, such as `/v1`.
- The openai, anthropic and gemini keys are only needed to request those providers by hand.

## Check it

Press Test connection, then open a finished case and read its summary.

A text that contradicts the verdict is rejected and the standard explanation stays: that is intended.

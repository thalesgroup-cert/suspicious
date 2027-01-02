## What it needs

A language model: an Ollama server, or an OpenAI-compatible endpoint. **Case text is sent to that model.** With a hosted provider it leaves your platform. The mail body is included.

## Get it

For a model that stays local, run Ollama. The development extras file has one, which needs an NVIDIA GPU and the NVIDIA container runtime; without them, run your own Ollama.

```
docker compose --env-file .env -f docker-compose.yml -f docker-compose.dev-extras.yml up -d ollama
docker compose --env-file .env -f docker-compose.yml -f docker-compose.dev-extras.yml exec ollama ollama pull qwen3.5:4b
```

In production, run Ollama on a host of your own, or use an OpenAI-compatible endpoint.

## Settings

- provider: `ollama` or `openai_compatible`.
- ollama_url: `http://ollama:11434` for the container above.
- ollama_model: the model you pulled.
- openai_compatible_base_url, openai_compatible_model, openai_compatible_api_key: for your own endpoint.

## Check it

Press Test connection, then open a case in Investigation and ask a question about it.

A slow first answer is normal while the model loads.

To compare models on a fixed set of questions, run `python manage.py case_assistant_eval --model <name>`.

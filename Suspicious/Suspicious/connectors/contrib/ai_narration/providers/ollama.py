"""Local Ollama provider -- plain HTTP, no SDK. Mirrors
score_process/management/commands/narration_spike.py's own Ollama call."""
import requests

DEFAULT_MODEL = "qwen2.5:7b-instruct"
DEFAULT_TIMEOUT = 300


def generate(prompt: str, config: dict) -> str:
    url = config.get("ollama_url") or "http://localhost:11434"
    model = config.get("ollama_model") or DEFAULT_MODEL
    body = {"model": model, "prompt": prompt, "stream": False, "options": {"num_ctx": 8192}}
    if "think" in config:  # only sent when the caller decides; otherwise the model's own default applies
        body["think"] = config["think"]
    response = requests.post(
        f"{url}/api/generate",
        json=body,
        # Must stay under Celery's task_soft_time_limit=540s (suspicious/celery.py) --
        # this call now runs inside connectors.tasks.deliver_event, so a value at or
        # above 540 would let the soft limit fire first and this timeout never trigger.
        timeout=config.get("timeout", DEFAULT_TIMEOUT),
    )
    response.raise_for_status()
    return response.json().get("response", "")

"""Case question connector: an analyst asks a question about one case and the configured model answers. No events;
the API view calls ``answer`` with the prompt from ``context.build_case_prompt``. Providers are limited to
AUTO_PROVIDERS, but their address is operator-configurable and is the actual trust boundary."""
from __future__ import annotations

from connectors.base import Connector, ConnectorManifest, ConfigField, HealthStatus
from connectors.contrib.ai_narration.connector import AiNarrationConnector
from connectors.contrib.ai_narration.select import AUTO_PROVIDERS, PROVIDERS

# Not the narration's default: that model repeats a mail's claims as facts (see ``evaluation``).
DEFAULT_MODEL = "qwen3.5:4b"
TIMEOUT_SECONDS = 90  # gunicorn and nginx cut the request at 120 s


def _provider(config: dict) -> str:
    return str(config.get("provider") or "ollama").strip()


def answer(config: dict, prompt: str) -> tuple[str, str, str]:
    """(answer, provider, model). Raises on a disallowed provider, a transport error or an empty answer."""
    name = _provider(config)
    if name not in AUTO_PROVIDERS:
        raise ValueError(f"provider {name!r} is not allowed (allowed: {', '.join(AUTO_PROVIDERS)})")
    if name == "ollama":
        config = {**config, "ollama_model": config.get("ollama_model") or DEFAULT_MODEL}
    # think=False: thinking models otherwise miss the timeout. Only the Ollama provider reads it.
    text = (PROVIDERS[name](prompt, {**config, "timeout": TIMEOUT_SECONDS, "think": False}) or "").strip()
    if not text:
        raise ValueError(f"{name} returned an empty answer")
    return text, name, config.get(f"{name}_model") or ""


class CaseAssistantConnector(Connector):
    manifest = ConnectorManifest(
        name="case_assistant",
        version="1.0.0",
        author="Thales CERT",
        category="AI",
        description=(
            "Answers an analyst's question about one case with an Ollama model (local by default) or an "
            "operator-declared OpenAI-compatible endpoint. The case's text, mail body included, is sent to the "
            "configured address."
        ),
        config_schema=(
            ConfigField("provider", type="str", default="ollama", help="'ollama' or 'openai_compatible'."),
            ConfigField("ollama_url", type="url", default="http://localhost:11434"),
            ConfigField("ollama_model", type="str", default=DEFAULT_MODEL),
            ConfigField(
                "openai_compatible_base_url", type="url",
                help="Base URL including version prefix, e.g. https://gw.internal/v1. "
                     "No default: must be set deliberately.",
            ),
            ConfigField(
                "openai_compatible_api_key", type="secret",
                help="Optional. Omit for servers that do not check a key.",
            ),
            ConfigField("openai_compatible_model", type="str", required=False),
        ),
        events=(),
        enabled_by_default=False,
    )

    def health_check(self) -> HealthStatus:
        name = _provider(self.config)
        if name not in AUTO_PROVIDERS:
            return HealthStatus(ok=False, detail=f"provider {name!r} is not allowed")
        return AiNarrationConnector({**self.config, "narration_provider": name}).health_check()

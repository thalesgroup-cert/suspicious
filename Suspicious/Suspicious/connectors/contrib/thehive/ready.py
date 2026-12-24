"""Whether automatic TheHive calls should run."""
from connectors.delivery import get_state
from settings.config import get_section


def thehive_ready() -> bool:
    """The connector is switched on and has an address and a key. Without both, a challenge mails the CERT
    users instead: a placeholder address must not swallow the notification."""
    config = get_section("integrations.thehive")
    return bool(get_state("thehive").enabled and config.get("url") and config.get("api_key"))

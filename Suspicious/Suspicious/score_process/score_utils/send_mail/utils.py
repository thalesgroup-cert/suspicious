import logging
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

logger = logging.getLogger("tasp.cron.update_ongoing_case_jobs")

_TEMPLATES_DIR = Path(__file__).parent / "templates"


def load_email_template(template_name: str):
    """Load a Jinja2 email template from the send_mail templates dir with
    HTML autoescaping. Shared by every email service so the Environment is
    configured in one place."""
    env = Environment(
        loader=FileSystemLoader(_TEMPLATES_DIR),
        autoescape=True,
    )
    return env.get_template(template_name)


def build_user_infos(user) -> str:
    """
    Build a displayable user name from a Django User instance.
    """
    if not user:
        return ""

    if user.first_name and user.last_name:
        return f"{user.first_name} {user.last_name}"

    username = str(user).split("@")[0]
    parts = username.split(".")
    if len(parts) >= 2:
        return f"{parts[0].capitalize()} {parts[1].capitalize()}"

    return username.capitalize()

def log_event(level, event: str, **fields):
    logger.log(
        level,
        event,
        extra={"event": event, **fields},
    )


def portal_case_url(links: dict, case_id) -> str:
    """The link to a case, empty when no submissions page is set."""
    base = links.get("submissions")
    return f"{base}?q={case_id}&open={case_id}" if base else ""


def load_email_config() -> dict:
    """Return the email section for templating + SMTP.

    Non-secret content (links/content/socials/templates) comes from the runtime
    tier; the company logo comes from the object store, under every name a
    template knows it by; the SMTP block is read via the ``email.smtp`` section so the
    SMTP password is overlaid from Vault. Shape matches the old
    ``settings.json["email"]`` dict so call sites are unchanged.
    """
    from common import branding
    from settings.config import get_section
    cfg = dict(get_section("email"))
    # the templates show a logo only under the "svg" name; "png" is their Outlook fallback
    cfg["logos"] = dict.fromkeys(("company", "company-png", "company-svg"), branding.data_uri("company"))
    cfg["smtp"] = get_section("email.smtp")
    return cfg

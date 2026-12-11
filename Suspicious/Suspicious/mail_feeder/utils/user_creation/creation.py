import logging
from datetime import date
from django.contrib.auth.models import User
from django.core.exceptions import ObjectDoesNotExist
from .models import UsernameModel
from .utils import initialize_email_validator, create_ldap_user
from mail_feeder.utils.kpi_updating.kpis import (
    KpiService
)
from profiles.email_identity import find_user, normalize_email
from settings.models import WatcherLegitDomain


def _suspicious_email() -> str:
    from settings.config import get_section
    return get_section("branding").get("contact_email")


def _own_domains() -> list[str]:
    """The organisation's own domains, from the contact address, the SMTP login
    and email.content.global_domain. Senders on these (or any subdomain) are
    company reporters even if Watcher does not list the exact subdomain."""
    from settings.config import get_section

    email = get_section("email") or {}
    candidates = [
        (get_section("branding") or {}).get("contact_email") or "",
        (email.get("smtp") or {}).get("username") or "",
        (email.get("content") or {}).get("global_domain") or "",
    ]
    return sorted({c.rsplit("@", 1)[-1].strip().lower() for c in candidates if c.strip()})


fetch_mail_logger = logging.getLogger("tasp.cron.fetch_and_process_emails")


class UserCreationService:
    def __init__(self):
        COMPANY_DOMAINS = WatcherLegitDomain.objects.select_related('domain').values_list('domain__value', flat=True)
        self.email_validator = initialize_email_validator(COMPANY_DOMAINS, _own_domains())

    def get_or_create_user(self, username: str) -> User:
        validated = UsernameModel(username=username)
        today = date.today()
        month, year = today.strftime("%m"), today.year

        try:
            # By address, through the domain aliases, and by email as well as username: an SSO account is named by an employee id,
            # so a username-only lookup never found it and made a second account for the same person.
            user = find_user(validated.username)
            if user is not None:
                return user
            return self._handle_user_creation(validated.username, month, year)
        except ObjectDoesNotExist:
            return self._handle_user_creation(validated.username, month, year)
        except Exception as e:
            fetch_mail_logger.error(f"Error retrieving user {username}: {e}")
            return None

    def _handle_user_creation(self, username: str, month: str, year: int) -> User:
        # A company address on either domain of an aliased pair is a company address; the account is made under the canonical one.
        validation_result = self.email_validator.is_company_email(username)
        if not validation_result.is_valid:
            validation_result = self.email_validator.is_company_email(normalize_email(username))
        if validation_result.is_valid:
            user = self.create_user(normalize_email(validation_result.normalized))
        else:
            fetch_mail_logger.warning(
                "Reporter %s is not a company address; attributing the case to the shared user %s",
                username, _suspicious_email(),
            )
            user = self.create_default_user()

        KpiService.update_kpi_stats(month, year)
        KpiService.create_monthly_user_stats(user, month, year)
        create_ldap_user(user)

        return user

    def create_user(self, username: str) -> User:
        user, created = User.objects.get_or_create(
            username=username, defaults={"email": username}
        )
        if created:
            user.set_unusable_password()
            user.full_clean()
            user.save()
            fetch_mail_logger.info(f"User created: {username}")
        else:
            fetch_mail_logger.warning(f"User {username} already exists.")
        return user

    def create_default_user(self) -> User:
        suspicious_email = _suspicious_email()
        user, created = User.objects.get_or_create(
            username=suspicious_email, defaults={"email": suspicious_email}
        )
        if created:
            user.set_unusable_password()
            user.save()
            fetch_mail_logger.info(f"Default suspicious user created: {suspicious_email}")
        return user

"""Provision a scoped service principal + Knox token for service-to-service
config reads. Usage: `python manage.py create_service_token feeder`; `blocklist` makes the
account for a blocklist feed poller (group BlocklistReader: it reads the feed and nothing else).

Prints the token to stdout: capture it into the consuming service's env
(e.g. FEEDER_API_TOKEN). Re-running reuses the user and issues a fresh token.
"""
from __future__ import annotations

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.management.base import BaseCommand, CommandError

from knox.models import AuthToken

from settings.config import SCOPE_SECTIONS

User = get_user_model()

# A service account for a role (a set of permissions) rather than for a config scope: the group it joins.
ROLE_SCOPES = {"blocklist": "BlocklistReader"}


class Command(BaseCommand):
    help = "Create a scoped service user + Knox token for config reads."

    def add_arguments(self, parser):
        parser.add_argument("scope", help="config scope, e.g. 'feeder'")

    def handle(self, *args, **options):
        scope = options["scope"]
        if scope in ROLE_SCOPES:
            group_name = ROLE_SCOPES[scope]
        elif scope in SCOPE_SECTIONS and scope != "shared":
            group_name = scope
        else:
            raise CommandError(
                f"scope must be one of {sorted((set(SCOPE_SECTIONS) - {'shared'}) | set(ROLE_SCOPES))}"
            )
        user, _ = User.objects.get_or_create(
            username=f"svc-{scope}",
            defaults={"is_active": True, "is_staff": False},
        )
        group, _ = Group.objects.get_or_create(name=group_name)
        user.groups.add(group)
        _, token = AuthToken.objects.create(user, expiry=None)
        self.stdout.write(token)

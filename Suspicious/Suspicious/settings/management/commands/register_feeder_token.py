"""Make FEEDER_API_TOKEN, generated into deployment/.env, the token of the feeder's service account.

Run at every ``make up`` and deploy. It replaces the account's other tokens, so changing the value in
deployment/.env revokes the old one. The token is never printed.
"""
from __future__ import annotations

import os

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.management.base import BaseCommand
from knox.crypto import hash_token
from knox.models import AuthToken
from knox.settings import CONSTANTS

MIN_LENGTH = 32


class Command(BaseCommand):
    help = "Register FEEDER_API_TOKEN as the feeder's token."

    def handle(self, *args, **options):
        token = os.environ.get("FEEDER_API_TOKEN", "").strip()
        if len(token) < MIN_LENGTH:
            if token:
                self.stderr.write(f"FEEDER_API_TOKEN is shorter than {MIN_LENGTH} characters and was not registered.")
            return
        user, _ = get_user_model().objects.get_or_create(username="svc-feeder", defaults={"is_staff": False})
        user.groups.add(Group.objects.get_or_create(name="feeder")[0])
        digest = hash_token(token)
        if not AuthToken.objects.filter(digest=digest).exists():
            # not AuthToken.objects.create, which makes its own token
            AuthToken(digest=digest, token_key=token[:CONSTANTS.TOKEN_KEY_LENGTH], user=user, expiry=None).save()
            self.stdout.write("The feeder token is registered.")
        AuthToken.objects.filter(user=user).exclude(digest=digest).delete()

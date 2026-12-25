"""/api/settings/mailboxes/ and /api/settings/feeder-options/: the feeder's configuration.

A password or client key goes to the secret store and never comes back to a browser or into the history.
"""
from __future__ import annotations

import logging
import ssl
import uuid

from django.db import transaction
from rest_framework import serializers, status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.permissions.feeder import CanManageFeeder
from api.views.settings import _option_states
from settings.config import invalidate_cache
from settings.feeder import FEEDER_OPTIONS, feeder_option, secret_name
from settings.mailbox_check import check_mailbox
from settings.models import Mailbox, RuntimeConfig, SettingChange
from settings.options import clean
from suspicious.secrets import delete_secret, get_secret, set_secret

logger = logging.getLogger("api.mailboxes")

SECRETS = ("password", "client_key")
SERVER = ("host", "port", "encryption")  # a change to one of these needs the password again
STORE_DOWN = {"error": "The secret store cannot be used, so passwords cannot be saved. "
                       "Set SECRETS_MASTER_KEY or VAULT_ADDR."}


def _certificate(value: str) -> str:
    # a certificate is shown again and kept in the history: a key pasted with it must not be
    if "PRIVATE KEY" in value:
        raise serializers.ValidationError("Paste the certificate only; the key goes in the client key field.")
    if value.strip():
        try:
            ssl.create_default_context().load_verify_locations(cadata=value)
        except (ssl.SSLError, ValueError):
            raise serializers.ValidationError("Paste a certificate in PEM format.") from None
    return value.strip()


class MailboxSerializer(serializers.ModelSerializer):
    port = serializers.IntegerField(min_value=1, max_value=65535)
    password = serializers.CharField(required=False, write_only=True, trim_whitespace=False, max_length=1024)
    client_key = serializers.CharField(required=False, write_only=True, allow_blank=True, max_length=20000)
    ca_cert = serializers.CharField(required=False, allow_blank=True, max_length=50000, validators=[])
    client_cert = serializers.CharField(required=False, allow_blank=True, max_length=20000)

    class Meta:
        model = Mailbox
        fields = ["id", "name", "enabled", "host", "port", "encryption", "login", "folder", "ca_cert",
                  "client_cert", "password", "client_key"]

    def validate_host(self, value):
        if len(value.split()) != 1 or "/" in value:
            raise serializers.ValidationError("Enter a server name or address.")
        return value

    def validate_ca_cert(self, value):
        return _certificate(value)

    def validate_client_cert(self, value):
        return _certificate(value)

    def validate(self, data):
        old = self.instance
        moved = old is not None and any(k in data and data[k] != getattr(old, k) for k in SERVER)
        if (old is None or moved) and not data.get("password"):
            raise serializers.ValidationError({"password": "Enter the password."})
        return data


def _state(box: Mailbox) -> dict:
    return {**MailboxSerializer(box).data,
            **{f"has_{f}": bool(get_secret(secret_name(box.pk, f))) for f in SECRETS}}


def _first_error(errors) -> str:
    field, messages = next(iter(errors.items()))
    text = messages[0] if isinstance(messages, list) else messages
    return f"{field.replace('_', ' ').capitalize()}: {text}"


def _save(serializer: MailboxSerializer, user) -> Response:
    if not serializer.is_valid():
        return Response({"error": _first_error(serializer.errors)}, status=status.HTTP_400_BAD_REQUEST)
    data = dict(serializer.validated_data)
    secret_values = {f: data.pop(f) for f in SECRETS if f in data}
    old = serializer.instance
    before = None if old is None else {k: getattr(old, k) for k in data}
    try:
        with transaction.atomic():
            box = Mailbox.objects.create(**data) if old is None else old
            if old is not None:
                for key, value in data.items():
                    setattr(box, key, value)
                box.save()
            for field, value in secret_values.items():
                if value:
                    set_secret(secret_name(box.pk, field), value)
                else:
                    delete_secret(secret_name(box.pk, field))
            SettingChange.objects.create(key=f"mailbox.{box.pk}", old_value=before,
                                         new_value={**data, "changed": sorted(secret_values)}, user=user)
    except Exception as exc:  # noqa: BLE001  # no store, or Vault refusing or down
        logger.warning("mailbox not saved: %s", type(exc).__name__)
        return Response(STORE_DOWN, status=status.HTTP_503_SERVICE_UNAVAILABLE)
    return Response(_state(box), status=status.HTTP_201_CREATED if old is None else status.HTTP_200_OK)


class MailboxListView(APIView):
    """GET, POST /api/settings/mailboxes/"""

    permission_classes = [IsAuthenticated, CanManageFeeder]

    def get(self, request):
        return Response({"mailboxes": [_state(b) for b in Mailbox.objects.order_by("name")]})

    def post(self, request):
        return _save(MailboxSerializer(data=request.data), request.user)


class MailboxView(APIView):
    """PATCH, DELETE /api/settings/mailboxes/<id>/"""

    permission_classes = [IsAuthenticated, CanManageFeeder]

    def patch(self, request, pk: int):
        box = Mailbox.objects.filter(pk=pk).first()
        if box is None:
            return Response(status=status.HTTP_404_NOT_FOUND)
        return _save(MailboxSerializer(box, data=request.data, partial=True), request.user)

    def delete(self, request, pk: int):
        box = Mailbox.objects.filter(pk=pk).first()
        if box is None:
            return Response(status=status.HTTP_404_NOT_FOUND)
        try:
            with transaction.atomic():
                for field in SECRETS:
                    delete_secret(secret_name(box.pk, field))
                SettingChange.objects.create(key=f"mailbox.{box.pk}", reset=True,
                                             old_value={"name": box.name, "host": box.host}, user=request.user)
                box.delete()
        except Exception as exc:  # noqa: BLE001
            logger.warning("mailbox not deleted: %s", type(exc).__name__)
            return Response(STORE_DOWN, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        return Response(status=status.HTTP_204_NO_CONTENT)


class MailboxTestView(APIView):
    """POST /api/settings/mailboxes/test/: the form's values, over a saved mailbox's when ``id`` is given."""

    permission_classes = [IsAuthenticated, CanManageFeeder]

    def post(self, request):
        sent = dict(request.data) if isinstance(request.data, dict) else {}
        pk = sent.pop("id", None)
        box = Mailbox.objects.filter(pk=pk).first() if isinstance(pk, int) else None
        if pk is not None and box is None:
            return Response(status=status.HTTP_404_NOT_FOUND)
        sent["name"] = uuid.uuid4().hex  # a test needs no name, and must not clash with one
        serializer = MailboxSerializer(box, data=sent, partial=box is not None)
        if not serializer.is_valid():
            return Response({"error": _first_error(serializer.errors)}, status=status.HTTP_400_BAD_REQUEST)
        data = serializer.validated_data

        def value(field, default=""):
            return data[field] if field in data else getattr(box, field, default)

        try:
            secret = {f: data.get(f) or (get_secret(secret_name(box.pk, f), fresh=True) if box else "") or "" for f in SECRETS}
        except RuntimeError:
            return Response(STORE_DOWN, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        return Response(check_mailbox(
            host=value("host"), port=value("port"), encryption=value("encryption", "tls"), login=value("login"),
            folder=value("folder", "INBOX"), ca_cert=value("ca_cert"), client_cert=value("client_cert"), **secret))


class FeederOptionsView(APIView):
    """GET, PATCH /api/settings/feeder-options/  {key: value}, null for the default."""

    permission_classes = [IsAuthenticated, CanManageFeeder]

    def get(self, request):
        return Response({"options": _option_states(list(FEEDER_OPTIONS), FEEDER_OPTIONS)})

    def patch(self, request):
        sent = request.data if isinstance(request.data, dict) else {}
        values = {}
        for key, value in sent.items():
            option = FEEDER_OPTIONS.get(key)
            if option is None:
                return Response({"error": "Unknown option."}, status=status.HTTP_400_BAD_REQUEST)
            try:
                values[key] = None if value is None else clean(option, value)
            except ValueError as exc:
                return Response({"error": f"{option.label}: {exc}"}, status=status.HTTP_400_BAD_REQUEST)
        with transaction.atomic():
            for key, value in values.items():
                old = feeder_option(key)
                if value is None:
                    deleted, _ = RuntimeConfig.objects.filter(key=key).delete()
                    if deleted:
                        SettingChange.objects.create(key=key, reset=True, old_value=old, user=request.user)
                else:
                    RuntimeConfig.objects.update_or_create(scope="feeder", key=key, defaults={"value": value})
                    SettingChange.objects.create(key=key, old_value=old, new_value=value, user=request.user)
                transaction.on_commit(lambda key=key: invalidate_cache(key))
        return self.get(request)

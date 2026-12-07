"""Submit the bundled demo mails (fictional "Meridian Group", reserved domains only) like a user upload.

    python manage.py load_demo_mails [--user USERNAME] [--list]

Each mail goes through ``POST /api/submit/file/`` as the chosen user, so the demo exercises the real submission path.
It is safe to run twice: every mail carries an ``external_ref`` and an existing case is reused.
"""
from pathlib import Path

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management.base import BaseCommand, CommandError
from django.urls import reverse
from rest_framework.test import APIClient

DEMO_DIR = Path(__file__).resolve().parents[2] / "demo_mails"
REF_PREFIX = "demo-"


def _host() -> str:
    """A host name Django accepts: the first concrete ALLOWED_HOSTS entry (the test client's own 'testserver' is refused)."""
    for host in settings.ALLOWED_HOSTS:
        host = host.lstrip(".")
        if host and host != "*":
            return host
    return "localhost"


def demo_files() -> list[Path]:
    return sorted(DEMO_DIR.glob("*.eml"))


class Command(BaseCommand):
    help = "Submit the bundled demo mails (phishing and legitimate) as a user, once each."

    def add_arguments(self, parser):
        parser.add_argument("--user", help="Reporter username (default: the first superuser).")
        parser.add_argument("--list", action="store_true", help="List the demo mails and stop.")

    def handle(self, *args, **options):
        files = demo_files()
        if not files:
            raise CommandError(f"No demo mails found in {DEMO_DIR}.")
        if options["list"]:
            for path in files:
                self.stdout.write(path.name)
            return

        User = get_user_model()
        qs = User.objects.filter(username=options["user"]) if options["user"] else User.objects.filter(is_superuser=True).order_by("id")
        user = qs.first()
        if user is None:
            raise CommandError("No such user." if options["user"] else "No superuser yet: run createsuperuser first.")

        client = APIClient(HTTP_HOST=_host())
        client.force_authenticate(user=user)
        url = reverse("submit-file")
        failed = 0
        for path in files:
            upload = SimpleUploadedFile(path.name, path.read_bytes(), content_type="message/rfc822")
            response = client.post(url, {"file": upload, "external_ref": REF_PREFIX + path.stem}, format="multipart", secure=True)
            ok = response.status_code in (200, 201, 202)
            failed += not ok
            self.stdout.write(f"{path.name}: {'submitted' if ok else 'FAILED'} (HTTP {response.status_code})")
        if failed:
            raise CommandError(f"{failed} demo mail(s) were not submitted.")
        self.stdout.write(self.style.SUCCESS(f"{len(files)} demo mail(s) submitted as {user.username}."))

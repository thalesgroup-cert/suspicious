"""The counts that decide whether ``ioc.extractor = new`` becomes the default."""
import logging
from collections import defaultdict

from django.core.management.base import BaseCommand

from ioc_extract import store
from ioc_extract.management.commands.ioc_compare import _normal, old_values
from ioc_extract.models import Review
from mail_feeder.models import Mail, MailArchive

logger = logging.getLogger(__name__)


def raw_mail(mail):
    """The stored message, or None when it cannot be read."""
    from connectors.contrib.attachment_checks.source import read_eml

    archive = MailArchive.objects.select_related("archive", "mail").filter(mail=mail).first()
    try:
        return read_eml(archive) if archive else None
    except Exception as exc:  # noqa: BLE001  # one missing object must not end the count
        logger.warning("mail %s not read (%s)", mail.pk, type(exc).__name__)
        return None


def old_reading(mail):
    """What the old extractor finds in the mail, or None when that cannot be told."""
    raw = raw_mail(mail)
    try:
        return old_values(raw) if raw else None
    except Exception as exc:  # noqa: BLE001
        logger.warning("mail %s not compared (%s)", mail.pk, type(exc).__name__)
        return None


def source(row, old) -> str:
    if old is None:
        return "unknown"
    data_type = store.DATA_TYPES.get(row["kind"])
    # the old pipeline reads QR codes apart from the mail text, and sends their web links on
    # only a web link from a QR code keeps the decision to analyze (store.save_qr)
    if data_type == "url" and "qr" in row["places"] and row["decision"] == "analyze":
        return "old too"
    return "old too" if data_type and (data_type, _normal(data_type, row["value"])) in old else "only new"


class Command(BaseCommand):
    help = ("How many extracted values the analysts found real, by type, decision and place. Reads only, and prints "
            "counts, never values.")

    def handle(self, *args, **options):
        by_type, by_place = defaultdict(lambda: [0, 0]), defaultdict(lambda: [0, 0])  # [real, not real]
        judged = mails = 0
        for mail in Mail.objects.filter(pk__in=Review.objects.values("mail")):
            rows = [r for r in store.rows(mail) if r["real"] is not None]
            if not rows:
                continue
            mails += 1
            old = old_reading(mail)
            for row in rows:
                judged += 1
                wrong = 0 if row["real"] else 1
                by_type[row["kind"], row["decision"], source(row, old)][wrong] += 1
                for place in row["places"]:
                    by_place[place][wrong] += 1
        self.stdout.write(f"{judged} value(s) judged in {mails} mail(s)")
        self.stdout.write(f"{'type':12}{'decision':10}{'found by':10}{'judged':>8}{'real':>6}{'not real':>10}")
        for (kind, decision, found), (real, wrong) in sorted(by_type.items()):
            self.stdout.write(f"{kind:12}{decision:10}{found:10}{real + wrong:8}{real:6}{wrong:10}")
        self.stdout.write(f"{'place':32}{'judged':>8}{'real':>6}{'not real':>10}")
        for place, (real, wrong) in sorted(by_place.items()):
            self.stdout.write(f"{place:32}{real + wrong:8}{real:6}{wrong:10}")

"""Both extractors on stored mails, before anyone switches ``ioc.extractor``. Reads only."""
import json
import logging
import tempfile
from collections import Counter

from django.core.management.base import BaseCommand

from ioc_extract import store
from url_process.url_utils.url_unwrap import unwrap_url

logger = logging.getLogger(__name__)
TYPES = ("url", "domain", "ip", "hash", "mail")


def stored_mails(limit):
    """The raw messages of the newest stored mails."""
    from connectors.contrib.attachment_checks.source import read_eml
    from mail_feeder.models import MailArchive

    for archive in MailArchive.objects.select_related("archive", "mail").order_by("-pk")[:limit]:
        try:
            raw = read_eml(archive)
        except Exception as exc:  # noqa: BLE001  # one missing object must not end the comparison
            logger.warning("mail %s not read (%s)", archive.mail_id, type(exc).__name__)
            continue
        if raw:
            yield raw


def analyzers_per_type():
    """How many analyzers one value of each type starts; empty when the engines cannot say."""
    from connectors import engines

    try:
        roles = engines._roles()
        counts = Counter()
        for name in engines.enabled_engines():
            connector = engines.registry.instantiate(name)
            for data_type in TYPES:
                counts[data_type] += len(engines.select_analyzers(
                    data_type, None, connector.catalog(data_type=data_type), roles))
        return dict(counts)
    except Exception as exc:  # noqa: BLE001
        logger.warning("analyzers not listed (%s)", type(exc).__name__)
        return {}


def _normal(data_type, value):
    return value if data_type == "url" else value.lower()


def old_values(raw):
    from mail_feeder.mail_utils.meioc import email_analysis
    from mail_feeder.utils.email_observables.services import EmailObservablesService

    with tempfile.NamedTemporaryFile(suffix=".eml") as handle:
        handle.write(raw)
        handle.flush()
        found = json.loads(email_analysis(handle.name, True, False, False, False))  # no SPF or DKIM: no network
    artifacts = []
    EmailObservablesService()._extract_basic_observables(found, artifacts)
    values = set()
    for artifact in artifacts:
        data = [artifact.data]
        if artifact.dataType == "url":  # the pipeline adds the targets of rewritten links
            data += unwrap_url(artifact.data)
        values.update((artifact.dataType, _normal(artifact.dataType, v)) for v in data)
    return values


class Command(BaseCommand):
    help = "Compare the old and new indicator extraction on stored mails. Changes nothing."

    def add_arguments(self, parser):
        parser.add_argument("--limit", type=int, default=50, help="newest mails to read (default 50)")
        parser.add_argument("--values", action="store_true", help="also print the values that differ")

    def handle(self, *args, **options):
        both, lost, gained, runs = Counter(), Counter(), Counter(), Counter()
        per_type, mails, failed = analyzers_per_type(), 0, 0
        for raw in stored_mails(options["limit"]):
            try:
                old = old_values(raw)
                result = store.run(raw)
                skipped = {(store.DATA_TYPES.get(f.kind), _normal(store.DATA_TYPES.get(f.kind), f.value))
                           for f in result.findings if f.reason == "allow-listed"}
                new = {(data_type, _normal(data_type, value)) for data_type, value, _ in store.artifacts(result)}
            except Exception as exc:  # noqa: BLE001
                logger.warning("mail not compared (%s)", type(exc).__name__)
                failed += 1
                continue
            mails += 1
            for counter, values, sign in ((both, old & new, 0), (lost, old - new, -1), (gained, new - old, 1)):
                for data_type, value in sorted(values):
                    counter[data_type] += 1
                    if (data_type, value) not in skipped:
                        runs[data_type] += sign * per_type.get(data_type, 0)
                    if options["values"] and sign:
                        self.stdout.write(f"  {'+' if sign > 0 else '-'} {data_type} {value}")
        self.stdout.write(f"{mails} mail(s) compared, {failed} failed")
        self.stdout.write(f"{'type':8}{'both':>7}{'only old':>10}{'only new':>10}{'analyzer runs':>15}")
        for data_type in TYPES:
            change = f"{runs[data_type]:+d}" if per_type else "unknown"
            self.stdout.write(f"{data_type:8}{both[data_type]:7}{lost[data_type]:10}{gained[data_type]:10}{change:>15}")

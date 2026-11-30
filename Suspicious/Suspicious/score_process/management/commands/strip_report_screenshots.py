"""Remove the base64 screenshot from the report_full of Lookyloo reports whose image is already in the
object store. Never strips a report whose stored image is missing. Idempotent."""
from django.core.management.base import BaseCommand

from common.storage import StoreError, get_store
from cortex_job.models import AnalyzerReport
from score_process.scoring.screenshots import lookyloo


class Command(BaseCommand):
    help = "Blank the base64 screenshot in report_full once the PNG is stored."

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true")
        parser.add_argument("--limit", type=int, default=None)

    def handle(self, *args, **opts):
        store = get_store()
        qs = (AnalyzerReport.objects
              .filter(analyzer__name__icontains="lookyloo").exclude(screenshot_key="")
              .order_by("id"))
        if opts["limit"]:
            qs = qs[:opts["limit"]]
        stripped = skipped = freed = 0
        for report in qs.iterator(chunk_size=200):
            new = lookyloo.strip(report.report_full)
            if new == report.report_full:
                continue
            try:
                store.stat(report.screenshot_bucket, report.screenshot_key)
            except StoreError:
                skipped += 1
                continue
            stripped += 1
            freed += len(lookyloo._b64_field(report.report_full) or "")
            if not opts["dry_run"]:
                report.report_full = new
                report.save(update_fields=["report_full"])
        verb = "would strip" if opts["dry_run"] else "stripped"
        self.stdout.write(f"{verb} {stripped}, {skipped} skipped (stored image not found), "
                          f"about {freed // 1024} KB freed")

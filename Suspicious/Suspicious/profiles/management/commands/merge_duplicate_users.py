import csv
import json

from django.core.management.base import BaseCommand, CommandError

from profiles import user_merge

FIELDS = ["pair", "identity", "canonical", "secondary", "action", "detail", "count", "status"]


class Command(BaseCommand):
    help = (
        "Merge the duplicate accounts of one person (the same address after case and the email.domain_aliases of settings.json) "
        "into the SSO account. A dry run unless --apply is given; the secondary is deactivated, never deleted."
    )

    def add_arguments(self, parser):
        parser.add_argument("--apply", action="store_true", help="do it, one transaction per pair (default: only list)")
        parser.add_argument("--dry-run", action="store_true", help="list what would be done (the default)")
        parser.add_argument("--identity", help="only this person (any of their addresses)")
        parser.add_argument("--limit", type=int, help="at most this many pairs")
        parser.add_argument("--check-directory", action="store_true",
                            help="skip a pair whose directory uid differs from the canonical account's id")
        parser.add_argument("--report", metavar="PATH", help="write every action to PATH (.csv, otherwise JSON)")

    def handle(self, *args, **opts):
        if opts["apply"] and opts["dry_run"]:
            raise CommandError("--apply and --dry-run cannot be used together")
        rows = user_merge.merge_all(apply=opts["apply"], identity=opts["identity"], limit=opts["limit"],
                                    check_directory=opts["check_directory"])
        self.stdout.write(self.style.WARNING("APPLIED" if opts["apply"] else "DRY RUN: nothing was changed. Use --apply to do it."))
        pairs = {r["pair"] for r in rows}
        for r in rows:
            who = f"{r['identity']}: {r['canonical'] or '-'} <- {r['secondary']}"
            self.stdout.write(f"[{r['status']:7}] {who} | {r['action']}" + (f" x{r['count']}" if r["count"] else "") + (f" | {r['detail']}" if r["detail"] else ""))
        failed = sum(1 for r in rows if r["status"] == "failed")
        skipped = sum(1 for r in rows if r["status"] == "skipped")
        self.stdout.write(f"{len(pairs)} group(s): {len(rows)} action(s), {skipped} skipped, {failed} failed.")
        if opts["report"]:
            with open(opts["report"], "w", newline="") as f:
                if opts["report"].lower().endswith(".csv"):
                    writer = csv.DictWriter(f, fieldnames=FIELDS)
                    writer.writeheader()
                    writer.writerows(rows)
                else:
                    json.dump(rows, f, indent=2, default=str)
            self.stdout.write(f"Report written to {opts['report']}")
        if failed:
            raise CommandError(f"{failed} pair(s) failed and were rolled back; see the report")

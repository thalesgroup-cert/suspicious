"""Run a workflow on labelled mails and print counts. Nothing is written to the database and nothing of a mail is shown."""
import hashlib
import json
import logging
import os
import warnings

from django.core.management.base import BaseCommand, CommandError

from case_handler.models import Case
from score_process import replay
from score_process.management.commands.score_replay import _rate_line
from workflows import measure
from workflows.checks import CHECKS
from workflows.models import Workflow, WorkflowChoice
from workflows.starter import HERE, SHIPPED, load

LABELS = ("Safe", "Unwanted", "Dangerous")
LEVELS = ("Safe", "Inconclusive", "Suspicious", "Dangerous")
NEVER_SAFE = ("A mail file's headers prove no sender (anyone can write them), so the workflow never answers Safe "
              "on mail files.")
NO_REPUTATION = "The reputation check is always skipped for mail files: no reports are stored for them."


def _definition() -> tuple[dict, str]:
    """The chosen workflow's published version, else the starter's, else the shipped file: nothing is published here."""
    choice = WorkflowChoice.objects.select_related("workflow__current").filter(subject="mail").first()
    if choice and choice.workflow.current and not choice.workflow.name.startswith(SHIPPED):
        version = choice.workflow.current
        return version.definition, f"{choice.workflow.name}, version {version.number}"
    workflow = Workflow.objects.filter(name="Starter mail").select_related("current").first()
    if workflow and workflow.current:
        source = f"published version {workflow.current.number}"
        if workflow.current.digest != hashlib.sha256((HERE / "mail.json").read_bytes()).hexdigest():
            source += ", which differs from the shipped starter file"
        return workflow.current.definition, source
    return load("mail"), "the shipped file"


def _case_rows(definition, layers, limit):
    labels = replay.analyst_labels()
    cases = Case.objects.filter(pk__in=labels).select_related("fileOrMail", "nonFileIocs").order_by("-id")
    mail_cases = [c for c in cases if replay.road_of(c) == "mail"]
    return [measure.case_row(c, labels[c.pk], definition, layers) for c in mail_cases[:limit or None]]


class Command(BaseCommand):
    help = ("Run the mail workflow on labelled mails, without keeping anything, and print counts only. "
            "Past mail cases are compared with today's own verdict. " + f"{NEVER_SAFE} {NO_REPUTATION}")

    def add_arguments(self, parser):
        parser.add_argument("--cases", action="store_true", help="Past mail cases that have an analyst verdict.")
        parser.add_argument("--limit", type=int, default=0, help="With --cases: the newest N only.")
        parser.add_argument("--mails", action="append", default=[], metavar="DIR",
                            help="A directory of mail files, followed by its --label (repeatable).")
        parser.add_argument("--label", action="append", default=[], choices=LABELS,
                            help="The label of the --mails directory at the same position.")
        parser.add_argument("--layers", default="base,connector", help="Comma separated (default: %(default)s).")
        parser.add_argument("--json", metavar="FILE", help="Also write the counts to this file.")

    def handle(self, *args, **opts):
        layers = tuple(part.strip() for part in opts["layers"].split(",") if part.strip())
        known = {check.layer for check in CHECKS.values()}
        if not layers or set(layers) - known:
            raise CommandError(f"--layers takes: {', '.join(sorted(known))}")
        if opts["limit"] < 0:
            raise CommandError("--limit takes 0 (all) or more")
        if len(opts["mails"]) != len(opts["label"]):
            raise CommandError("give one --label for each --mails")
        if not (opts["cases"] or opts["mails"]):
            raise CommandError("give --cases, or --mails DIR --label LABEL")
        if not all(os.path.isdir(d) for d in opts["mails"]):
            raise CommandError("--mails takes a directory")

        definition, source = _definition()
        sets = {}
        # a log line or a warning about a hostile mail may quote it
        logging.disable(logging.CRITICAL)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                if opts["cases"]:
                    sets["cases"] = _case_rows(definition, layers, opts["limit"])
                for n, (directory, label) in enumerate(zip(opts["mails"], opts["label"]), 1):
                    name = f"files {n} ({label})"
                    sets[name] = list(measure.directory_rows(name, label, directory, definition, layers))
        finally:
            logging.disable(logging.NOTSET)

        summaries = measure.summarise([row for rows in sets.values() for row in rows], sets)
        self.stdout.write(f"workflow: {source}\nlayers: {', '.join(layers)}")
        for name, summary in summaries.items():
            self.report(name, summary)
        if opts["json"]:
            with open(opts["json"], "w", encoding="utf-8") as fh:
                json.dump({"workflow": source, "layers": layers, "sets": summaries}, fh, indent=2)

    def report(self, name, summary):
        w = self.stdout.write
        w(f"\n=== {name}: read {summary['read']}, failed {summary['failed']} ===")
        for reason, n in sorted(summary["errors"].items()):
            w(f"  failed, {reason}: {n}")
        w(f"  {summary['with_failed_checks']} mails with a failed check")
        w(f"  {summary['with_cut_headers']} mails with a header cut to its cap")
        if name != "cases":
            w(NEVER_SAFE)
            w(NO_REPUTATION)
        self.verdicts("workflow", summary["workflow"])
        if today := summary.get("today"):
            self.verdicts("workflow, same cases as today's", summary["workflow_same_cases"])
            self.verdicts("today's verdict", today)
            w(f"  {today['without']} cases without a verdict of today, left out of this comparison")
        w("deciding rules:")
        for rule, n in sorted(summary["rules"].items(), key=lambda x: (-x[1], x[0])):
            w(f"  {rule}: {n}")
        w("facts, in how many mails of each label:")
        for key, labels in summary["facts"].items():
            w(f"  {key}: {', '.join(f'{label} {n}' for label, n in sorted(labels.items()))}")

    def verdicts(self, title, v):
        w = self.stdout.write
        levels = [*LEVELS, *sorted({lv for row in v["matrix"].values() for lv in row} - set(LEVELS))]
        w(f"{title} ({v['n']} mails), label by level:")
        w("  " + "label".ljust(14) + "".join(lv.rjust(14) for lv in levels))
        for label, row in sorted(v["matrix"].items()):
            w("  " + label.ljust(14) + "".join(str(row.get(lv, 0)).rjust(14) for lv in levels))
        w(_rate_line("Dangerous called Safe", v["dangerous_called_safe"]))
        w(_rate_line("Safe called Dangerous", v["safe_called_dangerous"]))
        w(_rate_line("Inconclusive", v["inconclusive"]))

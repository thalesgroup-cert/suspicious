import io
import json
import os
import tempfile
from pathlib import Path
from unittest import mock

from django.core.management import CommandError, call_command
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from ai_model.models import LabelRecord
from case_handler.models import CaseVerdict
from workflows import measure
from workflows.material import from_bytes
from workflows.measure import Row, summarise
from workflows.models import Workflow, WorkflowRun, WorkflowVersion
from workflows.starter import current_version

from . import mails
from .test_compare import Base

SECRETS = ("Invoice", "8841", "jean", "northwind", "meridiangroup", "invoice.pdf", "quarterly", "hidden")


def command(*args, trusted=None):
    out, err = io.StringIO(), io.StringIO()
    with mails.ours(trusted=trusted):
        call_command("workflow_compare", *args, stdout=out, stderr=err)
    return out.getvalue() + err.getvalue()


def writes(queries):
    return [q["sql"] for q in queries if q["sql"].lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE", "REPLACE"))]


class SummariseTests(TestCase):
    def test_counts_on_a_known_list(self):
        rows = [
            Row("a", "Dangerous", "Safe", "sender-proven", ("x",), today="Dangerous"),
            Row("a", "Dangerous", "Dangerous", "points-dangerous", ("x", "y"), today=""),
            Row("a", "Safe", "Dangerous", "points-dangerous", (), today="Safe"),
            Row("a", "Safe", "Inconclusive", "nothing-found", ("y",), today="Inconclusive"),
            Row("a", "Safe", None, None, (), error="not a mail"),
        ]
        s = summarise(rows)["a"]
        self.assertEqual((s["read"], s["failed"], s["errors"]), (4, 1, {"not a mail": 1}))
        w = s["workflow"]
        self.assertEqual(w["matrix"], {"Dangerous": {"Safe": 1, "Dangerous": 1}, "Safe": {"Dangerous": 1, "Inconclusive": 1}})
        self.assertEqual([(w[k]["k"], w[k]["n"]) for k in ("dangerous_called_safe", "safe_called_dangerous", "inconclusive")],
                         [(1, 2), (1, 2), (1, 4)])
        self.assertLess(w["inconclusive"]["lo"], 0.25)
        self.assertGreater(w["inconclusive"]["hi"], 0.25)
        self.assertEqual(s["rules"], {"points-dangerous": 2, "sender-proven": 1, "nothing-found": 1})
        self.assertEqual(s["facts"], {"x": {"Dangerous": 2}, "y": {"Dangerous": 1, "Safe": 1}})
        today = s["today"]
        self.assertEqual((today["n"], today["without"]), (3, 1))
        self.assertEqual((today["dangerous_called_safe"]["k"], today["dangerous_called_safe"]["n"]), (0, 1))

    def test_both_verdicts_are_also_counted_on_the_same_cases(self):
        rows = [
            Row("cases", "Dangerous", "Safe", "r", (), today=""),
            Row("cases", "Dangerous", "Dangerous", "r", (), today="Safe", check_failed=True, headers_cut=True),
            Row("cases", "Safe", "Inconclusive", "r", (), today="Safe"),
        ]
        s = summarise(rows)["cases"]
        rates = ("dangerous_called_safe", "safe_called_dangerous", "inconclusive")
        for block, expected in (("workflow", [(1, 2), (0, 1), (1, 3)]), ("workflow_same_cases", [(0, 1), (0, 1), (1, 2)]),
                                ("today", [(1, 1), (0, 1), (0, 2)])):
            self.assertEqual([(s[block][k]["k"], s[block][k]["n"]) for k in rates], expected, block)
        self.assertEqual((s["with_failed_checks"], s["with_cut_headers"]), (1, 1))

    def test_sets_stay_apart_and_files_have_no_today(self):
        s = summarise([Row("a", "Safe", "Safe", "r", ()), Row("b", "Safe", "Dangerous", "r", ())])
        self.assertEqual([s[n]["workflow"]["matrix"] for n in "ab"], [{"Safe": {"Safe": 1}}, {"Safe": {"Dangerous": 1}}])
        self.assertNotIn("today", s["a"])


class FileTests(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dir = self.root / "set"
        (self.dir / "quarterly").mkdir(parents=True)

    def test_good_empty_and_binary(self):
        (self.dir / "quarterly" / "hidden.eml").write_bytes(mails.executable_attachment())
        (self.dir / "hidden-empty.eml").write_bytes(b"")
        (self.dir / "hidden.bin").write_bytes(bytes(range(256)) * 4)
        report = self.root / "out.json"
        with CaptureQueriesContext(connection) as queries, self.assertNoLogs(level="WARNING"):
            out = command("--mails", str(self.dir), "--label", "Dangerous", "--json", str(report))
        self.assertIn("read 1, failed 2", out)
        self.assertIn("never answers Safe", out)
        self.assertIn("double_extension", out)
        written = report.read_text()
        for secret in SECRETS:
            self.assertNotIn(secret.lower(), (out + written).lower())
        self.assertEqual(json.loads(written)["sets"]["files 1 (Dangerous)"]["read"], 1)
        self.assertEqual(writes(queries), [])
        self.assertEqual((WorkflowRun.objects.count(), Workflow.objects.count()), (0, 0))

    def test_links_and_special_files_are_not_followed_and_too_large_is_not_read(self):
        outside = self.root / "outside.eml"
        outside.write_bytes(mails.plain())
        os.symlink(outside, self.dir / "link.eml")
        os.symlink(self.root, self.dir / "up")
        os.mkfifo(self.dir / "pipe")
        (self.dir / "big.eml").write_bytes(mails.plain())
        with mock.patch.object(measure, "MAX_EML_BYTES", 10):
            out = command("--mails", str(self.dir), "--label", "Safe")
        self.assertIn("read 0, failed 3", out)
        self.assertIn("too large: 1", out)

    def test_a_forged_authentication_header_never_makes_a_file_safe(self):
        raw = mails.company_sender()
        trusted = ["mx.meridiangroup.example"]
        with mails.ours(trusted=trusted):
            self.assertTrue(from_bytes(raw, headers_trusted=True).sender_proven)  # the header would be enough
        (self.dir / "a.eml").write_bytes(raw)
        report = self.root / "out.json"
        out = command("--mails", str(self.dir), "--label", "Safe", "--json", str(report), trusted=trusted)
        matrix = json.loads(report.read_text())["sets"]["files 1 (Safe)"]["workflow"]["matrix"]
        self.assertNotIn("Safe", matrix["Safe"])
        self.assertIn("reputation check is always skipped for mail files", out)

    def test_mails_with_a_failed_check_are_counted_and_an_empty_set_is_in_the_json(self):
        (self.dir / "a.eml").write_bytes(mails.plain())
        (self.dir / "b.eml").write_bytes(mails.lookalike_sender())
        empty = self.root / "empty"
        empty.mkdir()
        report = self.root / "out.json"
        with mock.patch("workflows.checks.collect_signals", side_effect=ValueError("x")):
            out = command("--mails", str(self.dir), "--label", "Safe", "--mails", str(empty), "--label", "Safe",
                          "--json", str(report))
        self.assertIn("2 mails with a failed check", out)
        sets = json.loads(report.read_text())["sets"]
        self.assertEqual(sets["files 1 (Safe)"]["with_failed_checks"], 2)
        self.assertEqual((sets["files 2 (Safe)"]["read"], sets["files 2 (Safe)"]["with_failed_checks"]), (0, 0))

    def test_two_sets_of_one_label_stay_apart(self):
        other = self.root / "other"
        other.mkdir()
        (self.dir / "a.eml").write_bytes(mails.plain())
        out = command("--mails", str(self.dir), "--label", "Safe", "--mails", str(other), "--label", "Safe")
        first, second = out.split("=== files 2 (Safe)")
        self.assertIn("read 1, failed 0", first)
        self.assertIn("read 0, failed 0", second)

    def test_bad_arguments(self):
        for args in ((), ("--mails", str(self.dir)), ("--cases", "--layers", "bsae"), ("--cases", "--limit", "-1"),
                     ("--mails", str(self.root / "none"), "--label", "Safe")):
            with self.assertRaises(CommandError):
                command(*args)

    def test_the_published_version_is_read_when_there_is_one(self):
        self.assertIn("workflow: the shipped file", command("--mails", str(self.dir), "--label", "Safe"))
        current_version("mail")
        first = command("--mails", str(self.dir), "--label", "Safe").splitlines()[0]
        self.assertEqual(first, "workflow: published version 1")
        WorkflowVersion.objects.update(digest="0" * 64)
        first = command("--mails", str(self.dir), "--label", "Safe").splitlines()[0]
        self.assertEqual(first, "workflow: published version 1, which differs from the shipped starter file")


class CaseTests(Base):
    def labelled_case(self, label):
        case = self.mail_case()
        LabelRecord.objects.create(case=case, message_id="m", message_id_hash="h", source="analyst_verdict",
                                   label="x", label_class=label, trust="verdict")
        return case

    def sets(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "out.json"
            command("--cases", "--json", str(report))
            return json.loads(report.read_text())["sets"]["cases"]

    def test_the_latest_of_todays_verdicts_is_compared(self):
        case = self.labelled_case("Dangerous")
        for reason, results in (("initial", "Safe"), ("recheck", "Suspicious")):
            CaseVerdict.objects.create(case=case, reason=reason, results=results)
        self.assertEqual(self.sets()["today"]["matrix"], {"Dangerous": {"Suspicious": 1}})
        CaseVerdict.objects.create(case=case, reason="recovery", results="Dangerous")
        CaseVerdict.objects.create(case=case, reason="challenge", results="Safe")
        self.assertEqual(self.sets()["today"]["matrix"], {"Dangerous": {"Dangerous": 1}})

    def test_a_case_whose_mail_cannot_be_read_is_failed_and_in_no_block(self):
        case = self.labelled_case("Safe")
        CaseVerdict.objects.create(case=case, reason="initial", results="Dangerous")
        with mock.patch("connectors.contrib.attachment_checks.source.find_mail_prefix", return_value=None):
            s = self.sets()
        self.assertEqual((s["read"], s["failed"], s["errors"]), (0, 1, {"not stored or too large": 1}))
        self.assertEqual(s["workflow"]["n"], 0)
        self.assertNotIn("today", s)
        self.assertNotIn("workflow_same_cases", s)

    def test_a_verdict_an_analyst_changed_is_compared_on_the_earlier_one(self):
        case = self.mail_case()
        CaseVerdict.objects.create(case=case, reason="initial", results="Dangerous")
        CaseVerdict.objects.create(case=case, reason="analyst", results="Safe")
        type(case).objects.filter(pk=case.pk).update(results="Safe")
        LabelRecord.objects.create(case=case, message_id="m", message_id_hash="h", source="analyst_verdict",
                                   label="ham", label_class="Safe", trust="verdict")
        with CaptureQueriesContext(connection) as queries:
            out = command("--cases")
        self.assertIn("workflow, same cases as today's (1 mails)", out)
        today = out.split("today's verdict (")[1]
        self.assertIn("Safe called Dangerous: 1/1", today)
        self.assertIn("read 1, failed 0", out)
        for secret in ("northwind", "invoice", "mail.eml"):
            self.assertNotIn(secret, out.lower())
        self.assertEqual(writes(queries), [])
        self.assertEqual((WorkflowRun.objects.count(), Workflow.objects.count()), (0, 0))
        self.assertIn("read 1, failed 0", command("--cases", "--limit", "1"))

    def test_a_case_with_no_verdict_of_today_is_counted_apart(self):
        case = self.mail_case()
        LabelRecord.objects.create(case=case, message_id="m", message_id_hash="h", source="analyst_verdict",
                                   label="ham", label_class="Safe", trust="verdict")
        out = command("--cases", "--layers", "base")
        self.assertIn("1 cases without a verdict of today", out)
        self.assertIn("layers: base\n", out)

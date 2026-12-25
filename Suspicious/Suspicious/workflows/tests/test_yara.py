"""The YARA check. Every sample is made up."""
import io
import os
import tempfile
import zipfile
from pathlib import Path
from unittest import mock

import yara
from django.test import TestCase, override_settings

from workflows.checks import CHECKS, DONE, FAILED, NOTHING, SKIPPED
from workflows.material import from_bytes
from workflows.yara_scan import load

from . import mails

SMUGGLING = """<html><script>var b = atob(data); var f = new Blob([b]);
a.href = URL.createObjectURL(f); a.download = "invoice.iso"; a.click();</script></html>"""
FORM = '<form method="post" action="https://collect.example.com/p"><input type="password" name="p"></form>'
MACRO = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 64 + b"_VBA_PROJECT\0AutoOpen\0"
PROGRAM = b"MZ" + b"\0" * 64
MARKER = 'rule marker { meta: points = 7 strings: $a = "zebra-marker" condition: $a }'


def mail(*files, body="hello"):
    msg = mails._message(body=body)
    for name, data in files:
        msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return msg.as_bytes()


def zipped(name, data):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(name, data)
    return out.getvalue()


class YaraTests(TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        override = override_settings(YARA_RULES_DIR=folder.name)
        override.enable()
        self.addCleanup(override.disable)

    def rule(self, name, text):
        (self.folder / name).write_text(text)

    def run_check(self, raw, shipped=True):
        with mails.ours(), mock.patch("workflows.yara_scan.shipped_on", return_value=shipped):
            return CHECKS["base.yara"].run(from_bytes(raw))

    def matched(self, results):
        return {(r.item.label, r.detail): r.outputs["points"] for r in results if r.status == DONE and r.outputs["matches"]}

    def test_each_shipped_rule_matches_its_sample(self):
        for name, data, rule in (("page.html", SMUGGLING.encode(), "html_smuggling"),
                                 ("page.html", FORM.encode(), "password_form"),
                                 ("old.doc", MACRO, "office_auto_macro"),
                                 ("invoice.pdf.exe", PROGRAM, "program_named_as_document")):
            found = self.matched(self.run_check(mail((name, data))))
            self.assertEqual([detail for label, detail in found if label == "attachment 1"], [f"shipped/{rule}"], rule)

    def test_ordinary_files_match_nothing(self):
        results = self.run_check(mail(("report.pdf", b"%PDF-1.4 text"), ("setup.exe", PROGRAM),
                                      ("a.html", b'<form action="/search"><input type="password"></form>'),
                                      ("b.doc", MACRO.replace(b"AutoOpen", b"Module1x"))))
        self.assertEqual(self.matched(results), {})
        self.assertEqual({r.status for r in results}, {DONE})

    def test_a_folder_rule_with_its_points_on_a_body_and_inside_an_archive(self):
        self.rule("mine.yar", MARKER)
        results = self.run_check(mail(("a.zip", zipped("in.txt", "zebra-marker")), body="a zebra-marker here"))
        self.assertEqual(self.matched(results), {("attachment 1", "folder/marker"): 7, ("text body", "folder/marker"): 7})
        self.assertNotIn("zebra-marker", repr([(r.detail, r.outputs, r.facts) for r in results]))

    def test_default_and_bounded_points(self):
        self.rule("mine.yar", 'rule plain { condition: true } rule big { meta: points = 99 condition: true }')
        [result] = [r for r in self.run_check(mail(), shipped=False) if r.status == DONE]
        self.assertEqual({f.points for f in result.facts}, {4, 15})

    def test_a_broken_file_is_failed_and_the_others_still_load(self):
        self.rule("bad.yar", "rule broken {")
        self.rule("inc.yar", 'include "/etc/hostname"')
        self.rule("mine.yar", MARKER)
        results = self.run_check(mail(body="zebra-marker"))
        self.assertIn(("text body", "folder/marker"), self.matched(results))
        [failed] = [r for r in results if r.status == FAILED]
        self.assertIn("bad.yar", failed.detail)
        self.assertIn("inc.yar", failed.detail)

    def test_a_cortex_index_file_is_passed_over(self):
        self.rule("index.yar", '// all\ninclude "./mine.yar"\n')
        self.rule("mine.yar", MARKER)
        sources, broken = load()
        self.assertEqual((broken, len([s for s, _ in sources if s == "folder"])), ([], 1))

    def test_a_changed_file_is_read_again(self):
        self.rule("mine.yar", MARKER)
        self.assertTrue(self.matched(self.run_check(mail(body="zebra-marker"), shipped=False)))
        self.rule("mine.yar", MARKER.replace("zebra-marker", "other-word-here"))
        os.utime(self.folder / "mine.yar", ns=(1, 1))
        self.assertFalse(self.matched(self.run_check(mail(body="zebra-marker"), shipped=False)))

    def test_no_rules_is_skipped_and_an_empty_mail_is_nothing(self):
        self.assertEqual([r.status for r in self.run_check(mail(), shipped=False)], [SKIPPED])
        self.assertEqual([r.status for r in self.run_check(mails._message(body="").as_bytes())], [NOTHING])

    def test_timeout_large_file_and_shut_archive_are_failed(self):
        self.rule("mine.yar", MARKER)
        with mock.patch("workflows.yara_scan.match", side_effect=yara.TimeoutError("zebra")):
            results = self.run_check(mail(body="hello"))
        self.assertEqual({r.status for r in results}, {FAILED})
        big = self.run_check(mail(("big.bin", b"a" * (10 * 1024 * 1024 + 1))))
        self.assertIn(("attachment 1", FAILED), [(r.item.label, r.status) for r in big if r.item])
        shut = self.run_check(mail(("x.7z", b"7z\xbc\xaf\x27\x1c" + b"\0" * 32)))
        self.assertIn(("attachment 1", FAILED), [(r.item.label, r.status) for r in shut if r.item])

    def test_a_console_rule_logs_nothing(self):
        self.rule("mine.yar", 'import "console" rule talk { strings: $a = "zebra" condition: $a and console.log("zebra") }')
        with mock.patch("builtins.print") as printed:
            self.run_check(mail(body="zebra"), shipped=False)
        printed.assert_not_called()

"""What a run keeps: no words of the mail, no link query, no file name. Domains and hosts are kept for the analyst."""
from unittest import mock

from django.test import TestCase

from workflows.material import from_bytes
from workflows.runner import execute
from workflows.starter import load

from . import mails

MARK = "zqmarker"
CYRILLIC_A = "а"


def kept(raw, trusted=("mx.meridiangroup.example",)):
    """Every text a run stores: notes, details, item labels and the reason."""
    with mails.ours(trusted=list(trusted) if trusted else None), \
            mock.patch("workflows.material.get_deny_listed_domains_set", return_value=set()):
        record = execute(load("mail"), from_bytes(raw))
    texts = [record.verdict.reason]
    for step in record.steps:
        for result in step.results:
            texts += [f.note for f in result.facts] + [result.detail, result.item.label if result.item else ""]
    return texts


def leaks(texts, marker=MARK):
    return [t for t in texts if marker in t]


class StoredTextTests(TestCase):
    def test_words_of_the_subject_and_the_display_name_are_not_kept(self):
        word = f"p{CYRILLIC_A}ypal{MARK}"
        for raw in (mails._message(subject=f"{word} invoice").as_bytes(),
                    mails._message(frm=f"{word} <jean@northwind-supplies.example>").as_bytes()):
            texts = kept(raw)
            self.assertTrue(any("mixes alphabets" in t for t in texts))
            self.assertEqual(leaks(texts), [])

    def test_the_server_name_of_an_unverified_result_is_not_kept(self):
        msg = mails._message()
        msg["Authentication-Results"] = f"{MARK}.example; spf=fail; dmarc=fail header.from=northwind-supplies.example"
        texts = kept(msg.as_bytes(), trusted=None)
        self.assertTrue(any("not verified" in t for t in texts))
        self.assertEqual(leaks(texts), [])

    def test_a_link_keeps_its_host_and_path_not_its_query(self):
        raw = mails._message(body=f"see https://user:pw@northwind-supplies.example/r/x?email={MARK}@victim.example#{MARK}\n").as_bytes()
        texts = kept(raw)
        self.assertIn("https://northwind-supplies.example/r/x", texts)
        self.assertEqual(leaks(texts), [])
        self.assertEqual(leaks(texts, "pw@"), [])

    def test_an_attachment_is_kept_by_position_not_by_name(self):
        msg = mails._message()
        msg.add_attachment(b"MZ" + b"\0" * 50, maintype="application", subtype="octet-stream", filename=f"{MARK}.pdf.exe")
        texts = kept(msg.as_bytes())
        self.assertIn("attachment 1", texts)
        self.assertEqual(leaks(texts), [])

import time
from types import SimpleNamespace
from unittest import mock

from django.test import TestCase

from connectors.contrib.domain_intel.names import find_lookalike

from workflows import checks
from workflows.checks import CHECKS, DONE, FAILED
from workflows.material import MAX_EML_BYTES, from_bytes, from_case, value

from . import mails

MESSAGE_CHECKS = ("base.headers", "base.conversation", "base.attachments")


def from_stored(raw=None, error=None, targets=(), proven=False):
    """A case whose stored message is ``raw`` (or whose store raises ``error``)."""
    with mock.patch("workflows.material.mail_archive_for", return_value=object()), \
            mock.patch("workflows.material.read_eml", return_value=raw, side_effect=error), \
            mock.patch("workflows.material.collect_case_targets", return_value=list(targets)), \
            mock.patch("workflows.material.ai_may_be_overruled", return_value=proven):
        return from_case(SimpleNamespace(pk=7))


def run_all(material):
    return {key: check.run(material) for key, check in CHECKS.items() if not check.takes_block}


class ReadingTests(TestCase):
    def test_a_mail_that_cannot_be_read_fails_every_message_check(self):
        with mails.ours():
            cases = {
                "store unavailable": from_stored(error=ConnectionError("down")),
                "not stored or too large": from_stored(None),
            }
            big = from_bytes(b"x" * (MAX_EML_BYTES + 1))
        self.assertEqual(big.error, "not stored or too large")
        cases["over the limit"] = big
        for why, material in cases.items():
            with self.subTest(why), mails.ours():
                self.assertIsNone(material.msg)
                results = run_all(material)
                for key in MESSAGE_CHECKS:
                    self.assertEqual([(r.status, r.detail) for r in results[key]], [(FAILED, material.error)], key)
                self.assertIn(FAILED, [r.status for r in results["base.domains"]])
                self.assertEqual(checks.way_out(results["base.headers"]), "failed")

    def test_a_newsletter_is_capped_and_says_so(self):
        started = time.monotonic()
        with mails.ours():
            material = from_bytes(mails.newsletter(links=300))
            links = CHECKS["base.links"].run(material)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(len([i for i in material.items if i.type == "link"]), 20)
        self.assertEqual(material.left_out["link"], 280)
        self.assertLessEqual(len([i for i in material.items if i.type == "domain"]), 20)
        self.assertEqual(len(links), 20)
        self.assertTrue(all(len(i.label) <= 300 for i in material.items))

    def test_a_mail_with_thousands_of_hosts_is_bounded(self):
        started = time.monotonic()
        with mails.ours(), mock.patch("workflows.material.find_lookalike", wraps=find_lookalike) as judged:
            material = from_bytes(mails.newsletter(links=5000))
        self.assertLess(time.monotonic() - started, 5)
        self.assertLessEqual(judged.call_count, 200)  # only the first domains are scored to pick the worst
        self.assertEqual(material.left_out["link"], 4980)  # extraction stops early, what it skipped is counted
        self.assertGreater(material.left_out["domain"], 0)
        self.assertEqual(len([i for i in material.items if i.type == "domain"]), 20)

    def test_the_worst_links_are_kept(self):
        raw = mails.newsletter(links=40).replace(b"https://news39.", b"https://login.example.org@news39.")
        with mails.ours():
            material = from_bytes(raw)
        worst = [i for i in material.items if i.type == "link"][0]
        self.assertIn("@news39.", value(worst))
        self.assertEqual(worst.label, "https://news39.northwind-supplies.example/item/...")  # no user name kept

    def test_the_same_mail_gives_the_same_facts_from_a_case_and_a_file(self):
        raw = mails.lookalike_sender()
        url = "https://northwind-supplies.example/invoices/8841"
        with mails.ours():
            from_file = run_all(from_bytes(raw))
            stored = run_all(from_stored(raw, targets=[(SimpleNamespace(address=url), "url")]))
        for key in (*MESSAGE_CHECKS, "base.links"):
            self.assertEqual([(r.status, r.facts) for r in from_file[key]], [(r.status, r.facts) for r in stored[key]], key)
        sender = [r for r in from_file["base.domains"] if r.item is None]
        self.assertEqual(sender, [r for r in stored["base.domains"] if r.item is None])
        self.assertEqual([f.key for f in sender[0].facts], ["lookalike_characters"])
        self.assertTrue(sender[0].outputs["lookalike"])


class SenderTests(TestCase):
    def test_a_forged_company_sender_with_no_link_is_not_proven(self):
        with mails.ours(trusted=None):
            self.assertFalse(from_bytes(mails.company_sender()).sender_proven)
        with mails.ours(trusted=["gw.meridiangroup.example"]):
            self.assertFalse(from_bytes(mails.company_sender()).sender_proven)
        with mails.ours(trusted=["mx.meridiangroup.example"]):  # the control: our own gateway stamped it
            self.assertTrue(from_bytes(mails.company_sender(), headers_trusted=True).sender_proven)

    def test_trusted_ids_typed_as_one_string_trust_no_server(self):
        stamped_x = mails.company_sender(stamp="x")
        with mails.ours(trusted="mx.meridiangroup.example"):
            material = from_bytes(stamped_x, headers_trusted=True)
            origin = CHECKS["base.origin"].run(material)[0].outputs["origin"]
            self.assertFalse(from_bytes(mails.company_sender(), headers_trusted=True).sender_proven)
        self.assertFalse(material.sender_proven)
        self.assertEqual(origin, "unknown")

    def test_a_mail_file_does_not_prove_its_own_sender(self):
        # an uploader writes the headers of a file, the gateway stamp included
        with mails.ours(trusted=["mx.meridiangroup.example"]):
            self.assertFalse(from_bytes(mails.company_sender()).sender_proven)

    def test_a_case_whose_mail_cannot_be_read_is_not_proven(self):
        with mails.ours(trusted=["mx.meridiangroup.example"]):
            self.assertFalse(from_stored(None, proven=True).sender_proven)
            self.assertTrue(from_stored(mails.company_sender(), proven=True).sender_proven)

    def test_an_error_while_proving_is_not_proven(self):
        with mails.ours(trusted=["mx.meridiangroup.example"]), \
                mock.patch("workflows.material.authenticated_company_sender", side_effect=RuntimeError), \
                self.assertLogs("workflows", "WARNING"):
            self.assertFalse(from_bytes(mails.company_sender(), headers_trusted=True).sender_proven)

    def test_a_deny_list_error_fails_the_lists_check(self):
        with mails.ours(), mock.patch("workflows.material.get_deny_listed_domains_set", side_effect=RuntimeError):
            material = from_bytes(mails.plain())
            results = CHECKS["base.lists"].run(material)
        self.assertEqual([r.status for r in results], [FAILED])
        self.assertFalse(material.sender_proven)

    def test_a_deny_listed_host_is_named(self):
        with mails.ours(), mock.patch("workflows.material.get_deny_listed_domains_set",
                                      return_value={"northwind-supplies.example"}):
            results = CHECKS["base.lists"].run(from_bytes(mails.plain()))
        self.assertEqual(results[0].status, DONE)
        self.assertTrue(results[0].outputs["deny_listed"])
        self.assertIn("northwind-supplies.example", results[0].detail)

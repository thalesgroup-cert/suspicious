from unittest import mock

from django.test import TestCase

from workflows.checks import CHECKS, DONE, FAILED, NO_DATA
from workflows.material import from_bytes
from workflows.runner import execute
from workflows.starter import load

from . import mails

GATEWAY = "mx.meridiangroup.example"
CEO = "CEO <ceo@meridiangroup.example>"


def mail(frm=CEO, dmarc=(), reply_to="", stamp=GATEWAY) -> bytes:
    """One Authentication-Results per verdict in ``dmarc``, stamped by ``stamp``."""
    msg = mails._message(frm=frm, body="Please call me back today.\n")
    for verdict in dmarc:
        msg["Authentication-Results"] = f"{stamp}; dmarc={verdict} header.from=meridiangroup.example"
    if reply_to:
        msg["Reply-To"] = reply_to
    return msg.as_bytes()


def run(raw, trusted=(GATEWAY,)):
    with mails.ours(trusted=list(trusted) if trusted else None):
        return CHECKS["base.origin"].run(from_bytes(raw))


def found(raw, **kwargs):
    [result] = run(raw, **kwargs)
    return result.status, result.outputs.get("origin"), result.outputs.get("points"), [f.key for f in result.facts]


class OriginTests(TestCase):
    def test_another_domain_is_external(self):
        raw = mail(frm="Jean <jean@northwind-supplies.example>", dmarc=["fail"], reply_to="x@elsewhere.example")
        self.assertEqual(found(raw), (DONE, "external", 0, []))

    def test_a_trusted_pass_is_company(self):
        self.assertEqual(found(mail(dmarc=["pass"])), (DONE, "company", 0, []))

    def test_a_trusted_fail_is_company_spoofed(self):
        self.assertEqual(found(mail(dmarc=["fail"])), (DONE, "company_spoofed", 9, ["company_spoofed"]))

    def test_pass_and_fail_is_company_spoofed(self):
        for verdicts in (["pass", "fail"], ["fail", "pass"]):
            self.assertEqual(found(mail(dmarc=verdicts))[1], "company_spoofed", verdicts)

    def test_no_verdict_is_unknown(self):
        self.assertEqual(found(mail()), (DONE, "unknown", 0, []))

    def test_an_untrusted_fail_is_unknown_and_no_fact(self):
        self.assertEqual(found(mail(dmarc=["fail"], stamp="mx.attacker.example")), (DONE, "unknown", 0, []))

    def test_no_configured_server_is_unknown(self):
        for verdict in ("pass", "fail"):
            self.assertEqual(found(mail(dmarc=[verdict]), trusted=()), (DONE, "unknown", 0, []))

    def test_a_subdomain_of_a_company_domain_counts(self):
        raw = mail(frm="IT <it@mail.meridiangroup.example>", dmarc=["fail"])
        self.assertEqual(found(raw)[1], "company_spoofed")

    def test_a_company_address_beside_another_is_not_vouched_for(self):
        both = f"Jean <jean@northwind-supplies.example>, {CEO}"
        self.assertEqual(found(mail(frm=both, dmarc=["pass"]))[1], "unknown")
        self.assertEqual(found(mail(frm=both, dmarc=["fail"]))[1], "company_spoofed")

    def test_company_sender_with_replies_elsewhere(self):
        raw = mail(reply_to="ceo@northwind-supplies.example")
        self.assertEqual(found(raw), (DONE, "unknown", 4, ["company_reply_elsewhere"]))
        self.assertEqual(found(mail(reply_to="desk@help.meridiangroup.example"))[3], [])

    def test_no_from_is_no_data(self):
        self.assertEqual([(r.status, r.detail) for r in run(mails.no_from())], [(NO_DATA, "no From")])

    def test_a_signal_that_cannot_be_read_fails(self):
        for name in ("authentication_results", "envelope"):
            with mock.patch(f"connectors.contrib.mail_signals.signals.{name}", side_effect=ValueError("mail text")):
                self.assertEqual([(r.status, r.detail) for r in run(mail())], [(FAILED, "KeyError")], name)


class OriginRunTests(TestCase):
    def verdict(self, raw):
        with mails.ours(trusted=[GATEWAY]):
            record = execute(load("mail"), from_bytes(raw))
        return next(s for s in record.steps if s.block == "origin"), record.verdict

    def test_a_spoofed_company_mail_is_dangerous(self):
        step, verdict = self.verdict(mail(dmarc=["fail"]))
        self.assertEqual((step.way, verdict.level, verdict.points), ("done", "Dangerous", 15))

    def test_company_sender_with_replies_elsewhere_is_suspicious(self):
        _, verdict = self.verdict(mail(reply_to="ceo@northwind-supplies.example"))
        self.assertEqual((verdict.level, verdict.points), ("Suspicious", 6))

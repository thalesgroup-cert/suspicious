from types import SimpleNamespace
from unittest import mock

from django.test import TestCase

from workflows.checks import CHECKS, DONE, FAILED, NO_DATA
from workflows.material import from_bytes, from_case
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


def stamped(*values, **kwargs) -> bytes:
    """A company mail with these Authentication-Results, each written by our gateway."""
    raw = mail(**kwargs)
    return b"".join(f"Authentication-Results: {GATEWAY}; {v}\n".encode() for v in values) + raw


def run(raw, trusted=(GATEWAY,), gateway=True, **ours):
    """``gateway``: the header block came from our own gateway, as for a mail the feeder took in."""
    with mails.ours(trusted=list(trusted) if trusted else None, **ours):
        return CHECKS["base.origin"].run(from_bytes(raw, headers_trusted=gateway))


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

    def test_a_sibling_of_a_company_entry_is_not_the_company(self):
        company = frozenset({"meridian.onmicrosoft.com", "fr.meridiangroup.example"})
        for address in ("ceo@evil.onmicrosoft.com", "ceo@meridiangroup.example"):
            raw = mail(frm=f"CEO <{address}>", dmarc=["fail"])
            self.assertEqual(found(raw, company=company), (DONE, "external", 0, []), address)
        raw = mail(frm="CEO <ceo@meridian.onmicrosoft.com>", reply_to="ceo@evil.onmicrosoft.com")
        self.assertEqual(found(raw, company=company)[3], ["company_reply_elsewhere"])

    def test_a_result_written_in_the_senders_address_does_not_hide_a_fail(self):
        raw = stamped("dmarc=fail header.from=meridiangroup.example; spf=pass smtp.mailfrom=dmarc=pass@evil.example")
        self.assertEqual(found(raw)[1], "company_spoofed")

    def test_a_result_written_in_the_senders_address_is_no_pass(self):
        for value in ("dmarc=none header.from=meridiangroup.example; spf=pass smtp.mailfrom=dmarc=pass@evil.example",
                      'spf=pass smtp.mailfrom="x;dmarc=pass"@evil.example; dmarc=none header.from=meridiangroup.example',
                      "spf=pass smtp.mailfrom=dmarc=pass@evil.example"):
            self.assertEqual(found(stamped(value))[1], "unknown", value)
        raw = stamped("dmarc=pass header.from=meridiangroup.example; spf=pass smtp.mailfrom=dmarc=fail@evil.example")
        self.assertEqual(found(raw)[1], "company")

    def test_a_repeated_dmarc_in_one_header_counts_by_its_worst(self):
        raw = stamped("dmarc=pass header.from=meridiangroup.example; dmarc=fail header.from=meridiangroup.example")
        self.assertEqual(found(raw)[1], "company_spoofed")

    def test_a_pass_for_another_domain_is_no_pass(self):
        self.assertEqual(found(stamped("dmarc=pass header.from=evil.example"))[1], "unknown")

    def test_an_uploaded_file_does_not_prove_its_origin(self):
        self.assertEqual(found(mail(dmarc=["pass"]), gateway=False), (DONE, "unknown", 0, []))
        self.assertEqual(found(mail(dmarc=["fail"]), gateway=False)[1], "company_spoofed")

    def test_a_case_uploaded_on_the_web_does_not_prove_its_origin(self):
        for bucket, origin in (("", "unknown"), ("reported-mails", "company")):
            with mails.ours(trusted=[GATEWAY]), \
                    mock.patch("workflows.material.mail_archive_for", return_value=SimpleNamespace(bucket_name=bucket)), \
                    mock.patch("workflows.material.read_eml", return_value=mail(dmarc=["pass"])), \
                    mock.patch("workflows.material.collect_case_targets", return_value=[]), \
                    mock.patch("workflows.material.ai_may_be_overruled", return_value=False):
                [result] = CHECKS["base.origin"].run(from_case(SimpleNamespace(pk=7)))
            self.assertEqual(result.outputs["origin"], origin, bucket)

    def test_every_reply_to_address_and_header_counts(self):
        ours_first = mail(reply_to="ceo@meridiangroup.example, x@northwind-supplies.example")
        second_header = b"Reply-To: ceo@meridiangroup.example\n" + mail(reply_to="x@northwind-supplies.example")
        for raw in (ours_first, second_header):
            self.assertEqual(found(raw)[3], ["company_reply_elsewhere"])

    def test_a_from_that_cannot_be_read_is_failed(self):
        for value in (b"<<<>>>", b"ceo", b""):
            raw = b"From: " + value + b"\n" + mails.no_from()
            self.assertEqual([(r.status, r.detail) for r in run(raw)], [(FAILED, "From could not be read")], value)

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

    def test_results_that_cannot_be_read_fail(self):
        with mock.patch("workflows.checks.trusted_ids", side_effect=ValueError("mail text")):
            self.assertEqual([(r.status, r.detail) for r in run(mail())], [(FAILED, "ValueError")])


class OriginRunTests(TestCase):
    def verdict(self, raw):
        with mails.ours(trusted=[GATEWAY]):
            record = execute(load("mail"), from_bytes(raw, headers_trusted=True))
        return next(s for s in record.steps if s.block == "origin"), record.verdict

    def test_a_spoofed_company_mail_is_dangerous(self):
        step, verdict = self.verdict(mail(dmarc=["fail"]))
        self.assertEqual((step.way, verdict.level, verdict.points), ("done", "Dangerous", 15))

    def test_company_sender_with_replies_elsewhere_is_suspicious(self):
        _, verdict = self.verdict(mail(reply_to="ceo@northwind-supplies.example"))
        self.assertEqual((verdict.level, verdict.points), ("Suspicious", 6))

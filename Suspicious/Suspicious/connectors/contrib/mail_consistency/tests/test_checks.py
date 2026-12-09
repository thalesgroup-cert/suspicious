from email.message import EmailMessage

from django.test import SimpleTestCase

from connectors.contrib.mail_consistency import checks
from connectors.contrib.mail_consistency.directory import Lookup
from connectors.contrib.mail_consistency.thread import Participant


def people(*addresses, role="from"):
    return [Participant("", a, role) for a in addresses]


def keys(facts):
    return [f.key for f in facts]


class ThreadLookalikeTest(SimpleTestCase):
    def test_the_same_name_on_another_extension(self):
        facts = checks.thread_lookalike("jean@northwind-supplies.com", people("jean@northwind-supplies.example"))
        self.assertEqual(keys(facts), ["thread_lookalike"])
        self.assertIn("northwind-supplies.com", facts[0].note)
        self.assertIn("northwind-supplies.example", facts[0].note)

    def test_another_extension_counts_for_less_than_a_look_alike(self):
        tld = checks.thread_lookalike("jean@northwind-supplies.com", people("jean@northwind-supplies.example"))[0]
        chars = checks.thread_lookalike("jean@northwind-suppl1es.example", people("jean@northwind-supplies.example"))[0]
        self.assertLess(tld.points, chars.points)

    def test_look_alike_characters_and_a_letter_off(self):
        for sender in ("jean@northwind-suppl1es.example", "jean@northwind-suppiies.example", "jean@northwind-suplies.example"):
            with self.subTest(sender=sender):
                self.assertEqual(keys(checks.thread_lookalike(sender, people("jean@northwind-supplies.example"))), ["thread_lookalike"])

    def test_any_role_of_a_quoted_participant_counts(self):
        for role in ("from", "to", "cc", "author"):
            with self.subTest(role=role):
                self.assertEqual(keys(checks.thread_lookalike("x@northwind-suppl1es.example", people("a@northwind-supplies.example", role=role))),
                                 ["thread_lookalike"])

    def test_the_conversations_own_domain_is_not_a_look_alike(self):
        self.assertEqual(checks.thread_lookalike("jean@northwind-supplies.example", people("sam@northwind-supplies.example")), [])
        self.assertEqual(checks.thread_lookalike("jean@mail.northwind-supplies.example", people("sam@northwind-supplies.example")), [])

    def test_a_sender_whose_domain_is_among_the_participants_is_left_alone(self):
        # both near-identical domains really took part: nothing says which one is the intruder
        self.assertEqual(checks.thread_lookalike("a@northwind-supplies.com", people("b@northwind-supplies.example", "c@northwind-supplies.com")), [])

    def test_unrelated_domains_and_no_history(self):
        self.assertEqual(checks.thread_lookalike("jean@contoso-trading.example", people("sam@northwind-supplies.example")), [])
        self.assertEqual(checks.thread_lookalike("jean@northwind-supplies.com", []), [])
        self.assertEqual(checks.thread_lookalike("", people("sam@northwind-supplies.example")), [])
        self.assertEqual(checks.thread_lookalike("not-an-address", people("sam@northwind-supplies.example")), [])

    def test_short_names_are_too_common_to_judge(self):
        self.assertEqual(checks.thread_lookalike("jean@abc.com", people("sam@abc.example")), [])

    def test_two_participants_look_alike_give_one_fact(self):
        facts = checks.thread_lookalike("x@northwind-suppl1es.example", people("a@northwind-supplies.example", "b@northwind-supplies.example"))
        self.assertEqual(len(facts), 1)


class ReplyToLookalikeTest(SimpleTestCase):
    def test_a_reply_to_that_imitates_the_senders_domain(self):
        facts = checks.reply_to_lookalike("billing@acme-supplies.example", ["billing@acme-suppl1es.example"], [])
        self.assertEqual(keys(facts), ["reply_to_lookalike"])
        self.assertIn("acme-suppl1es.example", facts[0].note)

    def test_a_reply_to_that_imitates_a_quoted_participant(self):
        facts = checks.reply_to_lookalike("jean.dupont@gmail.com", ["jean@vendorcorp-group.example"], people("sam@vendorcorp-gruop.example"))
        self.assertEqual(keys(facts), ["reply_to_lookalike"])

    def test_the_same_domain_or_an_unrelated_one_is_not_a_look_alike(self):
        self.assertEqual(checks.reply_to_lookalike("a@acme-supplies.example", ["b@acme-supplies.example"], []), [])
        self.assertEqual(checks.reply_to_lookalike("a@acme-supplies.example", ["b@contoso-trading.example"], []), [])

    def test_a_reply_to_that_is_itself_a_conversation_member_is_normal(self):
        self.assertEqual(checks.reply_to_lookalike("a@acme-supplies.example", ["b@acme-suppl1es.example"], people("c@acme-suppl1es.example")), [])

    def test_no_reply_to_and_several_on_one_domain(self):
        self.assertEqual(checks.reply_to_lookalike("a@acme-supplies.example", [], []), [])
        facts = checks.reply_to_lookalike("a@acme-supplies.example", ["b@acme-suppl1es.example", "c@acme-suppl1es.example"], [])
        self.assertEqual(len(facts), 1)


def message(frm, reply_to=None, body="", threaded=True):
    msg = EmailMessage()
    msg["From"] = frm
    msg["To"] = "Sam Whitfield <sam.whitfield@meridian.example>"
    if threaded:  # a real reply carries thread headers
        msg["In-Reply-To"] = "<8841@northwind-supplies.example>"
    if reply_to:
        msg["Reply-To"] = reply_to
    msg.set_content(body)
    return msg


HIJACK = """Hi Sam, please use the new account below for the March payment.

From: Jean Dupont <jean.dupont@northwind-supplies.example>
Sent: Thursday, December 3, 2026 10:15 AM
To: Sam Whitfield <sam.whitfield@meridian.example>
Subject: Invoice 8841

Hello Sam, the invoice is attached."""


class EvaluateTest(SimpleTestCase):
    def test_a_hijack_from_a_look_alike_domain_with_the_history_pasted_in(self):
        facts = checks.evaluate(message("Jean Dupont <jean.dupont@northwind-suppl1es.example>", body=HIJACK))
        self.assertEqual(keys(facts), ["thread_lookalike"])

    def test_a_hijack_that_also_pastes_a_history_without_thread_headers_gives_both_facts(self):
        facts = checks.evaluate(message("Jean Dupont <jean.dupont@northwind-suppl1es.example>", body=HIJACK, threaded=False))
        self.assertEqual(sorted(keys(facts)), ["fake_history", "thread_lookalike"])

    def test_the_look_alike_may_sit_only_in_the_reply_to(self):
        facts = checks.evaluate(message("Jean Dupont <jean.dupont@northwind-supplies.example>", reply_to="jean.dupont@northwind-suppl1es.example", body=HIJACK))
        self.assertEqual(keys(facts), ["reply_to_lookalike"])

    def test_a_real_reply_from_the_real_domain_says_nothing(self):
        self.assertEqual(checks.evaluate(message("Jean Dupont <jean.dupont@northwind-supplies.example>", body=HIJACK)), [])

    def test_a_message_without_history_or_headers_says_nothing(self):
        self.assertEqual(checks.evaluate(message("Jean <jean@northwind-supplies.example>", body="Hello")), [])
        self.assertEqual(checks.evaluate(EmailMessage()), [])

    def test_points_count_once_per_group(self):
        facts = checks.thread_lookalike("x@northwind-suppl1es.example", people("a@northwind-supplies.example")) * 3
        self.assertEqual(checks.total(facts), checks.GROUP_CAPS["thread"])


PASTED = """Please see the thread below and confirm.

From: Jean Dupont <jean.dupont@northwind-supplies.example>
Sent: Thursday, December 3, 2026 10:15 AM
To: Sam Whitfield <sam.whitfield@meridian.example>
Subject: Invoice 8841

""" + "Hello Sam, the invoice for the March delivery is attached and payable within thirty days. " * 4


def thread_message(subject="Invoice 8841", body=PASTED, threaded=False, extra=None):
    msg = EmailMessage()
    msg["From"] = "Jean Dupont <jean.dupont@northwind-supplies.example>"
    msg["To"] = "Sam Whitfield <sam.whitfield@meridian.example>"
    msg["Subject"] = subject
    if threaded:
        msg["In-Reply-To"] = "<abc@northwind-supplies.example>"
    for k, v in (extra or {}).items():
        msg[k] = v
    msg.set_content(body)
    return msg


class FakeHistoryTest(SimpleTestCase):
    def test_a_pasted_header_block_with_no_thread_headers_and_no_prefix(self):
        facts = checks.evaluate(thread_message())
        self.assertEqual(keys(facts), ["fake_history"])
        self.assertEqual(facts[0].points, 6)

    def test_a_reply_prefix_makes_it_stronger(self):
        for subject in ("RE: Invoice 8841", "Re: Invoice", "R: Fattura 8841", "AW: Rechnung"):
            with self.subTest(subject=subject):
                self.assertEqual(checks.evaluate(thread_message(subject))[0].points, 8)

    def test_a_message_with_thread_headers_is_a_real_reply(self):
        self.assertEqual(checks.evaluate(thread_message(threaded=True)), [])
        self.assertEqual(checks.evaluate(thread_message(extra={"References": "<a@b.example>"})), [])

    def test_forwards_do_not_carry_thread_headers_and_are_left_alone(self):
        for subject in ("FW: Invoice", "Fwd: Invoice", "TR : Facture 8841", "I: Fattura", "RV: Factura", "WG: Rechnung"):
            with self.subTest(subject=subject):
                self.assertEqual(checks.evaluate(thread_message(subject)), [])
        marker = "FYI.\n\n---------- Forwarded message ---------\n" + PASTED.split("\n\n", 1)[1]
        self.assertEqual(checks.evaluate(thread_message(body=marker)), [])

    def test_a_long_new_text_above_a_short_quote_is_not_a_fake(self):
        body = ("A long answer. " * 40) + "\n\nFrom: Jean <jean@northwind-supplies.example>\nSent: Monday\nTo: Sam <sam@meridian.example>\nSubject: x\n\nok"
        self.assertEqual(checks.evaluate(thread_message(body=body)), [])

    def test_a_wrote_line_alone_is_not_enough(self):
        body = "Thanks.\n\nOn Thu, Dec 3, 2026 at 10:15 AM Jean <jean@northwind-supplies.example> wrote:\n> " + "long quoted text " * 20
        self.assertEqual(checks.evaluate(thread_message(body=body)), [])

    def test_machine_mail_is_left_alone(self):
        for extra in ({"Auto-Submitted": "auto-generated"}, {"List-Id": "<news.example>"}, {"Return-Path": "<>"}):
            with self.subTest(extra=extra):
                self.assertEqual(checks.evaluate(thread_message(extra=extra)), [])
        calendar = thread_message()
        calendar.add_attachment("BEGIN:VCALENDAR\nEND:VCALENDAR", subtype="calendar")
        self.assertEqual(checks.evaluate(calendar), [])
        bounce = thread_message()
        bounce.add_attachment(b"Subject: x\n\nbody", maintype="message", subtype="rfc822")
        self.assertEqual(checks.evaluate(bounce), [])


LURE = """Please review the attached document: https://docs-share.malicious.example/open?id=77

From: Sam Whitfield <sam.whitfield@meridian.example>
Sent: Thursday, December 3, 2026 10:15 AM
To: Jean Dupont <jean.dupont@northwind-supplies.example>
Subject: Contract

Hello Jean, the portal is https://northwind-supplies.example/portal as usual."""


def self_message(body=LURE, to="jean.dupont@northwind-supplies.example", cc=None, reply_to=None, html=None):
    msg = EmailMessage()
    msg["From"] = "Jean Dupont <jean.dupont@northwind-supplies.example>"
    msg["To"] = to
    if cc:
        msg["Cc"] = cc
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["In-Reply-To"] = "<abc@northwind-supplies.example>"  # keep G out of the way
    msg.set_content(body)
    if html:
        msg.add_alternative(html, subtype="html")
    return msg


class SelfReplyTest(SimpleTestCase):
    def test_a_message_to_oneself_with_a_link_the_history_never_mentions(self):
        facts = checks.evaluate(self_message())
        self.assertEqual(keys(facts), ["self_reply"])
        self.assertIn("malicious.example", facts[0].note)

    def test_not_when_someone_else_is_a_recipient(self):
        self.assertEqual(checks.evaluate(self_message(to="x@meridian.example")), [])
        self.assertEqual(checks.evaluate(self_message(cc="x@meridian.example")), [])

    def test_not_when_the_link_belongs_to_the_sender_the_reply_to_or_the_history(self):
        self.assertEqual(checks.evaluate(self_message(body=LURE.replace("docs-share.malicious.example", "docs.northwind-supplies.example"))), [])
        self.assertEqual(checks.evaluate(self_message(reply_to="r@malicious.example")), [])
        self.assertEqual(checks.evaluate(self_message(body=LURE.replace("docs-share.malicious.example", "northwind-supplies.example"))), [])
        quoted_link = LURE.replace("the portal is https://northwind-supplies.example/portal", "see https://docs-share.malicious.example/old")
        self.assertEqual(checks.evaluate(self_message(body=quoted_link)), [])

    def test_not_without_history_a_link_or_with_only_mailto(self):
        self.assertEqual(checks.evaluate(self_message(body="See https://docs-share.malicious.example/open")), [])
        self.assertEqual(checks.evaluate(self_message(body=LURE.replace("https://docs-share.malicious.example/open?id=77", "no link here"))), [])
        self.assertEqual(checks.evaluate(self_message(body=LURE.replace("https://docs-share.malicious.example/open?id=77", "mailto:a@malicious.example"))), [])

    def test_a_link_hidden_behind_a_button_in_the_html(self):
        body = LURE.replace("https://docs-share.malicious.example/open?id=77", "the button below")
        html = ('<p>Please review the document <a href="https://docs-share.malicious.example/open">Open</a></p><hr>'
                "<b>From:</b> Sam &lt;sam.whitfield@meridian.example&gt;<br><b>Sent:</b> Thursday<br><b>To:</b> Jean &lt;jean.dupont@northwind-supplies.example&gt;<br>"
                "<b>Subject:</b> Contract<br>Hello Jean")
        facts = checks.evaluate(self_message(body=body, html=html))
        self.assertEqual(keys(facts), ["self_reply"])

    def test_an_address_as_the_link_host_counts_too(self):
        facts = checks.evaluate(self_message(body=LURE.replace("https://docs-share.malicious.example/open?id=77", "http://203.0.113.9/open")))
        self.assertEqual(keys(facts), ["self_reply"])


class AddressDirectory:
    def __init__(self, lookup):
        self.lookup = lookup
        self.asked = []

    def person_with_address(self, address):
        self.asked.append(address)
        return self.lookup


OWN = {"meridian.example"}


class InternalSenderTest(SimpleTestCase):
    def run_check(self, lookup, name="Jean Dupont", address="jean.dupont@meridian.example", exceptions=(), own=None):
        directory = AddressDirectory(lookup)
        facts = checks.internal_sender(name, address, directory, OWN if own is None else own, exceptions)
        return facts, directory

    def test_an_active_person_under_their_own_name_says_nothing(self):
        self.assertEqual(self.run_check(Lookup("active", ("Jean Dupont",)))[0], [])
        self.assertEqual(self.run_check(Lookup("active", ("Dupont, Jean",)))[0], [])

    def test_an_active_person_under_another_persons_name(self):
        facts, _ = self.run_check(Lookup("active", ("Jean Dupont",)), name="Marc Lefèvre")
        self.assertEqual([f.key for f in facts], ["directory_name_mismatch"])
        self.assertEqual(facts[0].points, 3)
        self.assertIn("Marc Lefèvre", facts[0].note)
        self.assertNotIn("Jean Dupont", facts[0].note)  # the real name is not shown

    def test_a_display_name_that_cannot_be_judged_says_nothing(self):
        for name in ("", "Jean", "jean.dupont@meridian.example", "Service 24", "Marc Lefèvre via Docusign x y z w v"):
            with self.subTest(name=name):
                self.assertEqual(self.run_check(Lookup("active", ("Jean Dupont",)), name=name)[0], [])

    def test_a_person_who_is_no_longer_active(self):
        facts, _ = self.run_check(Lookup("inactive", ("Jean Dupont",)))
        self.assertEqual([f.key for f in facts], ["former_employee_sender"])
        self.assertEqual(facts[0].points, 8)
        self.assertNotIn("Jean Dupont", facts[0].note)

    def test_nobody_has_the_address(self):
        facts, _ = self.run_check(Lookup("absent"))
        self.assertEqual([f.key for f in facts], ["unknown_internal_sender"])
        self.assertEqual(facts[0].points, 4)

    def test_an_unknown_answer_says_nothing(self):
        self.assertEqual(self.run_check(Lookup("unknown"))[0], [])

    def test_only_company_domains_and_their_subdomains_are_asked_about(self):
        for address in ("jean@vendor.example", "jean@gmail.com"):
            facts, directory = self.run_check(Lookup("absent"), address=address)
            self.assertEqual((facts, directory.asked), ([], []), address)
        facts, directory = self.run_check(Lookup("absent"), address="x@mail.meridian.example")
        self.assertEqual(len(facts), 1)

    def test_exceptions_skip_shared_and_service_mailboxes(self):
        for pattern in ("noreply@meridian.example", "no*@meridian.example", "*@service.meridian.example", " NOREPLY@meridian.example "):
            with self.subTest(pattern=pattern):
                address = "noreply@service.meridian.example" if pattern.startswith("*@service") else "noreply@meridian.example"
                facts, directory = self.run_check(Lookup("absent"), address=address, exceptions=(pattern,))
                self.assertEqual((facts, directory.asked), ([], []))
        facts, _ = self.run_check(Lookup("absent"), address="other@meridian.example", exceptions=("noreply@meridian.example",))
        self.assertEqual(len(facts), 1)

    def test_nothing_without_a_directory_or_an_address(self):
        self.assertEqual(checks.internal_sender("Jean Dupont", "jean@meridian.example", None, OWN), [])
        self.assertEqual(checks.internal_sender("Jean Dupont", "not-an-address", AddressDirectory(Lookup("absent")), OWN), [])

    def test_evaluate_runs_it_next_to_the_other_checks(self):
        msg = message("Marc Lefèvre <jean.dupont@meridian.example>", body="Hello")
        facts = checks.evaluate(msg, directory=AddressDirectory(Lookup("active", ("Jean Dupont",))), own_domains=OWN)
        self.assertEqual(keys(facts), ["directory_name_mismatch"])
        both = checks.evaluate(message("Jean Dupont <jean.dupont@vendor.example>", body="Hello"), directory=StubPeople(), own_domains=OWN)
        self.assertEqual(keys(both), ["display_name_of_employee"])


class StubPeople(AddressDirectory):
    """Answers both directions: the name lookup and the address lookup."""

    def __init__(self):
        super().__init__(Lookup("unknown"))

    def employees_named(self, name):
        from connectors.contrib.mail_consistency.directory import Employee
        return [Employee("Jean Dupont", ("jean.dupont@meridian.example",))]

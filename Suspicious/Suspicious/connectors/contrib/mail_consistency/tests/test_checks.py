from email.message import EmailMessage

from django.test import SimpleTestCase

from connectors.contrib.mail_consistency import checks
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


def message(frm, reply_to=None, body=""):
    msg = EmailMessage()
    msg["From"] = frm
    msg["To"] = "Sam Whitfield <sam.whitfield@meridian.example>"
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

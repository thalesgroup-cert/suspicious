import json
import time
from unittest import mock

from django.test import SimpleTestCase, TestCase

from workflows.checks import CHECKS, DONE, FAILED, MAX_TEXT_READ
from workflows.material import HEADERS_CUT, from_bytes
from workflows.wording import categories

from . import mails

SECRET = "zebra-4711"
PAY, CRED, URGENT = {"payment"}, {"credentials"}, {"urgency"}


def wording(body="Hello.\n", html=None, subject="Note"):
    msg = mails._message(subject=subject, body=body)
    if html is not None:
        msg.add_alternative(html, subtype="html")
    with mails.ours():
        return CHECKS["base.wording"].run(from_bytes(msg.as_bytes()))


class CategoriesTests(SimpleTestCase):
    def check(self, expected, *texts):
        for text in texts:
            with self.subTest(text[:80]):
                self.assertEqual(categories(text), expected)

    def test_payment(self):
        self.check(PAY,
                   "Please pay the attached invoice today", "Kindly settle the outstanding balance.",
                   "Can you make a wire transfer for me?", "Please process the payment on Friday.",
                   "We need you to transfer the funds.", "The invoice is overdue.", "Your payment is required.",
                   "I need you to buy some gift cards.", "Note our new bank details.", "Update your payment information.",
                   "Please transfer 10,000 EUR today.", "Merci de régler la facture ci-jointe.", "Veuillez effectuer un virement.",
                   "Merci de procéder au paiement.", "Votre facture est impayée.",
                   "Pouvez-vous acheter des cartes cadeaux ?", "Voici nos nouvelles coordonnées bancaires.")

    def test_an_iban(self):
        self.check(PAY, "IBAN: see below", "GB82 WEST 1234 5698 7654 32", "DE89370400440532013000",
                   "Compte FR14 2004 1010 0505 0001 3M02 606 merci")
        self.check(set(), "Order AB12 CDEF GHIJ KLMN shipped", "ref GB00 WEST 1234 5698 7654 32")

    def test_credentials(self):
        self.check(CRED,
                   "Please verify your account.", "Sign in to your account to continue.", "Reset your password here.",
                   "Your password will expire tomorrow.", "Confirm your identity.", "Log in to verify.",
                   "Enter your credentials below.", "Sign in to your Office 365 account.",
                   "Veuillez vérifier votre compte.", "Connectez-vous à votre compte.", "Réinitialisez votre mot de passe.",
                   "Votre mot de passe expire demain.", "Confirmez vos identifiants.")

    def test_urgency(self):
        self.check(URGENT,
                   "URGENT", "Reply immediately.", "Answer within 24 hours.", "Your account will be closed.",
                   "C'est urgent.", "Répondez immédiatement.", "Sous 48 heures.", "Dans les 24h.",
                   "Votre compte sera suspendu.", "À faire d’urgence.")

    def test_more_asking_phrases(self):
        self.check(CRED, "Verify your email.", "Please verify your email address to keep your account.",
                   "Vérifiez votre adresse e-mail.", "Votre mot de passe expirera demain.",
                   "Votre mot de passe va bientôt expirer.")
        self.check(URGENT, "Your account will be permanently closed", "Your account will soon be suspended",
                   "Your account has been suspended", "Your account has been locked",
                   "Votre compte sera définitivement supprimé", "Votre compte sera bientôt fermé",
                   "Votre compte a été bloqué", "Dans un délai de 24 heures", "À faire dʼurgence.")
        self.check(PAY, "Could you pick up a few gift cards", "Please purchase some Google Play gift cards",
                   "J'ai besoin de cartes cadeaux Amazon", "We have changed our bank account",
                   "Our bank details have changed", "Please update the bank details for my salary",
                   "Nos coordonnées bancaires ont changé", "J'ai besoin que vous effectuiez un virement",
                   "Il faut que tu achètes des cartes cadeaux")

    def test_a_denial_or_a_neighbouring_word_is_not_a_request(self):
        self.check(set(), "Please confirm your attendance, account managers included.",
                   "Merci de confirmer votre présence\nCompte rendu joint", "No payment is required.",
                   "Please find attached the invoice for your records, no payment is due.",
                   "there is no outstanding balance", "Aucune facture impayée.", "Please confirm your attendance by email.",
                   "Update your email preferences at any time.", "Your account will not be closed.",
                   "Votre compte ne sera pas supprimé.")

    def test_email_and_account_only_where_they_are_asked_for(self):
        self.check(set(), "Please update your email client", "Update your email app to the latest version",
                   "Verify your email filters", "We will update your email system on Saturday",
                   "Please confirm your email receipt", "Restore your email from the archive",
                   "Please update your email software using the installer", "Restore your email by hand",
                   "Our account manager is locked in for Q3", "The account manager is blocked in traffic",
                   "The service account is disabled by default", "Le compte de service est désactivé par défaut.")
        self.check(CRED, "Please confirm your name, account and password",
                   "Veuillez confirmer votre nom, identifiant et mot de passe.", "Confirm your email now",
                   "Verify your email: click here", "Confirm your email below", "Confirm your email by clicking the button.",
                   "Verify your email using the link.", "Confirm your email via this page.",
                   "Please validate your email by following these steps.")

    def test_simple_tricks_do_not_hide_the_words(self):
        self.check(CRED, "verify   your\n\n account", "ｖｅｒｉｆｙ your account", "ver​ify your acc­ount",
                   "verify your ac͏cou︀nt", "VERIFY YOUR ACCOUNT")

    def test_ordinary_business_mail_gives_nothing(self):
        self.check(set(),
                   "Hello Sam, the meeting moves to Tuesday at 10. The agenda is attached. Jean",
                   "Payment received, thank you.", "Your payment has been processed.",
                   "Your password was changed. If this was you, no action is needed.",
                   "Votre mot de passe a été modifié.", "Nous avons bien reçu votre règlement, merci.",
                   "The data transfer finished and the invoice is archived.",
                   "Our newsletter: gift ideas, new products and a transfer guide. Unsubscribe at any time.",
                   "Une résurgence des ventes.",
                   "Please send us your feedback about the payment page.", "Pay attention to the balance of the team.",
                   "Il faut faire le point sur le paiement.", "Verify your address in your account settings.",
                   "Merci de confirmer votre présence à la réunion sur le compte rendu.")

    def test_near_matches_are_read_in_bounded_time(self):
        for unit in ("pay the ", "verify your ", "your account ", "your password ", "invoice ", "mot de passe ",
                     "ab12 cdef ", "gb82 ", "buy gift ", "within 2 ", "account will ", "bank ", "your a ", "1,", "a ", "á̖"):
            text = (unit * (MAX_TEXT_READ // len(unit) + 1))[:MAX_TEXT_READ]
            with self.subTest(unit):
                started = time.monotonic()
                categories(text)
                self.assertLess(time.monotonic() - started, 30)


class WordingCheckTests(TestCase):
    def test_nothing(self):
        [result] = wording("Hello Sam, the meeting moves to Tuesday.\n", subject="Meeting")
        self.assertEqual((result.status, result.facts, result.outputs),
                         (DONE, [], {"payment": False, "credentials": False, "urgency": False, "points": 0}))

    def test_all_three_give_6(self):
        [result] = wording("Please pay the invoice. Verify your account. It is urgent.\n")
        self.assertEqual({f.key: f.points for f in result.facts},
                         {"asks_payment": 3, "asks_credentials": 3, "urgent": 2})
        self.assertEqual(result.outputs, {"payment": True, "credentials": True, "urgency": True, "points": 6})

    def test_the_subject_and_the_html_are_read(self):
        [result] = wording(subject="Urgent", html="<p>Please ver<span></span>ify your <b>acc</b>ount</p>")
        self.assertEqual({f.key for f in result.facts}, {"urgent", "asks_credentials"})

    def test_hidden_text_alone_does_not_count(self):
        html = ('<head><title>Urgent</title></head><p>Hello</p><div style="display:none">Verify your account</div>'
                "<!-- pay the invoice -->")
        [result] = wording(html=html)
        self.assertEqual((result.status, result.facts), (DONE, []))

    def test_a_cut_text_is_never_clean(self):
        long = "word " * (MAX_TEXT_READ // 5 + 10) + "verify your account"
        for kwargs, why in (({"body": long}, "the body was not read in full"),
                            ({"html": f"<p>{long}</p>"}, "the body was not read in full"),
                            ({"subject": "x" * (MAX_TEXT_READ + 1)}, HEADERS_CUT)):  # past the header cap first
            with self.subTest(list(kwargs)):
                self.assertEqual([(r.status, r.detail) for r in wording(**kwargs)][1:], [(FAILED, why)])

    def test_padding_with_spaces_does_not_push_the_words_out(self):
        [result] = wording(" ​\n" * MAX_TEXT_READ + "verify your account\n")
        self.assertEqual((result.status, result.outputs["credentials"]), (DONE, True))

    def test_a_parser_that_raises_is_failed_and_keeps_the_rest(self):
        with mock.patch("workflows.checks._Tags.handle_data", side_effect=AssertionError(SECRET)):
            results = wording("Verify your account.\n", html="<p>x</p>")
        self.assertEqual([(r.status, r.detail) for r in results][1:], [(FAILED, "the HTML could not be read")])
        self.assertTrue(results[0].outputs["credentials"])

    def test_nothing_of_the_mail_is_repeated(self):
        results = wording(f"Pay the invoice {SECRET}. Verify your {SECRET} account. Urgent {SECRET}.\n", subject=SECRET)
        said = json.dumps([[r.outputs, r.detail, [f.note for f in r.facts]] for r in results])
        self.assertNotIn("zebra", said)

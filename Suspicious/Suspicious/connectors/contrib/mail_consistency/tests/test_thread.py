import time
from unittest import mock
from email.message import EmailMessage

from django.test import SimpleTestCase

from connectors.contrib.mail_consistency import thread


def who(history, role=None):
    return [(p.name, p.address) for p in history.participants if role is None or p.role == role]


class NoHistoryTest(SimpleTestCase):
    def test_a_plain_mail_has_no_history(self):
        h = thread.parse_history("Hello Sam,\n\nCan we meet on Thursday?\n\nThanks,\nJean")
        self.assertEqual(h.current, "Hello Sam,\n\nCan we meet on Thursday?\n\nThanks,\nJean")
        self.assertEqual((h.quoted, h.markers, h.participants), ("", (), ()))
        self.assertFalse(h.has_history)

    def test_empty_and_none(self):
        for value in ("", None, "   \n "):
            self.assertFalse(thread.parse_history(value).has_history)


class WroteLineTest(SimpleTestCase):
    def check(self, line, name, address):
        text = f"Thanks, will do.\n\n{line}\n> Please see the invoice.\n> Regards"
        h = thread.parse_history(text)
        self.assertEqual(h.current, "Thanks, will do.")
        self.assertEqual(who(h, "author"), [(name, address)])
        self.assertIn("wrote", h.markers)
        self.assertIn("quote_marks", h.markers)

    def test_english(self):
        self.check("On Thu, Dec 3, 2026 at 10:15 AM Jean Dupont <jean.dupont@vendor.example> wrote:", "Jean Dupont", "jean.dupont@vendor.example")

    def test_french(self):
        self.check("Le jeu. 3 déc. 2026 à 10:15, Jean Dupont <jean.dupont@vendor.example> a écrit :", "Jean Dupont", "jean.dupont@vendor.example")

    def test_french_without_accents_and_with_a_non_breaking_space(self):
        self.check("Le 03/12/2026 10:15, Jean Dupont <jean.dupont@vendor.example> a ecrit\xa0:", "Jean Dupont", "jean.dupont@vendor.example")

    def test_italian(self):
        self.check("Il giorno gio 3 dic 2026 alle ore 10:15 Giulia Rossi <giulia.rossi@fornitore.example> ha scritto:", "Giulia Rossi", "giulia.rossi@fornitore.example")

    def test_spanish(self):
        self.check("El jue, 3 dic 2026 a las 10:15, Carlos Ruiz <carlos.ruiz@proveedor.example> escribió:", "Carlos Ruiz", "carlos.ruiz@proveedor.example")

    def test_a_wrote_line_wrapped_over_two_lines(self):
        h = thread.parse_history("OK.\n\nOn Thu, Dec 3, 2026 at 10:15 AM Jean Dupont\n<jean.dupont@vendor.example> wrote:\n> hi")
        self.assertEqual(h.current, "OK.")
        self.assertEqual(who(h, "author"), [("Jean Dupont", "jean.dupont@vendor.example")])


OUTLOOK_EN = """Please find the new details below.

From: Jean Dupont <jean.dupont@vendor.example>
Sent: Thursday, December 3, 2026 10:15 AM
To: Sam Whitfield <sam.whitfield@meridian.example>; Camila Reyes <camila.reyes@meridian.example>
Cc: Accounts <accounts@vendor.example>
Subject: Invoice 8841

Hello Sam, the invoice is attached."""


class HeaderBlockTest(SimpleTestCase):
    def test_outlook_english(self):
        h = thread.parse_history(OUTLOOK_EN)
        self.assertEqual(h.current, "Please find the new details below.")
        self.assertEqual(who(h, "from"), [("Jean Dupont", "jean.dupont@vendor.example")])
        self.assertEqual(who(h, "to"), [("Sam Whitfield", "sam.whitfield@meridian.example"), ("Camila Reyes", "camila.reyes@meridian.example")])
        self.assertEqual(who(h, "cc"), [("Accounts", "accounts@vendor.example")])
        self.assertEqual(h.header_kinds, frozenset({"from", "date", "to", "cc", "subject"}))
        self.assertIn("header_block", h.markers)

    def test_outlook_french_with_the_space_before_the_colon(self):
        text = ("Voir ci-dessous.\n\nDe : Jean Dupont <jean.dupont@vendor.example>\nEnvoyé : jeudi 3 décembre 2026 10:15\n"
                "À : Sam Whitfield <sam.whitfield@meridian.example>\nCc : Compta <compta@vendor.example>\nObjet : Facture 8841\n\nBonjour Sam,")
        h = thread.parse_history(text)
        self.assertEqual(h.current, "Voir ci-dessous.")
        self.assertEqual(who(h, "from"), [("Jean Dupont", "jean.dupont@vendor.example")])
        self.assertEqual(who(h, "to"), [("Sam Whitfield", "sam.whitfield@meridian.example")])
        self.assertEqual(who(h, "cc"), [("Compta", "compta@vendor.example")])
        self.assertEqual(h.header_kinds, frozenset({"from", "date", "to", "cc", "subject"}))

    def test_outlook_italian(self):
        text = ("Vedi sotto.\n\nDa: Giulia Rossi <giulia.rossi@fornitore.example>\nInviato: giovedì 3 dicembre 2026 10:15\n"
                "A: Sam Whitfield <sam.whitfield@meridian.example>\nOggetto: Fattura 8841\n\nCiao Sam,")
        h = thread.parse_history(text)
        self.assertEqual(who(h, "from"), [("Giulia Rossi", "giulia.rossi@fornitore.example")])
        self.assertEqual(who(h, "to"), [("Sam Whitfield", "sam.whitfield@meridian.example")])
        self.assertEqual(h.current, "Vedi sotto.")

    def test_outlook_spanish(self):
        text = ("Ver abajo.\n\nDe: Carlos Ruiz <carlos.ruiz@proveedor.example>\nEnviado el: jueves, 3 de diciembre de 2026 10:15\n"
                "Para: Sam Whitfield <sam.whitfield@meridian.example>\nAsunto: Factura 8841\n\nHola Sam,")
        h = thread.parse_history(text)
        self.assertEqual(who(h, "from"), [("Carlos Ruiz", "carlos.ruiz@proveedor.example")])
        self.assertEqual(who(h, "to"), [("Sam Whitfield", "sam.whitfield@meridian.example")])
        self.assertEqual(h.header_kinds, frozenset({"from", "date", "to", "subject"}))

    def test_a_block_whose_lines_were_joined_into_one(self):
        text = ("Noted. From: Jean Dupont <jean.dupont@vendor.example> Sent: Thursday, December 3, 2026 10:15 AM "
                "To: Sam Whitfield <sam.whitfield@meridian.example> Subject: Invoice 8841 Hello Sam, see attached.")
        h = thread.parse_history(text)
        self.assertEqual(who(h, "from"), [("Jean Dupont", "jean.dupont@vendor.example")])
        self.assertEqual(who(h, "to"), [("Sam Whitfield", "sam.whitfield@meridian.example")])
        self.assertTrue(h.current.startswith("Noted."))
        self.assertNotIn("Jean Dupont", h.current)

    def test_mailto_brackets_and_quotes(self):
        text = ("Hi\n\nFrom: Jean Dupont [mailto:Jean.Dupont@Vendor.Example]\nSent: Thursday, December 3, 2026 10:15 AM\n"
                'To: "Dupont, Jean" <j.dupont@vendor.example>\nSubject: x\n')
        h = thread.parse_history(text)
        self.assertEqual(who(h, "from"), [("Jean Dupont", "jean.dupont@vendor.example")])
        self.assertEqual(who(h, "to"), [("Dupont, Jean", "j.dupont@vendor.example")])

    def test_original_message_separators_belong_to_the_history(self):
        for sep in ("-----Original Message-----", "-----Message d'origine-----", "-----Messaggio originale-----", "-----Mensaje original-----",
                    "________________________________"):
            with self.subTest(sep=sep):
                h = thread.parse_history(f"Ok.\n\n{sep}\nFrom: Jean <jean@vendor.example>\nSent: Monday\nTo: Sam <sam@meridian.example>\nSubject: x")
                self.assertEqual(h.current, "Ok.")
                self.assertIn("separator", h.markers)

    def test_a_forwarded_message(self):
        for marker in ("---------- Forwarded message ---------", "---------- Message transféré ----------", "---------- Messaggio inoltrato ----------",
                       "---------- Mensaje reenviado ----------"):
            with self.subTest(marker=marker):
                h = thread.parse_history(f"FYI.\n\n{marker}\nFrom: Jean <jean@vendor.example>\nDate: Thu, Dec 3, 2026\nSubject: x\nTo: Sam <sam@meridian.example>")
                self.assertEqual(h.current, "FYI.")
                self.assertIn("forward", h.markers)
                self.assertEqual(who(h, "from"), [("Jean", "jean@vendor.example")])

    def test_two_levels_of_history_give_both_sets_of_participants_once(self):
        text = ("Latest.\n\nFrom: Sam <sam@meridian.example>\nSent: Friday\nTo: Jean <jean@vendor.example>\nSubject: Re: x\n\nOk.\n\n"
                "From: Jean <jean@vendor.example>\nSent: Thursday\nTo: Sam <sam@meridian.example>\nSubject: x\n\nHello.")
        h = thread.parse_history(text)
        self.assertEqual(h.current, "Latest.")
        self.assertEqual(sorted({p.address for p in h.participants}), ["jean@vendor.example", "sam@meridian.example"])
        self.assertEqual(len(h.participants), len(set((p.address, p.role) for p in h.participants)))  # no duplicates


class QuoteMarksTest(SimpleTestCase):
    def test_a_run_of_quoted_lines_starts_the_history(self):
        h = thread.parse_history("Agreed.\n\n> Can you send the file?\n> Thanks")
        self.assertEqual(h.current, "Agreed.")
        self.assertIn("quote_marks", h.markers)

    def test_one_quoted_line_is_not_history(self):
        h = thread.parse_history("As the policy says:\n> no gifts\nSo please decline.")
        self.assertFalse(h.has_history)


class FalsePositiveGuardTest(SimpleTestCase):
    def test_labels_in_prose_are_not_a_header_block(self):
        for text in (
            "Date: 12 December, please note.\nWe meet then.",
            "Subject: budget\nDate: Monday\nPlease confirm.",          # only two kinds
            "Voici la liste de: pommes, poires.\nA: demain.",           # lower-case de:, a lone A:
            "From: the whole team at Meridian, thanks for a great year.",
            "To: do: write the report. Subject to change.",
        ):
            with self.subTest(text=text):
                h = thread.parse_history(text)
                self.assertNotIn("header_block", h.markers)
                self.assertEqual(h.participants, ())

    def test_a_block_without_a_sender_label_does_not_count(self):
        h = thread.parse_history("Hi\n\nSent: Monday\nTo: Sam <sam@meridian.example>\nSubject: x\n")
        self.assertNotIn("header_block", h.markers)

    def test_bad_addresses_are_ignored(self):
        h = thread.parse_history("Hi\n\nFrom: Jean <not-an-address>\nSent: Monday\nTo: Sam <sam@meridian.example>\nSubject: x\n")
        self.assertEqual(who(h, "from"), [])
        self.assertEqual(who(h, "to"), [("Sam", "sam@meridian.example")])


class MessageTest(SimpleTestCase):
    def test_the_plain_part_is_preferred(self):
        msg = EmailMessage()
        msg.set_content("Done.\n\nOn Thu, Dec 3, 2026 at 10:15 AM Jean <jean@vendor.example> wrote:\n> hi")
        msg.add_alternative("<p>ignored html</p>", subtype="html")
        h = thread.history_of(msg)
        self.assertEqual(h.current, "Done.")
        self.assertEqual(who(h, "author"), [("Jean", "jean@vendor.example")])

    def test_an_html_only_mail_is_read_as_a_person_sees_it(self):
        msg = EmailMessage()
        msg.set_content("<div>Thanks</div><hr><b>From:</b> Jean Dupont &lt;jean.dupont@vendor.example&gt;<br>"
                        "<b>Sent:</b> Thursday, December 3, 2026 10:15 AM<br><b>To:</b> Sam &lt;sam@meridian.example&gt;<br>"
                        "<b>Subject:</b> Invoice<br><div>Hello Sam</div>", subtype="html")
        h = thread.history_of(msg)
        self.assertEqual(h.current, "Thanks")
        self.assertEqual(who(h, "from"), [("Jean Dupont", "jean.dupont@vendor.example")])

    def test_a_message_without_text_has_no_history(self):
        msg = EmailMessage()
        msg["Subject"] = "x"
        msg.add_attachment(b"%PDF-1.4", maintype="application", subtype="pdf", filename="a.pdf")
        self.assertFalse(thread.history_of(msg).has_history)


class LimitsTest(SimpleTestCase):
    def test_hostile_input_is_fast(self):
        for text in ("On " + "a" * 200_000, "From: " + "<" * 100_000, ("From: x\n" * 20_000), "> " * 200_000, ("Le " + "é" * 50_000 + " a écrit")):
            with self.subTest(size=len(text)):
                started = time.monotonic()
                thread.parse_history(text)
                self.assertLess(time.monotonic() - started, 2)

    def test_very_long_text_is_cut_not_skipped(self):
        text = "x" * (thread.MAX_CHARS + 5000) + "\n\nFrom: J <j@vendor.example>\nSent: Mon\nTo: S <s@meridian.example>\nSubject: x"
        h = thread.parse_history(text)
        self.assertLessEqual(len(h.current), thread.MAX_CHARS)


class BodyCapTest(SimpleTestCase):
    def _mail(self, html):
        msg = EmailMessage()
        msg["From"] = "a@x.example"
        msg.set_content("plain " * 1000)
        msg.add_alternative(html, subtype="html")
        return msg

    def test_a_body_is_read_up_to_the_cap_only(self):
        msg = self._mail("<p>" + "a" * 1000 + "</p>")
        with mock.patch.object(thread, "MAX_BODY_CHARS", 100):
            self.assertEqual(len(thread._decode(msg.get_body(("plain",)))), 100)

    def test_links_past_the_cap_are_not_read(self):
        from connectors.contrib.mail_consistency import checks
        msg = self._mail("<a href='http://early.example/'>x</a>" + " " * 500 + "<a href='http://late.example/'>y</a>")
        with mock.patch.object(thread, "MAX_BODY_CHARS", 200):
            self.assertEqual(checks._hrefs(msg), ["http://early.example/"])

"""Checks I, J and K: what the text of a mail says about its attachments, against the attachments themselves."""
import time
from email.message import EmailMessage

from django.test import SimpleTestCase

from connectors.contrib.mail_consistency import attachment_facts as af
from connectors.contrib.mail_consistency import checks, thread

PDF = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF"
EXE = b"MZ" + b"\x90\x00" * 64
ZIP = b"PK\x03\x04" + b"\x00" * 40
DOCX_ZIP = ZIP
HTML = b"<html><body><form>log in</form></body></html>"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 30
ISO = b"\x00" * 0x8001 + b"CD001" + b"\x00" * 20
RAR = b"Rar!\x1a\x07\x00" + b"\x00" * 20
TXT = b"just some notes\n"


def mail(body="", files=(), to="Haruto Sato <haruto.sato@meridian.example>", sender="Camille <camille@vendor.example>",
         subject="Invoice", extra_parts=()):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, to, subject
    m.set_content(body)
    for name, data in files:
        kind = {PNG: ("image", "png")}.get(data, ("application", "octet-stream"))
        m.add_attachment(data, maintype=kind[0], subtype=kind[1], filename=name)
    for maintype, subtype, payload in extra_parts:
        m.add_attachment(payload, maintype=maintype, subtype=subtype)
    return m


def run(msg, own=("meridian.example",)):
    return af.attachment_facts(msg, thread.history_of(msg), own)


def keys(facts):
    return sorted(f.key for f in facts)


class MissingAttachmentTest(SimpleTestCase):
    def test_the_text_says_attached_and_nothing_is(self):
        for lang, body in {
            "en": "Hello,\n\nPlease find attached the invoice for December.\n\nRegards",
            "en2": "I have attached the signed contract, let me know.",
            "fr": "Bonjour,\n\nVeuillez trouver ci-joint la facture de décembre.\n\nCordialement",
            "fr2": "La facture est en pièce jointe.",
            "it": "Buongiorno,\n\nIn allegato trova la fattura di dicembre.\n\nCordiali saluti",
            "es": "Hola,\n\nLe adjunto la factura de diciembre.\n\nSaludos",
            "es2": "Se adjunta el contrato firmado.",
        }.items():
            with self.subTest(lang=lang):
                facts = run(mail(body))
                self.assertEqual(keys(facts), ["attachment_missing"])
                self.assertEqual((facts[0].group, facts[0].points), ("attachment", 4))

    def test_a_real_attachment_makes_it_quiet(self):
        self.assertEqual(run(mail("Please find attached the invoice.", [("invoice.pdf", PDF)])), [])

    def test_only_a_signature_image_is_an_attachment_that_is_not_one(self):
        facts = run(mail("Please find attached the invoice.", [("image001.png", PNG)]))
        self.assertEqual(keys(facts), ["attachment_only_images"])
        self.assertEqual(facts[0].points, 4)

    def test_an_image_sent_as_the_attachment_the_text_names_is_not_flagged(self):
        self.assertEqual(run(mail("Please find attached the photo.", [("photo.png", PNG)])), [])  # the text did not name a document

    def test_the_old_history_is_not_the_senders_claim(self):
        body = "Thanks, got it.\n\nOn Mon, 8 Dec 2026, Ana <ana@vendor.example> wrote:\n> Please find attached the invoice.\n"
        self.assertEqual(run(mail(body)), [])

    def test_banners_signatures_and_negations_are_not_claims(self):
        for body in (
            "Hello,\n\nSee you Thursday.\n\n-- \nDo not click links or open attachments from unknown senders.",
            "Hello. Beware: attachments may carry malware. Never open attachments you did not expect.",
            "There is no attachment this time, the figures are in the text below.",
            "Sans pièce jointe cette fois, les chiffres sont ci-dessous.",
            "Senza allegato questa volta.",
            "Sin adjunto esta vez.",
            "The file is not attached because it is too big; I will share a link.",
        ):
            with self.subTest(body=body[:40]):
                self.assertEqual(run(mail(body)), [])

    def test_a_claim_in_the_signature_is_not_a_claim(self):
        self.assertEqual(run(mail("Hello,\n\nSee you Thursday.\n\n-- \nJean\nPlease find attached our company brochure.")), [])

    def test_calendar_and_forwarded_mail_are_left_alone(self):
        cal = mail("Please find attached the invite.", extra_parts=[("text", "calendar", b"BEGIN:VCALENDAR\nEND:VCALENDAR\n")])
        self.assertEqual(run(cal), [])
        fwd = mail("Please find attached the invoice.", extra_parts=[("message", "rfc822", b"From: a@x.example\nSubject: s\n\nbody\n")])
        self.assertEqual(run(fwd), [])

    def test_a_name_that_differs_from_the_one_the_text_names(self):
        facts = run(mail("Please find attached invoice_2026.pdf.", [("scan0001.pdf", PDF)]))
        self.assertEqual(keys(facts), ["attachment_name_differs"])
        self.assertEqual(facts[0].points, 5)
        self.assertIn("invoice_2026.pdf", facts[0].note)

    def test_the_same_name_in_any_case_is_quiet(self):
        self.assertEqual(run(mail("Please find attached Invoice_2026.PDF.", [("invoice_2026.pdf", PDF)])), [])
        self.assertEqual(run(mail("Ci-joint la facture « Facture décembre.pdf ».", [("Facture décembre.pdf", PDF)])), [])


class KindTest(SimpleTestCase):
    def facts(self, body, name, data):
        return run(mail(body, [(name, data)]))

    def test_a_pdf_that_is_a_program_a_page_or_a_disk_image(self):
        for data, points in ((EXE, 8), (ISO, 8), (HTML, 6)):
            with self.subTest(points=points):
                facts = self.facts("Please see the attached PDF.", "statement.pdf", data)
                self.assertEqual(keys(facts), ["attachment_kind_differs"])
                self.assertEqual(facts[0].points, points)

    def test_an_archive_counts_for_less_because_it_may_hold_the_pdf(self):
        for data in (ZIP, RAR):
            with self.subTest(data=data[:4]):
                facts = self.facts("Please see the attached PDF.", "statement.zip", data)
                self.assertEqual((keys(facts), facts[0].points), (["attachment_kind_differs"], 4))

    def test_other_languages_and_kinds_of_claim(self):
        for body in ("Veuillez consulter la facture ci-jointe.", "In allegato la fattura.", "Adjunto el recibo.",
                     "Attached is the Word document.", "The attached spreadsheet has the numbers."):
            with self.subTest(body=body):
                self.assertEqual(keys(self.facts(body, "file.bin", EXE)), ["attachment_kind_differs"])

    def test_the_claimed_kind_being_there_is_quiet(self):
        self.assertEqual(self.facts("Please see the attached PDF.", "a.pdf", PDF), [])
        self.assertEqual(self.facts("Please see the attached invoice.", "a.docx", DOCX_ZIP), [])
        self.assertEqual(self.facts("Please see the attached document.", "notes.txt", TXT), [])

    def test_one_real_pdf_beside_something_else_is_quiet(self):
        self.assertEqual(run(mail("Please see the attached PDF.", [("a.pdf", PDF), ("tools.exe", EXE)])), [])

    def test_a_claim_with_no_kind_or_an_unknown_real_type_says_nothing(self):
        self.assertEqual(self.facts("Please see the attached.", "x.bin", EXE), [])
        self.assertEqual(self.facts("Please see the attached PDF.", "x.bin", b"\x01\x02\x00\x03" * 20), [])

    def test_the_real_type_comes_from_one_function(self):
        original = af.real_type
        try:
            af.real_type = lambda data: "exe"
            self.assertEqual(keys(self.facts("Please see the attached PDF.", "a.pdf", PDF)), ["attachment_kind_differs"])
        finally:
            af.real_type = original


class FilenameTest(SimpleTestCase):
    def test_a_password_the_text_gives_is_in_the_name(self):
        for body in ("Password: Xk29fQ77", "Mot de passe : Xk29fQ77", "password per aprire: Xk29fQ77", "La contraseña es Xk29fQ77",
                     "The password is Xk29fQ77."):
            with self.subTest(body=body):
                facts = run(mail(f"Hello,\n\nSee the file. {body}\n", [("Invoice_Xk29fQ77.pdf", PDF)]))
                self.assertEqual(keys(facts), ["filename_repeats_password"])
                self.assertEqual(facts[0].points, 8)

    def test_a_password_that_is_not_in_the_name_or_is_too_common_is_quiet(self):
        self.assertEqual(run(mail("Password: Xk29fQ77", [("Invoice.pdf", PDF)])), [])
        self.assertEqual(run(mail("Password: abc", [("abc_invoice.pdf", PDF)])), [])
        self.assertEqual(run(mail("The password is below, open the file.", [("below_invoice.pdf", PDF)])), [])

    def test_the_recipient_in_the_name_from_an_outside_sender(self):
        facts = run(mail("See attached.", [("Haruto_Sato_invoice.pdf", PDF)]))
        self.assertEqual(keys(facts), ["filename_has_recipient"])
        self.assertEqual(facts[0].points, 3)
        self.assertEqual(keys(run(mail("See attached.", [("harutosato.pdf", PDF)]))), ["filename_has_recipient"])

    def test_the_recipient_in_the_name_from_our_own_domain_is_quiet(self):
        self.assertEqual(run(mail("See attached.", [("Haruto_Sato_payslip.pdf", PDF)], sender="HR <hr@meridian.example>")), [])

    def test_a_short_or_unrelated_name_is_quiet(self):
        self.assertEqual(run(mail("See attached.", [("invoice.pdf", PDF)])), [])
        self.assertEqual(run(mail("See attached.", [("jo_report.pdf", PDF)], to="jo@meridian.example")), [])


class RobustnessTest(SimpleTestCase):
    def test_no_sender_no_attachments_no_text(self):
        self.assertEqual(run(mail("")), [])
        m = mail("Please find attached the invoice.")
        del m["From"]
        self.assertEqual(af.attachment_facts(m, thread.history_of(m), ()), [])

    def test_hostile_input_is_bounded_and_never_raises(self):
        body = ("Please find attached the PDF invoice. password: " + "A" * 5000 + " ") * 400
        files = [(f"f{i}.pdf", PDF) for i in range(60)]
        started = time.monotonic()
        facts = run(mail(body, files))
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertIsInstance(facts, list)
        broken = mail("Please find attached the invoice.", [("x.pdf", PDF)])
        broken.get_payload()[1].set_payload("!!!not base64!!!", charset=None)
        run(broken)

    def test_a_huge_text_without_a_claim_is_quick(self):
        started = time.monotonic()
        run(mail("attached " * 100_000))
        self.assertLess(time.monotonic() - started, 5.0)


class EvaluateTest(SimpleTestCase):
    def test_evaluate_runs_it_and_the_group_is_capped(self):
        m = mail("Please see the attached PDF. Password: Xk29fQ77", [("Haruto_Sato_Xk29fQ77.pdf", EXE)])
        got = keys(checks.evaluate(m, own_domains=("meridian.example",)))
        self.assertTrue({"attachment_kind_differs", "filename_repeats_password", "filename_has_recipient"} <= set(got), got)
        facts = [f for f in checks.evaluate(m, own_domains=("meridian.example",)) if f.group == "attachment"]
        self.assertGreater(sum(f.points for f in facts), 12)
        self.assertEqual(checks.total(facts), 12)

    def test_it_can_be_switched_off(self):
        m = mail("Please find attached the invoice.")
        self.assertEqual(keys(checks.evaluate(m, own_domains=("meridian.example",))), ["attachment_missing"])
        self.assertEqual(checks.evaluate(m, own_domains=("meridian.example",), attachment_check=False), [])

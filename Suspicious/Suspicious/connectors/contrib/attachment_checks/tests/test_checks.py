import io
import zipfile
import io
from email.message import EmailMessage
from unittest.mock import patch

from django.test import SimpleTestCase

from connectors.contrib.attachment_checks import checks

PE = b"MZ\x90\x00" + b"\x00" * 200
PDF = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 20
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 20


def make_zip(names, encrypted=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name in names:
            archive.writestr(name, b"x")
    data = bytearray(buf.getvalue())
    if encrypted:
        # zipfile resets the flag when it writes: set bit 0 of the general purpose flags in each central directory header
        index = data.find(b"PK\x01\x02")
        while index != -1:
            data[index + 8] |= 0x1
            index = data.find(b"PK\x01\x02", index + 4)
    return bytes(data)


def mail(*attachments, body="hello"):
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "a@x.test", "b@x.test", "s"
    msg.set_content(body)
    for name, data, ctype in attachments:
        main, sub = ctype.split("/")
        msg.add_attachment(data, maintype=main, subtype=sub, filename=name)
    return msg


def kinds(findings):
    return sorted(f.kind for f in findings)


class SniffTests(SimpleTestCase):
    def test_signatures(self):
        iso = b"\x00" * 0x8001 + b"CD001" + b"\x00" * 10
        cases = {
            "exe": PE, "elf": b"\x7fELF" + b"\x00" * 20, "pdf": PDF, "zip": make_zip(["a"]), "png": PNG, "jpeg": JPEG,
            "gif": b"GIF89a" + b"\x00" * 10, "ole": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 10,
            "rtf": b"{\\rtf1\\ansi", "7z": b"7z\xbc\xaf\x27\x1c" + b"\x00" * 10, "rar": b"Rar!\x1a\x07\x00",
            "iso": iso, "html": b"  <!DOCTYPE html><html>", "svg": b"<?xml version='1.0'?><svg xmlns=''>",
            "script": b"#!/bin/sh\necho", "text": b"just some words\nand more\n", "unknown": b"\x00\x01\x02\x03\xfe\xfd",
        }
        for want, data in cases.items():
            self.assertEqual(checks.sniff(data), want, want)

    def test_two_bytes_are_not_a_program(self):
        self.assertEqual(checks.sniff(b"MZ"), "text")  # too short to be a PE: plain text


class NameTests(SimpleTestCase):
    def test_a_program_with_a_documents_name(self):
        self.assertEqual(kinds(checks.name_findings("invoice.pdf.exe")), ["double_extension"])
        self.assertEqual(kinds(checks.name_findings("scan.JPG.SCR")), ["double_extension"])
        self.assertEqual(kinds(checks.name_findings("setup.exe.exe")), ["double_extension"])

    def test_a_program_as_such_and_a_carrier(self):
        self.assertEqual(kinds(checks.name_findings("update.exe")), ["executable_attachment"])
        self.assertEqual(kinds(checks.name_findings("run.vbs")), ["executable_attachment"])
        carriers = checks.name_findings("form.html")
        self.assertEqual((kinds(carriers), carriers[0].level), (["carrier_attachment"], "info"))
        self.assertEqual(kinds(checks.name_findings("disk.iso")), ["carrier_attachment"])

    def test_the_right_to_left_override_and_invisible_characters_and_padding(self):
        rtl = checks.name_findings("invoice‮fdp.exe")
        self.assertIn("rtl_override", kinds(rtl))
        self.assertIn("\\u202e", next(f.filename for f in rtl if f.kind == "rtl_override"))  # spelled out, not rendered
        self.assertIn("invisible_name", kinds(checks.name_findings("re​port.exe")))
        self.assertIn("padded_name", kinds(checks.name_findings("invoice.pdf" + " " * 12 + ".exe")))

    def test_ordinary_names_say_nothing(self):
        for name in ("report.pdf", "my.file.v2.docx", "photo.jpeg", "archive.tar.gz", "notes", "Rapport trimestriel.xlsx", ""):
            self.assertEqual(checks.name_findings(name), [], name)

    def test_a_document_that_ends_in_a_document_extension_is_not_a_double_extension(self):
        self.assertEqual(checks.name_findings("report.docx.pdf"), [])


class TypeTests(SimpleTestCase):
    def test_a_program_under_another_name(self):
        found = checks.type_findings("invoice.pdf", "application/pdf", PE)
        self.assertEqual((kinds(found), found[0].level), (["type_mismatch"], "suspicious"))
        self.assertEqual(checks.type_findings("tool.exe", "application/octet-stream", PE), [])

    def test_a_page_or_an_archive_under_a_document_name(self):
        self.assertEqual(kinds(checks.type_findings("invoice.pdf", "application/pdf", b"<html><script>x</script>")), ["type_mismatch"])
        self.assertEqual(checks.type_findings("invoice.pdf", "", make_zip(["a"]))[0].level, "suspicious")

    def test_a_harmless_mismatch_is_only_a_fact(self):
        found = checks.type_findings("photo.png", "image/png", JPEG)
        self.assertEqual((kinds(found), found[0].level), (["type_mismatch"], "info"))

    def test_what_matches_or_cannot_be_told_says_nothing(self):
        self.assertEqual(checks.type_findings("a.pdf", "application/pdf", PDF), [])
        self.assertEqual(checks.type_findings("a.pdf", "application/pdf", b"\x00\x01\x02\xfe"), [])
        self.assertEqual(checks.type_findings("a.bin", "application/octet-stream", PE)[0].kind, "type_mismatch")

    def test_a_pdf_declared_as_something_else(self):
        self.assertEqual(kinds(checks.type_findings("a.pdf", "image/png", PDF)), ["declared_type"])


class ZipAndPdfTests(SimpleTestCase):
    def test_a_program_inside_an_archive(self):
        found = checks.zip_findings("docs.zip", "zip", make_zip(["readme.txt", "setup.exe"]))
        self.assertEqual(kinds(found), ["archive_with_executable"])
        self.assertIn(".exe", found[0].detail)

    def test_a_protected_archive(self):
        found = checks.zip_findings("a.zip", "zip", make_zip(["a.txt"], encrypted=True))
        self.assertEqual((kinds(found), found[0].level), (["encrypted_archive"], "info"))

    def test_macros(self):
        names = ["[Content_Types].xml", "word/vbaProject.bin"]
        self.assertEqual(kinds(checks.zip_findings("a.docx", "docx", make_zip(names))), ["macro_in_macro_free_name"])
        self.assertEqual(kinds(checks.zip_findings("a.docm", "docm", make_zip(names))), ["office_macros"])
        self.assertEqual(checks.zip_findings("a.docx", "docx", make_zip(["word/document.xml"])), [])

    def test_a_zip_with_a_huge_directory_is_not_opened(self):
        big = make_zip([f"f{i}" for i in range(60_000)])  # about 3.5 MB of central directory
        with patch("zipfile.ZipFile", side_effect=AssertionError("must not parse")):
            found = checks.zip_findings("a.zip", "zip", big)
        self.assertEqual(kinds(found), ["archive_unlisted"])
        self.assertEqual(found[0].level, "info")
        self.assertEqual(kinds(checks.zip_findings("a.zip", "zip", make_zip(["setup.exe"]))), ["archive_with_executable"])

    def test_the_size_guard_reads_the_directory_size_not_where_it_starts(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("photo.jpg", b"x" * (3 * 1024 * 1024))
            archive.writestr("setup.exe", b"x")
        self.assertEqual(kinds(checks.zip_findings("a.zip", "zip", out.getvalue())), ["archive_with_executable"])

    def test_a_large_directory_is_refused_whatever_the_end_record_says_elsewhere(self):
        big = bytearray(make_zip([f"f{i}" for i in range(60_000)]))
        end = big.rindex(b"PK\x05\x06")
        big[end + 4:end + 8] = b"PK\x05\x06"  # the disk numbers, to move a naive search for the end record
        with patch("zipfile.ZipFile", side_effect=AssertionError("must not parse")):
            self.assertEqual(kinds(checks.zip_findings("a.zip", "zip", bytes(big))), ["archive_unlisted"])

    def test_a_broken_zip_is_nothing(self):
        self.assertEqual(checks.zip_findings("a.zip", "zip", b"PK\x03\x04 not really"), [])

    def test_pdf_with_active_content(self):
        self.assertEqual(kinds(checks.pdf_findings("a.pdf", PDF + b"/JavaScript (app.alert(1))")), ["pdf_active"])
        self.assertEqual(kinds(checks.pdf_findings("a.pdf", PDF + b"/OpenAction 5 0 R")), ["pdf_active"])
        launch = checks.pdf_findings("a.pdf", PDF + b"/Launch /Win")
        self.assertEqual((kinds(launch), launch[0].level), (["pdf_launch"], "suspicious"))
        self.assertEqual(checks.pdf_findings("a.pdf", PDF), [])


class MessageTests(SimpleTestCase):
    def test_every_attachment_is_read_and_a_clean_mail_has_no_finding(self):
        result = checks.analyse_message(mail(("report.pdf", PDF, "application/pdf"), ("photo.png", PNG, "image/png")))
        self.assertEqual((len(result["attachments"]), result["findings"]), (2, []))

    def test_a_disguise_is_found_with_its_real_type(self):
        result = checks.analyse_message(mail(("invoice.pdf.exe", PE, "application/octet-stream")))
        self.assertEqual(result["attachments"][0]["real"], "exe")
        self.assertIn("double_extension", kinds(result["findings"]))
        self.assertEqual(result["attachments"][0]["findings"], sorted(result["attachments"][0]["findings"]))

    def test_no_attachment_no_rows(self):
        result = checks.analyse_message(mail())
        self.assertEqual((result["attachments"], result["findings"]), ([], []))

    def test_a_forwarded_message_is_looked_into(self):
        inner = mail(("evil.pdf.js", b"alert(1)", "text/javascript"))
        outer = mail()
        outer.add_attachment(inner)
        result = checks.analyse_message(outer)
        self.assertIn("double_extension", kinds(result["findings"]))

    def test_the_number_of_attachments_is_capped(self):
        many = [(f"a{i}.txt", b"hello", "text/plain") for i in range(checks.MAX_ATTACHMENTS + 10)]
        self.assertEqual(len(checks.analyse_message(mail(*many))["attachments"]), checks.MAX_ATTACHMENTS)

    def test_a_part_that_cannot_be_decoded_is_skipped_and_counted(self):
        class Broken:
            def is_multipart(self):
                return False

            def get_content_type(self):
                return "application/octet-stream"

            def get_content_disposition(self):
                return "attachment"

            def get_filename(self):
                return "broken.bin"

            def get_payload(self, decode=False):
                raise ValueError("broken encoding")

        class Message:
            def walk(self):
                return iter([Broken()])

        result = checks.analyse_message(Message())
        self.assertEqual((result["attachments"], result["unreadable"]), ([], 1))


class ReportTests(SimpleTestCase):
    def setUp(self):
        self.findings = [
            checks.Finding("carrier_attachment", "info", "a.html", "a page"),
            checks.Finding("double_extension", "suspicious", "b.pdf.exe", "a program"),
            checks.Finding("double_extension", "suspicious", "c.doc.scr", "a program"),
        ]

    def test_one_taxonomy_per_kind_worst_first(self):
        rows = checks.taxonomies(self.findings)
        self.assertEqual([(r["level"], r["predicate"], r["value"]) for r in rows],
                         [("suspicious", "double_extension", "2"), ("info", "carrier_attachment", "1")])
        self.assertEqual({r["namespace"] for r in rows}, {"Attachments"})

    def test_the_notes_lead_with_what_is_suspicious_and_are_not_repeated(self):
        notes = checks.notes(self.findings + [self.findings[1]])
        self.assertEqual(len(notes), 3)
        self.assertTrue(notes[0].startswith("b.pdf.exe:"))
        self.assertTrue(notes[-1].startswith("a.html:"))

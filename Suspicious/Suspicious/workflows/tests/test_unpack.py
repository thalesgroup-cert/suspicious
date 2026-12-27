"""The archive extractor. Every archive is built here; nothing is read from disk."""
import gzip
import io
import tarfile
import zipfile
from unittest import mock

from django.test import SimpleTestCase, TestCase

from workflows import unpack
from workflows.checks import CHECKS, DONE, FAILED, NOTHING
from workflows.material import from_bytes
from workflows.unpack import Budget, archive_kind

from . import mails


def zipped(files: dict, compression=zipfile.ZIP_DEFLATED) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return out.getvalue()


def tarred(files: dict) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return out.getvalue()


def encrypted(name: str, data: bytes, password: bytes) -> bytes:
    """A ZipCrypto zip of one stored file: the standard library reads these but cannot write them."""
    keys = [0x12345678, 0x23456789, 0x34567890]
    table = []
    for n in range(256):
        for _ in range(8):
            n = (n >> 1) ^ 0xEDB88320 if n & 1 else n >> 1
        table.append(n)

    def crc(c, b):
        return (c >> 8) ^ table[(c ^ b) & 0xFF]

    def update(b):
        keys[0] = crc(keys[0], b)
        keys[1] = ((keys[1] + (keys[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = crc(keys[2], keys[1] >> 24)

    for b in password:
        update(b)
    check = zipfile.crc32(data)
    body = bytearray()
    for b in b"\x00" * 11 + bytes([check >> 24]) + data:
        t = keys[2] | 2
        body.append(b ^ (((t * (t ^ 1)) >> 8) & 0xFF))
        update(b)

    plain = zipped({name: data}, zipfile.ZIP_STORED)
    end = plain.index(b"PK\x01\x02")
    header, central = bytearray(plain[:30 + len(name)]), bytearray(plain[end:])
    for block, flag, size in ((header, 6, 18), (central, 8, 20)):
        block[flag] |= 1
        block[size:size + 4] = len(body).to_bytes(4, "little")
    out = bytes(header) + bytes(body) + bytes(central)
    offset = out.rindex(b"PK\x05\x06") + 16
    return out[:offset] + (len(header) + len(body)).to_bytes(4, "little") + out[offset + 4:]


def run(data, name="a.zip", passwords=(), budget=None):
    return unpack.unpack(data, name, list(passwords), budget or Budget())


class KindTests(SimpleTestCase):
    def test_kinds(self):
        self.assertEqual(archive_kind(zipped({"a.txt": b"x"})), "zip")
        self.assertEqual(archive_kind(gzip.compress(b"x")), "gzip")
        self.assertEqual(archive_kind(tarred({"a.txt": b"x"})), "tar")
        for magic in (b"Rar!\x1a\x07\x00", b"7z\xbc\xaf\x27\x1c", b"BZh9", b"\xfd7zXZ\x00"):
            self.assertEqual(archive_kind(magic + b"\x00" * 20), "unsupported", magic)
        self.assertEqual(archive_kind(b"just text"), "")

    def test_an_office_document_is_not_an_archive(self):
        ooxml = {"[Content_Types].xml": b"<x/>", "_rels/.rels": b"<x/>", "word/document.xml": b"<x/>"}
        self.assertEqual(archive_kind(zipped(ooxml)), "")
        self.assertEqual(archive_kind(zipped({"mimetype": b"application/vnd.oasis.opendocument.text",
                                              "content.xml": b"<x/>"}, zipfile.ZIP_STORED)), "")

    def test_a_document_with_charts_pictures_and_fonts_stays_a_document(self):
        parts = ("word/embeddings/Workbook.xlsx", "word/media/a.svg", "word/media/a.mp4", "word/fonts/a.fntdata",
                 "_xmlsignatures/origin.sigs", "layout-cache")
        ooxml = {"[Content_Types].xml": b"<x/>", "_rels/.rels": b"<x/>", **{p: b"x" for p in parts}}
        self.assertEqual(archive_kind(zipped(ooxml)), "")

    def test_a_marker_name_does_not_make_a_zip_a_document(self):
        for marker in ("mimetype", "[Content_Types].xml"):
            self.assertEqual(archive_kind(zipped({marker: b"", "invoice.exe": b"MZ"})), "zip", marker)
        ooxml = {"[Content_Types].xml": b"<x/>", "_rels/.rels": b"<x/>", "word/run.exe": b"MZ"}
        self.assertEqual(archive_kind(zipped(ooxml)), "zip")

    def test_other_archives_are_recognised_as_shut(self):
        for data, name in ((b"MSCF" + b"\x00" * 40, "a.cab"), (b"\x00" * 32769 + b"CD001", "a.iso"),
                           (b"\x28\xb5\x2f\xfd" + b"\x00" * 8, "a.zst"), (b"old style tar" * 50, "a.tar"),
                           (b"anything", "a.ace")):
            self.assertEqual(archive_kind(data, name), "unsupported", name)
        self.assertEqual(archive_kind(b"just text", "a.txt"), "")

    def test_a_zip_behind_other_bytes_is_still_a_zip(self):
        self.assertEqual(archive_kind(b"x" + zipped({"a.txt": b"x"}), "a.zip"), "zip")


class HiddenContentTests(SimpleTestCase):
    """Parts another tool would extract and this one would pass over must be said."""

    def test_two_zips_joined(self):
        found = run(zipped({"invoice.exe": b"MZ"}) + zipped({"readme.txt": b"x"}))
        self.assertIn("damaged", found.shut)

    def test_a_declared_size_smaller_than_the_data(self):
        data = bytearray(zipped({"a.txt": b"harmless" + b"hidden" * 100}))
        for start, size, crc in ((data.index(b"PK\x03\x04"), 22, 14), (data.index(b"PK\x01\x02"), 24, 16)):
            data[start + size:start + size + 4] = (8).to_bytes(4, "little")
            data[start + crc:start + crc + 4] = zipfile.crc32(b"harmless").to_bytes(4, "little")
        self.assertIn("damaged", run(bytes(data)).shut)

    def test_a_tar_that_stops_before_its_end(self):
        data = bytearray(tarred({"a.txt": b"x", "run.exe": b"MZ"}))
        data[1024 + 148:1024 + 156] = b"0000000\x00"  # the checksum of the second header
        self.assertIn("damaged", run(bytes(data), "a.tar").shut)

    def test_the_names_of_what_stays_shut_are_returned(self):
        found = run(zipped({"big.exe": b"\x00" * (unpack.MAX_FILE_BYTES + 1)}))
        self.assertEqual(found.unopened, ["big.exe"])


    def test_an_empty_directory_after_other_content(self):
        empty = io.BytesIO()
        zipfile.ZipFile(empty, "w").close()
        found = run(zipped({"invoice.exe": b"MZ"}) + empty.getvalue())
        self.assertIn("damaged", found.shut)
        self.assertEqual(run(empty.getvalue()).shut, set())

    def test_a_tar_member_of_an_unknown_type(self):
        data = bytearray(tarred({"run.exe": b"MZ"}))
        data[156] = ord("9")
        data[148:156] = b" " * 8
        data[148:156] = b"%06o\x00 " % sum(data[:512])
        found = run(bytes(data), "a.tar")
        self.assertEqual((found.shut, found.unopened), ({"format"}, ["run.exe"]))

    def test_a_member_well_over_the_limit_is_a_limit(self):
        found = run(zipped({"big": b"\x00" * (unpack.MAX_FILE_BYTES + 1024 * 1024)}))
        self.assertEqual(found.shut, {"limit"})
        found = run(zipped({"big": b"\x00" * (2 * unpack.MAX_FILE_BYTES)}))
        self.assertEqual(found.shut, {"limit"})

    def test_the_name_inside_an_oversized_gzip_is_kept(self):
        found = run(gzip.compress(b"\x00" * (unpack.MAX_FILE_BYTES + 1)), "run.exe.gz")
        self.assertEqual((found.shut, found.unopened), ({"limit"}, ["run.exe"]))


class CostTests(SimpleTestCase):
    def test_bytes_of_a_failed_read_are_charged(self):
        data = bytearray(zipped({"a": b"x" * 500_000}, zipfile.ZIP_STORED))
        data[1000] ^= 1  # a bad CRC
        budget = Budget()
        self.assertEqual(run(bytes(data), budget=budget).shut, {"damaged"})
        self.assertGreater(unpack.MAX_BYTES - budget.bytes_left, 400_000)

    def test_members_that_fail_count_towards_the_file_limit(self):
        data = zipped({f"{n}": b"x" for n in range(unpack.MAX_FILES + 5)}, zipfile.ZIP_BZIP2)
        found = run(data)
        self.assertEqual(found.shut, {"format", "limit"})
        self.assertEqual(len(found.unopened), unpack.MAX_FILES)

    def test_the_time_limit(self):
        found = run(zipped({"a": b"x"}), budget=Budget(deadline=0))
        self.assertEqual((found.files, found.shut), ([], {"limit"}))


class UnpackTests(SimpleTestCase):
    def test_zip_gzip_and_tar(self):
        self.assertEqual(run(zipped({"dir/a.txt": b"hello"})).files, [("dir/a.txt", b"hello")])
        self.assertEqual(run(gzip.compress(b"hello"), "note.txt.gz").files, [("note.txt", b"hello")])
        self.assertEqual(run(tarred({"a.txt": b"hello"}), "a.tar").files, [("a.txt", b"hello")])

    def test_a_tar_gz_is_one_level(self):
        found = run(gzip.compress(tarred({"a.txt": b"hello"})), "a.tar.gz")
        self.assertEqual((found.files, found.nested, found.shut), ([("a.txt", b"hello")], False, set()))

    def test_archives_inside_are_followed_to_depth_three(self):
        deep = zipped({"four.txt": b"x"})
        for name in ("3.zip", "2.zip"):
            deep = zipped({name: deep})
        found = run(deep)  # three levels
        self.assertIn(("four.txt", b"x"), found.files)
        self.assertEqual((found.nested, found.shut), (True, set()))
        found = run(zipped({"1.zip": deep}))  # four
        self.assertNotIn(("four.txt", b"x"), found.files)
        self.assertEqual(found.shut, {"limit"})

    def test_too_many_files(self):
        found = run(zipped({f"{n}.txt": b"x" for n in range(unpack.MAX_FILES + 5)}))
        self.assertEqual((len(found.files), found.shut), (unpack.MAX_FILES, {"limit"}))

    def test_a_file_too_large_is_left_shut(self):
        found = run(zipped({"big": b"\x00" * (unpack.MAX_FILE_BYTES + 1), "small": b"x"}))
        self.assertEqual((found.files, found.shut), ([("small", b"x")], {"limit"}))
        found = run(gzip.compress(b"\x00" * (unpack.MAX_FILE_BYTES + 1)), "big.gz")
        self.assertEqual((found.files, found.shut), ([], {"limit"}))

    def test_the_byte_budget_is_shared(self):
        budget = Budget(10)
        self.assertEqual(len(run(zipped({"a": b"123456"}), budget=budget).files), 1)
        found = run(zipped({"b": b"123456"}), budget=budget)
        self.assertEqual((found.files, found.shut), ([], {"limit"}))

    def test_a_directory_too_big_is_not_parsed(self):
        self.assertEqual(run(zipped({f"f{n}": b"" for n in range(60_000)})).shut, {"limit"})

    def test_members_that_cannot_be_read_within_bounds_are_not_opened(self):
        for compression in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
            found = run(zipped({"a": b"x" * 100}, compression))
            self.assertEqual((found.files, found.shut), ([], {"format"}))
        self.assertEqual(run(b"Rar!\x1a\x07\x00rest", "a.rar").shut, {"format"})

    def test_password_from_the_candidates(self):
        data = encrypted("a.txt", b"secret text", b"Blue42")
        found = run(data, passwords=["nope", "Blue42"])
        self.assertEqual((found.files, found.shut), ([("a.txt", b"secret text")], set()))
        found = run(data, passwords=["nope"])
        self.assertEqual((found.files, found.shut), ([], {"password"}))

    def test_damaged_archives(self):
        whole = zipped({"a.txt": b"x" * 1000})
        self.assertEqual(run(whole[:len(whole) // 2]).shut, {"damaged"})
        self.assertEqual(run(gzip.compress(b"x" * 1000)[:20], "a.gz").shut, {"damaged"})
        self.assertEqual(run(tarred({"a": b"x" * 2000})[:700], "a.tar").shut, {"damaged"})


def mail(*attachments, body="Please see the attached file."):
    msg = mails._message(body=body)
    for name, data in attachments:
        msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return msg.as_bytes()


def check(raw, key="base.unpack"):
    with mails.ours():
        return CHECKS[key].run(from_bytes(raw))


PROGRAM = b"MZ" + b"\x00" * 200


class UnpackCheckTests(TestCase):
    def test_no_archive_is_nothing(self):
        self.assertEqual([r.status for r in check(mails.plain())], [NOTHING])
        self.assertEqual([r.status for r in check(mail(("a.txt", b"x")))], [NOTHING])

    def test_what_is_inside(self):
        raw = mail(("notes.txt", b"x"),
                   ("a.zip", zipped({"run.exe": PROGRAM, "in.zip": zipped({"n.txt": b"see https://a.example.com/x"})})))
        [result] = check(raw)
        self.assertEqual((result.status, result.item.label), (DONE, "attachment 2"))
        out = result.outputs
        self.assertEqual((out["files"], out["links"], out["executable"], out["nested"], out["not_opened"],
                          out["deny_listed"]), (3, 1, True, True, False, False))
        self.assertEqual(result.detail, "3 files and 1 link inside")
        self.assertGreater(out["points"], 0)

    def test_a_disguised_program_inside_is_a_fact(self):
        [result] = check(mail(("a.zip", zipped({"report.pdf": PROGRAM}))))
        self.assertIn("type_mismatch", {f.key for f in result.facts})
        self.assertTrue(result.outputs["executable"])

    def test_the_same_finding_as_the_attachment_check_is_the_same_fact(self):
        raw = mail(("a.zip", zipped({"run.exe": PROGRAM})))
        [inside], [outside] = check(raw), check(raw, "base.attachments")
        self.assertEqual(inside.item, outside.item)
        self.assertEqual([f for f in inside.facts if f.key == "archive_with_executable"],
                         [f for f in outside.facts if f.key == "archive_with_executable"])
        self.assertEqual(len(outside.facts), 1)

    def test_no_name_from_inside_reaches_a_result(self):
        results = check(mail(("a.zip", zipped({"Salaries-of-Jane.pdf.exe": PROGRAM}))))
        self.assertNotIn("Salaries", repr(results))

    def test_a_password_from_the_body(self):
        data = encrypted("a.txt", b"secret text", b"Blue42")
        [result] = check(mail(("a.zip", data), body="The password: Blue42."))
        self.assertEqual((result.outputs["files"], result.outputs["not_opened"]), (1, False))
        self.assertNotIn("Blue42", repr(result))

    def test_what_stays_shut_is_not_a_clean_answer(self):
        results = check(mail(("a.zip", encrypted("a.txt", b"x", b"Blue42"))))
        self.assertEqual([r.status for r in results], [DONE, FAILED])
        self.assertTrue(results[0].outputs["not_opened"])
        self.assertEqual(results[0].detail, "")  # "0 files inside" would read as an empty archive
        self.assertIn("encrypted_archive", {f.key for f in results[0].facts})
        self.assertEqual(results[1].detail, "an archive was not fully opened (password)")
        results = check(mail(("a.rar", b"Rar!\x1a\x07\x00rest")))
        self.assertEqual(results[1].detail, "an archive was not fully opened (format)")

    def test_a_link_inside_on_the_deny_list(self):
        raw = mail(("a.zip", zipped({"n.txt": b"go to https://login.bad-site.example.com/x"})))
        with mock.patch("workflows.checks.get_deny_listed_domains_set", return_value={"bad-site.example.com"}):
            [result] = check(raw)
        self.assertTrue(result.outputs["deny_listed"])
        self.assertIn("inner_link_deny_listed", {f.key for f in result.facts})

    def test_an_unreadable_deny_list_is_said(self):
        raw = mail(("a.zip", zipped({"n.txt": b"https://a.example.com/x"})))
        with mock.patch("workflows.checks.get_deny_listed_domains_set", side_effect=RuntimeError("db")):
            results = check(raw)
        self.assertEqual([r.status for r in results], [DONE, FAILED])


class ReviewFindingTests(TestCase):
    def test_a_link_far_into_a_file_is_still_checked(self):
        padding = "".join(f"https://a{n}.example.com/ " for n in range(1200)) + "x" * (2 * 1024 * 1024)
        raw = mail(("a.zip", zipped({"n.html": (padding + " https://bad-site.example.com/").encode()})))
        with mock.patch("workflows.checks.get_deny_listed_domains_set", return_value={"bad-site.example.com"}):
            results = check(raw)
        self.assertTrue(results[0].outputs["deny_listed"])

    def test_utf16_and_escaped_links(self):
        for data in ("https://bad-site.example.com/x".encode("utf-16"),
                     b'<a href="https&#58;//bad-site.example.com/">x</a>'):
            with mock.patch("workflows.checks.get_deny_listed_domains_set", return_value={"bad-site.example.com"}):
                [result] = check(mail(("a.zip", zipped({"n.html": data}))))
            self.assertTrue(result.outputs["deny_listed"], data)

    def test_an_odd_body_charset_does_not_lose_the_archives(self):
        msg = mails._message(body="x")
        msg.set_content("x")
        msg.replace_header("Content-Type", 'text/plain; charset="utf-7"')
        msg.set_payload("password +2AA-abc123")
        msg.add_attachment(zipped({"run.exe": PROGRAM}), maintype="application", subtype="zip", filename="a.zip")
        [result] = check(msg.as_bytes())
        self.assertTrue(result.outputs["executable"])

    def test_a_password_written_without_a_space(self):
        data = encrypted("a.txt", b"secret", b"1234")
        [result] = check(mail(("a.zip", data), body="Password:1234"))
        self.assertFalse(result.outputs["not_opened"])

    def test_a_program_that_stays_shut_is_still_a_program(self):
        results = check(mail(("a.zip", encrypted("run.exe", PROGRAM, b"Zq9xx"))))
        self.assertTrue(results[0].outputs["executable"])
        self.assertIn("archive_with_executable", {f.key for f in results[0].facts})

    def test_attachments_past_the_limit_are_said(self):
        files = [(f"{n}.txt", b"x") for n in range(50)] + [("late.zip", zipped({"run.exe": PROGRAM}))]
        results = check(mail(*files))
        self.assertIn((FAILED, "attachments past the limit were not read"), [(r.status, r.detail) for r in results])

    def test_an_archive_name_on_unknown_bytes_is_shut(self):
        results = check(mail(("a.ace", b"whatever")))
        self.assertEqual(results[1].detail, "an archive was not fully opened (format)")

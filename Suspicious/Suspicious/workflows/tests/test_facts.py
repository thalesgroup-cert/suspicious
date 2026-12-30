from types import SimpleNamespace as NS
from unittest import TestCase

from workflows.facts import GROUP_CAPS, Fact, from_findings, from_lookalike, from_signals, total


def keys(facts):
    return {f.key for f in facts}


def pts(facts):
    return {f.key: f.points for f in facts}


def auth(trusted, **verdicts):
    return {"authentication_results": [{"authserv_id": "mx.corp.example", "spf": "", "dkim": "", "dmarc": "", "arc": "",
                                        "trusted": trusted, **verdicts}]}


class TotalTests(TestCase):
    def test_related_facts_count_once(self):
        self.assertEqual(total([Fact("a", "text", 6, ""), Fact("b", "text", 5, "")]), 8)

    def test_groups_add_up_and_an_unknown_group_has_the_default_cap(self):
        self.assertEqual(total([Fact("a", "text", 6, ""), Fact("b", "header", 6, "")]), 12)
        self.assertEqual(total([Fact("a", "new", 9, "")]), 6)
        self.assertEqual(total([]), 0)

    def test_caps_of_the_existing_checks_are_kept(self):
        self.assertEqual({k: GROUP_CAPS[k] for k in ("obfuscation", "host", "brand", "target", "thread", "reply_to",
                                                     "history", "self_reply", "identity", "attachment")},
                         {"obfuscation": 15, "host": 12, "brand": 10, "target": 6, "thread": 15, "reply_to": 12,
                          "history": 10, "self_reply": 12, "identity": 10, "attachment": 12})
        self.assertEqual([GROUP_CAPS[k] for k in ("nested", "auth", "header", "text", "lookalike", "attachment_file")],
                         [12, 6, 8, 8, 12, 15])


class SignalFactTests(TestCase):
    def test_a_header_stamped_by_an_untrusted_server_gives_no_points(self):
        self.assertEqual(from_signals(auth(False, dmarc="fail", spf="fail")), [])

    def test_a_trusted_server_dmarc_fail_is_six_spf_or_dkim_three(self):
        self.assertEqual(pts(from_signals(auth(True, dmarc="fail"))), {"auth_dmarc_fail": 6})
        self.assertEqual(pts(from_signals(auth(True, spf="softfail"))), {"auth_spf_fail": 3})
        self.assertEqual(pts(from_signals(auth(True, dkim="fail"))), {"auth_dkim_fail": 3})
        self.assertEqual(from_signals(auth(True, spf="pass", dkim="none", dmarc="neutral")), [])

    def test_no_trusted_server_configured_gives_two(self):
        facts = from_signals(auth(None, dmarc="fail", spf="fail"))
        self.assertEqual(pts(facts), {"auth_fail_unverified": 2})
        self.assertIn("DMARC fail", facts[0].note)

    def test_only_a_fail_is_a_failure(self):
        for result in ("temperror", "permerror", "policy", "neutral", "none", "pass", "hardfail", ""):
            for trusted in (True, None):
                self.assertEqual(from_signals(auth(trusted, spf=result, dkim=result, dmarc=result)), [], result)
        self.assertEqual(from_signals(auth(True, dmarc="softfail")), [])
        self.assertEqual(pts(from_signals(auth(True, dkim="softfail"))), {"auth_dkim_fail": 3})

    def test_dmarc_pass_in_the_same_header_forgives_spf_and_dkim(self):
        for trusted in (True, None):
            self.assertEqual(from_signals(auth(trusted, dmarc="pass", spf="fail", dkim="fail")), [])
        both = {"authentication_results": [*auth(True, dmarc="pass")["authentication_results"],
                                           *auth(True, spf="fail")["authentication_results"]]}
        self.assertEqual(pts(from_signals(both)), {"auth_spf_fail": 3})

    def test_header_facts(self):
        s = {"text": {"from_count": 2}, "message_id": {"present": False}, "thread": {"fake_thread": True},
             "envelope": {"reply_to_differs": True, "reply_to_domain": "other.example"},
             "received": {"times_out_of_order": True, "date_to_first_hop_seconds": 90000}}
        facts = from_signals(s)
        self.assertEqual(pts(facts), {"many_from": 6, "no_message_id": 3, "fake_thread": 3, "reply_to_differs": 2,
                                      "date_skew": 2, "received_out_of_order": 1})
        self.assertTrue(all(f.group == "header" for f in facts))
        self.assertIn("other.example", {f.key: f.note for f in facts}["reply_to_differs"])

    def test_a_day_is_not_a_skew_and_a_missing_signal_is_nothing(self):
        self.assertEqual(from_signals({"received": {"date_to_first_hop_seconds": 86400}}), [])
        self.assertEqual(from_signals({"message_id": {"present": True, "count": 1}, "text": {"from_count": 1}}), [])
        self.assertEqual(from_signals({}), [])

    def test_text_facts(self):
        s = {"text": {"subject_mixed_script_words": ["pаypal"], "display_invisible_characters": 2}}
        facts = from_signals(s)
        self.assertEqual(pts(facts), {"mixed_alphabets": 6, "invisible_text": 5})
        self.assertTrue(all(f.group == "text" for f in facts))

    def test_text_from_a_mail_is_clipped_and_stripped_of_hidden_characters(self):
        word = "q" * 300 + "‮"
        note = from_signals({"text": {"subject_mixed_script_words": [word]}})[0].note
        self.assertNotIn("‮", note)
        self.assertLess(note.count("q"), 121)
        host = "x" * 500 + ".example"
        notes = [f.note for f in from_signals({"envelope": {"reply_to_differs": True, "reply_to_domain": host}})]
        self.assertLess(len(notes[0]), 200)

    def test_wrong_types_do_not_raise(self):
        self.assertEqual(from_signals({"text": "x", "received": 5, "authentication_results": [None, 3],
                                       "envelope": [], "message_id": None, "thread": 1}), [])
        self.assertEqual(from_signals(None), [])


F = lambda kind, level="suspicious", detail="d": NS(kind=kind, level=level, filename="a.pdf", detail=detail)  # noqa: E731


class FindingFactTests(TestCase):
    def test_points_by_kind(self):
        table = {"double_extension": 15, "rtl_override": 12, "executable_attachment": 12, "macro_in_macro_free_name": 12,
                 "type_mismatch": 10, "archive_with_executable": 10, "pdf_launch": 10, "padded_name": 10,
                 "invisible_name": 6, "encrypted_archive": 4, "office_macros": 3, "pdf_active": 2, "carrier_attachment": 2,
                 "declared_type": 0, "archive_unlisted": 0, "something_new": 0}
        for kind, points in table.items():
            facts = from_findings([F(kind)])["a.pdf"]
            self.assertEqual((facts[0].points, facts[0].group), (points, "attachment_file"), kind)

    def test_info_type_mismatch_is_zero_and_findings_are_split_by_file(self):
        out = from_findings([F("type_mismatch", "info"), NS(kind="double_extension", level="suspicious", filename="b.exe", detail="x")])
        self.assertEqual({k: [f.points for f in v] for k, v in out.items()}, {"a.pdf": [0], "b.exe": [15]})
        self.assertEqual(from_findings([]), {})

    def test_two_attachments_of_one_name_do_not_add_up(self):
        out = from_findings([F("type_mismatch", "info"), F("type_mismatch"), F("type_mismatch"), F("pdf_active")])
        self.assertEqual([(f.key, f.points) for f in out["a.pdf"]], [("type_mismatch", 10), ("pdf_active", 2)])
        self.assertEqual(total(out["a.pdf"]), 12)

    def test_the_note_is_fixed_and_quotes_nothing_of_the_finding(self):
        for kind in ("pdf_active", "type_mismatch", "something_new"):
            note = from_findings([F(kind, detail="z" * 500)])["a.pdf"][0].note
            self.assertNotIn("z", note, kind)


class LookalikeTests(TestCase):
    def test_points_by_kind(self):
        for kind, points in {"lookalike_characters": 12, "close_spelling": 10, "contains_company_name": 6, "other_tld": 3}.items():
            facts = from_lookalike(NS(kind=kind, company="corp.example"), "corp-x.example")
            self.assertEqual((facts[0].points, facts[0].group), (points, "lookalike"), kind)
            self.assertIn("corp.example", facts[0].note)

    def test_nothing_found(self):
        self.assertEqual(from_lookalike(None, "ok.example"), [])

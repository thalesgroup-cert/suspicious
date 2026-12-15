import email
import email.policy

from django.test import SimpleTestCase

from connectors.contrib.mail_signals import signals as sig


def _msg(*lines):
    return email.message_from_string("\n".join(lines) + "\n", policy=email.policy.compat32)


CHAIN = (
    "Received: from mx.corp.test (mx.corp.test [10.0.0.5]) by inbox.corp.test with ESMTPS; Mon, 01 Jun 2026 10:00:05 +0000",
    "Received: from relay.example (relay.example [203.0.113.7]) by mx.corp.test with ESMTPS; Mon, 01 Jun 2026 10:00:03 +0000",
    "Received: from [192.0.2.9] (pc) by relay.example with ESMTPSA; Mon, 01 Jun 2026 10:00:01 +0000",
    "Date: Mon, 01 Jun 2026 09:59:50 +0000",
)


class SignalsTest(SimpleTestCase):
    def test_message_id_missing_present_and_foreign(self):
        self.assertIs(sig.message_id(_msg("From: a@x.test"))["present"], False)
        ok = sig.message_id(_msg("From: Bob <bob@corp.test>", "Message-ID: <abc123@mail.corp.test>"))
        self.assertEqual(ok, {"present": True, "count": 1, "domain": "mail.corp.test", "matches_from": True})
        foreign = sig.message_id(_msg("From: ceo@corp.test", "Message-ID: <0.1.2@mailer.sendgrid.example>"))
        self.assertIs(foreign["matches_from"], False)
        self.assertEqual(sig.message_id(_msg("From: a@x.test", "Message-ID: <a@x.test>", "Message-ID: <b@x.test>"))["count"], 2)
        self.assertEqual(sig.message_id(_msg("From: a@x.test", "Message-ID: not-an-id"))["domain"], "")

    def test_fake_thread(self):
        for subject in ("RE: invoice 4411", "Fwd: RE: invoice", "TR: facture", "=?utf-8?q?RE=3A_urgent?="):
            self.assertIs(sig.thread(_msg(f"Subject: {subject}"))["fake_thread"], True, subject)
        self.assertIs(sig.thread(_msg("Subject: RE: hi", "In-Reply-To: <a@x.test>"))["fake_thread"], False)
        self.assertIs(sig.thread(_msg("Subject: RE: hi", "References: <a@x.test>"))["fake_thread"], False)
        self.assertIs(sig.thread(_msg("Subject: Invoice, re: payment"))["reply_prefix"], False)

    def test_received_chain(self):
        result = sig.received_chain(_msg(*CHAIN))
        self.assertEqual((result["hops"], result["with"]), (3, ["ESMTPS", "ESMTPS", "ESMTPSA"]))
        self.assertEqual((result["first_hop_with"], result["authenticated_submission"]), ("ESMTPSA", True))
        self.assertEqual((result["encrypted_hops"], result["times_out_of_order"], result["date_to_first_hop_seconds"]),
                         (3, False, 11))

    def test_received_order_flags_a_real_reversal_but_not_clock_skew(self):
        forged = (CHAIN[0].replace("10:00:05", "09:00:05"),) + CHAIN[1:]
        self.assertIs(sig.received_chain(_msg(*forged))["times_out_of_order"], True)
        skewed = (CHAIN[0].replace("10:00:05", "10:00:02").replace("10:00:03", "10:00:40"),) + CHAIN[1:]
        self.assertIs(sig.received_chain(_msg(*skewed))["times_out_of_order"], False)

    def test_a_broken_or_missing_chain_does_not_raise(self):
        empty = sig.received_chain(_msg("Subject: x"))
        self.assertEqual((empty["hops"], empty["date_to_first_hop_seconds"], empty["first_hop_with"]), (0, None, ""))
        odd = sig.received_chain(_msg("Received: from a by b; not a date", "Date: nonsense"))
        self.assertEqual((odd["missing_times"], odd["date_to_first_hop_seconds"]), (1, None))
        flood = ["Received: from a by b with SMTP; Mon, 01 Jun 2026 10:00:00 +0000"] * 500
        self.assertEqual(sig.received_chain(_msg(*flood))["hops"], 60)

    def test_automation_markers(self):
        self.assertEqual(sig.automation(_msg("Auto-Submitted: auto-replied"))["kind"], "auto-generated")
        self.assertEqual(sig.automation(_msg("Auto-Submitted: no"))["kind"], "")
        news = sig.automation(_msg("List-Unsubscribe: <mailto:u@x.test>, <https://x.test/u?id=1>",
                                   "List-Unsubscribe-Post: List-Unsubscribe=One-Click", "X-Mailer: MassSender 4.2"))
        self.assertEqual((news["kind"], news["one_click"], news["list_unsubscribe_schemes"], news["mailer"]),
                         ("bulk", True, ["https", "mailto"], "MassSender 4.2"))
        self.assertEqual(sig.automation(_msg("Precedence: bulk"))["kind"], "bulk")
        self.assertEqual(sig.automation(_msg("From: a@x.test", "Subject: hi"))["kind"], "")

    def test_subject_and_display_name(self):
        hidden = sig.display_text(_msg("Subject: pass\u200bword\u202e expired"))
        self.assertEqual(hidden["subject_invisible_characters"], 2)
        encoded = sig.display_text(_msg("Subject: =?utf-8?b?cGFzc3dvcmTigK4=?="))   # "password" + U+202E
        self.assertEqual((encoded["subject_encoded"], encoded["subject_invisible_characters"]), (True, 1))
        spoof = sig.display_text(_msg("Subject: Verify your p\u0430ypal account"))            # Cyrillic a
        self.assertEqual(spoof["subject_mixed_script_words"], ["p\u0430ypal"])
        honest = sig.display_text(_msg("Subject: Meeting \u0412\u0441\u0442\u0440\u0435\u0447\u0430 at noon"))
        self.assertEqual(honest["subject_mixed_script_words"], [])
        names = sig.display_text(_msg("From: =?utf-8?q?P=D0=B0yPal?= <pay@x.test>", "From: other@x.test"))
        self.assertEqual((names["display_mixed_script_words"], names["from_count"]), (["P\u0430yPal"], 2))
        self.assertTrue(sig.display_text(_msg("Subject: =?nosuch-charset?q?abc?= =?utf-8?b?!!!?="))["subject_encoded"])

    def test_authentication_results_say_who_stamped_them(self):
        found = sig.authentication_results(_msg(
            "Authentication-Results: mx.corp.test; spf=pass smtp.mailfrom=a.test; dkim=none; dmarc=pass header.from=a.test",
            "Authentication-Results: relay.example; spf=fail; dmarc=fail"))
        self.assertEqual(found[0]["authserv_id"], "mx.corp.test")
        self.assertEqual((found[0]["spf"], found[0]["dkim"], found[0]["dmarc"]), ("pass", "none", "pass"))
        self.assertEqual((found[1]["authserv_id"], found[1]["spf"], found[1]["dmarc"]), ("relay.example", "fail", "fail"))

    def _read(self, value):
        return sig.authentication_results(_msg("Authentication-Results: " + value))[0]

    def test_a_property_value_is_never_a_result(self):
        found = self._read('mx.corp.test; dmarc=fail header.from=a.test; spf=fail smtp.mailfrom="x dkim=pass dmarc=pass"@b.test')
        self.assertEqual((found["dmarc"], found["spf"], found["dkim"]), ("fail", "fail", ""))

    def test_a_quoted_semicolon_does_not_start_a_method(self):
        found = self._read('mx.corp.test; spf=fail smtp.mailfrom="a; dmarc=pass"@b.test')
        self.assertEqual((found["spf"], found["dmarc"]), ("fail", ""))

    def test_a_repeated_method_keeps_the_worst_result(self):
        found = self._read("mx.corp.test; dkim=pass header.d=a.test; dkim=fail header.d=b.test; dkim=pass header.d=c.test")
        self.assertEqual(found["dkim"], "fail")

    def test_comments_are_ignored(self):
        found = self._read("mx.corp.test (a; dmarc=pass) ; spf=softfail (dkim=pass; ok) smtp.mailfrom=a.test")
        self.assertEqual((found["authserv_id"], found["spf"], found["dmarc"], found["dkim"]), ("mx.corp.test", "softfail", "", ""))

    def test_a_stray_quote_or_bracket_in_a_plain_value_loses_no_later_result(self):
        for stray in ('a"b@x.example', "a(b@x.example", 'a"b@x.example y"'):
            found = self._read(f"mx.corp.test; spf=pass smtp.mailfrom={stray}; dmarc=fail header.from=a.test")
            self.assertEqual((found["spf"], found["dmarc"]), ("pass", "fail"), stray)

    def test_an_unterminated_quote_or_comment_never_gives_a_pass(self):
        for tail in ('smtp.mailfrom="x; dmarc=pass', "(x; dmarc=pass"):
            self.assertEqual(self._read(f"mx.corp.test; dmarc=fail header.from=a.test; spf=pass {tail}")["dmarc"], "fail")
            self.assertEqual(self._read(f"mx.corp.test; spf=pass {tail}")["dmarc"], "")

    def test_a_method_may_carry_a_version(self):
        found = self._read("mx.corp.test; dmarc/1=fail header.from=a.test; spf/1=pass")
        self.assertEqual((found["dmarc"], found["spf"]), ("fail", "pass"))

    def test_properties_are_read_as_key_value_tokens_only(self):
        _, methods = sig.parse_authentication_results(
            'mx.corp.test; dmarc=pass reason="x header.from=evil.example" note=header.from=evil.example '
            "header.from=a.test header.from=b.test")
        self.assertEqual(methods[0]["properties"]["header.from"], "a.test")

    def test_a_gateway_header_with_several_methods_and_arc(self):
        found = self._read("mx.corp.test 1; spf=temperror smtp.mailfrom=a.test; dkim=neutral; dmarc=none header.from=a.test; arc=pass")
        self.assertEqual((found["authserv_id"], found["spf"], found["dkim"], found["dmarc"], found["arc"]),
                         ("mx.corp.test", "temperror", "neutral", "none", "pass"))

    def test_a_result_without_a_server_name_has_no_authserv_id(self):
        found = sig.authentication_results(_msg("Authentication-Results: spf=pass smtp.mailfrom=a.test; dkim=pass"))
        self.assertEqual((found[0]["authserv_id"], found[0]["spf"]), ("", "pass"))

    def test_one_failing_signal_is_named_and_the_others_survive(self):
        original = sig.thread
        sig.thread = lambda msg: (_ for _ in ()).throw(RuntimeError("x"))
        try:
            result = sig.collect_signals(_msg("Subject: hi"))
        finally:
            sig.thread = original
        self.assertEqual(result["errors"], ["thread: RuntimeError"])
        self.assertIn("message_id", result)
        self.assertNotIn("thread", result)


class EnvelopeAndPlatformTest(SimpleTestCase):
    def test_reply_to_and_return_path(self):
        found = sig.envelope(_msg("From: CEO <ceo@corp.test>", "Reply-To: ceo.corp@gmail.example",
                                  "Return-Path: <bounce@mailer.example>", "Sender: x@corp.test",
                                  "X-Originating-IP: [203.0.113.9]"))
        self.assertEqual((found["reply_to_differs"], found["return_path_differs"], found["sender_differs"]),
                         (True, True, False))
        self.assertEqual((found["reply_to_domain"], found["x_originating_ip"]), ("gmail.example", "203.0.113.9"))
        same = sig.envelope(_msg("From: a@corp.test", "Reply-To: b@mail.corp.test", "Return-Path: <a@corp.test>"))
        self.assertEqual((same["reply_to_differs"], same["return_path_differs"]), (False, False))
        self.assertFalse(sig.envelope(_msg("Subject: x"))["reply_to_differs"])

    def test_microsoft_365_headers(self):
        found = sig.platform(_msg("X-MS-Exchange-Organization-AuthAs: Anonymous",
                                  "X-MS-Exchange-Organization-MessageDirectionality: Incoming",
                                  "X-Forefront-Antispam-Report: CIP:203.0.113.9;CTRY:RU;SFV:SPM;SCL:9;DIR:INB;PTR:x"))
        self.assertEqual((found["present"], found["auth_as"], found["directionality"]), (True, "anonymous", "incoming"))
        self.assertEqual((found["scl"], found["sfv"], found["country"]), (9, "SPM", "RU"))
        none = sig.platform(_msg("Subject: x"))
        self.assertEqual((none["present"], none["scl"]), (False, None))
        self.assertIsNone(sig.platform(_msg("X-Forefront-Antispam-Report: SCL:abc"))["scl"])


AUTH = (
    "Authentication-Results: mx.corp.test; spf=fail smtp.mailfrom=evil.test; dmarc=fail",
    "Authentication-Results: relay.evil.example; spf=pass; dkim=pass; dmarc=pass",
)


class TrustedAuthenticationTest(SimpleTestCase):
    def test_each_result_says_whether_its_server_is_one_of_yours(self):
        found = sig.authentication_results(_msg(*AUTH), ["MX.corp.test", " "])
        self.assertEqual([r["trusted"] for r in found], [True, False])

    def test_nothing_can_be_told_apart_while_the_setting_is_unset_or_not_a_list(self):
        for raw in (None, [], "mx.corp.test", {"a": 1}, 5):
            found = sig.authentication_results(_msg(*AUTH), raw)
            self.assertEqual([r["trusted"] for r in found], [None, None], raw)

    def test_a_result_that_names_no_server_is_never_trusted(self):
        found = sig.authentication_results(_msg("Authentication-Results: spf=pass; dkim=pass"), ["mx.corp.test"])
        self.assertEqual((found[0]["authserv_id"], found[0]["trusted"]), ("", False))

    def test_the_notes_believe_only_a_trusted_failure(self):
        forged = sig.collect_signals(_msg(*CHAIN, "From: a@corp.test", "Message-ID: <1@corp.test>", AUTH[1].replace("spf=pass", "spf=fail")),
                                     ["mx.corp.test"])
        text = " ".join(sig.notes(forged))
        self.assertNotIn("SPF fail", text)  # relay.evil.example is not yours
        self.assertIn("No Authentication-Results from one of your own servers", text)
        real = sig.collect_signals(_msg(*CHAIN, "From: a@corp.test", "Message-ID: <1@corp.test>", AUTH[0]), ["mx.corp.test"])
        notes = sig.notes(real)
        self.assertTrue(notes[0].startswith("SPF fail, DMARC fail according to mx.corp.test."))
        self.assertNotIn("not verified", notes[0])
        self.assertFalse(any("No Authentication-Results" in n for n in notes))

    def test_without_the_setting_a_failure_is_said_but_marked_unverified(self):
        mail = sig.collect_signals(_msg(*CHAIN, "From: a@corp.test", "Message-ID: <1@corp.test>", AUTH[0]))
        note = sig.notes(mail)[0]
        self.assertTrue(note.startswith("SPF fail, DMARC fail according to mx.corp.test (not verified"))
        self.assertFalse(any("No Authentication-Results" in n for n in sig.notes(mail)))


class NotesTest(SimpleTestCase):
    def test_reply_to_scl_and_return_path_with_a_second_fact(self):
        mail = sig.collect_signals(_msg(
            "From: CEO <ceo@corp.test>", "Reply-To: ceo@gmail.example", "Return-Path: <b@mailer.example>",
            "X-Forefront-Antispam-Report: SCL:7;SFV:SPM"))
        text = " ".join(sig.notes(mail))
        for expected in ("Replies go to gmail.example", "spam confidence level of 7", "Bounces go to mailer.example"):
            self.assertIn(expected, text)
        alone = sig.collect_signals(_msg(*CHAIN, "From: a@corp.test", "Message-ID: <1@corp.test>", "Return-Path: <b@mailer.example>"))
        self.assertFalse(any("Bounces" in n for n in sig.notes(alone)))

    def test_a_plain_mail_has_nothing_to_note(self):
        plain = sig.collect_signals(_msg(*CHAIN, "From: Bob <bob@corp.test>", "Message-ID: <a@corp.test>", "Subject: hello",
                                         "Authentication-Results: mx.corp.test; spf=pass; dkim=pass; dmarc=pass"))
        self.assertEqual([n for n in sig.notes(plain) if "authenticated submission" not in n], [])

    def test_a_message_id_from_another_domain_alone_is_not_said(self):
        relayed = sig.collect_signals(_msg(*CHAIN, "From: Bob <bob@corp.test>", "Message-ID: <a@relay.example>",
                                           "Subject: hello"))
        self.assertFalse(any("Message-ID" in n for n in sig.notes(relayed)))

    def test_it_is_said_next_to_another_unusual_fact_and_failures_come_first(self):
        odd = sig.collect_signals(_msg(
            "From: =?utf-8?q?P=D0=B0yPal?= <pay@evil.test>", "Subject: RE: invoice", "Message-ID: <1@mailer.example>",
            "Authentication-Results: mx.corp.test; spf=fail; dmarc=fail", "Auto-Submitted: auto-generated"))
        found = sig.notes(odd)
        self.assertTrue(found[0].startswith("SPF fail, DMARC fail according to mx.corp.test"))
        text = " ".join(found)
        for expected in ("Message-ID was made by mailer.example", "reply", "program", "mixes alphabets", "no Received header"):
            self.assertIn(expected, text)
        self.assertTrue(found[-1].startswith("The mail says it was generated"))

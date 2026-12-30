"""The MISP lookup. MISP is a stand-in: nothing leaves the test."""
import hashlib
import time
from types import SimpleNamespace
from unittest import mock

import requests
from django.test import TestCase

from domain_process.models import Domain
from hash_process.models import Hash
from settings.models import AllowListDomain, AllowListFile

from workflows.checks import CHECKS, DONE, FAILED, NO_DATA, NOTHING, SKIPPED
from workflows.material import from_bytes
from workflows.misp_lookup import lookup

from . import mails

LINK = "https://login.bad-site.example.com/x"
CONFIG = {"url": "https://misp.meridiangroup.example/", "api_key": "k-secret", "ssl_verify": True}


def attribute(value, info="Feed: phishing URLs", event="7", age_days=1):
    return {"value": value, "event_id": event, "timestamp": str(int(time.time()) - age_days * 86400),
            "Event": {"id": event, "info": info}, "comment": "partner secret"}


def run(raw, attributes=(), config=CONFIG, enabled=True, post=None):
    answer = mock.Mock(status_code=200)
    answer.json.return_value = {"response": {"Attribute": list(attributes)}}
    post = post or mock.Mock(return_value=answer)
    with mails.ours(), mock.patch("workflows.misp_lookup.requests.post", post), \
            mock.patch("workflows.checks.instance_section", return_value=config), \
            mock.patch("workflows.checks.get_state", return_value=SimpleNamespace(enabled=enabled)):
        return CHECKS["connector.misp"].run(from_bytes(raw)), post


def mail(body=f"Sign in at {LINK} today."):
    return mails._message(body=body).as_bytes()


def hit(results):
    return [r for r in results if r.status == DONE]


class MispLookupTests(TestCase):
    def test_off_or_unconfigured_is_skipped_and_nothing_is_sent(self):
        for kwargs in ({"enabled": False}, {"config": {}}, {"config": {"url": "https://misp.example.com"}}):
            results, post = run(mail(), **kwargs)
            self.assertEqual([r.status for r in results], [SKIPPED], kwargs)
            post.assert_not_called()

    def test_one_request_with_detection_values_only(self):
        _, post = run(mail())
        post.assert_called_once()
        (url,), kwargs = post.call_args
        self.assertEqual(url, "https://misp.meridiangroup.example/attributes/restSearch")
        self.assertIn(LINK, kwargs["json"]["value"])
        self.assertEqual((kwargs["json"]["to_ids"], kwargs["json"]["includeWarninglistHits"]), (1, True))
        self.assertNotIn("enforceWarninglist", kwargs["json"])  # MISP would cut first and drop rows after
        self.assertEqual((kwargs["timeout"], kwargs["allow_redirects"], kwargs["verify"]), (10, False, True))
        self.assertFalse(any("meridiangroup" in v for v in kwargs["json"]["value"]))  # our own domain is not asked

    def test_a_hit_from_another_source(self):
        results, _ = run(mail(), [attribute(LINK)])
        [result] = hit(results)
        self.assertEqual((result.item.type, result.outputs), ("link", {"hits": 1, "points": 10}))
        self.assertEqual(result.detail, "1 hit: MISP event 7")
        self.assertNotIn("partner secret", repr(results))
        self.assertNotIn("phishing URLs", repr(results))

    def test_our_own_events_do_not_count(self):
        for info in ("Email Analysis - Case 12", "MalSpam cases - December 2026"):
            results, _ = run(mail(), [attribute(LINK, info)])
            self.assertEqual(hit(results), [], info)
            self.assertEqual({r.status for r in results}, {NO_DATA}, info)

    def test_an_old_hit_is_worth_half(self):
        results, _ = run(mail(), [attribute(LINK, age_days=400)])
        self.assertEqual(hit(results)[0].outputs["points"], 5)
        results, _ = run(mail(), [attribute(LINK, age_days=400), attribute(LINK, event="9")])
        self.assertEqual(hit(results)[0].outputs, {"hits": 2, "points": 10})

    def test_events_past_the_first_five_are_counted(self):
        results, _ = run(mail(), [attribute(LINK, event=str(n)) for n in range(1, 8)])
        self.assertEqual(hit(results)[0].detail, "7 hits: MISP events 1, 2, 3, 4, 5 and 2 more")

    def test_an_attachment_hash_in_a_composite_attribute(self):
        msg = mails._message(body="see attached")
        msg.add_attachment(b"payload", maintype="application", subtype="octet-stream", filename="a.bin")
        digest = hashlib.sha256(b"payload").hexdigest()
        results, post = run(msg.as_bytes(), [attribute(f"invoice.bin|{digest.upper()}")])
        self.assertIn(digest, post.call_args.kwargs["json"]["value"])
        [result] = hit(results)
        self.assertEqual((result.item.label, result.outputs["hits"]), ("attachment 1", 1))

    def test_errors_are_failed_never_not_listed(self):
        refused = mock.Mock(status_code=403)
        garbage = mock.Mock(status_code=200)
        garbage.json.return_value = {"errors": "nope"}
        for post in (mock.Mock(side_effect=requests.Timeout("k-secret")), mock.Mock(return_value=refused),
                     mock.Mock(return_value=garbage)):
            results, _ = run(mail(), post=post)
            self.assertEqual([r.status for r in results], [FAILED])
            self.assertNotIn("k-secret", results[0].detail)

    def test_a_cut_answer_with_no_hit_is_failed(self):
        ours = [attribute(LINK, "Email Analysis - Case 1")] * 1000
        results, _ = run(mail(), ours)
        self.assertEqual({r.status for r in results}, {FAILED})

    def test_nothing_to_ask(self):
        results, post = run(mails._message(frm="", body="hello").as_bytes())
        self.assertEqual([r.status for r in results], [NOTHING])
        post.assert_not_called()

    def test_allow_listed_values_are_not_sent(self):
        domain = Domain.objects.create(value="login.bad-site.example.com")
        AllowListDomain.objects.create(domain=domain)
        msg = mails._message(body="see attached")
        msg.add_attachment(b"payload", maintype="application", subtype="octet-stream", filename="a.bin")
        digest = hashlib.sha256(b"payload").hexdigest()
        AllowListFile.objects.create(linked_file_hash=Hash.objects.create(value=digest))
        _, post = run(msg.as_bytes())
        sent = post.call_args.kwargs["json"]["value"] if post.called else []
        self.assertNotIn(digest, sent)
        _, post = run(mail())
        sent = post.call_args.kwargs["json"]["value"] if post.called else []
        self.assertFalse([v for v in sent if "bad-site" in v])

    def test_a_match_that_is_no_asked_value_is_not_read_as_not_listed(self):
        results, _ = run(mail(), [attribute("10.0.0.0/8")])
        self.assertEqual({r.status for r in results}, {FAILED})

    def test_the_host_of_a_link_is_asked_and_its_hit_is_the_links(self):
        results, post = run(mail(), [attribute("login.bad-site.example.com")])
        self.assertIn("login.bad-site.example.com", post.call_args.kwargs["json"]["value"])
        self.assertEqual([(r.item.type, r.outputs["hits"]) for r in hit(results)], [("link", 1)])
        results, _ = run(mail("Go to http://203.0.113.9/x now"), [attribute("203.0.113.9")])
        self.assertEqual([r.item.type for r in hit(results)], ["link"])

    def test_a_warninglisted_row_does_not_count_and_the_answer_stays_cut(self):
        warned = attribute(LINK) | {"warnings": [{"warninglist_id": "1"}]}
        results, _ = run(mail(), [warned])
        self.assertEqual({r.status for r in results}, {NO_DATA})
        results, _ = run(mail(), [warned] + [attribute(LINK, "Email Analysis - Case 1")] * 999)
        self.assertEqual({r.status for r in results}, {FAILED})

    def test_a_wildcard_value_is_not_sent(self):
        results, post = run(mail("Open https://login.bad-site.example.com/% today"))
        self.assertFalse([v for v in post.call_args.kwargs["json"]["value"] if v.endswith("%")])
        self.assertIn(FAILED, [r.status for r in results if r.item and r.item.type == "link"])

    def test_tls_is_verified_unless_turned_off(self):
        _, post = run(mail(), config={"url": "https://misp.example.com", "api_key": "k"})
        self.assertIs(post.call_args.kwargs["verify"], True)

    def test_a_row_without_its_event_name_is_not_another_source(self):
        row = attribute(LINK)
        del row["Event"]
        results, _ = run(mail(), [row])
        self.assertEqual({r.status for r in results}, {FAILED})

    def test_ipv6_is_sent_and_matched_in_the_short_form(self):
        long = "2001:DB8:0:0:0:0:0:1"
        answer = mock.Mock(status_code=200)
        answer.json.return_value = {"response": {"Attribute": [attribute("2001:db8::1")]}}
        with mock.patch("workflows.misp_lookup.requests.post", return_value=answer) as post:
            found, incomplete = lookup([long], CONFIG)
        self.assertEqual(post.call_args.kwargs["json"]["value"], ["2001:db8::1"])
        self.assertEqual((list(found), incomplete), (["2001:db8::1"], False))

    def test_an_attachment_is_found_by_any_of_its_hashes(self):
        msg = mails._message(body="see attached")
        msg.add_attachment(b"payload", maintype="application", subtype="octet-stream", filename="a.bin")
        for algorithm in ("md5", "sha1"):
            digest = hashlib.new(algorithm, b"payload").hexdigest()
            results, _ = run(msg.as_bytes(), [attribute(f"a.bin|{digest}")])
            self.assertEqual([r.item.label for r in hit(results)], ["attachment 1"], algorithm)

    def test_links_past_the_cap_are_said(self):
        results, _ = run(mail(" ".join(f"https://bad-site.example.com/{n}" for n in range(30))))
        self.assertIn("not asked", " ".join(r.detail for r in results if r.status == FAILED))

    def test_an_excluding_value_is_not_sent(self):
        body = "https://bad-site.example.com/x and https://!bad-site.example.com/"
        results, post = run(mail(body), [])
        self.assertFalse([v for v in post.call_args.kwargs["json"]["value"] if v.startswith("!")])
        self.assertIn("not sent", " ".join(r.detail for r in results if r.status == FAILED))

    def test_a_host_is_also_asked_without_www_and_in_its_ascii_form(self):
        _, post = run(mail("https://www.bad-site.example.com/x and https://bücher.example.com/y"))
        sent = post.call_args.kwargs["json"]["value"]
        self.assertIn("bad-site.example.com", sent)
        self.assertIn("xn--bcher-kva.example.com", sent)

    def test_two_spellings_of_an_address_both_get_the_hit(self):
        answer = mock.Mock(status_code=200)
        answer.json.return_value = {"response": {"Attribute": [attribute("2001:db8::1")]}}
        with mock.patch("workflows.misp_lookup.requests.post", return_value=answer):
            found, _ = lookup(["2001:db8::1", "2001:db8:0:0:0:0:0:1"], CONFIG)
        self.assertEqual(list(found), ["2001:db8::1"])

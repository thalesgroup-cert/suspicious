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
        self.assertEqual((kwargs["json"]["to_ids"], kwargs["json"]["enforceWarninglist"]), (1, True))
        self.assertEqual((kwargs["timeout"], kwargs["allow_redirects"], kwargs["verify"]), (10, False, True))
        self.assertFalse(any("meridiangroup" in v for v in kwargs["json"]["value"]))  # our own domain is not asked

    def test_a_hit_from_another_source(self):
        results, _ = run(mail(), [attribute(LINK)])
        [result] = hit(results)
        self.assertEqual((result.item.type, result.outputs), ("link", {"hits": 1, "points": 10}))
        self.assertEqual(result.detail, "MISP events 7")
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

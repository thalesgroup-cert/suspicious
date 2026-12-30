"""GET /api/campaigns/<ref>/ and the `ref` on summary rows."""
from datetime import datetime, timezone
from unittest import mock

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.core.cache import cache
from rest_framework.test import APITestCase

from case_handler.models import Campaign, CampaignMember, Case
from profiles.models import CISOProfile

User = get_user_model()


def _url(ref):
    return f"/api/campaigns/{ref}/"


def _user(name, group=None):
    user = User.objects.create_user(f"{name}@meridian.example", password="x")
    if group:
        user.groups.add(Group.objects.get_or_create(name=group)[0])
    return user


class CampaignDetailTests(APITestCase):
    def setUp(self):
        cache.clear()
        self.cert = _user("cert-cd", "CERT")
        self.inside = _user("inside-cd", "EMEA")
        self.outside = _user("outside-cd")
        self.campaign = Campaign.objects.create(title="Invoice overdue")
        self.done = Case.objects.create(reporter=self.inside, status="Done", results="Dangerous")
        self.running = Case.objects.create(reporter=self.outside, status="On Going", results="Safe")
        for case in (self.done, self.running):
            CampaignMember.objects.create(campaign=self.campaign, case=case)

    def get(self, user, ref=None):
        self.client.force_authenticate(user)
        return self.client.get(_url(ref or self.campaign.ref))

    def test_header_and_members_newest_first(self):
        resp = self.get(self.cert)
        self.assertEqual(resp.status_code, 200)
        data = resp.data
        self.assertEqual((data["ref"], data["title"]), (self.campaign.ref, "Invoice overdue"))
        self.assertEqual((data["members_total"], data["dangerous"], data["outside_scope"]), (2, 1, 0))
        self.assertEqual([m["case_id"] for m in data["members"]], [self.running.id, self.done.id])
        self.assertIsNone(data["thehive_url"])

    def test_a_running_case_has_no_verdict(self):
        rows = {m["case_id"]: m for m in self.get(self.cert).data["members"]}
        self.assertIsNone(rows[self.running.id]["verdict"])
        self.assertEqual(rows[self.done.id]["verdict"], "Dangerous")

    def test_unknown_reference_is_404(self):
        self.assertEqual(self.get(self.cert, "000000-abcde").status_code, 404)

    def test_needs_view_stats(self):
        self.assertEqual(self.get(self.inside).status_code, 403)

    def test_a_scoped_ciso_sees_only_their_members(self):
        ciso = _user("ciso-cd", "CISO")
        CISOProfile.objects.create(user=ciso, scope="EMEA")
        data = self.get(ciso).data
        self.assertEqual([m["case_id"] for m in data["members"]], [self.done.id])
        self.assertEqual((data["members_total"], data["outside_scope"]), (2, 1))

    def test_member_rows_are_capped(self):
        with mock.patch("api.views.campaign_detail.MAX_MEMBER_ROWS", 1):
            data = self.get(self.cert).data
        self.assertEqual(([m["case_id"] for m in data["members"]], data["members_total"]), ([self.running.id], 2))
        self.assertEqual(data["outside_scope"], 0)

    def test_thehive_alert_link(self):
        self.campaign.external_refs = {"thehive": "~42"}
        self.campaign.save()
        with mock.patch("api.views.campaign_detail.registry.instantiate") as instantiate:
            instantiate.return_value.config = {"url": "https://hive.meridian.example/"}
            data = self.get(self.cert).data
        self.assertEqual(data["thehive_url"], "https://hive.meridian.example/alerts/~42/details")

    def test_summary_rows_say_which_have_a_page(self):
        now = datetime.now(timezone.utc).isoformat()
        store = mock.Mock()
        metas = [{"date": now, "sourceRefs": f'["{self.campaign.ref}"]', "suspicious_case_id": "1"},
                 {"date": now, "sourceRefs": '["sender-domain-a"]', "suspicious_case_id": "2"}]
        self.client.force_authenticate(self.cert)
        with mock.patch("api.services.campaigns.summary.get_chroma_collection", return_value=store), \
                mock.patch("api.services.campaigns.summary.iter_metadata_dicts", return_value=iter(metas)):
            rows = self.client.get("/api/campaigns/summary/").data["campaigns"]
        self.assertEqual({r["name"]: r["ref"] for r in rows},
                         {self.campaign.ref: self.campaign.ref, "sender-domain-a": None})

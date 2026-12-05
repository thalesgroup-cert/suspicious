import logging
from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import TestCase

from case_handler.lifecycle import LifecycleState
from case_handler.models import Case, CaseComment
from connectors.contrib.hypercare.connector import HypercareConnector, _listed
from dashboard.models import UserCasesMonthlyStats
from tasp.services.challenge import run_hypercare_challenge

User = get_user_model()


def _case(user, **over):
    return Case.objects.create(description="", reporter=user, lifecycle_state=LifecycleState.FINALIZED,
                               status="Done", results="Safe", **over)


class ListedTest(TestCase):
    def test_addresses_are_split_trimmed_and_lowercased(self):
        self.assertEqual(_listed({"reporters": " CEO@x.test; evp@x.test,\n sevp "}), {"ceo@x.test", "evp@x.test", "sevp"})
        self.assertEqual(_listed({}), set())


class HypercareTest(TestCase):
    def setUp(self):
        self.vip = User.objects.create_user(username="ceo", email="Ceo@X.test", password="x")
        self.other = User.objects.create_user(username="bob", email="bob@x.test", password="x")
        self.conn = HypercareConnector(config={"reporters": "ceo@x.test"})

    def _run(self, case, status="Done"):
        with patch("tasp.services.challenge._load_thehive_config", return_value={"enabled": True}), \
                patch("tasp.tasks.push_challenge_to_thehive.delay") as push:
            self.conn.on_case_finalised(SimpleNamespace(case_id=case.id, status=status))
        return push

    def test_a_listed_reporters_case_is_challenged_and_sent_to_thehive(self):
        case = _case(self.vip)
        push = self._run(case)
        case.refresh_from_db()
        self.assertEqual((case.is_challenged, case.status, case.lifecycle_state),
                         (True, "Challenged", LifecycleState.CONTESTED))
        self.assertIn("Hypercare", case.challenge_reason)
        push.assert_called_once()
        self.assertEqual(push.call_args.args[0], case.id)
        self.assertIn("hypercare reporter ceo", push.call_args.args[1])

    def test_triage_never_suppresses_a_hypercare_alert(self):
        case = _case(self.vip)
        with patch("tasp.services.challenge.triage", return_value=SimpleNamespace(applied=True, reason_code="x")) as tri:
            push = self._run(case)
        tri.assert_not_called()
        push.assert_called_once()

    def test_the_timeline_says_it_was_automatic(self):
        case = _case(self.vip)
        self._run(case)
        body = CaseComment.objects.get(case=case).body
        self.assertIn("automatically (hypercare)", body)
        self.assertNotIn("Challenged the", body)

    def test_the_reporters_own_challenge_statistics_do_not_move(self):
        self._run(_case(self.vip))
        self.assertFalse(UserCasesMonthlyStats.objects.filter(user=self.vip, challenged_cases__gt=0).exists())

    def test_no_training_label_is_written(self):
        from ai_model.models import LabelRecord
        self._run(_case(self.vip))
        self.assertEqual(LabelRecord.objects.count(), 0)

    def test_a_dangerous_verdict_is_sent_too(self):
        case = _case(self.vip, )
        Case.objects.filter(pk=case.pk).update(results="Dangerous")
        self.assertEqual(self._run(case).call_count, 1)

    def test_an_unlisted_reporter_or_an_unfinished_case_is_left_alone(self):
        self.assertEqual(self._run(_case(self.other)).call_count, 0)
        self.assertEqual(self._run(_case(self.vip), status="Failed").call_count, 0)
        self.assertFalse(Case.objects.filter(is_challenged=True).exists())

    def test_the_username_works_as_well_as_the_email(self):
        self.conn = HypercareConnector(config={"reporters": "bob"})
        self.assertEqual(self._run(_case(self.other)).call_count, 1)

    def test_a_redelivery_does_not_challenge_twice(self):
        case = _case(self.vip)
        self.assertEqual(self._run(case).call_count, 1)
        self.assertEqual(self._run(case).call_count, 0)
        self.assertEqual(CaseComment.objects.filter(case=case).count(), 1)

    def test_without_thehive_the_cert_users_are_mailed(self):
        cert = User.objects.create_user(username="c", email="cert@x.test", password="x")
        cert.groups.add(Group.objects.get_or_create(name="CERT")[0])
        case = _case(self.vip)
        with patch("tasp.services.challenge._load_thehive_config", return_value={"enabled": False}), \
                patch("tasp.services.challenge.ChallengeToTheHiveService") as svc:
            run_hypercare_challenge(case, logging.getLogger("t"))
        svc.assert_called_once()
        self.assertIn("hypercare reporter ceo", svc.call_args.args[2])

    def test_health_needs_a_list(self):
        self.assertTrue(self.conn.health_check().ok)
        self.assertFalse(HypercareConnector(config={}).health_check().ok)

from unittest import mock

from django.test import SimpleTestCase

from connectors import delivery
from connectors.base import EVENT_CASE_REASSESSED, VALID_EVENTS, CaseEvent
from connectors.contrib.smtp_notify.connector import SmtpNotifyConnector
from connectors.events import build_case_event


class CaseReassessedEventTest(SimpleTestCase):
    def test_it_is_a_valid_event_with_a_hook(self):
        self.assertIn("case_reassessed", VALID_EVENTS)
        self.assertEqual(delivery._HOOKS[EVENT_CASE_REASSESSED], "on_case_reassessed")

    def test_the_event_carries_the_previous_verdict_and_old_payloads_still_load(self):
        case = mock.Mock(id=7, status="Done", results="Dangerous", final_score=9.0, confidence=0.9)
        case.reporter.email = "r@x.test"
        event = build_case_event("case_reassessed", case, previous_results="Safe")
        self.assertEqual((event.results, event.previous_results), ("Dangerous", "Safe"))
        self.assertEqual(CaseEvent.from_dict(event.to_dict()), event)
        old = event.to_dict()
        del old["previous_results"]  # queued before the upgrade
        self.assertEqual(CaseEvent.from_dict(old).previous_results, "")
        self.assertEqual(build_case_event("case_finalised", case).previous_results, "")

    def test_the_reporter_notification_connector_listens_and_tells_the_reporter(self):
        manifest = SmtpNotifyConnector.manifest
        manifest.validate()
        self.assertIn("case_reassessed", manifest.events)
        fake_case = mock.Mock()
        with mock.patch("connectors.contrib.smtp_notify.connector.Case") as case_model, \
                mock.patch("connectors.contrib.smtp_notify.connector.MailNotificationService") as svc:
            case_model.objects.select_related.return_value.get.return_value = fake_case
            SmtpNotifyConnector({}).on_case_reassessed(mock.Mock(case_id=7, previous_results="Safe"))
        svc.from_settings.return_value.send_reassessed.assert_called_once_with(fake_case, "Safe")

"""POST /api/investigations/<id>/ask/: who may ask about a case, and what an answer or a failure gives away."""
from unittest import mock

from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse

from api.tests.test_ciso_submission_scope import CisoSubmissionScopeBase, _user
from api.tests.test_url_ondemand import _build_case_with_non_file_ioc, _make_url
from connectors.models import ConnectorState

QUESTION = "Why is zebra-7 suspicious?"


@override_settings(ROOT_URLCONF="suspicious.urls")
class CaseQuestionViewTests(CisoSubmissionScopeBase):
    def setUp(self):
        super().setUp()
        cache.clear()  # the throttle counts live there
        self.analyst = _user("ca_cert", groups=["CERT"])
        self.enable(True)
        patcher = mock.patch("api.views.case_assistant.answer", return_value=("A", "ollama", "m"))
        self.answer = patcher.start()
        self.addCleanup(patcher.stop)

    def enable(self, enabled):
        ConnectorState.objects.update_or_create(name="case_assistant", defaults={"enabled": enabled})

    def ask(self, user, case=None, question=QUESTION):
        url = reverse("investigation-ask", kwargs={"case_id": (case or self.in_scope).id})
        return self.as_user(user).post(url, {"question": question}, format="json")

    def assertDetail(self, response, status):
        self.assertEqual(response.status_code, status)
        self.assertEqual(list(response.data), ["detail"])
        self.assertIsInstance(response.data["detail"], str)

    def test_analyst_gets_answer(self):
        r = self.ask(self.analyst)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data, {"answer": "A", "provider": "ollama", "model": "m"})
        self.assertIn(QUESTION, self.answer.call_args.args[1])

    def test_reporter_is_refused(self):
        self.assertDetail(self.ask(self.emea_reporter), 403)
        self.answer.assert_not_called()

    def test_ciso_out_of_scope_404(self):
        self.assertDetail(self.ask(self.ciso, self.out_scope), 404)
        self.answer.assert_not_called()

    def test_ciso_own_case_404(self):
        own = _build_case_with_non_file_ioc(self.ciso, _make_url("https://mine.example.com/"))
        self.assertDetail(self.ask(self.ciso, own), 404)
        self.answer.assert_not_called()

    def test_disabled_connector_409(self):
        self.enable(False)
        self.assertDetail(self.ask(self.analyst), 409)
        self.answer.assert_not_called()

    def test_blank_and_1001_chars_400(self):
        for question in ("", "   ", "a" * 1001):
            with self.subTest(length=len(question)):
                self.assertDetail(self.ask(self.analyst, question=question), 400)
        self.answer.assert_not_called()

    def test_model_error_502_hides_detail(self):
        self.answer.side_effect = ConnectionError("http://secret-host:11434")
        with self.assertLogs("api.views.case_assistant", "WARNING") as logs:
            r = self.ask(self.analyst)
        self.assertDetail(r, 502)
        self.assertEqual(r.data["detail"], "The model could not answer.")
        self.assertNotIn("secret-host", r.content.decode())
        logged = str([record.__dict__ for record in logs.records])
        self.assertIn("ConnectionError", logged)
        self.assertNotIn("secret-host", logged)
        self.assertNotIn("zebra-7", logged)

    def test_eleventh_question_429(self):
        for _ in range(10):
            self.assertEqual(self.ask(self.analyst).status_code, 200)
        self.assertDetail(self.ask(self.analyst), 429)

    def test_audit_line_without_question(self):
        self.answer.return_value = ("walrus-9", "ollama", "m")
        with self.assertLogs("audit.case_assistant") as logs:
            self.ask(self.analyst)
            self.answer.side_effect = ValueError("x")
            self.ask(self.analyst)
        self.assertEqual([record.outcome for record in logs.records], ["answered", "failed"])
        self.assertEqual({record.case_id for record in logs.records}, {self.in_scope.id})
        self.assertEqual({record.username for record in logs.records}, {"ca_cert"})
        logged = str([record.__dict__ for record in logs.records])
        self.assertNotIn("zebra-7", logged)
        self.assertNotIn("walrus-9", logged)

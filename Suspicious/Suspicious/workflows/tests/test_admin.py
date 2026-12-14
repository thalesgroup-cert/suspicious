"""Django admin: runs and steps are read only, yet they do not stop the deletion of their case."""
from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.urls import reverse

from case_handler.models import Case
from workflows.models import Workflow, WorkflowRun, WorkflowStep, WorkflowVersion


@override_settings(ROOT_URLCONF="suspicious.urls")
class AdminDeleteTests(TestCase):
    def test_a_superuser_deletes_a_case_that_has_a_run(self):
        admin = User.objects.create_superuser("wf_admin", "wf_admin@example.test", "x")
        case = Case.objects.create(description="", reporter=admin)
        version = WorkflowVersion.objects.create(
            workflow=Workflow.objects.create(name="Mail test", subject="mail"), number=1, definition={}, digest="d")
        run = WorkflowRun.objects.create(case=case, version=version, mode="compare", state="done")
        WorkflowStep.objects.create(run=run, position=0, block="lists", label="Lists")
        self.client.force_login(admin)

        self.client.post(reverse("admin:case_handler_case_delete", args=[case.pk]), {"post": "yes"})

        self.assertEqual((Case.objects.count(), WorkflowRun.objects.count(), WorkflowStep.objects.count()), (0, 0, 0))
        for name in ("workflowrun", "workflowstep"):
            self.assertEqual(self.client.get(reverse(f"admin:workflows_{name}_add")).status_code, 403)

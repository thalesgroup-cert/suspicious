"""Which workflow a subject runs: the chosen one, else the shipped starter."""
from django.test import TestCase

from workflows.models import Workflow, WorkflowChoice, WorkflowVersion
from workflows.starter import current_version, running_version


class RunningVersionTests(TestCase):
    def test_without_a_choice_the_starter_runs(self):
        self.assertEqual(running_version("mail"), current_version("mail"))

    def test_the_chosen_workflow_runs(self):
        mine = Workflow.objects.create(name="Mine", subject="mail")
        version = WorkflowVersion.objects.create(workflow=mine, number=1, definition={}, digest="d")
        Workflow.objects.filter(pk=mine.pk).update(current=version)
        WorkflowChoice.objects.create(subject="mail", workflow=mine)
        self.assertEqual(running_version("mail"), version)

    def test_a_chosen_workflow_never_published_falls_back_to_the_starter(self):
        empty = Workflow.objects.create(name="Empty", subject="mail")
        WorkflowChoice.objects.create(subject="mail", workflow=empty)
        self.assertEqual(running_version("mail"), current_version("mail"))

    def test_a_chosen_starter_follows_the_shipped_file(self):
        """An older starter version left as current (the release before this one) is replaced by this release's."""
        starter = current_version("mail").workflow
        old = WorkflowVersion.objects.create(workflow=starter, number=50, definition={}, digest="old release")
        Workflow.objects.filter(pk=starter.pk).update(current=old)
        WorkflowChoice.objects.create(subject="mail", workflow=starter)
        running = running_version("mail")
        self.assertNotEqual(running.pk, old.pk)
        self.assertEqual(running, current_version("mail"))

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

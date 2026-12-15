import json
import tempfile
from pathlib import Path
from unittest import mock

from django.test import TestCase

from workflows.checks import CHECKS, declared_outputs
from workflows.graph import validate
from workflows.models import Workflow, WorkflowVersion
from workflows.starter import current_version, load


class StarterTests(TestCase):
    def test_the_starter_workflow_is_valid(self):
        self.assertEqual(validate(load("mail"), declared_outputs()), [])

    def test_the_base_checks_are_required_and_reputation_is_not(self):
        checks = {b["check"]: bool(b.get("required")) for b in load("mail")["blocks"].values() if b["type"] == "check"}
        self.assertEqual(checks, {key: check.layer == "base" and key != "base.seen_before" for key, check in CHECKS.items()})

    def test_same_starter_file_same_version_changed_file_next_number(self):
        first = current_version("mail")
        self.assertEqual((current_version("mail").pk, first.number), (first.pk, 1))
        changed = load("mail")
        changed["blocks"]["end"]["label"] = "Finish"
        with tempfile.TemporaryDirectory() as folder, mock.patch("workflows.starter.HERE", Path(folder)):
            Path(folder, "mail.json").write_text(json.dumps(changed))
            second = current_version("mail")
        self.assertEqual((second.number, second.definition["blocks"]["end"]["label"]), (2, "Finish"))
        self.assertEqual(Workflow.objects.get().current_id, second.pk)

    def test_two_releases_side_by_side_do_not_flip_current_back(self):
        old = current_version("mail")
        changed = load("mail")
        changed["blocks"]["end"]["label"] = "Finish"
        with tempfile.TemporaryDirectory() as folder, mock.patch("workflows.starter.HERE", Path(folder)):
            Path(folder, "mail.json").write_text(json.dumps(changed))
            new = current_version("mail")
        self.assertEqual(current_version("mail").pk, old.pk)  # the old release still runs its own file
        self.assertEqual((WorkflowVersion.objects.count(), Workflow.objects.get().current_id), (2, new.pk))

    def test_a_version_another_process_just_published_is_reused(self):
        first = current_version("mail")
        with mock.patch("django.db.models.query.QuerySet.first", return_value=None):
            self.assertEqual(current_version("mail").pk, first.pk)
        self.assertEqual(WorkflowVersion.objects.count(), 1)

    def test_an_invalid_starter_file_is_not_published(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch("workflows.starter.HERE", Path(folder)):
            Path(folder, "mail.json").write_text('{"blocks": {}, "links": []}')
            with self.assertRaises(ValueError):
                current_version("mail")
        self.assertEqual(WorkflowVersion.objects.count(), 0)

import hashlib
import json
import tempfile
from pathlib import Path
from unittest import mock

from django.db import IntegrityError, OperationalError
from django.db.models.query import QuerySet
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
        self.assertEqual(checks, {key: check.layer == "base" and key != "base.seen_before" for key, check in CHECKS.items()
                                  # a check with settings, one that opens archives and one that calls MISP are added by hand
                                  if not check.takes_block and key not in ("base.unpack", "base.yara", "connector.misp")})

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
        real, misses = QuerySet.first, [None]  # the first read misses it: published since by another process

        def first_row(qs):
            return misses.pop() if misses else real(qs)

        with mock.patch.object(QuerySet, "first", first_row):
            self.assertEqual(current_version("mail").pk, first.pk)
        self.assertEqual(WorkflowVersion.objects.count(), 1)

    def test_the_version_returned_always_has_this_files_digest(self):
        """Another release wrote the number this file would get after it was read: the write clashes
        (IntegrityError), the number is read again and this file gets the next one, with its own definition."""
        first = current_version("mail")
        changed = load("mail")
        changed["blocks"]["end"]["label"] = "Finish"
        real = QuerySet.first
        stale = [first]  # the newest version as read before the other release wrote number 2

        def first_row(qs):
            return stale.pop() if stale and "digest" not in str(qs.query.where) else real(qs)

        WorkflowVersion.objects.create(workflow=first.workflow, number=2, definition={}, digest="f" * 64)
        create, clashed = WorkflowVersion.objects.create, []

        def counted(**fields):
            try:
                return create(**fields)
            except IntegrityError:
                clashed.append(fields["number"])
                raise

        with tempfile.TemporaryDirectory() as folder, mock.patch("workflows.starter.HERE", Path(folder)), \
                mock.patch.object(QuerySet, "first", first_row), \
                mock.patch.object(WorkflowVersion.objects, "create", side_effect=counted):
            Path(folder, "mail.json").write_text(json.dumps(changed))
            digest = hashlib.sha256(Path(folder, "mail.json").read_bytes()).hexdigest()
            mine = current_version("mail")
        self.assertEqual(clashed, [2])
        self.assertEqual((mine.number, mine.digest, mine.definition), (3, digest, changed))
        self.assertEqual(Workflow.objects.get().current_id, mine.pk)

    def test_it_gives_up_rather_than_return_another_release(self):
        current_version("mail")
        changed = load("mail")
        changed["blocks"]["end"]["label"] = "Finish"
        with tempfile.TemporaryDirectory() as folder, mock.patch("workflows.starter.HERE", Path(folder)), \
                mock.patch.object(WorkflowVersion.objects, "create", side_effect=IntegrityError("taken")):
            Path(folder, "mail.json").write_text(json.dumps(changed))
            with self.assertRaises(RuntimeError):
                current_version("mail")
        self.assertEqual(WorkflowVersion.objects.count(), 1)

    def test_an_invalid_starter_file_is_not_published(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch("workflows.starter.HERE", Path(folder)):
            Path(folder, "mail.json").write_text('{"blocks": {}, "links": []}')
            with self.assertRaises(ValueError):
                current_version("mail")
        self.assertEqual(WorkflowVersion.objects.count(), 0)

    def test_a_deadlock_is_tried_again(self):
        current_version("mail")
        changed = load("mail")
        changed["blocks"]["end"]["label"] = "Finish"
        create, deadlocks = WorkflowVersion.objects.create, [OperationalError(1213, "Deadlock found")]

        def deadlock_once(**fields):
            if deadlocks:
                raise deadlocks.pop()
            return create(**fields)

        with tempfile.TemporaryDirectory() as folder, mock.patch("workflows.starter.HERE", Path(folder)), \
                mock.patch.object(WorkflowVersion.objects, "create", side_effect=deadlock_once):
            Path(folder, "mail.json").write_text(json.dumps(changed))
            mine = current_version("mail")
        self.assertEqual((mine.number, mine.definition), (2, changed))
        with tempfile.TemporaryDirectory() as folder, mock.patch("workflows.starter.HERE", Path(folder)), \
                mock.patch.object(WorkflowVersion.objects, "create", side_effect=OperationalError(1213, "Deadlock")):
            changed["blocks"]["end"]["label"] = "Done"
            Path(folder, "mail.json").write_text(json.dumps(changed))
            with self.assertRaises(RuntimeError):
                current_version("mail")

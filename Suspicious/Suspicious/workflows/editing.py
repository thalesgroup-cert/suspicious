"""The rules of editing a workflow: a draft per workflow, saved by revision, published as immutable versions."""
from __future__ import annotations

import hashlib
import json

from django.db import IntegrityError, transaction
from django.db.models import ProtectedError
from django.utils import timezone

from .checks import declared_outputs
from .graph import validate
from .models import Workflow, WorkflowChoice, WorkflowRun, WorkflowVersion
from .starter import SHIPPED, _publish

MAX_DEFINITION = 200_000  # bytes of JSON


class Refused(Exception):
    def __init__(self, code: str, detail: str, **extra):
        super().__init__(detail)
        self.code, self.detail, self.extra = code, detail, extra


def shipped(workflow: Workflow) -> bool:
    return workflow.name.startswith(SHIPPED)


def _canonical(definition) -> bytes | None:
    """The bytes the digest is taken from, None when the value cannot be stored."""
    try:
        return json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode()
    except (TypeError, ValueError, RecursionError):  # ValueError covers a lone surrogate and NaN
        return None


def _unstorable(definition) -> str | None:
    if not isinstance(definition, dict):
        return "The workflow must be an object with blocks and links."
    data = _canonical(definition)
    if data is None:
        return "The workflow holds a value that cannot be stored."
    if len(data) > MAX_DEFINITION:
        return f"The workflow is larger than {MAX_DEFINITION} bytes."
    return None


def problems(definition) -> list[dict]:
    """Everything that stops a publication. Never raises: a person typed the definition."""
    reason = _unstorable(definition)
    if reason:
        return [{"block": "", "message": reason}]
    return [{"block": p.block, "message": p.message} for p in validate(definition, declared_outputs())]


def _editable(workflow: Workflow) -> None:
    if shipped(workflow):
        raise Refused("shipped", "A shipped workflow is copied, not edited.")


def _moved(workflow_id: int) -> Refused:
    now = Workflow.objects.select_related("draft_by").get(pk=workflow_id)
    return Refused("conflict", "The draft was changed since you opened it.", revision=now.draft_revision,
                   changed_by=now.draft_by.username if now.draft_by else None, changed_at=now.draft_at)


def create(name: str, copy_of: Workflow, user) -> Workflow:
    name = _checked_name(name)
    copy_of = Workflow.objects.select_related("current").get(pk=copy_of.pk)  # current may have moved since it was read
    definition = copy_of.current.definition if copy_of.current else copy_of.draft
    if definition is None:
        raise Refused("invalid", "That workflow holds nothing to copy.", problems=[])
    return _new(name, copy_of.subject, definition, user)


def create_from(name: str, definition, user) -> Workflow:
    """A new mail workflow from an imported file. Unlike a draft, it must be valid: a file of any shape would be stored
    otherwise, and the editor could not show it."""
    name = _checked_name(name)
    found = problems(definition)
    if not found and any(not isinstance(b.get("label", ""), str) for b in definition["blocks"].values()):
        found = [{"block": "", "message": "A label must be text."}]
    if found:
        raise Refused("invalid", "The file is not a valid workflow.", problems=found)
    return _new(name, "mail", definition, user)


def _checked_name(name: str) -> str:
    name = name.strip()
    if not 1 <= len(name) <= 100 or name.casefold().startswith(SHIPPED.strip().casefold()):
        raise Refused("name", "A name has 1 to 100 characters and does not start with Starter.")
    return name


def _new(name: str, subject: str, definition: dict, user) -> Workflow:
    try:
        with transaction.atomic():
            return Workflow.objects.create(name=name, subject=subject, draft=definition, draft_revision=1,
                                           draft_by=user, draft_at=timezone.now())
    except IntegrityError:
        raise Refused("name", "A workflow of that name exists.") from None


def save_draft(workflow: Workflow, definition, revision: int, user) -> tuple[int, list[dict]]:
    """A draft with problems is saved, as work in progress; it cannot be published."""
    _editable(workflow)
    reason = _unstorable(definition)
    if reason:
        raise Refused("invalid", reason, problems=[{"block": "", "message": reason}])
    saved = Workflow.objects.filter(pk=workflow.pk, draft_revision=revision).update(
        draft=definition, draft_revision=revision + 1, draft_by=user, draft_at=timezone.now())
    if not saved:
        raise _moved(workflow.pk)
    return revision + 1, problems(definition)


def publish(workflow: Workflow, revision: int, note: str, user) -> WorkflowVersion:
    """The draft as the current version. A definition published before keeps its number and becomes current again."""
    _editable(workflow)
    with transaction.atomic():
        row = Workflow.objects.select_for_update().get(pk=workflow.pk)
        if row.draft_revision != revision:
            raise _moved(row.pk)
        found = problems(row.draft)
        if found:
            raise Refused("invalid", "The workflow has problems.", problems=found)
        digest = hashlib.sha256(_canonical(row.draft)).hexdigest()
        version = _publish(row, digest, row.draft, note=note[:200], user=user)
        Workflow.objects.filter(pk=row.pk).update(current=version)
    return version


def update(workflow: Workflow, changes: dict) -> None:
    """Change the name, the description or whether it is archived: all of ``changes`` or none."""
    _editable(workflow)
    changes = dict(changes)
    if "name" in changes:
        changes["name"] = _checked_name(changes["name"])
    try:
        with transaction.atomic():
            Workflow.objects.select_for_update().get(pk=workflow.pk)  # `use` takes the same lock
            if changes.get("archived") and WorkflowChoice.objects.filter(workflow=workflow).exists():
                raise Refused("chosen", "This is the running workflow. Run another one first.")
            Workflow.objects.filter(pk=workflow.pk).update(**changes)
    except IntegrityError:
        raise Refused("name", "A workflow of that name exists.") from None


def delete(workflow: Workflow) -> None:
    """Only a workflow nothing depends on: not the chosen one, and none whose runs are stored on cases."""
    _editable(workflow)
    kept = Refused("has_runs", "Cases keep results from this workflow, so it cannot be deleted. Archive it instead.")
    try:
        with transaction.atomic():
            row = Workflow.objects.select_for_update().get(pk=workflow.pk)
            if WorkflowChoice.objects.filter(workflow=row).exists():
                raise Refused("chosen", "This is the running workflow. Run another one first.")
            if WorkflowRun.objects.filter(version__workflow=row).exists():
                raise kept
            row.delete()
    except ProtectedError:  # a run arrived in between
        raise kept from None


def use(workflow: Workflow, user) -> None:
    """Make this workflow the one its subject runs. A shipped one can be chosen again."""
    with transaction.atomic():
        row = Workflow.objects.select_for_update().get(pk=workflow.pk)
        if row.current_id is None:
            raise Refused("invalid", "Publish the workflow before choosing it.", problems=[])
        if row.archived:
            raise Refused("archived", "Unarchive the workflow before choosing it.")
        WorkflowChoice.objects.update_or_create(subject=row.subject, defaults={"workflow": row, "chosen_by": user})
    workflow.refresh_from_db(fields=["current"])

"""The workflows the application ships, one file per subject, published as versions of a read-only workflow."""
import hashlib
import json
from pathlib import Path

from django.db import IntegrityError, OperationalError, transaction

from workflows.checks import declared_outputs
from workflows.graph import validate
from workflows.models import Workflow, WorkflowChoice, WorkflowVersion

HERE = Path(__file__).parent
PUBLISH_TRIES = 5
SHIPPED = "Starter "  # the name of a shipped workflow starts so


def load(subject: str) -> dict:
    return json.loads((HERE / f"{subject}.json").read_text(encoding="utf-8"))


def _publish(workflow: Workflow, digest: str, definition: dict, note: str = "Shipped with Suspicious",
             user=None) -> WorkflowVersion:
    """The version of ``digest``, published under the next free number. Another release may take that number between
    the read and the write: the number is read again, and only a row of this digest is ever returned."""
    for _ in range(PUBLISH_TRIES):
        try:
            with transaction.atomic():
                # locking reads: on MariaDB they see what another process committed after this transaction began
                mine = workflow.versions.select_for_update().filter(digest=digest).order_by("-number").first()
                if mine is not None:
                    return mine
                newest = workflow.versions.select_for_update().order_by("-number").first()
                return WorkflowVersion.objects.create(
                    workflow=workflow, number=newest.number + 1 if newest else 1, definition=definition, digest=digest,
                    note=note, published_by=user)
        except (IntegrityError, OperationalError):  # the number was taken, or a deadlock (MariaDB 1213)
            continue
    raise RuntimeError(f"{workflow.name}: no free version number after {PUBLISH_TRIES} tries")


def current_version(subject: str) -> WorkflowVersion:
    """The version of the starter file of ``subject``, published first when this content never was.

    ``current`` is the newest published version: two releases running side by side each run their own file
    and do not flip it back and forth."""
    digest = hashlib.sha256((HERE / f"{subject}.json").read_bytes()).hexdigest()
    workflow, _ = Workflow.objects.get_or_create(name=f"{SHIPPED}{subject}", defaults={"subject": subject})
    version = workflow.versions.filter(digest=digest).order_by("-number").first()
    if version is None:
        definition = load(subject)
        problems = validate(definition, declared_outputs())
        if problems:
            raise ValueError(f"starter/{subject}.json: {problems[0].block} {problems[0].message}")
        version = _publish(workflow, digest, definition)
    newest = workflow.versions.order_by("-number").first()
    if newest is None or newest.number < version.number:
        newest = version
    if workflow.current_id != newest.pk:
        Workflow.objects.filter(pk=workflow.pk).update(current=newest)
    return version


def running_version(subject: str) -> WorkflowVersion:
    """The version a run of ``subject`` uses: the chosen workflow's, else the starter's. A chosen starter is this
    release's file, not the version that was current when it was chosen."""
    choice = WorkflowChoice.objects.select_related("workflow__current").filter(subject=subject).first()
    if choice and choice.workflow.current and not choice.workflow.name.startswith(SHIPPED):
        return choice.workflow.current
    return current_version(subject)

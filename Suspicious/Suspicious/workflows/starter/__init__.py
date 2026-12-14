"""The workflows the application ships, one file per subject, published as versions of a read-only workflow."""
import hashlib
import json
from pathlib import Path

from workflows.checks import declared_outputs
from workflows.graph import validate
from workflows.models import Workflow, WorkflowVersion

HERE = Path(__file__).parent


def load(subject: str) -> dict:
    return json.loads((HERE / f"{subject}.json").read_text(encoding="utf-8"))


def current_version(subject: str) -> WorkflowVersion:
    """The version of the starter file of ``subject``, published first when the file has changed."""
    digest = hashlib.sha256((HERE / f"{subject}.json").read_bytes()).hexdigest()
    workflow, _ = Workflow.objects.get_or_create(name=f"Starter {subject}", defaults={"subject": subject})
    latest = workflow.versions.order_by("-number").first()
    if latest is None or latest.digest != digest:
        definition = load(subject)
        problems = validate(definition, declared_outputs())
        if problems:
            raise ValueError(f"starter/{subject}.json: {problems[0].block} {problems[0].message}")
        # get_or_create: another process may publish the same number first, and its row is then the answer
        latest, _ = WorkflowVersion.objects.get_or_create(
            workflow=workflow, number=latest.number + 1 if latest else 1,
            defaults={"definition": definition, "digest": digest, "note": "Shipped with Suspicious"})
    if workflow.current_id != latest.pk:
        Workflow.objects.filter(pk=workflow.pk).update(current=latest)
    return latest

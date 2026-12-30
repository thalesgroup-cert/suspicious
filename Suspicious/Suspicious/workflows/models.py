"""The published workflows and what each run of them did. No mail body, header block or attachment content is stored."""
from django.conf import settings
from django.db import models


class Workflow(models.Model):
    class Subject(models.TextChoices):
        MAIL = "mail"
        IOC = "ioc"
        FILE = "file"

    name = models.CharField(max_length=100, unique=True)
    subject = models.CharField(max_length=10, choices=Subject.choices)
    current = models.ForeignKey("WorkflowVersion", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    # db_default: a process still running the previous release can insert a row during a rolling deploy
    description = models.CharField(max_length=500, blank=True, default="", db_default="")
    archived = models.BooleanField(default=False, db_default=False)  # hidden from the list, cannot be chosen
    draft = models.JSONField(null=True, blank=True)
    draft_revision = models.PositiveIntegerField(default=0)  # a save names the revision it started from
    draft_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                 related_name="+")
    draft_at = models.DateTimeField(null=True, blank=True)


class WorkflowVersion(models.Model):
    workflow = models.ForeignKey(Workflow, on_delete=models.CASCADE, related_name="versions")
    number = models.PositiveIntegerField()
    definition = models.JSONField()
    digest = models.CharField(max_length=64)
    published_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+")
    published_at = models.DateTimeField(auto_now_add=True)
    note = models.CharField(max_length=200, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["workflow", "number"], name="workflow_version_number")]


class WorkflowChoice(models.Model):
    """The workflow a subject runs. No row means the shipped starter."""

    subject = models.CharField(max_length=10, choices=Workflow.Subject.choices, unique=True)
    workflow = models.ForeignKey(Workflow, on_delete=models.CASCADE, related_name="+")
    chosen_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                  related_name="+")
    chosen_at = models.DateTimeField(auto_now=True)


class WorkflowRun(models.Model):
    class State(models.TextChoices):
        PENDING = "pending"
        RUNNING = "running"
        DONE = "done"
        FAILED = "failed"

    case = models.ForeignKey("case_handler.Case", on_delete=models.CASCADE, related_name="workflow_runs")
    version = models.ForeignKey(WorkflowVersion, on_delete=models.PROTECT, related_name="runs")
    mode = models.CharField(max_length=10)
    state = models.CharField(max_length=10, choices=State.choices, default=State.PENDING, db_index=True)
    attempts = models.PositiveSmallIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    level = models.CharField(max_length=20, blank=True)
    score = models.FloatField(null=True, blank=True)
    confidence = models.PositiveSmallIntegerField(null=True, blank=True)
    points = models.PositiveIntegerField(null=True, blank=True)
    rule = models.CharField(max_length=30, blank=True)
    reason = models.CharField(max_length=500, blank=True)
    left_out = models.JSONField(default=dict, blank=True)
    current_result = models.CharField(max_length=20, blank=True)  # today's verdict when the run finished


class WorkflowStep(models.Model):
    run = models.ForeignKey(WorkflowRun, on_delete=models.CASCADE, related_name="steps")
    position = models.PositiveIntegerField()
    block = models.CharField(max_length=100)
    label = models.CharField(max_length=200)
    layer = models.CharField(max_length=20, blank=True)
    item_type = models.CharField(max_length=20, blank=True)
    item = models.CharField(max_length=300, blank=True)
    status = models.CharField(max_length=20, blank=True)
    way = models.CharField(max_length=50, blank=True)
    outputs = models.JSONField(default=dict, blank=True)
    facts = models.JSONField(default=list, blank=True)
    sources = models.JSONField(default=list, blank=True)
    detail = models.CharField(max_length=300, blank=True)
    duration_ms = models.PositiveIntegerField(default=0)


class YaraRule(models.Model):
    """A rule file written in the web interface. The check ``base.yara`` uses the enabled ones."""

    name = models.CharField(max_length=100, unique=True)
    text = models.TextField()
    enabled = models.BooleanField(default=True)
    revision = models.PositiveIntegerField(default=1)  # a save names the revision it started from
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    updated_at = models.DateTimeField(auto_now=True)


class YaraRuleChange(models.Model):
    """What a rule was after each change, who made it and when. Kept after the rule is deleted."""

    rule = models.ForeignKey(YaraRule, null=True, blank=True, on_delete=models.SET_NULL, related_name="changes")
    rule_number = models.PositiveIntegerField(default=0)  # the rule's id, still there when the rule is not
    name = models.CharField(max_length=100)
    text = models.TextField()
    enabled = models.BooleanField()
    action = models.CharField(max_length=10)  # created | changed | enabled | disabled | deleted
    by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    by_name = models.CharField(max_length=150, blank=True, default="")  # still there when the account is not
    at = models.DateTimeField(auto_now_add=True)

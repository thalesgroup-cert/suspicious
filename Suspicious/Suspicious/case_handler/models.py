from __future__ import annotations
import hashlib
import secrets
from urllib.parse import urlparse

from django.conf import settings
from django.db import models
from ip_process.models import IP
from url_process.models import URL
from file_process.models import File
from hash_process.models import Hash
from domain_process.models import Domain
from mail_feeder.models import Mail
from django.utils.translation import gettext_lazy as _
from django.utils import timezone
from case_handler.lifecycle import LifecycleState
from common.constraints import exactly_one_not_null
import datetime


class Status(models.TextChoices):
    """
    Enumeration of possible case statuses.
    """
    TODO = 'To Do', _('To Do')
    ONGOING = 'On Going', _('On Going')
    CHALLENGED = 'Challenged', _('Challenged')
    DONE = 'Done', _('Done')


class Result(models.TextChoices):
    """
    Enumeration of possible case result statuses.
    """
    SAFE = 'Safe', _('Safe')
    INCONCLUSIVE = 'Inconclusive', _('Inconclusive')
    UNCHALLENGED = 'Unchallenged', _('Unchallenged')
    ALLOW_LISTED = 'AllowListed', _('AllowListed')
    FAILURE = 'Failure', _('Failure')
    SUSPICIOUS = 'Suspicious', _('Suspicious')
    DANGEROUS = 'Dangerous', _('Dangerous')


class ProposedVerdict(models.TextChoices):
    SAFE = "Safe", _("Safe")
    DANGEROUS = "Dangerous", _("Dangerous")


class Case(models.Model):
    """
    Main incident investigation case, storing scores, analyst decisions and AI predictions.
    """
    description = models.TextField()
    reporter = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='cases')
    analysis_done = models.PositiveIntegerField(default=0)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.TODO, verbose_name='Status', db_index=True)
    results = models.CharField(max_length=20, choices=Result.choices, default=Result.INCONCLUSIVE, verbose_name='Results', db_index=True)
    final_score = models.FloatField(default=0)
    final_confidence = models.FloatField(default=0)
    score = models.FloatField(default=0)
    confidence = models.FloatField(default=0)
    results_ai = models.CharField(max_length=20, default="Suspicious", verbose_name='ResultsAI')
    score_ai = models.FloatField(default=0)
    confidence_ai = models.FloatField(default=0)
    category_ai = models.CharField(max_length=20, default='Uncategorized', verbose_name='Category AI', db_index=True)
    fileOrMail = models.ForeignKey('CaseHasFileOrMail', on_delete=models.CASCADE, related_name='cases', null=True, blank=True)
    nonFileIocs = models.ForeignKey('CaseHasNonFileIocs', on_delete=models.CASCADE, related_name='cases', null=True, blank=True)
    observable_group = models.ForeignKey(
        "ObservableGroup", on_delete=models.CASCADE, related_name="cases",
        null=True, blank=True,
    )
    is_challenged = models.BooleanField(default=False)
    is_challengeable = models.BooleanField(default=True)
    challenged_result = models.CharField(max_length=20, choices=Result.choices, default=Result.UNCHALLENGED, verbose_name='Challenged Result')
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)
    last_update_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, related_name='cases_last_update_by', null=True, blank=True)
    # Set when an analyst saves a verdict (single or bulk); a redo of the analysis clears it.
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, related_name="cases_reviewed",
        null=True, blank=True,
    )
    reviewed_at = models.DateTimeField(null=True, blank=True, db_index=True)
    lifecycle_state = models.CharField(
        max_length=20, choices=LifecycleState.choices,
        default=LifecycleState.CREATED, db_index=True,
        verbose_name="Lifecycle State",
    )
    finalized_at = models.DateTimeField(null=True, blank=True, db_index=True, verbose_name="Finalized At")
    dispatched_at = models.DateTimeField(null=True, blank=True, verbose_name="Dispatched At")
    kpi_counted = models.BooleanField(default=False, verbose_name="KPI Counted")
    challenge_proposed_result = models.CharField(
        max_length=20, choices=ProposedVerdict.choices, blank=True, default="",
        verbose_name="Challenge Proposed Result",
    )
    challenge_reason = models.TextField(
        blank=True, default="", verbose_name="Challenge Reason",
    )
    reporter_context = models.TextField(
        blank=True, default="", verbose_name="Reporter Context",
    )
    thehive_alert_id = models.CharField(
        max_length=64, blank=True, default="", verbose_name="TheHive Alert ID",
    )
    # Caller-supplied reference from an automation (e.g. a SOAR incident id).
    # Scoped to the reporter: re-submitting the same reference returns the
    # original case instead of creating a duplicate.
    external_ref = models.CharField(
        max_length=255, blank=True, default="", db_index=True,
        verbose_name="External Reference",
    )
    # A phishing exercise (an authorised simulation) is reported separately in the KPIs. Set by the scoring path
    # when the case refers to a domain of the campaign list, or by an analyst; an analyst's choice is final.
    is_exercise = models.BooleanField(default=False, db_index=True, verbose_name="Is Exercise")
    exercise_domain = models.CharField(max_length=255, blank=True, default="", verbose_name="Exercise Domain")
    exercise_source = models.CharField(
        max_length=8, blank=True, default="", choices=[("auto", "auto"), ("analyst", "analyst")],
        verbose_name="Exercise Source",
    )
    is_allowlisted = models.BooleanField(default=False, verbose_name="Is Allowlisted")
    is_denylisted = models.BooleanField(default=False, verbose_name="Is Denylisted")
    list_reason = models.TextField(
        blank=True, default="", verbose_name="Allow/Deny List Reason",
    )
    inconclusive_reason = models.CharField(max_length=20, blank=True, default="")
    verdict_rationale = models.JSONField(default=list, blank=True)
    # Structured explanation of the verdict (score_process.scoring.explanation).
    # None = not computed / old case; every render surface falls back to
    # verdict_rationale / _RESULT_GUIDANCE when null.
    verdict_explanation = models.JSONField(null=True, blank=True, default=None)
    # AI-written summary of the verdict (ai_narration connector), stored only when it passed the verdict lock:
    # {"text", "provider", "model", "generated_at", "verdict": [results, final_score]}. Readers show it only while
    # "verdict" still matches the case (connectors.contrib.ai_narration.adapters.current_narration).
    narration = models.JSONField(null=True, blank=True, default=None)

    class Meta:
        ordering = ['-creation_date']
        constraints = [
            models.CheckConstraint(
                condition=models.Q(observable_group__isnull=True)
                | (models.Q(fileOrMail__isnull=True) & models.Q(nonFileIocs__isnull=True)),
                name="case_group_excludes_other_roads_chk",
            ),
        ]
        indexes = [
            models.Index(fields=['status', '-creation_date'], name='case_status_created_idx'),
        ]

    def __str__(self):
        """
        Return a zero-padded string of the case ID (e.g., 000123).
        """
        return f"Case #{self.pk:06d}"

    def was_published_recently(self):
        """
        Check if the case was created in the last 24 hours.
        """
        now = timezone.now()
        return now - datetime.timedelta(days=1) <= self.creation_date <= now


class CaseVerdict(models.Model):
    """One verdict a case has had: the history behind Case.results, Case.final_score and
    Case.final_confidence, which keep holding the current one. A row is written when the case is
    finalised (reason ``initial``); later reasons come with re-analysis, analyst decisions and
    challenges. ``sources`` is for what changed between two verdicts and is empty for ``initial``."""

    class Reason(models.TextChoices):
        INITIAL = "initial", "Initial analysis"
        RECHECK = "recheck", "Re-analysis"
        RECOVERY = "recovery", "AI analysis completed"
        ANALYST = "analyst", "Analyst decision"
        CHALLENGE = "challenge", "Challenge"

    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="verdicts")
    at = models.DateTimeField(auto_now_add=True, db_index=True)
    reason = models.CharField(max_length=20, choices=Reason.choices, default=Reason.INITIAL)
    results = models.CharField(max_length=20, choices=Result.choices)
    score = models.FloatField(default=0)
    confidence = models.FloatField(default=0)
    sources = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["at", "pk"]
        indexes = [models.Index(fields=["case", "at"], name="caseverdict_case_at_idx")]

    def __str__(self):
        return f"Case #{self.case_id:06d} {self.reason}: {self.results}"


class CaseRecheck(models.Model):
    """One planned re-analysis of a finalised case (living verdict). Rows are planned when the case is
    finalised, one per stage, and a Celery beat task starts the due ones. ``outcome`` holds what the
    re-analysis found: the verdict before and the verdict it would give now, and whether it changed."""

    class State(models.TextChoices):
        PLANNED = "planned", "Planned"
        RUNNING = "running", "Running"
        DONE = "done", "Done"
        SKIPPED = "skipped", "Skipped"

    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="rechecks")
    stage = models.PositiveSmallIntegerField()
    due_at = models.DateTimeField(db_index=True)
    state = models.CharField(max_length=10, choices=State.choices, default=State.PLANNED, db_index=True)
    started_at = models.DateTimeField(null=True, blank=True, db_index=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    outcome = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["case_id", "stage"]
        constraints = [models.UniqueConstraint(fields=["case", "stage"], name="caserecheck_case_stage_uniq")]
        indexes = [models.Index(fields=["state", "due_at"], name="caserecheck_state_due_idx")]

    def __str__(self):
        return f"Case #{self.case_id:06d} recheck {self.stage} ({self.state})"


def record_verdict(case, reason: str = CaseVerdict.Reason.INITIAL, sources: dict | None = None) -> CaseVerdict:
    """Write the case's current verdict (results, final_score, final_confidence) to its history."""
    return CaseVerdict.objects.create(
        case=case, reason=reason, results=case.results, score=case.final_score,
        confidence=case.final_confidence, sources=sources or {},
    )


class CaseChallengeToken(models.Model):
    case = models.ForeignKey(
        Case,
        on_delete=models.CASCADE,
        related_name="challenge_tokens",
    )
    token_hash = models.CharField(max_length=64, unique=True, db_index=True)
    expires_at = models.DateTimeField(db_index=True)
    used_at = models.DateTimeField(null=True, blank=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["case", "expires_at"], name="cct_case_expires_idx"),
            models.Index(fields=["case", "used_at"], name="cct_case_used_idx"),
        ]

    @staticmethod
    def hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @classmethod
    def issue_token(cls, case, *, lifetime=None):
        if lifetime is None:
            lifetime_seconds = getattr(settings, "CASE_CHALLENGE_TOKEN_TTL_SECONDS", 86400)
            lifetime = datetime.timedelta(seconds=lifetime_seconds)
        raw_token = secrets.token_urlsafe(32)
        instance = cls.objects.create(
            case=case,
            token_hash=cls.hash_token(raw_token),
            expires_at=timezone.now() + lifetime,
        )
        return raw_token, instance

    @staticmethod
    def build_challenge_url(case_id: int, token: str, api_base: str) -> str:
        base = (api_base or "").rstrip("/")
        if not base:
            return ""
        if base.endswith("/api"):
            base = base[:-4]
        return f"{base}/api/cases/{case_id}/challenge/{token}/"

    @staticmethod
    def normalize_api_base(submissions_url: str) -> str:
        parsed = urlparse(submissions_url or "")
        if not parsed.scheme or not parsed.netloc:
            return ""
        return f"{parsed.scheme}://{parsed.netloc}"

    def mark_used(self) -> None:
        self.used_at = timezone.now()
        self.save(update_fields=["used_at"])


class CaseComment(models.Model):
    case = models.ForeignKey(
        Case,
        on_delete=models.CASCADE,
        related_name="comments",
    )
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="case_comments",
    )
    body = models.TextField()
    is_internal = models.BooleanField(default=False, verbose_name="Internal (analyst-only)")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]


class CaseHasFileOrMail(models.Model):
    """
    Association model for cases linked to either a file or an email (one-to-one per instance).
    """
    case = models.ForeignKey('Case', on_delete=models.CASCADE, related_name='case_has_file_or_mail')
    file = models.ForeignKey(File, on_delete=models.CASCADE, related_name='case_has_file_or_mail', null=True, blank=True)
    mail = models.ForeignKey(Mail, on_delete=models.CASCADE, related_name='case_has_file_or_mail', null=True, blank=True)
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-creation_date']
        constraints = [models.CheckConstraint(
            condition=exactly_one_not_null("file", "mail"),
            name="casehasfileormail_one_target_chk",
        )]

    def get_iocs(self):
        """
        Return the associated file or mail object in a dict.
        """
        return {
            'file': self.file,
            'mail': self.mail,
        }

    def __str__(self):
        file_id = self.file_id or 'N/A'
        mail_id = self.mail_id or 'N/A'
        return f"Case #{self.case_id} - File: {file_id}, Mail: {mail_id}"


class CaseHasNonFileIocs(models.Model):
    """
    Association model for cases linked to non-file IOCs: URLs, IPs, and hashes.
    """
    case = models.ForeignKey('Case', on_delete=models.CASCADE, related_name='case_has_non_file_iocs')
    url = models.ForeignKey(URL, on_delete=models.CASCADE, related_name='case_has_non_file_iocs', null=True, blank=True)
    ip = models.ForeignKey(IP, on_delete=models.CASCADE, related_name='case_has_non_file_iocs', null=True, blank=True)
    hash = models.ForeignKey(Hash, on_delete=models.CASCADE, related_name='case_has_non_file_iocs', null=True, blank=True)
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-creation_date']
        constraints = [models.CheckConstraint(
            condition=exactly_one_not_null("url", "ip", "hash"),
            name="casehasnonfileiocs_one_target_chk",
        )]

    def get_iocs(self):
        """
        Return the associated URL, IP, or hash as a dict.
        """
        return {
            'url': self.url,
            'ip': self.ip,
            'hash': self.hash,
        }

    def __str__(self):
        parts = []
        if self.url_id:
            parts.append(f"URL: {self.url_id}")
        if self.ip_id:
            parts.append(f"IP: {self.ip_id}")
        if self.hash_id:
            parts.append(f"Hash: {self.hash_id}")
        if not parts:
            parts.append("No IOC")
        return f"Case #{self.case_id} - " + ", ".join(parts)


class CaseArtifact(models.Model):
    """
    Per-(case, artifact) link replacing the old FileInCases / HashInCases /
    UrlInCases / IpInCases / MailInCases models. Exactly one of file, hash,
    url, ip, mail is populated per row; artifact_type matches the populated
    FK.
    """

    class ArtifactType(models.TextChoices):
        FILE = 'file', 'File'
        HASH = 'hash', 'Hash'
        URL = 'url', 'URL'
        IP = 'ip', 'IP'
        MAIL = 'mail', 'Mail'

    case = models.ForeignKey(
        'Case', on_delete=models.CASCADE,
        related_name='case_artifacts',
    )
    artifact_type = models.CharField(
        max_length=10, choices=ArtifactType.choices, db_index=True,
    )
    file = models.ForeignKey(
        File, on_delete=models.CASCADE, related_name='case_artifacts',
        null=True, blank=True,
    )
    hash = models.ForeignKey(
        Hash, on_delete=models.CASCADE, related_name='case_artifacts',
        null=True, blank=True,
    )
    url = models.ForeignKey(
        URL, on_delete=models.CASCADE, related_name='case_artifacts',
        null=True, blank=True,
    )
    ip = models.ForeignKey(
        IP, on_delete=models.CASCADE, related_name='case_artifacts',
        null=True, blank=True,
    )
    mail = models.ForeignKey(
        Mail, on_delete=models.CASCADE, related_name='case_artifacts',
        null=True, blank=True,
    )
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-creation_date']
        constraints = [models.CheckConstraint(
            condition=exactly_one_not_null("file", "hash", "url", "ip", "mail"),
            name="caseartifact_one_target_chk",
        )]

    def __str__(self):
        artifact_id = (
            self.file_id or self.hash_id or self.url_id
            or self.ip_id or self.mail_id or 'orphan'
        )
        return f"Case #{self.case_id} - {self.artifact_type}: {artifact_id}"


class ObservableGroup(models.Model):
    """A set of indicators submitted together and analysed as one Case.
    The IOC-road analogue of Mail: a thin envelope over N observables."""
    label = models.CharField(max_length=255, blank=True, default="")
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-creation_date"]

    def __str__(self):
        return self.label or f"ObservableGroup #{self.pk}"


class ObservableGroupArtifact(models.Model):
    class Type(models.TextChoices):
        URL = "URL", "URL"
        IP = "IP", "IP"
        HASH = "HASH", "Hash"
        DOMAIN = "DOMAIN", "Domain"

    group = models.ForeignKey(ObservableGroup, on_delete=models.CASCADE, related_name="artifacts")
    artifact_type = models.CharField(max_length=10, choices=Type.choices, db_index=True)
    url = models.ForeignKey(URL, on_delete=models.CASCADE, null=True, blank=True, related_name="observable_group_artifacts")
    ip = models.ForeignKey(IP, on_delete=models.CASCADE, null=True, blank=True, related_name="observable_group_artifacts")
    hash = models.ForeignKey(Hash, on_delete=models.CASCADE, null=True, blank=True, related_name="observable_group_artifacts")
    domain = models.ForeignKey(Domain, on_delete=models.CASCADE, null=True, blank=True, related_name="observable_group_artifacts")
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["creation_date"]
        constraints = [models.CheckConstraint(
            condition=exactly_one_not_null("url", "ip", "hash", "domain"),
            name="observablegroupartifact_one_target_chk",
        )]
        indexes = [models.Index(fields=["group", "artifact_type"])]

    def observable(self):
        return self.url or self.ip or self.hash or self.domain

    def __str__(self):
        obj = self.observable()
        val = getattr(obj, "address", None) or getattr(obj, "value", None) or self.pk
        return f"{self.artifact_type}: {val}"


def _new_campaign_ref() -> str:
    return datetime.datetime.now().strftime("%y%m%d") + "-" + secrets.token_hex(3)[:5]


class Campaign(models.Model):
    """A group of similar dangerous mails, detected at finalisation.

    ``ref`` is the stable identity everything else keys on (the Campaigns page
    groups ChromaDB documents by it, and it is the TheHive alert's sourceRef).
    ``external_refs`` maps a connector name to its object id, e.g.
    ``{"thehive": "~123"}``.
    """

    ref = models.CharField(max_length=32, unique=True, default=_new_campaign_ref)
    title = models.CharField(max_length=255, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    external_refs = models.JSONField(default=dict, blank=True)

    def __str__(self):
        return f"{self.ref} ({self.title[:40]})"


class CampaignMember(models.Model):
    """A case in a campaign; ``synced`` lists the connectors that already got it."""

    campaign = models.ForeignKey(Campaign, on_delete=models.CASCADE, related_name="members")
    case = models.OneToOneField(Case, on_delete=models.CASCADE, related_name="campaign_membership")
    joined_at = models.DateTimeField(auto_now_add=True)
    synced = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["joined_at", "id"]


class ChallengeTriage(models.Model):
    """What the challenge triage decided for a challenge, and whether it was acted on.

    ``applied`` is False in log mode: the alert went out as before and this row only
    shows what enforce mode would have done.
    """

    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name="challenge_triages")
    decision = models.CharField(max_length=10)
    reason_code = models.CharField(max_length=40)
    ruleset = models.CharField(max_length=20)
    mode = models.CharField(max_length=10)
    applied = models.BooleanField(default=False)
    facts = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]

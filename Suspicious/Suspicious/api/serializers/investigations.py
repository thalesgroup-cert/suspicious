from __future__ import annotations

import ast
import re
from typing import Any

from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

from api.serializers.submissions import observable_group_label
from api.utils.ai_assessment import ai_assessment_for
from case_handler.models import Case
from cortex_job.models import AnalyzerReport
from mail_feeder.models import Mail


API_RESULT_TO_INTERNAL = {
    "SAFE": "Safe",
    "INCONCLUSIVE": "Inconclusive",
    "UNCHALLENGED": "Unchallenged",
    "ALLOW_LISTED": "AllowListed",
    "FAILURE": "Failure",
    "SUSPICIOUS": "Suspicious",
    "DANGEROUS": "Dangerous",
}
INTERNAL_RESULT_TO_API = {internal: api for api, internal in API_RESULT_TO_INTERNAL.items()}

STATUS_TO_API = {
    "To Do": "NEW",
    "On Going": "IN_PROGRESS",
    "Done": "DONE",
    "Challenged": "CHALLENGED",
}

API_STATUS_TO_INTERNAL = {
    "NEW": "To Do",
    "IN_PROGRESS": "On Going",
    "DONE": "Done",
    "CHALLENGED": "Challenged",
}

INVESTIGATION_TYPE_CHOICES = ("FILE", "MAIL", "URL", "IP", "HASH", "IOC", "UNKNOWN")
INVESTIGATION_RESULT_CHOICES = tuple(API_RESULT_TO_INTERNAL.keys()) + ("UNKNOWN",)
INVESTIGATION_ORDERING_CHOICES = ("-creation_date", "creation_date", "-id", "id", "status", "-status", "result", "-result")


def normalize_result_to_api(value: Any) -> str:
    if value is None:
        return "UNKNOWN"

    normalized = str(value).strip()
    if not normalized:
        return "UNKNOWN"

    if normalized.upper() in API_RESULT_TO_INTERNAL:
        return normalized.upper()

    return INTERNAL_RESULT_TO_API.get(normalized, "UNKNOWN")


def normalize_categories(value: Any) -> list[str]:
    if value is None:
        return []

    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if item not in (None, "")]

    return [str(value)]


def get_case_type(obj: Case) -> str:
    file_or_mail = getattr(obj, "fileOrMail", None)
    non_file_iocs = getattr(obj, "nonFileIocs", None)

    if obj.fileOrMail_id and file_or_mail:
        if file_or_mail.file_id:
            return "FILE"
        if file_or_mail.mail_id:
            return "MAIL"

    if obj.nonFileIocs_id and non_file_iocs:
        if non_file_iocs.url_id:
            return "URL"
        if non_file_iocs.ip_id:
            return "IP"
        if non_file_iocs.hash_id:
            return "HASH"

    if getattr(obj, "observable_group_id", None):
        return "IOC"

    return "UNKNOWN"


def get_case_info_value(obj: Case) -> str:
    file_or_mail = getattr(obj, "fileOrMail", None)
    non_file_iocs = getattr(obj, "nonFileIocs", None)

    if obj.fileOrMail_id and file_or_mail:
        if file_or_mail.file_id and file_or_mail.file:
            file_field = getattr(file_or_mail.file, "file_path", None)
            file_name = getattr(file_field, "name", None)
            if file_name:
                return str(file_name).split("/")[-1]
            return str(file_or_mail.file_id)

        if file_or_mail.mail_id and file_or_mail.mail:
            return getattr(file_or_mail.mail, "subject", "") or obj.description or ""

    if obj.nonFileIocs_id and non_file_iocs:
        if non_file_iocs.url_id and non_file_iocs.url:
            return getattr(non_file_iocs.url, "address", "") or obj.description or ""
        if non_file_iocs.ip_id and non_file_iocs.ip:
            return getattr(non_file_iocs.ip, "address", "") or obj.description or ""
        if non_file_iocs.hash_id and non_file_iocs.hash:
            return (
                getattr(non_file_iocs.hash, "value", "")
                or obj.description
                or ""
            )

    label = observable_group_label(obj)
    if label:
        return label

    return obj.description or ""


class CaseFilterQuerySerializer(serializers.Serializer):
    """The filters both case lists (Investigations, Submissions) share; see api.views.investigations.apply_case_filters."""
    status = serializers.ChoiceField(
        choices=("ALL", "NEW", "IN_PROGRESS", "DONE", "CHALLENGED", "UNKNOWN"), required=False, default="ALL")
    type = serializers.ChoiceField(choices=("ALL",) + INVESTIGATION_TYPE_CHOICES, required=False, default="ALL")
    result = serializers.ChoiceField(choices=("ALL",) + INVESTIGATION_RESULT_CHOICES, required=False, default="ALL")
    from_date = serializers.DateField(required=False, input_formats=["%Y-%m-%d"])
    to_date = serializers.DateField(required=False, input_formats=["%Y-%m-%d"])


class InvestigationListQuerySerializer(serializers.Serializer):
    search = serializers.CharField(
        required=False, allow_blank=True, trim_whitespace=True, max_length=255
    )
    status = serializers.ChoiceField(
        choices=("ALL", "NEW", "IN_PROGRESS", "DONE", "CHALLENGED", "UNKNOWN"),
        required=False,
        default="ALL",
    )
    type = serializers.ChoiceField(
        choices=("ALL",) + INVESTIGATION_TYPE_CHOICES,
        required=False,
        default="ALL",
    )
    result = serializers.ChoiceField(
        choices=("ALL",) + INVESTIGATION_RESULT_CHOICES,
        required=False,
        default="ALL",
    )
    exercise = serializers.ChoiceField(
        choices=("ALL", "true", "false"), required=False, default="ALL",
    )
    reviewed = serializers.ChoiceField(choices=("ALL", "true", "false"), required=False, default="ALL")
    from_date = serializers.DateField(required=False, input_formats=["%Y-%m-%d"])
    to_date = serializers.DateField(required=False, input_formats=["%Y-%m-%d"])
    ordering = serializers.ChoiceField(
        choices=INVESTIGATION_ORDERING_CHOICES,
        required=False,
        default="-creation_date",
    )


class InvestigationGlobalEditRequestSerializer(serializers.Serializer):
    score = serializers.FloatField(min_value=0, max_value=10)
    confidence = serializers.FloatField(min_value=0, max_value=100)
    classification = serializers.ChoiceField(choices=tuple(API_RESULT_TO_INTERNAL.keys()))

    def validate_classification(self, value: str) -> str:
        return value.upper()


BULK_MAX_CASES = 100


class BulkCaseIdsSerializer(serializers.Serializer):
    case_ids = serializers.ListField(
        child=serializers.IntegerField(min_value=1), min_length=1, max_length=BULK_MAX_CASES,
    )

    def validate_case_ids(self, value: list[int]) -> list[int]:
        return list(dict.fromkeys(value))


class BulkVerdictRequestSerializer(BulkCaseIdsSerializer, InvestigationGlobalEditRequestSerializer):
    # Off by default: one override must not mail up to 100 reporters unless the analyst asks for it.
    notify_reporters = serializers.BooleanField(required=False, default=False)


class InvestigationAnalyzerTargetSerializer(serializers.Serializer):
    kind = serializers.CharField()
    id = serializers.IntegerField(allow_null=True)
    value = serializers.CharField(allow_null=True)


class InvestigationCaseInfosSerializer(serializers.Serializer):
    score = serializers.FloatField(allow_null=True)
    confidence = serializers.FloatField(allow_null=True)
    classification = serializers.CharField()
    score_ai = serializers.FloatField(allow_null=True)
    confidence_ai = serializers.FloatField(allow_null=True)
    classification_ai = serializers.CharField()
    category_ai = serializers.CharField(allow_null=True)


class InvestigationRawSerializer(serializers.Serializer):
    case = serializers.DictField()
    fileOrMail = serializers.DictField(allow_null=True)
    nonFileIocs = serializers.DictField(allow_null=True)
    analyzer_report_ids = serializers.ListField(child=serializers.IntegerField())


class InvestigationAnalyzerReportSerializer(serializers.ModelSerializer):
    allow_listed = serializers.SerializerMethodField()
    analyzer_name = serializers.CharField(source="analyzer.name", read_only=True)
    analyzer_id = serializers.CharField(source="analyzer.analyzer_cortex_id", read_only=True)
    categories = serializers.SerializerMethodField()
    target = serializers.SerializerMethodField()
    created_at = serializers.DateTimeField(source="creation_date", read_only=True)

    class Meta:
        model = AnalyzerReport
        fields = [
            "id", "cortex_job_id", "type", "status", "analyzer_name", "analyzer_id",
            "level", "confidence", "score", "category", "categories",
            "report_summary", "report_taxonomy", "enrichment", "target", "created_at",
            "allow_listed", "pre_allowlist",
        ]

    def get_allow_listed(self, obj) -> bool:
        from score_process.scoring.cortex_analyzers.allow_list import is_allow_listed_category
        return is_allow_listed_category(obj.category)

    def get_categories(self, obj: AnalyzerReport) -> list[str]:
        return normalize_categories(obj.get_category())

    def get_target(self, obj: AnalyzerReport) -> dict[str, Any]:
        from cortex_job.cortex_utils.report_target import analyzer_report_target_value
        value = analyzer_report_target_value(obj)
        for attr, kind in (("url_id", "URL"), ("domain_id", "DOMAIN"), ("mail_id", "MAIL"),
                           ("hash_id", "HASH"), ("file_id", "FILE"), ("ip_id", "IP"),
                           ("mail_body_id", "MAIL_BODY"), ("mail_header_id", "MAIL_HEADER")):
            fk = getattr(obj, attr)
            if fk:
                return {"kind": kind, "id": fk, "value": value if value is not None else str(fk)}
        return {"kind": "UNKNOWN", "id": None, "value": None}


class InvestigationRowSerializer(serializers.ModelSerializer):
    status = serializers.SerializerMethodField()
    info = serializers.SerializerMethodField()
    created_at = serializers.DateTimeField(source="creation_date", read_only=True)
    tests_done = serializers.IntegerField(source="analysis_done", read_only=True)
    type = serializers.SerializerMethodField()
    result = serializers.SerializerMethodField()
    reporter_email = serializers.EmailField(source="reporter.email", read_only=True)
    mail_preview_url = serializers.SerializerMethodField()
    watch_rules = serializers.SerializerMethodField()
    is_reviewed = serializers.SerializerMethodField()

    class Meta:
        model = Case
        fields = [
            "id", "reporter_email", "status", "info", "created_at",
            "tests_done", "type", "result", "is_challengeable", "is_challenged",
            "is_exercise", "mail_preview_url", "watch_rules", "is_reviewed",
        ]

    def get_watch_rules(self, obj: Case) -> list[str]:
        """Names of the watch rules this case matched (prefetched by the views)."""
        return [h.rule_name for h in obj.watch_hits.all()]

    def get_is_reviewed(self, obj: Case) -> bool:
        return obj.reviewed_at is not None

    def get_mail_preview_url(self, obj: Case):
        """Relative URL to the rendered eml→png preview, or null."""
        file_or_mail = getattr(obj, "fileOrMail", None)
        mail = getattr(file_or_mail, "mail", None) if file_or_mail else None
        if not mail:
            return None
        if not getattr(mail, "preview_object_key", ""):
            return None
        return f"/api/cases/{obj.pk}/mail-preview.png"

    def get_status(self, obj: Case) -> str:
        return STATUS_TO_API.get(obj.status, "UNKNOWN")

    def get_result(self, obj: Case) -> str:
        return normalize_result_to_api(obj.results)

    def get_type(self, obj: Case) -> str:
        return get_case_type(obj)

    def get_info(self, obj: Case) -> str:
        return get_case_info_value(obj)


_ADDRESS = re.compile(r"""[^\s<>",;:()\[\]]+@[^\s<>",;:()\[\]]+""")


def _header_recipients(mail) -> list[str]:
    """To and Cc from the stored header. The address columns lose some (a comma in the display name). A header row can
    be shared by similar mails: one whose mails name different people is not read, or one recipient would show on
    another's case."""
    if not getattr(mail, "mail_header_id", None):
        return []
    sharing = Mail.objects.filter(mail_header_id=mail.mail_header_id)
    if sharing.values("to", "reportedBy").distinct().count() > 1:
        return []
    try:
        header = ast.literal_eval(mail.mail_header.header_value)
    except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
        return []
    if not isinstance(header, dict):
        return []
    return [str(v) for k, v in header.items() if str(k).lower() in ("to", "cc", "bcc", "delivered-to")]


def private_addresses(case: Case) -> list[str]:
    """The reporter's and the mail recipients' addresses: what a reader outside Suspicious (the MCP server) removes."""
    mail = getattr(getattr(case, "fileOrMail", None), "mail", None)
    values = [getattr(case.reporter, "email", "")]
    if mail:
        values += [mail.to, mail.cc, mail.bcc, mail.reportedBy, *_header_recipients(mail)]
    return sorted({a.strip("'.").lower() for v in values for a in _ADDRESS.findall(v or "")})


class InvestigationDetailsSerializer(InvestigationRowSerializer):
    private_addresses = serializers.SerializerMethodField()
    analyzer_reports = serializers.SerializerMethodField()
    case_infos = serializers.SerializerMethodField()
    raw = serializers.SerializerMethodField()
    reporter_note = serializers.SerializerMethodField()
    observable_group = serializers.SerializerMethodField()
    screenshot_url = serializers.SerializerMethodField()
    threat_classification = serializers.SerializerMethodField()
    analysis_health = serializers.SerializerMethodField()
    ai_assessment = serializers.SerializerMethodField()
    verdict_history = serializers.SerializerMethodField()
    narration = serializers.SerializerMethodField()

    class Meta(InvestigationRowSerializer.Meta):
        fields = InvestigationRowSerializer.Meta.fields + [
            "analyzer_reports", "case_infos", "raw",
            "challenge_proposed_result", "challenge_reason",
            "reporter_context", "reporter_note", "thehive_alert_id",
            "is_allowlisted", "is_denylisted", "list_reason",
            "observable_group", "screenshot_url",
            "threat_classification", "analysis_health", "ai_assessment", "verdict_history", "narration",
            "private_addresses",
        ]

    @extend_schema_field({"type": "object", "nullable": True, "additionalProperties": True})
    def get_narration(self, obj: Case) -> dict | None:
        from connectors.contrib.ai_narration.adapters import public_narration

        return public_narration(obj)

    def get_private_addresses(self, obj: Case) -> list[str]:
        return private_addresses(obj)

    def get_verdict_history(self, obj: Case) -> list[dict[str, Any]]:
        """Every verdict the case has had, oldest first. One row (the first analysis) is not a history: the
        list is empty then, and the UI shows nothing."""
        rows = list(obj.verdicts.all())
        if len(rows) < 2:
            return []
        return [
            {
                "at": v.at.isoformat(),
                "reason": v.reason,
                "classification": normalize_result_to_api(v.results),
                "score": v.score,
                "confidence": v.confidence,
                "previous": normalize_result_to_api((v.sources or {}).get("previous", "")) if (v.sources or {}).get("previous") else None,
            }
            for v in rows
        ]

    def get_ai_assessment(self, obj: Case):
        return ai_assessment_for(obj, self.context.get("request"))

    def _reports(self) -> list:
        return list(self.context.get("analyzer_reports_qs") or [])

    def get_threat_classification(self, obj: Case):
        from score_process.scoring.classification import derive_threat_classification

        return derive_threat_classification(obj, self._reports())

    def get_analysis_health(self, obj: Case) -> dict:
        from score_process.scoring.health import analysis_health

        return analysis_health(self._reports())

    def get_screenshot_url(self, obj: Case) -> str | None:
        from api.utils.analyzer_reports import reports_for_case

        if reports_for_case(obj).exclude(screenshot_key="").exists():
            return f"/api/cases/{obj.pk}/screenshot.png"
        return None

    def get_observable_group(self, case):
        if not case.observable_group_id:
            return None
        from api.utils.observable_report import assemble_observables
        return {"observables": assemble_observables(case)}

    def to_representation(self, instance):
        # Road isolation: the key exists only for IOC-group cases. Dropping it
        # here (not in one view) keeps every consumer (detail, global-edit)
        # consistent.
        data = super().to_representation(instance)
        if data.get("observable_group") is None:
            data.pop("observable_group", None)
        return data

    def get_analyzer_reports(self, obj: Case) -> list[dict[str, Any]]:
        queryset = self.context.get("analyzer_reports_qs")
        if queryset is None:
            return []
        return InvestigationAnalyzerReportSerializer(queryset, many=True).data

    def get_case_infos(self, obj: Case) -> dict[str, Any]:
        return {
            "score": obj.final_score,
            "confidence": obj.final_confidence,
            "classification": normalize_result_to_api(obj.results),
            "score_ai": obj.score_ai,
            "confidence_ai": obj.confidence_ai,
            "classification_ai": normalize_result_to_api(obj.results_ai),
            "category_ai": obj.category_ai,
            "verdict_explanation": obj.verdict_explanation,
            "is_exercise": obj.is_exercise,
            "exercise_domain": obj.exercise_domain,
            "exercise_source": obj.exercise_source,
            "watch_hits": [
                {"rule": h.rule_name, "field": h.field, "excerpt": h.excerpt}
                for h in obj.watch_hits.all()
            ],
            "reviewed_at": obj.reviewed_at,
            "reviewed_by": getattr(obj.reviewed_by, "email", "") or getattr(obj.reviewed_by, "username", ""),
            "link_mismatches": getattr(getattr(getattr(obj, "fileOrMail", None), "mail", None), "link_mismatches", None) or [],
            "content_flags": getattr(getattr(getattr(obj, "fileOrMail", None), "mail", None), "content_flags", None) or [],
        }

    def get_reporter_note(self, obj: Case) -> str:
        fom = getattr(obj, "fileOrMail", None)
        mail = getattr(fom, "mail", None) if fom else None
        return getattr(mail, "reporterNote", "") or ""

    def get_raw(self, obj: Case) -> dict[str, Any]:
        analyzer_reports_qs = self.context.get("analyzer_reports_qs", AnalyzerReport.objects.none())
        ids = []
        file_or_mail = None
        non_file_iocs = None
        if hasattr(analyzer_reports_qs, "values_list"):
            ids = analyzer_reports_qs.values_list("id", flat=True)
        else:
            ids = [obj.id for obj in analyzer_reports_qs]
        if obj.fileOrMail_id and obj.fileOrMail:
            file_or_mail = {
                "id": obj.fileOrMail_id,
                "file_id": obj.fileOrMail.file_id,
                "mail_id": obj.fileOrMail.mail_id,
            }

        if obj.nonFileIocs_id and obj.nonFileIocs:
            non_file_iocs = {
                "id": obj.nonFileIocs_id,
                "url_id": obj.nonFileIocs.url_id,
                "ip_id": obj.nonFileIocs.ip_id,
                "hash_id": obj.nonFileIocs.hash_id,
            }

        return {
            "case": {
                "id": obj.id,
                "description": obj.description,
                "reporter_id": obj.reporter_id,
                "reporter_email": getattr(obj.reporter, "email", ""),
                "analysis_done": obj.analysis_done,
                "status": obj.status,
                "results": obj.results,
                "final_score": obj.final_score,
                "final_confidence": obj.final_confidence,
                "score": obj.score,
                "confidence": obj.confidence,
                "results_ai": obj.results_ai,
                "score_ai": obj.score_ai,
                "confidence_ai": obj.confidence_ai,
                "category_ai": obj.category_ai,
                "is_challenged": obj.is_challenged,
                "is_exercise": obj.is_exercise,
                "exercise_domain": obj.exercise_domain,
                "exercise_source": obj.exercise_source,
                "is_challengeable": obj.is_challengeable,
                "challenged_result": obj.challenged_result,
                "creation_date": obj.creation_date,
                "last_update": obj.last_update,
                "last_update_by_id": obj.last_update_by_id,
                "thehive_alert_id": obj.thehive_alert_id,
            },
            "fileOrMail": file_or_mail,
            "nonFileIocs": non_file_iocs,
            "analyzer_report_ids": list(ids),
        }

class InvestigationExerciseSerializer(serializers.Serializer):
    """An analyst's decision: true or false is final, null hands the case back to the automatic rule."""

    is_exercise = serializers.BooleanField(allow_null=True, required=True)

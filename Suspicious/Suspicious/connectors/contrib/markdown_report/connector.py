"""Built-in `markdown_report` connector: generates and archives Jinja2 Markdown
reports in `ObjectStore` (`suspicious-reports`) when cases reach their final state.

Lifecycle hooks:
- `on_case_finalised`: nominal end-of-analysis trigger emitted by `reconcile_case_core`
  after `finalise(case)` and `transition(case, LifecycleState.FINALIZED)`.
- `on_case_modified`: optional update (`regenerate_on_modified=True`) when an analyst
  edits the verdict/score on an already-finalised case.
- `on_case_created`: fast-filtered trigger (`generate_on_allowlisted_create=True`) only
  for cases created directly in `Done` / `FINALIZED` state (allow-listed submissions).

Idempotence:
- Uses `ConnectorLink(connector="markdown_report", case_id=case.pk)` locked with
  `select_for_update()` inside `transaction.atomic()`, storing
  `<object_key>#<state_digest>` in `remote_id`. Replayed deliveries for an unchanged
  case state are skipped without touching S3, whereas a *Redo analysis* or analyst
  verdict modification changes `state_digest` and updates the archived report cleanly.
"""
from __future__ import annotations

import logging

from django.db import transaction

from case_handler.lifecycle import LifecycleState
from case_handler.models import Case, Status
from connectors.base import (
    EVENT_CASE_CREATED,
    EVENT_CASE_FINALISED,
    EVENT_CASE_MODIFIED,
    CaseEvent,
    ConfigField,
    Connector,
    ConnectorManifest,
    HealthStatus,
)
from connectors.contrib.markdown_report import service
from connectors.models import ConnectorLink

logger = logging.getLogger("connectors.contrib.markdown_report")

NAME = service.NAME
BaseConnector = Connector


class MarkdownReportConnector(Connector):
    """Asynchronous Jinja2 Markdown case report generator & S3/ObjectStore archiver."""

    manifest = ConnectorManifest(
        name=NAME,
        version="1.0.0",
        author="Thales CERT",
        category="Reporting",
        description=(
            "Automatically render a customizable Jinja2 Markdown investigation report "
            "when a case is finalised and archive it in ObjectStore (suspicious-reports)."
        ),
        config_schema=(
            ConfigField(
                "default_template_path",
                "str",
                default="",
                help=(
                    "Optional relative path under /app/custom_templates/ for the global "
                    "Jinja2 Markdown template (Option A). Empty uses the built-in template."
                ),
            ),
            ConfigField(
                "reports_bucket",
                "str",
                default=service.DEFAULT_REPORTS_BUCKET,
                help="ObjectStore bucket where generated Markdown reports are archived.",
            ),
            ConfigField(
                "key_prefix",
                "str",
                default=service.DEFAULT_KEY_PREFIX,
                help="Object key prefix inside reports_bucket (e.g. reports/cases).",
            ),
            ConfigField(
                "regenerate_on_modified",
                "bool",
                default=True,
                help="Regenerate the archived report when an analyst modifies a finalised case.",
            ),
            ConfigField(
                "generate_on_allowlisted_create",
                "bool",
                default=True,
                help="Generate a report for allow-listed submissions finalised at creation time.",
            ),
            ConfigField(
                "use_case_owner_template",
                "bool",
                default=False,
                help="Use the case reporter's active personal template (Option B) when present.",
            ),
            ConfigField(
                "include_internal_comments",
                "bool",
                default=True,
                help="Include analyst-only internal comments and elevated AI cross-check facts.",
            ),
            ConfigField(
                "fallback_on_error",
                "bool",
                default=True,
                help="Fall back to the built-in template if a custom/global template fails.",
            ),
            ConfigField(
                "ui_base_url",
                "url",
                required=False,
                default="",
                help="Optional Suspicious UI base URL exposed in `meta.portal_case_url`.",
            ),
            ConfigField(
                "default_tlp",
                "str",
                default="",
                help="Optional TLP marking exposed in `meta.tlp` (empty omits marking).",
            ),
            ConfigField(
                "default_pap",
                "str",
                default="",
                help="Optional PAP marking exposed in `meta.pap` (empty omits marking).",
            ),
        ),
        events=(EVENT_CASE_FINALISED, EVENT_CASE_MODIFIED, EVENT_CASE_CREATED),
        enabled_by_default=False,
    )

    def health_check(self) -> HealthStatus:
        return service.check_health(self.config)

    @staticmethod
    def _load_case(case_id: int) -> Case | None:
        try:
            return Case.objects.select_related(
                "reporter",
                "last_update_by",
                "fileOrMail__mail",
                "fileOrMail__file__linked_hash",
                "nonFileIocs__url",
                "nonFileIocs__ip",
                "nonFileIocs__hash",
                "observable_group",
                "ai_assessment",
                "campaign_membership__campaign",
            ).get(pk=case_id)
        except Case.DoesNotExist:
            return None

    @staticmethod
    def _is_final_analysis_state(case: Case) -> bool:
        return (
            getattr(case, "lifecycle_state", None) == LifecycleState.FINALIZED
            or getattr(case, "status", None) == Status.DONE
        )

    def _deliver_case_report(self, case: Case) -> service.GeneratedReportArtifact | None:
        artifact = service.render_for_archival(case, self.config)

        with transaction.atomic():
            link, _ = ConnectorLink.objects.select_for_update().get_or_create(
                connector=NAME,
                case_id=case.pk,
            )
            if link.remote_id == artifact.remote_id and service.report_object_exists(
                artifact.bucket,
                artifact.object_key,
            ):
                logger.debug(
                    "markdown_report: case %s already archived with matching digest (%s), skipping",
                    case.pk,
                    artifact.remote_id,
                )
                return None

            service.persist_report_artifact(artifact, case=case)
            link.remote_id = artifact.remote_id
            link.save(update_fields=["remote_id", "updated_at"])

        logger.info(
            "markdown_report: archived report for case %s -> %s/%s (template=%s, bytes=%d)",
            case.pk,
            artifact.bucket,
            artifact.object_key,
            artifact.template_origin,
            artifact.size_bytes,
        )
        return artifact

    def on_case_finalised(self, event: CaseEvent) -> None:
        case = self._load_case(event.case_id)
        if case is None:
            return
        if not self._is_final_analysis_state(case):
            logger.debug(
                "markdown_report: ignoring case_finalised for non-final case %s (status=%r, lifecycle=%r)",
                case.pk,
                case.status,
                case.lifecycle_state,
            )
            return
        self._deliver_case_report(case)

    def on_case_modified(self, event: CaseEvent) -> None:
        if not service.as_bool(self.config.get("regenerate_on_modified"), True):
            return
        case = self._load_case(event.case_id)
        if case is None or not self._is_final_analysis_state(case):
            return
        self._deliver_case_report(case)

    def on_case_created(self, event: CaseEvent) -> None:
        raw_opt = self.config.get("generate_on_allowlisted_create")
        if raw_opt is None or raw_opt == "":
            raw_opt = self.config.get("generate_for_allowlisted")
        if not service.as_bool(raw_opt, True):
            return
        # Fast-path exit without DB query for the 99% of cases created in "New" / "On Going".
        if event.status != Status.DONE:
            return
        case = self._load_case(event.case_id)
        if case is None or not self._is_final_analysis_state(case):
            return
        self._deliver_case_report(case)

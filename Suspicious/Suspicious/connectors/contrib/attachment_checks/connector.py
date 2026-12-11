"""Attachment checks, built in: what the attachments of a reported mail give away. No Cortex, no account, nothing leaves the platform.

One analyzer, ``Suspicious_Attachment_Checks``, run on the case's mail archive. It reads the raw message from the object store and
looks at each attachment's name, its first bytes and, for a zip, the list of its entries (checks.py): a program with a document's
name, a right-to-left override in the name, a type that is not what the extension says, a program inside an archive, a macro project
in a file that cannot have one, an active PDF. Nothing is run or extracted.

A disguise or a program is ``suspicious``, a fact worth knowing is ``info``; the analyzer's level is the worst of them, with a low
weight (tier 3). A mail with nothing to report gets no report at all: a check this shallow cannot call an attachment clean.
"""
from __future__ import annotations

import email
import email.policy
import logging
from uuid import uuid4

from case_handler.models import Case
from connectors.base import (
    DATA_TYPE_MAIL_ARCHIVE,
    FETCH_GONE,
    FETCH_RESULT,
    PROVIDER_KIND_ANALYSIS,
    CatalogEntry,
    Connector,
    ConnectorManifest,
    FetchResult,
    HealthStatus,
    StartResult,
)
from connectors.contrib.ai_model.mailtext import mail_archive_for
from connectors.engines import ATTACHMENT_CHECKS_ANALYZER

from .checks import analyse_message, findings_as_dicts, notes, taxonomies
from .source import read_eml

logger = logging.getLogger("connectors.contrib.attachment_checks")

ATTACHMENT_CHECKS = ATTACHMENT_CHECKS_ANALYZER
DEFAULT_WEIGHT = 0.1  # tier 3: informs the verdict, does not drive it


def analyse_case(case_id: int) -> dict | None:
    """The attachment findings of the case's mail; None when it has no stored message or no attachment."""
    case = Case.objects.select_related("fileOrMail__mail").filter(pk=case_id).first()
    archive = mail_archive_for(case) if case else None
    raw = read_eml(archive) if archive else None
    if not raw:
        return None
    result = analyse_message(email.message_from_bytes(raw, policy=email.policy.default))
    return result if result["attachments"] else None


class AttachmentChecksConnector(Connector):
    manifest = ConnectorManifest(
        name="attachment_checks",
        version="1.0.0",
        author="Thales CERT",
        category="Analysis",
        description=(
            "Built-in checks on the attachments of a reported mail, from the message itself: a program with a document's name "
            "(double extension, right-to-left override), a file that is not what its extension says, a program inside an archive, "
            "a macro project in a file that cannot hold one, an active PDF. Nothing is run or extracted, nothing leaves the "
            "platform. A mail with nothing to report gets no report."
        ),
        provides=PROVIDER_KIND_ANALYSIS,
        enabled_by_default=False,
        config_schema=(),
    )

    def health_check(self) -> HealthStatus:
        return HealthStatus(ok=True, detail="reads the mail's raw message from the object store; nothing is run")

    def catalog(self, data_type: str | None = None, name: str | None = None) -> list[CatalogEntry]:
        entries = [CatalogEntry(ATTACHMENT_CHECKS, ATTACHMENT_CHECKS, (DATA_TYPE_MAIL_ARCHIVE,), weight=DEFAULT_WEIGHT)]
        if name:
            return [e for e in entries if e.name == name]
        if data_type:
            return [e for e in entries if data_type in e.data_types]
        return entries

    def start(self, analyzer: CatalogEntry, data_type: str, value) -> StartResult | None:
        if analyzer.name != ATTACHMENT_CHECKS or data_type != DATA_TYPE_MAIL_ARCHIVE:
            return None
        try:
            result = analyse_case(int(str(value).strip()))
        except ValueError:
            return None
        except Exception as exc:  # noqa: BLE001 -- an outage of the store is no report, never a wrong one
            logger.warning("attachment_checks: case %s not read (%s)", value, type(exc).__name__)
            return None
        if not result or not result["findings"]:
            return None
        finished = FetchResult(
            FETCH_RESULT, "Success",
            summary={"taxonomies": taxonomies(result["findings"])},
            full={"results": [{"threat": "what the attachments give away", "attachments": result["attachments"],
                               "findings": findings_as_dicts(result["findings"]), "notes": notes(result["findings"]),
                               "unreadable": result["unreadable"]}]},
            data_type=DATA_TYPE_MAIL_ARCHIVE,
        )
        return StartResult(job_id=f"attachment-checks-{uuid4().hex[:16]}", finished=finished)

    def fetch(self, job_id: str) -> FetchResult:
        return FetchResult(FETCH_GONE)  # an instant engine keeps nothing

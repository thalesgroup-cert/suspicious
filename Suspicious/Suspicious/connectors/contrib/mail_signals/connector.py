"""Mail signals, built in: facts that only the raw header block of a reported mail holds. No Cortex, no account, nothing leaves the platform.

One analyzer, ``Suspicious_Mail_Signals``, run on the case's mail archive. It reads the real header block from the object store (the
``.headers`` object: every Received line, every Authentication-Results) and records what it finds. The report carries the facts and a
short list of notes (level ``info``), so analysts can read them and ``score_replay`` can count them before any is given a weight. It
never votes. The header analyzer cannot do this: it is given the ``str()`` of a dict with one value per header name.
"""
from __future__ import annotations

import email
import email.policy
import logging
import re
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
from connectors.contrib.ai_model.mailtext import mail_archive_for, read_archive_material
from connectors.engines import MAIL_SIGNALS_ANALYZER
from connectors.providers import ProviderUnavailable

from settings.config import get_config

from .signals import collect_signals, notes

logger = logging.getLogger("connectors.contrib.mail_signals")

MAIL_SIGNALS = MAIL_SIGNALS_ANALYZER
DEFAULT_WEIGHT = 0.1  # tier 3: informs the verdict once it counts, never drives it
MAX_HEADER_CHARS = 256 * 1024


_HEADER_LINE = re.compile(r"(?m)^[A-Za-z][A-Za-z0-9-]*:[ \t]")


def signals_for_case(case_id: int) -> dict | None:
    """The signals of the case's mail; None when it has no archive or no readable header block."""
    case = Case.objects.select_related("fileOrMail__mail").filter(pk=case_id).first()
    archive = mail_archive_for(case) if case else None
    material = read_archive_material(archive) if archive else None
    headers = (material.headers if material else "")[:MAX_HEADER_CHARS].replace("\r\n", "\n").replace("\r", "\n")
    if len(_HEADER_LINE.findall(headers)) < 2:
        return None
    return collect_signals(email.message_from_string(headers, policy=email.policy.compat32), get_config("scoring.trusted_authserv_ids"))


class MailSignalsConnector(Connector):
    manifest = ConnectorManifest(
        name="mail_signals",
        version="1.0.0",
        author="Thales CERT",
        category="Analysis",
        description=(
            "Built-in facts from the raw header block of a reported mail : the Message-ID, a reply with no thread, the Received "
            "chain, who stamped each Authentication-Results, auto-reply and mailing-list markers, invisible or mixed-alphabet "
            "text in the subject and the sender's name. Records facts and notes in a report; it does not vote. Nothing leaves "
            "the platform."
        ),
        provides=PROVIDER_KIND_ANALYSIS,
        enabled_by_default=False,
        config_schema=(),
    )

    def health_check(self) -> HealthStatus:
        return HealthStatus(ok=True, detail="recording only; reads the mail's header block from the object store")

    def catalog(self, data_type: str | None = None, name: str | None = None) -> list[CatalogEntry]:
        entries = [CatalogEntry(MAIL_SIGNALS, MAIL_SIGNALS, (DATA_TYPE_MAIL_ARCHIVE,), weight=DEFAULT_WEIGHT)]
        if name:
            return [e for e in entries if e.name == name]
        if data_type:
            return [e for e in entries if data_type in e.data_types]
        return entries

    def start(self, analyzer: CatalogEntry, data_type: str, value) -> StartResult | None:
        if analyzer.name != MAIL_SIGNALS or data_type != DATA_TYPE_MAIL_ARCHIVE:
            return None
        try:
            signals = signals_for_case(int(str(value).strip()))
        except ValueError:
            return None
        except ProviderUnavailable as exc:
            logger.warning("mail_signals: case %s not read (%s)", value, type(exc).__name__)
            return None  # recording only: an outage means no report, not a wrong one
        if not signals:
            return None
        found = notes(signals)
        finished = FetchResult(
            FETCH_RESULT, "Success",
            summary={"taxonomies": [{"level": "info", "namespace": "MailSignals", "predicate": "Notes", "value": str(len(found))}]},
            full={"results": [{"threat": "facts about how the mail was made and sent", "mode": "log", "notes": found,
                               "signals": signals}]},
            data_type=DATA_TYPE_MAIL_ARCHIVE,
        )
        return StartResult(job_id=f"mail-signals-{uuid4().hex[:20]}", finished=finished)

    def fetch(self, job_id: str) -> FetchResult:
        return FetchResult(FETCH_GONE)  # an instant engine keeps nothing

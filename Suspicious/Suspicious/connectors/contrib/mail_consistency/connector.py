"""Mail consistency, built in: does the sender fit the conversation the mail sits in? No Cortex, no account.

One analyzer, ``Suspicious_Mail_Consistency``, run on the case's mail archive. It reads the raw message from the object store and
runs the checks of checks.py: a sender domain that imitates a domain of the quoted conversation, a Reply-To that imitates the
sender, a header block pasted into a mail that has no thread headers, a mail addressed only to its own sender with a link the
history never mentions, and a display name that belongs to an active employee on an address outside the company (a live, bounded
LDAP lookup; nothing is copied). The aim is conversation hijacking.

For now it only records: the report carries the points and the reason for each fact (level ``info``), so Admin and CERT can read
what it would have said on real mail, and it never votes. A mail with nothing to report gets no report: absence of a finding is
not a clean bill.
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
    ConfigField,
    Connector,
    ConnectorManifest,
    FetchResult,
    HealthStatus,
    StartResult,
)
from connectors.contrib.ai_model.mailtext import mail_archive_for
from connectors.contrib.attachment_checks.source import read_eml
from connectors.contrib.domain_intel.connector import company_domains
from connectors.engines import MAIL_CONSISTENCY_ANALYZER

from . import checks
from .directory import DEFAULT_ACTIVE_FILTER, DEFAULT_MAIL_ATTRS, DEFAULT_NAME_ATTRS, Directory

logger = logging.getLogger("connectors.contrib.mail_consistency")

MAIL_CONSISTENCY = MAIL_CONSISTENCY_ANALYZER
DEFAULT_WEIGHT = 0.1  # tier 3: informs the verdict once it counts, never drives it


def ldap_configured() -> bool:
    from settings.config import get_section

    cfg = get_section("authentication.ldap") or {}
    return bool(cfg.get("server_uri") and cfg.get("base_dn"))


def _list(value) -> tuple:
    return tuple(a.strip() for a in str(value or "").split(",") if a.strip())


def build_directory(config: dict) -> Directory | None:
    """The directory to ask, from the connector's settings; None when LDAP is not configured."""
    if not ldap_configured():
        return None
    names = _list(config.get("name_attributes") or ",".join(DEFAULT_NAME_ATTRS))
    mails = _list(config.get("mail_attributes") or ",".join(DEFAULT_MAIL_ATTRS))
    return Directory(name_attrs=names or DEFAULT_NAME_ATTRS, active_filter=str(config.get("active_filter") or DEFAULT_ACTIVE_FILTER).strip(),
                     mail_attrs=mails or DEFAULT_MAIL_ATTRS)


def analyse_case(case_id: int, config: dict) -> list[checks.Fact] | None:
    """The facts about the case's mail; None when it has no stored message."""
    case = Case.objects.select_related("fileOrMail__mail").filter(pk=case_id).first()
    archive = mail_archive_for(case) if case else None
    raw = read_eml(archive) if archive else None
    if not raw:
        return None
    directory = build_directory(config) if config.get("directory_check", True) is not False else None
    return checks.evaluate(email.message_from_bytes(raw, policy=email.policy.default), directory=directory,
                           own_domains=company_domains(), internal_check=config.get("internal_sender_check", True) is not False,
                           internal_exceptions=_list(config.get("internal_sender_exceptions")),
                           attachment_check=config.get("attachment_check", True) is not False)


class MailConsistencyConnector(Connector):
    manifest = ConnectorManifest(
        name="mail_consistency",
        version="1.0.0",
        author="Thales CERT",
        category="Analysis",
        description=(
            "Built-in checks on whether a reported mail's sender fits the conversation it sits in, to catch conversation "
            "hijacking: a sender or Reply-To domain that imitates a domain of the quoted history, a header block pasted into a mail "
            "with no thread headers, a mail addressed only to its sender with a link the history never mentions, and an employee's "
            "name on an outside address (a live LDAP lookup, nothing copied). It only records for now (points and reasons, "
            "level info) and never votes. A mail with nothing to report gets no report."
        ),
        provides=PROVIDER_KIND_ANALYSIS,
        enabled_by_default=False,
        config_schema=(
            ConfigField("directory_check", "bool", default=True,
                        help="Look the sender's display name up in the company directory (needs the LDAP login to be configured)."),
            ConfigField("name_attributes", "str", default=",".join(DEFAULT_NAME_ATTRS),
                        help="LDAP attributes that hold a person's full name, comma separated."),
            ConfigField("active_filter", "str", default=DEFAULT_ACTIVE_FILTER,
                        help="LDAP filter that keeps only people who are active, in parentheses."),
            ConfigField("mail_attributes", "str", default=",".join(DEFAULT_MAIL_ATTRS),
                        help="LDAP attributes that hold a person's mail addresses (add alias attributes), comma separated."),
            ConfigField("internal_sender_check", "bool", default=True,
                        help="Compare a sender that uses a company address with the directory: unknown address, former employee, other name."),
            ConfigField("internal_sender_exceptions", "str", default="",
                        help="Addresses the internal-sender check leaves alone (shared, service and list mailboxes), comma separated, * allowed."),
            ConfigField("attachment_check", "bool", default=True,
                        help="Compare what the text says about attachments with the attachments: none attached, another file name, another real type, a password in the file name."),
        ),
    )

    def health_check(self) -> HealthStatus:
        records = "records only; "
        if self.config.get("directory_check", True) is False:
            return HealthStatus(ok=True, detail=records + "does not ask the company directory (directory_check is off)")
        directory = build_directory(self.config) if ldap_configured() else None
        if directory is None:
            return HealthStatus(ok=True, detail=records + "does not ask the company directory (authentication.ldap is not configured: "
                                                          "the display-name check is skipped, the others run)")
        # A wrong attribute or filter finds nobody, which looks exactly like "no impersonation": say so here, in plain words.
        t = directory.self_test()
        attrs = ", ".join(directory.name_attrs)
        if not t.reachable:
            return HealthStatus(ok=False, detail=f"The company directory cannot be reached ({t.error}): the display-name check cannot "
                                                 f"fire. Check authentication.ldap.")
        if t.active == 0:
            return HealthStatus(ok=False, detail=f"No active person matches the filter {directory.active_filter} under the directory's "
                                                 f"base DN: the display-name check cannot fire. Fix active_filter.")
        if t.named == 0:
            return HealthStatus(ok=False, detail=f"Active people were found, but none has a full name in {attrs}: the display-name "
                                                 f"check cannot fire. Fix name_attributes.")
        if t.mailed == 0 and self.config.get("internal_sender_check", True) is not False:
            return HealthStatus(ok=False, detail=f"Active people were found, but none has an address in "
                                                 f"{', '.join(directory.mail_attrs)}: the internal-sender checks cannot fire. "
                                                 f"Fix mail_attributes.")
        return HealthStatus(ok=True, detail=records + f"the directory check is verified (a sample of {t.active} active people, "
                                                      f"{t.named} with a full name in {attrs}, {t.mailed} with an address)")

    def catalog(self, data_type: str | None = None, name: str | None = None) -> list[CatalogEntry]:
        entries = [CatalogEntry(MAIL_CONSISTENCY, MAIL_CONSISTENCY, (DATA_TYPE_MAIL_ARCHIVE,), weight=DEFAULT_WEIGHT)]
        if name:
            return [e for e in entries if e.name == name]
        if data_type:
            return [e for e in entries if data_type in e.data_types]
        return entries

    def start(self, analyzer: CatalogEntry, data_type: str, value) -> StartResult | None:
        if analyzer.name != MAIL_CONSISTENCY or data_type != DATA_TYPE_MAIL_ARCHIVE:
            return None
        try:
            facts = analyse_case(int(str(value).strip()), self.config)
        except ValueError:
            return None
        except Exception as exc:  # noqa: BLE001 -- an outage of the store is no report, never a wrong one
            logger.warning("mail_consistency: case %s not read (%s)", value, type(exc).__name__)
            return None
        if not facts:
            return None
        points = checks.total(facts)
        finished = FetchResult(
            FETCH_RESULT, "Success",
            summary={"taxonomies": [{"level": "info", "namespace": "MailConsistency", "predicate": "Points", "value": str(points)}]},
            full={"results": [{"threat": "the sender does not fit the conversation", "mode": "log", "points": points,
                               "facts": [{"key": f.key, "group": f.group, "points": f.points, "reason": f.note} for f in facts],
                               "notes": [f.note for f in facts]}]},
            data_type=DATA_TYPE_MAIL_ARCHIVE,
        )
        return StartResult(job_id=f"mail-consistency-{uuid4().hex[:16]}", finished=finished)

    def fetch(self, job_id: str) -> FetchResult:
        return FetchResult(FETCH_GONE)  # an instant engine keeps nothing

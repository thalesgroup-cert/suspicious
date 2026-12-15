"""The base checks and the reputation check: each reads a ``Material`` and answers with results, one per item it checked.

No check calls out, starts an analyzer or writes to the database. A check that raises fails with the exception's class
name only, so no mail text reaches a result; a message that could not be read fails every check that needs it.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from celery.exceptions import SoftTimeLimitExceeded

from connectors.contrib.attachment_checks.checks import EXECUTABLE_REAL, analyse_message
from connectors.contrib.domain_intel.connector import LOOKALIKE, _skipped
from connectors.contrib.domain_intel.names import find_lookalike, registrable
from connectors.contrib.mail_consistency import checks as consistency
from connectors.contrib.mail_signals.signals import collect_signals
from connectors.contrib.url_evidence import facts as url_facts
from connectors.contrib.url_evidence.connector import URL_EVIDENCE
from connectors.engines import ATTACHMENT_CHECKS_ANALYZER, MAIL_CONSISTENCY_ANALYZER, MAIL_SIGNALS_ANALYZER
from score_process.scoring.observable_engine import score_observable
from score_process.scoring.sources import SourceVerdict, source_verdict_from_report
from settings.config import get_config

from . import material as mat
from .facts import Fact, _clip, from_findings, from_lookalike, from_origin, from_signals, total
from .material import Item, Material

DONE, NOTHING, NO_DATA, FAILED, SKIPPED = "done", "nothing", "no_data", "failed", "skipped"  # NOTHING: nothing of that type to check

_EXECUTABLE = frozenset({"executable_attachment", "double_extension", "archive_with_executable"})
_REPORT_FIELD = {"link": "url", "domain": "domain", "address": "mail", "ip": "ip", "hash": "hash", "file": "file"}


@dataclass
class CheckResult:
    status: str
    item: Item | None = None
    outputs: dict = field(default_factory=dict)
    facts: list[Fact] = field(default_factory=list)
    sources: list[SourceVerdict] = field(default_factory=list)
    detail: str = ""


@dataclass(frozen=True)
class Check:
    key: str
    label: str
    layer: str
    outputs: dict[str, str]
    run: Callable[[Material], list[CheckResult]]


def way_out(results: list[CheckResult]) -> str:
    statuses = {r.status for r in results}
    return "done" if DONE in statuses else "failed" if FAILED in statuses else "no_data"


def _convert(found) -> list[Fact]:
    """Facts of the connectors' own Fact classes, with their notes cut to the length of mail text we keep."""
    return [Fact(f.key, f.group, f.points, _clip(f.note)) for f in found]


def _lists(m: Material) -> list[CheckResult]:
    if m.lists_error:
        return [CheckResult(FAILED, detail=m.lists_error)]
    return [CheckResult(DONE, outputs={"deny_listed": bool(m.deny_reason), "sender_proven": m.sender_proven},
                        detail=m.deny_reason)]


def _headers(m: Material) -> list[CheckResult]:
    signals = collect_signals(m.msg, get_config("scoring.trusted_authserv_ids"))
    facts = from_signals(signals)
    results = [CheckResult(DONE, outputs={"points": total(facts),
                                          "auth_failed": any(f.key.startswith("auth_") and f.key.endswith("_fail") for f in facts)},
                           facts=facts)]
    if signals.get("errors"):  # a signal that could not be read may have hidden a fact: not a clean answer
        results.append(CheckResult(FAILED, detail="not read: " + ", ".join(e.split(":")[0] for e in signals["errors"])))
    return results


def _origin(m: Material) -> list[CheckResult]:
    hosts = [a.rpartition("@")[2].strip().lower().rstrip(".") for a in consistency._addresses(m.msg, "From")]
    if not hosts:
        return [CheckResult(NO_DATA, detail="no From")]
    own = {r.domain for r in map(registrable, mat.company_domains()) if r}

    def ours(host: str) -> bool:
        reg = registrable(host)
        return reg is not None and reg.domain in own

    claimed = [ours(h) for h in hosts]
    origin, reply_elsewhere = "external", ""
    if any(claimed):
        # indexed, not .get: a signal that could not be read fails the check
        signals = collect_signals(m.msg, get_config("scoring.trusted_authserv_ids"))
        verdicts = {r["dmarc"] for r in signals["authentication_results"] if r["trusted"] is True}
        if "fail" in verdicts:
            origin = "company_spoofed"
        else:  # a pass vouches for one address: with another domain beside ours it may not be ours
            origin = "company" if "pass" in verdicts and all(claimed) else "unknown"
        reply = signals["envelope"]["reply_to_domain"]
        reply_elsewhere = reply if reply and not ours(reply) else ""
    facts = from_origin(origin == "company_spoofed", reply_elsewhere)
    return [CheckResult(DONE, outputs={"origin": origin, "points": total(facts)}, facts=facts)]


def _conversation(m: Material) -> list[CheckResult]:
    facts = _convert(consistency.evaluate(m.msg, own_domains=mat.company_domains()))
    return [CheckResult(DONE, outputs={"points": total(facts)}, facts=facts)]


def _per_item(m: Material, kind: str, judge) -> list[CheckResult]:
    """One result per item of ``kind``; an item that cannot be judged fails alone."""
    if m.items_error:
        return [CheckResult(FAILED, detail=m.items_error)]
    results = []
    for item in (i for i in m.items if i.type == kind):
        try:
            results.append(judge(item))
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 -- one broken item costs one result
            results.append(CheckResult(FAILED, item=item, detail=type(exc).__name__))
    return results or [CheckResult(NOTHING)]


def _judged(host: str) -> bool:
    # A host with no registered domain (an IP address) can be neither ours nor allow-listed: it is judged.
    return not (host and registrable(host) is not None and _skipped(host))


def _link(item: Item) -> CheckResult:
    host = mat.host_of(item)
    facts = []
    if _judged(host):
        keywords, watched = mat.watcher_brand()
        facts = _convert(url_facts.evaluate(mat.value(item), mat.company_domains() | watched, keywords))
        facts += from_lookalike(find_lookalike(host, mat.company_domains()), host) if host else []
    return CheckResult(DONE, item=item, outputs={"points": total(facts)}, facts=facts)


def _links(m: Material) -> list[CheckResult]:
    return _per_item(m, "link", _link)


def _domain_result(host: str, item: Item | None) -> CheckResult:
    facts = from_lookalike(find_lookalike(host, mat.company_domains()), host) if host and not _skipped(host) else []
    return CheckResult(DONE, item=item, outputs={"points": total(facts), "lookalike": bool(facts)}, facts=facts)


def _domains(m: Material) -> list[CheckResult]:
    if m.msg is None:
        sender, sender_domain = CheckResult(FAILED, detail=m.error), None
    else:
        try:
            address = next(iter(consistency._addresses(m.msg, "From")), "")
            host = address.rpartition("@")[2].strip().lower().rstrip(".")
            sender = _domain_result(host, None) if address else CheckResult(NO_DATA, detail="no From")
            sender_domain = registrable(host)
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001
            sender, sender_domain = CheckResult(FAILED, detail=type(exc).__name__), None
    # the sender's domain is a fact about the message, so it does not come back as an item
    others = _per_item(m, "domain", lambda i: _domain_result(mat.host_of(i), i))
    others = [r for r in others if r.status != NOTHING and not (sender_domain and r.item and registrable(r.item.label) == sender_domain)]
    return [sender, *others]


def _attachments(m: Material) -> list[CheckResult]:
    found = analyse_message(m.msg)
    by_file = from_findings(found["findings"])
    results = []
    for row in found["attachments"]:
        facts = by_file.get(row["name"], [])
        executable = row["real"] in EXECUTABLE_REAL or any(f.key in _EXECUTABLE for f in facts)
        results.append(CheckResult(DONE, item=Item("attachment", mat.label(row["name"])),
                                   outputs={"points": total(facts), "executable": executable}, facts=facts))
    if found["unreadable"]:
        results.append(CheckResult(FAILED, detail=f"{found['unreadable']} attachments could not be read"))
    return results or [CheckResult(NOTHING)]


def _reputation(m: Material) -> list[CheckResult]:
    from cortex_job.cortex_utils.cortex_and_job_management import ai_analyzer_name
    from cortex_job.cortex_utils.latest import newest_per_key
    from score_process.scoring.observable_collect import _bucket_reports

    if m.case is None:
        return [CheckResult(SKIPPED, detail="no stored reports for a mail file")]
    # every stored observable, not only those kept after the cap: a link past it that a source flagged must count
    items = [i for i in mat.case_items(m.case) if i.type in _REPORT_FIELD and getattr(i.obj, "pk", None) is not None]
    if not items:
        return [CheckResult(NOTHING)]
    left_alone = {URL_EVIDENCE, LOOKALIKE, MAIL_SIGNALS_ANALYZER, ATTACHMENT_CHECKS_ANALYZER, MAIL_CONSISTENCY_ANALYZER,
                  ai_analyzer_name()}
    buckets = _bucket_reports([(n, i.obj, _REPORT_FIELD[i.type]) for n, i in enumerate(items)])
    results = []
    for n, item in enumerate(items):
        reports = [r for r in buckets.get(n, []) if r.analyzer.name not in left_alone]
        sources = [source_verdict_from_report(r) for r in newest_per_key(reports, lambda r: r.analyzer_id)]
        if not sources:
            results.append(CheckResult(NO_DATA, item=item))
        elif all(s.failed for s in sources):
            results.append(CheckResult(FAILED, item=item, sources=sources, detail="every source failed"))
        else:
            results.append(CheckResult(DONE, item=item, sources=sources,
                                       outputs={"worst": score_observable(sources).band, "sources": len(sources)}))
    return results


def _guarded(run, needs_msg: bool):
    def guarded(m: Material) -> list[CheckResult]:
        if needs_msg and m.msg is None:
            return [CheckResult(FAILED, detail=m.error)]
        try:
            return run(m)
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 -- the class name only: an exception's text may quote the mail
            return [CheckResult(FAILED, detail=type(exc).__name__)]
    return guarded


def _check(key, label, layer, outputs, run, needs_msg=False) -> Check:
    return Check(key, label, layer, outputs, _guarded(run, needs_msg))


CHECKS: dict[str, Check] = {c.key: c for c in (
    _check("base.lists", "Allow and deny lists", "base", {"deny_listed": "bool", "sender_proven": "bool"}, _lists),
    _check("base.headers", "Headers", "base", {"points": "int", "auth_failed": "bool"}, _headers, needs_msg=True),
    _check("base.origin", "Where the mail comes from", "base", {"origin": "str", "points": "int"}, _origin, needs_msg=True),
    _check("base.conversation", "Sender and conversation", "base", {"points": "int"}, _conversation, needs_msg=True),
    _check("base.links", "Links", "base", {"points": "int"}, _links),
    _check("base.domains", "Sender and other domains", "base", {"points": "int", "lookalike": "bool"}, _domains),
    _check("base.attachments", "Attachments", "base", {"points": "int", "executable": "bool"}, _attachments, needs_msg=True),
    _check("connector.reputation", "Reputation sources", "connector", {"worst": "str", "sources": "int"}, _reputation),
)}


def declared_outputs() -> dict[str, dict[str, str]]:
    return {key: dict(check.outputs) for key, check in CHECKS.items()}

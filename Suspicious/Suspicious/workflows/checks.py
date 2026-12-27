"""The base checks and the reputation check: each reads a ``Material`` and answers with results, one per item it checked.

Only the MISP lookup calls out (one search of the configured instance); no check starts an analyzer or writes
to the database. A check that raises fails with the exception's class
name only, so no mail text reaches a result; a message that could not be read fails every check that needs it.
"""
from __future__ import annotations

import hashlib
import html.parser
from html import unescape
import ipaddress
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Callable

import yara
from celery.exceptions import SoftTimeLimitExceeded

from common.visible_text import MIN_HIDDEN_CHARS, ai_directed, content_flags, html_to_visible, strip_invisible
from connectors.contrib.attachment_checks.checks import (EXECUTABLE_EXT, EXECUTABLE_REAL, MAX_ATTACHMENT_BYTES, MAX_ATTACHMENTS, Finding,
                                                       _ext, _shown, analyse_message, attachments, name_findings,
                                                       pdf_findings, sniff, type_findings, zip_findings)
from connectors.contrib.domain_intel.connector import LOOKALIKE, _skipped
from connectors.contrib.domain_intel.names import find_lookalike, registrable
from connectors.contrib.mail_consistency import checks as consistency
from connectors.contrib.mail_consistency.checks import _URL
from connectors.contrib.mail_signals.signals import collect_signals, parse_authentication_results, trusted_ids, worst_result
from connectors.contrib.misp.config_loader import instance_section
from connectors.contrib.misp.internal import is_company_domain, url_host
from connectors.contrib.url_evidence import facts as url_facts
from connectors.contrib.url_evidence.connector import URL_EVIDENCE
from connectors.delivery import get_state
from connectors.engines import ATTACHMENT_CHECKS_ANALYZER, MAIL_CONSISTENCY_ANALYZER, MAIL_SIGNALS_ANALYZER
from mail_feeder.mail_utils import link_mismatch
from score_process.scoring.case_score_calculation import _is_address_deny_listed, get_deny_listed_domains_set
from score_process.scoring.observable_engine import score_observable
from score_process.scoring.sources import SourceVerdict, source_verdict_from_report
from score_process.scoring.trusted_sender import _listed, authenticated_company_sender
from settings.config import get_config
from settings.models import AllowListFile

from . import patterns
from .misp_lookup import key, lookup
from .unpack import MAX_FILE_BYTES, Budget, archive_kind, unpack
from .yara_scan import MAIL_SECONDS, load, scan

from . import material as mat
from .facts import (Fact, _clip, from_content, from_findings, from_link_text, from_lookalike, from_origin, from_padding,
                    from_shortener, from_signals, from_wording, total)
from .material import Item, Material
from .wording import categories

logger = logging.getLogger("workflows")

DONE, NOTHING, NO_DATA, FAILED, SKIPPED = "done", "nothing", "no_data", "failed", "skipped"  # NOTHING: nothing of that type to check

_EXECUTABLE = frozenset({"executable_attachment", "double_extension", "archive_with_executable"})
_REPORT_FIELD = {"link": "url", "domain": "domain", "address": "mail", "ip": "ip", "hash": "hash", "file": "file"}
MAX_ANCHORS = 1000  # links of the HTML body compared with the address they show
_ANCHOR = re.compile(r"<a[\s/]", re.IGNORECASE)
MAX_TEXT_READ = 100_000  # characters of a text given to the AI and wording patterns
_ACTIVE = frozenset({"script", "iframe", "object", "embed"})
# a script written without spaces between words: each of its characters counts as a word
_UNSPACED = re.compile("[\u0e00-\u0eff\u1000-\u109f\u1780-\u17ff\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff"
                       "\uf900-\ufaff\uff66-\uff9f\U00020000-\U0003ffff]")
_C0_SPACE = "".join(map(chr, range(33)))  # what a browser strips around an address
# the rest of a javascript: address that does nothing
_NO_SCRIPT = re.compile(r"(?:void(?:\s*\(\s*0\s*\)|\s+0))?")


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
    run: Callable[..., list[CheckResult]]
    takes_block: bool = False  # run(material, block): the check has settings of its own, read from its block
    description: str = ""  # one plain line, shown under the step name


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
    facts = from_signals(signals) + (from_padding() if m.headers_padded else [])
    results = [CheckResult(DONE, outputs={"points": total(facts),
                                          "auth_failed": any(f.key.startswith("auth_") and f.key.endswith("_fail") for f in facts)},
                           facts=facts)]
    if signals.get("errors"):  # a signal that could not be read may have hidden a fact: not a clean answer
        results.append(CheckResult(FAILED, detail="not read: " + ", ".join(e.split(":")[0] for e in signals["errors"])))
    return results


def _dmarc_results(msg, trusted: frozenset) -> set[str]:
    """Every DMARC result a trusted server states (the worst one of each header)."""
    found = set()
    for value in msg.get_all("Authentication-Results", []):
        authserv, methods = parse_authentication_results(value)
        if authserv in trusted and (worst := worst_result(methods, "dmarc")):
            found.add(worst["result"])
    return found


def _hosts(msg, header: str) -> list[str]:
    parts = (a.rpartition("@") for a in consistency._addresses(msg, header))
    return [host.strip().lower().rstrip(".") for _, at, host in parts if at and host]


def _origin(m: Material) -> list[CheckResult]:
    hosts = _hosts(m.msg, "From")
    if not hosts:
        if m.msg.get_all("From"):
            return [CheckResult(FAILED, detail="From could not be read")]
        return [CheckResult(NO_DATA, detail="no From")]
    company = mat.company_domains()
    origin, reply_elsewhere = "external", ""
    # the domain itself or a subdomain, never the registered domain: a sibling tenant of a hosted entry is a stranger
    if any(is_company_domain(h, company) for h in hosts):
        trusted = trusted_ids(get_config("scoring.trusted_authserv_ids"))
        results = _dmarc_results(m.msg, trusted)
        # "company" vouches for the sender: only where our gateway wrote the headers, for one From that the pass names
        headers = "".join(f"{k}: {v}\n" for k, v in m.msg.raw_items() if k.lower() in ("from", "authentication-results"))
        if "fail" in results:
            origin = "company_spoofed"
        elif m.own_headers and results == {"pass"} and authenticated_company_sender(headers, trusted, company):
            origin = "company"
        else:
            origin = "unknown"
        reply_elsewhere = next((h for h in _hosts(m.msg, "Reply-To") if not is_company_domain(h, company)), "")
    facts = from_origin(origin == "company_spoofed", reply_elsewhere)
    return [CheckResult(DONE, outputs={"origin": origin, "points": total(facts)}, facts=facts)]


def _conversation(m: Material) -> list[CheckResult]:
    facts = _convert(consistency.evaluate(m.msg, own_domains=mat.company_domains()))
    return [CheckResult(DONE, outputs={"points": total(facts)}, facts=facts)]


def _seen_before(m: Material) -> list[CheckResult]:
    if m.case is None:
        return [CheckResult(SKIPPED, detail="no earlier cases for a mail file")]
    if m.earlier_error:
        return [CheckResult(FAILED, detail=m.earlier_error)]
    if m.earlier_cases is None:
        return [CheckResult(NO_DATA, detail="no sender")]
    return [CheckResult(DONE, outputs={"earlier_cases": m.earlier_cases})]


def _domain_of(host: str) -> str:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return link_mismatch._registrable(host) or host  # "" for a bare suffix
    return "an IP address"


def _link_text(m: Material) -> list[CheckResult]:
    html, _, truncated = mat.bodies(m.msg)
    budget, found = MAX_ANCHORS, {}
    for part in html:
        anchors = len(_ANCHOR.findall(part))
        if anchors and budget > 0:
            # _find, not find_link_mismatches: that one answers "none" when it cannot parse, here that must fail
            for shown, target, stored in link_mismatch._find(part, budget):
                # a name on no public suffix ("report.pdf", "v2.0") is not a shown address; one that is a suffix
                # itself ("web.app") is, but going to that same host is no mismatch
                if link_mismatch._tld(shown).suffix and target.removeprefix("www.") != shown.lower():
                    found[(stored["shown"].lower(), stored["target"])] = (shown, target)
        budget -= anchors
    first = next(iter(found.values()), None)
    if first:
        first = (_domain_of(first[0].lower()), _domain_of(first[1]))
    facts = from_link_text(first, bool(m.qr_code))
    results = [CheckResult(DONE, outputs={"mismatches": len(found), "qr_code": bool(m.qr_code), "points": total(facts)},
                           facts=facts, detail="QR codes are not read from a mail file" if m.qr_code is None else "")]
    if m.qr_error:
        results.append(CheckResult(FAILED, detail=m.qr_error))
    if truncated:
        results.append(CheckResult(FAILED, detail="the body was not read in full"))
    if budget < 0:
        results.append(CheckResult(FAILED, detail=f"links past the first {MAX_ANCHORS} were not read"))
    return results


class _Tags(html.parser.HTMLParser):
    """What the tags of a body do. ``found`` keeps what was seen before a parse that raises."""

    def __init__(self) -> None:
        super().__init__()
        self.found: set[str] = set()

    def handle_starttag(self, tag, attrs):
        attrs = dict(reversed(attrs))  # of a repeated attribute a browser keeps the first
        if tag == "form":
            self.found.add("form")
        elif tag == "input" and (attrs.get("type") or "").lower() == "password":
            self.found.add("password_form")
        elif tag == "img":
            self.found.add("img")
        elif tag in _ACTIVE and not (tag == "script" and (attrs.get("type") or "").strip().lower() == "application/ld+json"):
            self.found.add("active_content")
        for address in (attrs.get("href"), attrs.get("xlink:href"), attrs.get("action") if tag == "form" else None):
            # a browser ignores tabs and line ends anywhere in an address
            scheme, colon, rest = (address or "").translate({9: None, 10: None, 13: None}).lstrip(_C0_SPACE).lower().partition(":")
            if colon and (scheme == "data" or scheme == "javascript" and not _NO_SCRIPT.fullmatch(rest.strip(_C0_SPACE + ";"))):
                self.found.add("data_link")


def _tags(part: str) -> tuple[set[str], bool]:
    """(what the tags of an HTML part do, whether it could not be parsed to its end)."""
    tags = _Tags()
    try:
        tags.feed(part)
        tags.close()
    except SoftTimeLimitExceeded:
        raise
    except Exception:  # noqa: BLE001 -- what was seen still counts, and the check says it did not read it all
        return tags.found, True
    return tags.found, False


def _words(text: str) -> int:
    spaced, unspaced = _UNSPACED.subn(" ", text)
    return unspaced + len(spaced.split())


def _content(m: Material) -> list[CheckResult]:
    parts, plain, truncated = mat.bodies(m.msg)
    found, visible, hidden, shown_hidden, unread = set(), [], [], [], False
    for part in parts:
        seen, broken = _tags(part)
        found |= seen
        unread |= broken
        text = html_to_visible(part)
        visible.append(text.visible)
        hidden.append(text.hidden)
        # a second parse only where a conditional comment can be
        conditional = "[if" in part or "[endif]" in part
        shown_hidden.append(html_to_visible(part, skip_conditional=True).hidden if conditional else text.hidden)
    words = " ".join(visible)
    # the flag names only: their details quote the mail. The two judged here weigh differently than at ingest
    found |= {f["flag"] for f in content_flags(parts, plain, limit=MAX_TEXT_READ)} - {"ai_directed_text", "hidden_text"}
    # ordinary sentences match the AI patterns, so wording the reader sees weighs less than hidden wording. Beside an
    # HTML body the reader does not see the plain part: wording found only there is hidden too
    # line ends differ between the two, so both are compared with single spaces
    seen, unseen = (set(ai_directed(" ".join(t.split())[:MAX_TEXT_READ])) for t in (words, " ".join(plain)))
    if any(part.strip() for part in parts):
        unseen -= seen
    else:
        seen, unseen = seen | unseen, set()
    if unseen or ai_directed(" ".join(hidden)[:MAX_TEXT_READ]):
        found.add("ai_directed_text")
    elif seen:
        found.add("ai_directed_visible")
    if len(" ".join(t for t in shown_hidden if t).replace(" ", "")) >= MIN_HIDDEN_CHARS:
        found.add("hidden_text")
    if "img" in found and not unread and _words(words) <= 5:
        found.add("image_only")
    facts = from_content(found)
    keys = {f.key for f in facts}
    results = [CheckResult(DONE, facts=facts, outputs={
        "form": bool(keys & {"form", "password_form"}), "script": "active_content" in keys,
        "hidden_text": "hidden_text" in keys, "image_only": "image_only" in keys, "points": total(facts)})]
    if unread:
        results.append(CheckResult(FAILED, detail="the HTML could not be read"))
    if truncated or any(len(t) > MAX_TEXT_READ for t in (words, " ".join(hidden), " ".join(plain))):
        results.append(CheckResult(FAILED, detail="the body was not read in full"))
    return results


def _wording(m: Material) -> list[CheckResult]:
    parts, plain, truncated = mat.bodies(m.msg)
    unread = any([_tags(part)[1] for part in parts])  # html_to_visible answers "" for what it cannot parse
    texts = (" ".join(map(str, m.msg.get_all("Subject", []))), " ".join(html_to_visible(p).visible for p in parts),
             " ".join(plain))
    found = set()
    for text in texts:
        # padding taken out before the cut, and the cut before the patterns normalise the text
        text = " ".join(strip_invisible(text)[0].split())
        truncated |= len(text) > MAX_TEXT_READ
        found |= categories(text[:MAX_TEXT_READ])
    facts = from_wording(found)
    results = [CheckResult(DONE, facts=facts, outputs={
        **{name: name in found for name in ("payment", "credentials", "urgency")}, "points": total(facts)})]
    if unread:
        results.append(CheckResult(FAILED, detail="the HTML could not be read"))
    if truncated:
        results.append(CheckResult(FAILED, detail="the body was not read in full"))
    return results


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
        facts += from_shortener(host)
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
    for n, row in enumerate(found["attachments"], 1):
        facts = by_file.get(row["name"], [])
        executable = row["real"] in EXECUTABLE_REAL or any(f.key in _EXECUTABLE for f in facts)
        # by position: a file name is the sender's text
        results.append(CheckResult(DONE, item=Item("attachment", f"attachment {n}"),
                                   outputs={"points": total(facts), "executable": executable}, facts=facts))
    if found["unreadable"]:
        results.append(CheckResult(FAILED, detail=f"{found['unreadable']} attachments could not be read"))
    return results or [CheckResult(NOTHING)]


MAX_PASSWORDS = 20
MAX_INNER_LINKS = 1000  # distinct links counted
MAX_INNER_HOSTS = 5000  # distinct hosts looked up on the deny list
_PASSWORD_WORD = re.compile(r"pass(?:word|code|wort)?|pwd|mot de passe|contrase|code", re.IGNORECASE)


def _passwords(msg) -> list[str]:
    """Words of the body that could open a protected archive: those at and after "password" and its like, then those
    with a digit."""
    html_parts, plain_parts, _ = mat.bodies(msg)
    text = "\n".join(plain_parts + [html_to_visible(part) for part in html_parts])[:MAX_TEXT_READ]
    words, after, digits = re.findall(r"\S{3,64}", text), [], []
    for n, word in enumerate(words):
        if _PASSWORD_WORD.search(word):
            after += re.split(r"[:=]", word)[1:] + words[n + 1:n + 5]  # "Password:1234" is one word
        elif any(c.isdigit() for c in word):
            digits.append(word)
    trimmed = ((w, w.strip(".,;:!?()[]<>\"'")) for w in after + digits)
    return list(dict.fromkeys(c for pair in trimmed for c in pair[::-1] if len(c) >= 3))[:MAX_PASSWORDS]


def _inner_links(files) -> tuple[set[str], set[str], bool]:
    """(links, their hosts, whether there were more hosts than are kept). Every inner byte is read: a link pushed past
    a cut would pass for no link."""
    links, hosts, cut = set(), set(), False
    for _, data in files:
        text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
        for match in _URL.finditer(unescape(text)):
            link = match.group(0)
            if len(links) < MAX_INNER_LINKS:
                links.add(link)
            host = url_host(link)
            if host and host not in hosts:
                cut |= len(hosts) >= MAX_INNER_HOSTS
                if not cut:
                    hosts.add(host)
    return links, hosts, cut


def _inner_findings(files, unopened: list[str]) -> tuple[list[Finding], bool]:
    """The attachment findings of the inner files, and whether one of them is a program or a script. A member that
    stayed shut is judged by its name alone."""
    found, executable = [], False
    for path, data in [*files, *((name, b"") for name in unopened)]:
        name, real = path.rsplit("/", 1)[-1].strip(), sniff(data)
        executable |= real in EXECUTABLE_REAL or _ext(name) in EXECUTABLE_EXT
        own = name_findings(name) + type_findings(name, "", data)
        if real == "zip":
            own += zip_findings(name, _ext(name), data)
        if real == "pdf":
            own += pdf_findings(name, data)
        # a program inside an archive is what the attachment check calls it, so the two count once
        found += [Finding("archive_with_executable", f.level, f.filename, f.detail) if f.kind == "executable_attachment"
                  else f for f in own]
    return found, executable


def _count(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _unpacked(data: bytes, name: str, item: Item, passwords: list[str], budget: Budget, deny) -> list[CheckResult]:
    found = unpack(data, name, passwords, budget)
    findings, executable = _inner_findings(found.files, found.unopened)
    if "password" in found.shut:
        findings.append(Finding("encrypted_archive", "info", "", ""))
    # one key for every finding: they are all facts of this attachment
    facts = from_findings([Finding(f.kind, f.level, "", "") for f in findings]).get("", [])
    links, hosts, cut = _inner_links(found.files)
    denied = deny is not None and any(_is_address_deny_listed(host, deny, logger) for host in hosts)
    if denied:
        facts.append(Fact("inner_link_deny_listed", "attachment_file", 15,
                          "A link inside the archive is on your deny list."))
    outputs = {"points": total(facts), "files": len(found.files), "links": len(links), "executable": executable,
               "nested": found.nested, "not_opened": bool(found.shut), "deny_listed": denied}
    inside = f"{_count(len(found.files), 'file')} and {_count(len(links), 'link')} inside"
    results = [CheckResult(DONE, item=item, outputs=outputs, facts=facts, detail="" if found.shut and not found.files else inside)]
    if found.shut:
        results.append(CheckResult(FAILED, item=item,
                                   detail=f"an archive was not fully opened ({', '.join(sorted(found.shut))})"))
    if cut:
        results.append(CheckResult(FAILED, item=item, detail="the links of an archive were not all looked up"))
    if links and deny is None:
        results.append(CheckResult(FAILED, item=item, detail="the deny list could not be read"))
    return results


def _unpack(m: Material) -> list[CheckResult]:
    try:
        deny = get_deny_listed_domains_set()
    except SoftTimeLimitExceeded:
        raise
    except Exception:  # noqa: BLE001 -- said per archive that holds a link: never "not listed"
        deny = None
    results, budget, passwords, n, unreadable = [], Budget(), None, 0, 0
    parts = attachments(m.msg)
    for part in parts:
        try:
            data = part.get_payload(decode=True) or b""
        except SoftTimeLimitExceeded:
            raise
        except Exception:  # noqa: BLE001 -- a broken encoding in one part must not stop the others
            unreadable += 1
            continue
        if len(data) > MAX_ATTACHMENT_BYTES:
            unreadable += 1
            continue
        n += 1  # numbered as in the attachment check, so both speak of the same item
        item = Item("attachment", f"attachment {n}")
        try:
            raw_name = (part.get_filename() or "").strip()
            if not archive_kind(data, raw_name):
                continue
            if passwords is None:
                passwords = _passwords(m.msg)
            results += _unpacked(data, raw_name, item, passwords, budget, deny)
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 -- one archive costs its own result
            results.append(CheckResult(FAILED, item=item, detail=type(exc).__name__))
    if unreadable:
        results.append(CheckResult(FAILED, detail=f"{unreadable} attachments could not be read"))
    if len(parts) >= MAX_ATTACHMENTS:
        results.append(CheckResult(FAILED, detail="attachments past the limit were not read"))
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


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _host_forms(host: str) -> list[str]:
    """A link's host as written, without ``www.`` and in its ASCII form: a list may hold any of them."""
    forms = {host, host.removeprefix("www.")}
    for name in list(forms):
        try:
            forms.add(name.encode("idna").decode("ascii"))
        except UnicodeError:
            pass
    return sorted(forms - {""})


def _misp_values(m: Material) -> tuple[list[tuple[Item, list[str]]], int]:
    """Each item with the values to ask MISP about, and how many attachments could not be read. A link is asked with
    its host, which the items drop. Our own domains and allow-listed values are not sent."""
    company, asked = mat.company_domains(), []
    for item in m.items:
        value = mat.value(item)
        if item.type == "link":
            if not _listed("url", value, company):
                host = mat.host_of(item)
                kind = "ip" if _is_ip(host) else "domain"
                asked.append((item, [value] + [h for h in _host_forms(host) if not _listed(kind, h, company)]))
        elif item.type in ("domain", "ip"):
            if not _listed(item.type, value, company):
                asked.append((item, [value]))
        elif item.type == "hash":
            asked.append((item, [value]))
    n, unreadable = 0, 0
    parts = attachments(m.msg)
    for part in parts:
        try:
            data = part.get_payload(decode=True) or b""
        except SoftTimeLimitExceeded:
            raise
        except Exception:  # noqa: BLE001 -- a broken encoding in one part must not stop the others
            unreadable += 1
            continue
        if len(data) > MAX_ATTACHMENT_BYTES:
            unreadable += 1
            continue
        n += 1  # numbered as in the attachment check
        if data:  # feeds often hold only the older hashes
            asked.append((Item("attachment", f"attachment {n}"),
                          [hashlib.new(a, data, usedforsecurity=False).hexdigest() for a in ("sha256", "sha1", "md5")]))
    unreadable += len(parts) >= MAX_ATTACHMENTS
    hashes = [v for i, values in asked if i.type in ("hash", "attachment") for v in values]
    listed = {h.lower() for h in AllowListFile.objects.filter(linked_file_hash__value__in=hashes)
              .values_list("linked_file_hash__value", flat=True)}
    return [(i, values) for i, values in asked if not listed & {v.lower() for v in values}], unreadable


def _misp(m: Material) -> list[CheckResult]:
    config = instance_section("primary")
    if not get_state("misp").enabled or not config.get("url") or not config.get("api_key"):
        return [CheckResult(SKIPPED, detail="MISP is not set up or is turned off")]
    if m.items_error:
        return [CheckResult(FAILED, detail=m.items_error)]
    asked, unreadable = _misp_values(m)
    failed = [CheckResult(FAILED, detail=f"{unreadable} attachments could not be read")] if unreadable else []
    if past := sum(m.left_out.values()):
        failed.append(CheckResult(FAILED, detail=f"{past} links and domains past the limit were not asked"))
    if not asked:
        return failed or [CheckResult(NOTHING)]
    # MISP reads a % at either end of a value as a wildcard and a leading ! as "all but this": a mail's decoy
    # link could fill the answer or take another value out of it
    unsent = {v for _, values in asked for v in values if v.startswith(("%", "!")) or v.endswith("%")}
    send = sorted({v for _, values in asked for v in values} - unsent)
    found, incomplete = lookup(send, config) if send else ({}, False)
    results = []
    for item, values in asked:
        hits = [h for v in values for h in found.get(key(v), ())]
        if not hits:
            if incomplete or unsent.intersection(values):
                detail = "MISP answered in part" if incomplete else "not sent: MISP would read it as a search operator"
                results.append(CheckResult(FAILED, item=item, detail=detail))
            else:
                results.append(CheckResult(NO_DATA, item=item))
            continue
        events = sorted({event for event, _ in hits}, key=int)
        old = all(is_old for _, is_old in hits)
        fact = Fact("misp_hit_old" if old else "misp_hit", "misp", 5 if old else 10,
                    "Listed in MISP by another source" + (", not updated for over a year." if old else "."))
        numbers = f"MISP event{'s' if len(events) > 1 else ''} " + ", ".join(events[:5])
        more = f" and {len(events) - 5} more" if len(events) > 5 else ""
        results.append(CheckResult(DONE, item=item, outputs={"hits": len(events), "points": fact.points}, facts=[fact],
                                   detail=f"{_count(len(events), 'hit')}: {numbers}{more}"))
    return results + failed


def _yara_item(item: Item, targets, sources, deadline: float, unread: str = "") -> list[CheckResult]:
    """One result for what ``targets`` (name, data) hold together; a part not scanned is said beside it."""
    found: dict[str, int] = {}
    scanned = False
    for name, data in targets:
        if len(data) > MAX_FILE_BYTES:
            unread = unread or "a file is too large to scan"
            continue
        try:
            if scan(sources, data, name, deadline, found):
                unread = unread or "a rule had too many matches"
            scanned = True
        except yara.TimeoutError:
            unread = unread or "a scan ran out of time"
        except yara.Error:
            unread = unread or "a scan failed"
    facts = [Fact("yara_rule", "yara", points, _clip(f"A YARA rule matched: {rule}")) for rule, points in found.items()]
    results = []
    if found or (scanned and not unread):
        results.append(CheckResult(DONE, item=item, outputs={"matches": len(found), "points": total(facts)}, facts=facts,
                                   detail=", ".join(sorted(found)[:10])))
    if unread:
        results.append(CheckResult(FAILED, item=item, detail=unread))
    return results


def _other_parts(msg, attached) -> tuple[list[tuple[str, bytes]], str]:
    """What is neither an attachment nor a text or HTML body: a nameless part, a calendar, the text of a mail attached
    to this one. With why some of it could not be read, if so."""
    covered = {id(p) for p in attached}
    covered |= {id(p) for p in mat.body_parts(msg) if p.get_content_subtype() in ("plain", "html")}
    found, unread = [], ""
    for part in msg.walk():
        if (part.get_content_maintype() == "message"
                and str(part.get("Content-Transfer-Encoding", "")).strip().lower() in ("base64", "quoted-printable")):
            unread = "an attached mail is encoded and was not read"  # not allowed, so the parser does not decode it
        if not part.is_multipart() and id(part) not in covered and (data := part.get_payload(decode=True)):
            found.append((part.get_filename() or "", data))
    return found, unread


def _yara(m: Material) -> list[CheckResult]:
    return yara_results(m, *load())


def yara_results(m: Material, sources, broken: list[str]) -> list[CheckResult]:
    """What ``sources`` match in a mail that was read."""
    failed = [CheckResult(FAILED, detail="rules not loaded: " + ", ".join(broken[:10]))] if broken else []
    if not sources:
        return failed or [CheckResult(SKIPPED, detail="there are no rules")]
    deadline = time.monotonic() + MAIL_SECONDS
    budget, passwords, results, n, unreadable = Budget(deadline=deadline), None, [], 0, 0
    parts = attachments(m.msg)
    # the bodies first: attachments that eat the mail's time must not leave them unread
    html_parts, plain_parts, cut = mat.bodies(m.msg)
    for label, texts in (("text body", plain_parts), ("HTML body", html_parts)):
        if text := "\n".join(texts).strip():
            results += _yara_item(Item("body", label), [("", text.encode("utf-8", "replace"))], sources, deadline)
    for part in parts:
        try:
            data = part.get_payload(decode=True) or b""
        except SoftTimeLimitExceeded:
            raise
        except Exception:  # noqa: BLE001 -- a broken encoding in one part must not stop the others
            unreadable += 1
            continue
        if len(data) > MAX_ATTACHMENT_BYTES:
            unreadable += 1
            continue
        n += 1  # numbered as in the attachment check
        item = Item("attachment", f"attachment {n}")
        try:
            name = (part.get_filename() or "").strip()
            targets, unread = [(name, data)], ""
            if archive_kind(data, name):
                if passwords is None:
                    passwords = _passwords(m.msg)
                opened = unpack(data, name, passwords, budget)
                targets += [(path.rsplit("/", 1)[-1], inner) for path, inner in opened.files]
                unread = "a part of the archive stayed shut" if opened.shut else ""
            results += _yara_item(item, targets, sources, deadline, unread)
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 -- one attachment costs its own result
            results.append(CheckResult(FAILED, item=item, detail=type(exc).__name__))
    # one item, however many parts a mail holds
    others, unread = _other_parts(m.msg, parts)
    targets = list(others)
    for name, data in others:
        if archive_kind(data, name):
            if passwords is None:
                passwords = _passwords(m.msg)
            opened = unpack(data, name, passwords, budget)
            targets += [(path.rsplit("/", 1)[-1], inner) for path, inner in opened.files]
            if opened.shut:
                unread = unread or "a part of an archive stayed shut"
    if targets or unread:
        results += _yara_item(Item("body", "other parts"), targets, sources, deadline, unread)
    if unreadable:
        failed.append(CheckResult(FAILED, detail=f"{unreadable} attachments could not be read"))
    if len(parts) >= MAX_ATTACHMENTS:
        failed.append(CheckResult(FAILED, detail="attachments past the limit were not read"))
    if cut:
        failed.append(CheckResult(FAILED, detail="the body was not read in full"))
    return results + failed or [CheckResult(NOTHING)]


def _guarded(run, needs_msg: bool, reads_mail: bool):
    def guarded(m: Material) -> list[CheckResult]:
        if needs_msg and m.msg is None:
            return [CheckResult(FAILED, detail=m.error)]
        try:
            results = run(m)
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 -- the class name only: an exception's text may quote the mail
            return [CheckResult(FAILED, detail=type(exc).__name__)]
        # what it read of the message was cut: not a clean answer
        return results + [CheckResult(FAILED, detail=mat.HEADERS_CUT)] if reads_mail and m.headers_cut else results
    return guarded


def yara_run(m: Material, sources) -> list[CheckResult]:
    """``base.yara`` with these rules only, with what a run says of a mail that was cut or a check that raised."""
    return _guarded(lambda material: yara_results(material, sources, []), needs_msg=True, reads_mail=True)(m)


def _check(key, label, layer, outputs, run, description, needs_msg=False, reads_mail=True) -> Check:
    return Check(key, label, layer, outputs, _guarded(run, needs_msg, reads_mail), description=description)


CHECKS: dict[str, Check] = {c.key: c for c in (
    _check("base.lists", "Allow and deny lists", "base", {"deny_listed": "bool", "sender_proven": "bool"}, _lists,
           "Is the mail's sender or any link on one of your allow or deny lists?"),
    _check("base.headers", "Headers", "base", {"points": "int", "auth_failed": "bool"}, _headers,
           "Does the mail's sender authentication (SPF, DKIM, DMARC) and routing look wrong?", needs_msg=True),
    _check("base.origin", "Where the mail comes from", "base", {"origin": "str", "points": "int"}, _origin,
           "Does the mail claim to come from your company, and did your own mail gateway vouch for that?", needs_msg=True),
    _check("base.seen_before", "Sender in earlier reported mails", "base", {"earlier_cases": "int"}, _seen_before,
           "How many earlier reported mails came from the same sender?", reads_mail=False),
    _check("base.conversation", "Sender and conversation", "base", {"points": "int"}, _conversation,
           "Does a reply or forward look made up, with names or addresses that do not match?", needs_msg=True),
    _check("base.link_text", "Shown address and QR codes", "base", {"mismatches": "int", "qr_code": "bool", "points": "int"},
           _link_text, "Does a link show one address but lead to another, or hide behind a QR code?", needs_msg=True),
    _check("base.content", "Content", "base",
           {"form": "bool", "script": "bool", "hidden_text": "bool", "image_only": "bool", "points": "int"},
           _content, "Does the body hide text, hold a form or script, or hold only an image?", needs_msg=True),
    _check("base.wording", "Wording", "base",
           {"payment": "bool", "credentials": "bool", "urgency": "bool", "points": "int"}, _wording,
           "Does the text press for payment, login details or quick action?", needs_msg=True),
    _check("base.links", "Links", "base", {"points": "int"}, _links,
           "Is any link in the mail known to be dangerous or suspicious?"),
    _check("base.domains", "Sender and other domains", "base", {"points": "int", "lookalike": "bool"}, _domains,
           "Does a domain in the mail look like another well-known domain?"),
    _check("base.attachments", "Attachments", "base", {"points": "int", "executable": "bool"}, _attachments,
           "Is an attached file a program, or does its real type differ from its name?", needs_msg=True),
    _check("base.unpack", "Inside archives", "base",
           {"points": "int", "files": "int", "links": "int", "executable": "bool", "nested": "bool",
            "not_opened": "bool", "deny_listed": "bool"}, _unpack,
           "What do attached archives hold: programs, more archives, links, or parts that stay shut?", needs_msg=True),
    Check(patterns.KEY, "Text pattern", "base", {"matched": "bool"}, patterns.run, takes_block=True,
          description="Does a pattern you write appear in the subject, sender, body, headers or links?"),
    _check("base.yara", "YARA rules", "base", {"matches": "int", "points": "int"}, _yara,
           "Does a YARA rule match an attachment, a file inside an archive or the body?", needs_msg=True),
    _check("connector.reputation", "Reputation sources", "connector", {"worst": "str", "sources": "int"}, _reputation,
           "What do the connected reputation sources say about the mail's links and files?", reads_mail=False),
    _check("connector.misp", "Known in MISP", "connector", {"hits": "int", "points": "int"}, _misp,
           "Did someone other than Suspicious flag a link, domain, IP or file of the mail in MISP?", needs_msg=True),
)}


def declared_outputs() -> dict[str, dict[str, str]]:
    return {key: dict(check.outputs) for key, check in CHECKS.items()}

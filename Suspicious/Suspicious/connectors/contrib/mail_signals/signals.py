"""Facts a mail's raw header block holds, recorded and not scored.

The ``mail_signals`` connector reads the real header block of a reported mail from the object store (the ``.headers``
object, every Received line and every Authentication-Results included) and states these facts about how the mail was made
and sent. They go in the report, level ``info``, and never vote: they are there to be read by an analyst and to be counted
over past cases (``score_replay``) before any of them is given a weight.

Each function takes a parsed ``email.message.Message`` and returns a small dict. None raises on a hostile or broken
header: a value that cannot be read is reported as absent.

Sources: RFC 5322 section 3.6.4 (Message-ID, In-Reply-To, References), RFC 3848 (the ``with`` keywords of Received),
RFC 3834 (Auto-Submitted), RFC 2369 and RFC 8058 (List-Unsubscribe), RFC 2047 (encoded words), Unicode UAX #9 and UTS #39.
RFC 3848 itself says the ``with`` keywords are not protected in transport: they are shown, never trusted.
"""
from __future__ import annotations

import re
import unicodedata
from datetime import timezone
from email.header import decode_header, make_header
from email.utils import getaddresses, parseaddr, parsedate_to_datetime

_DEFANGED_DOT = re.compile(r"\[\.\]|\(\.\)")


def get_domain(address: str) -> str:
    """Lowercased domain of an address or header value, "" if unparseable (a defanged "[.]" is read as a dot)."""
    _, addr = parseaddr(_DEFANGED_DOT.sub(".", address or ""))
    return addr.rsplit("@", 1)[1].lower() if "@" in addr else ""

_REPLY_PREFIX = re.compile(r"^\s*((re|fw|fwd|tr|aw|wg|rv|enc|sv|vs|odp)\s*(\[\d+\])?\s*:\s*)+", re.IGNORECASE)
_MESSAGE_ID = re.compile(r"<[^<>\s]+@([^<>\s]+)>")
_WITH = re.compile(r"\bwith\s+([A-Za-z0-9_-]+)", re.IGNORECASE)
_BULK_PRECEDENCE = {"bulk", "list", "junk"}
# characters with no visible shape that can hide or reorder text: zero-width, bidi marks and overrides
# (UAX #9: U+202A to U+202E, U+2066 to U+2069), word joiner, invisible operators, BOM, combining grapheme joiner
_INVISIBLE = re.compile("[­͏​-‏‪-‮⁠-⁤⁦-⁩﻿]")
_MAX_RECEIVED = 60
# clocks of two servers differ by seconds: a hop only counts as "earlier than the one before" beyond this
_CLOCK_TOLERANCE = 120


def _text(value) -> str:
    return str(value or "").strip()


def message_id(msg) -> dict:
    """RFC 5322: every message SHOULD have one Message-ID, made by the host that sent it."""
    values = [_text(v) for v in msg.get_all("Message-ID", [])]
    if not values:
        return {"present": False, "count": 0, "domain": "", "matches_from": None}
    found = _MESSAGE_ID.search(values[0])
    domain = found.group(1).lower() if found else ""
    from_domain = get_domain(msg.get("From", ""))
    matches = None if not (domain and from_domain) else (
        domain == from_domain or domain.endswith("." + from_domain) or from_domain.endswith("." + domain))
    return {"present": True, "count": len(values), "domain": domain, "matches_from": matches}


def thread(msg) -> dict:
    """A "RE:" subject with neither In-Reply-To nor References is a reply to nothing (RFC 5322: replies SHOULD have both)."""
    subject = _decoded(msg.get("Subject", ""))
    has_prefix = bool(_REPLY_PREFIX.match(subject))
    in_reply_to = bool(_text(msg.get("In-Reply-To")))
    references = bool(_text(msg.get("References")))
    return {"reply_prefix": has_prefix, "in_reply_to": in_reply_to, "references": references,
            "fake_thread": has_prefix and not in_reply_to and not references}


def _received_time(value: str):
    """The time after the last ';' of a Received header (RFC 5321 section 4.4), as an aware UTC datetime, or None."""
    _, _, stamp = value.rpartition(";")
    try:
        parsed = parsedate_to_datetime(stamp.strip())
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def received_chain(msg) -> dict:
    """The trace: number of hops, the ``with`` keywords, whether times run the right way, how far Date is from the
    oldest hop. Received headers are listed newest first, so times must not rise from the first header to the last."""
    values = [_text(v) for v in msg.get_all("Received", [])][:_MAX_RECEIVED]
    withs = []
    times = []
    for value in values:
        found = _WITH.search(value)
        withs.append(found.group(1).upper() if found else "")
        times.append(_received_time(value))
    known = [t for t in times if t is not None]
    out_of_order = any((older - newer).total_seconds() > _CLOCK_TOLERANCE for newer, older in zip(known, known[1:]))
    skew = None
    try:
        sent = parsedate_to_datetime(_text(msg.get("Date")))
        if sent.tzinfo is None:
            sent = sent.replace(tzinfo=timezone.utc)
        if known:
            skew = int((min(known) - sent.astimezone(timezone.utc)).total_seconds())
    except (TypeError, ValueError, IndexError, OverflowError):
        pass
    return {
        "hops": len(values),
        "with": withs,
        "first_hop_with": withs[-1] if withs else "",       # the oldest hop: where the mail entered
        "authenticated_submission": "ESMTPSA" in withs,     # RFC 3848: STARTTLS and SMTP AUTH
        "encrypted_hops": sum(1 for w in withs if w in ("ESMTPS", "ESMTPSA", "LMTPS", "LMTPSA")),
        "times_out_of_order": out_of_order,     # a hop stamped more than two minutes before the one under it
        "missing_times": sum(1 for t in times if t is None),
        "date_to_first_hop_seconds": skew,
    }


def automation(msg) -> dict:
    """What marks a mail as made by a program, or sent to a list: it explains a mail, it does not accuse it."""
    auto = _text(msg.get("Auto-Submitted")).lower().split(";")[0].strip()
    precedence = _text(msg.get("Precedence")).lower()
    unsubscribe = _text(msg.get("List-Unsubscribe"))
    unsubscribe_targets = re.findall(r"<([^<>]+)>", unsubscribe)
    kind = ""
    if auto and auto != "no":
        kind = "auto-generated"          # RFC 3834: auto-replied, auto-generated, auto-notified
    elif unsubscribe or precedence in _BULK_PRECEDENCE:
        kind = "bulk"
    return {
        "auto_submitted": auto,
        "precedence": precedence,
        "list_unsubscribe": bool(unsubscribe),
        "list_unsubscribe_schemes": sorted({t.split(":", 1)[0].lower() for t in unsubscribe_targets if ":" in t}),
        "one_click": bool(_text(msg.get("List-Unsubscribe-Post"))),   # RFC 8058
        "mailer": _text(msg.get("X-Mailer") or msg.get("User-Agent"))[:80],
        "kind": kind,
    }


def _decoded(value) -> str:
    """A header value with its RFC 2047 encoded words decoded; the raw text if it cannot be."""
    raw = _text(value)
    try:
        return str(make_header(decode_header(raw)))
    except (UnicodeError, LookupError, ValueError):
        return raw


def _script(char: str) -> str:
    try:
        return unicodedata.name(char).split(" ", 1)[0]
    except ValueError:
        return ""


_SCRIPTS = {"LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "ARABIC", "GEORGIAN", "CHEROKEE", "COPTIC"}


def mixed_script_words(text: str) -> list[str]:
    """Words that mix letters of two scripts, such as a Latin word with one Cyrillic "a". A text that has Latin words and
    Cyrillic words is normal; one word with both is the disguise. This is the idea of UTS #39 mixed-script detection with
    the first word of the character name standing in for Script_Extensions (which the standard library does not have),
    so it is approximate: a recording signal."""
    found = []
    for word in re.findall(r"\w+", text):
        scripts = {s for s in (_script(c) for c in word if c.isalpha()) if s in _SCRIPTS}
        if len(scripts) > 1:
            found.append(word)
    return found[:10]


def display_text(msg) -> dict:
    """The Subject and the From display name as a person would read them, and what they hide."""
    raw_subject = _text(msg.get("Subject"))
    subject = _decoded(raw_subject)
    names = [name for name, _ in getaddresses([_decoded(v) for v in msg.get_all("From", [])]) if name]
    display = names[0] if names else ""
    return {
        "subject_encoded": "=?" in raw_subject,
        "subject_invisible_characters": len(_INVISIBLE.findall(subject)),
        "subject_mixed_script_words": mixed_script_words(subject),
        "from_count": len(msg.get_all("From", [])),
        "display_invisible_characters": len(_INVISIBLE.findall(display)),
        "display_mixed_script_words": mixed_script_words(display),
    }


def _same_org(a: str, b: str) -> bool:
    """Two domains of one organisation: equal, or one a subdomain of the other."""
    return bool(a and b) and (a == b or a.endswith("." + b) or b.endswith("." + a))


def envelope(msg) -> dict:
    """Where replies and bounces go, against who the mail says it is from (RFC 5322 section 3.6.2, RFC 5321 Return-Path).
    A Reply-To on another domain sends the answer to someone else; a Return-Path on another domain is normal for mail
    sent by a provider, so it is recorded and not judged."""
    from_domain = get_domain(msg.get("From", ""))
    reply = get_domain(msg.get("Reply-To", ""))
    path = get_domain(_text(msg.get("Return-Path")).strip("<>"))
    sender = get_domain(msg.get("Sender", ""))
    origin = _text(msg.get("X-Originating-IP")).strip("[]")[:45]
    return {
        "from_domain": from_domain,
        "reply_to_domain": reply,
        "reply_to_differs": bool(reply and from_domain and not _same_org(reply, from_domain)),
        "return_path_domain": path,
        "return_path_differs": bool(path and from_domain and not _same_org(path, from_domain)),
        "sender_differs": bool(sender and from_domain and not _same_org(sender, from_domain)),
        "x_originating_ip": origin,
    }


_FOREFRONT = re.compile(r"\b(SCL|SFV|CIP|CTRY|DIR|PTR)\s*:\s*([^;\s]+)", re.IGNORECASE)


def platform(msg) -> dict:
    """What Microsoft 365 wrote about the mail. Only the headers your own tenant added are worth reading: a sender can write
    any of them. SCL (spam confidence level) runs 0 to 9; SFV is the filter verdict; DIR is the direction."""
    forefront = {k.upper(): v for k, v in _FOREFRONT.findall(_text(msg.get("X-Forefront-Antispam-Report")))}
    scl = forefront.get("SCL", "")
    return {
        "present": any(k.lower().startswith("x-ms-exchange-") or k.lower().startswith("x-forefront") for k in msg.keys()),
        "auth_as": _text(msg.get("X-MS-Exchange-Organization-AuthAs")).lower()[:20],
        "directionality": _text(msg.get("X-MS-Exchange-Organization-MessageDirectionality")).lower()[:20],
        "scl": int(scl) if scl.lstrip("-").isdigit() else None,
        "sfv": forefront.get("SFV", "")[:10],
        "country": forefront.get("CTRY", "")[:5],
        "cross_tenant": bool(_text(msg.get("X-MS-Exchange-CrossTenant-FromEntityHeader"))),
    }


def collect_signals(msg, trusted_authserv_ids=None) -> dict:
    """Every signal, each guarded: one that fails is left out and named in ``errors``, so a bad header costs one signal.
    ``trusted_authserv_ids`` (``scoring.trusted_authserv_ids``) names the servers whose Authentication-Results can be believed."""
    signals, errors = {}, []
    for name, function in (("message_id", message_id), ("thread", thread), ("received", received_chain),
                           ("automation", automation), ("text", display_text),
                           ("authentication_results", authentication_results), ("envelope", envelope),
                           ("platform", platform)):
        try:
            signals[name] = function(msg, trusted_authserv_ids) if name == "authentication_results" else function(msg)
        except Exception as exc:  # noqa: BLE001 -- recording only: a hostile header must not stop the analysis
            errors.append(f"{name}: {type(exc).__name__}")
    if errors:
        signals["errors"] = errors
    return signals


_METHOD = re.compile(r"\s*([\w-]+)(?:/\d+)?\s*=\s*(\w+)")
_PROPERTY = re.compile(r'\s*([\w.-]+)=("(?:[^"\\]|\\.)*"|\S*)')
# how bad a result is, for a method stated more than once: the worst one counts
_SEVERITY = {"pass": 0, "bestguesspass": 0, "none": 1, "neutral": 1, "policy": 2, "temperror": 3, "permerror": 3,
             "softfail": 4, "fail": 5}


def _segments(text: str) -> list[str]:
    """``text`` split on ";" outside quoted strings and outside (comments); comments are dropped. A quote opens
    only right after "=" and a comment only at the start of a part or after whitespace, so a stray one inside
    a plain value changes nothing. An unterminated quote or comment swallows the rest, which can only lose results."""
    parts, cur, depth, quoted, i = [], [], 0, False, 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and (quoted or depth):
            if quoted:
                cur.append(text[i:i + 2])
            i += 2
            continue
        if depth:
            depth += (c == "(") - (c == ")")
        elif quoted:
            cur.append(c)
            quoted = c != '"'
        elif c == "(" and (not cur or cur[-1].isspace()):
            depth = 1
            cur.append(" ")
        elif c == ";":
            parts.append("".join(cur).strip())
            cur = []
        else:
            quoted = c == '"' and bool(cur) and cur[-1] == "="
            cur.append(c)
        i += 1
    parts.append("".join(cur).strip())
    return parts


def parse_authentication_results(value) -> tuple[str, list[dict]]:
    """An Authentication-Results value (RFC 8601) as (authserv_id, methods). Each method is {method, result,
    properties}, read from the start of its own ";" part: nothing inside a property value is a result."""
    parts = _segments(str(value))
    first = _METHOD.match(parts[0])
    authserv = "" if first else (parts[0].split() or [""])[0].lower()
    methods = []
    for part in (parts if first else parts[1:]):
        m = _METHOD.match(part)
        if m:
            props, pos = {}, m.end()
            while pos < len(part):  # key=value tokens only; the first of a repeated key counts
                t = _PROPERTY.match(part, pos)
                if t:
                    props.setdefault(t.group(1).lower(), t.group(2).strip('"'))
                    pos = t.end()
                else:
                    pos = (part.find(" ", pos + 1) + 1) or len(part)
            methods.append({"method": m.group(1).lower(), "result": m.group(2).lower(), "properties": props})
    return authserv, methods


def worst_result(methods: list[dict], name: str) -> dict | None:
    """The entry of ``name`` with the worst result (any fail beats pass); None when the method is absent."""
    named = [m for m in methods if m["method"] == name]
    return max(named, key=lambda m: _SEVERITY.get(m["result"], 2), default=None)


def trusted_ids(raw) -> frozenset:
    """The configured authserv-ids as a lower-case set; empty when the setting is unset or not a list."""
    if not isinstance(raw, (list, tuple, set, frozenset)):
        return frozenset()
    return frozenset(str(item).strip().lower() for item in raw if str(item).strip())


def authentication_results(msg, trusted=None) -> list[dict]:
    """Every Authentication-Results header (RFC 8601) as {authserv_id, spf, dkim, dmarc, arc, trusted}: which server
    stamped it, what it found, and whether that server is one of yours. A sender can write any of these headers, so
    only one stamped by a server named in ``scoring.trusted_authserv_ids`` can be believed. ``trusted`` is True or
    False once the setting names at least one server, and None while it is unset (nothing can be told apart)."""
    ids = trusted_ids(trusted)
    found = []
    for value in msg.get_all("Authentication-Results", [])[:10]:
        authserv, methods = parse_authentication_results(_text(value))
        verdicts = {n: (worst_result(methods, n) or {}).get("result", "") for n in ("spf", "dkim", "dmarc", "arc")}
        found.append({"authserv_id": authserv[:120], **verdicts,
                      "trusted": (authserv in ids) if ids else None})
    return found


def notes(signals: dict) -> list[str]:
    """The facts an analyst should look at first, as short sentences: what is unusual, not everything that was read.
    Failed SPF, DKIM or DMARC come first. A Message-ID made by another domain is said only next to another unusual
    fact: a relay or a mailing provider does it on most legitimate mail."""
    failures, odd, context = [], [], []
    results = signals.get("authentication_results") or []
    for result in results:
        if result.get("trusted") is False:
            continue  # stamped by a server that is not yours: the sender may have written it
        bad = [f"{k.upper()} {result[k]}" for k in ("spf", "dkim", "dmarc")
               if result.get(k) and result[k] not in ("pass", "none", "neutral", "bestguesspass")]
        if bad:
            unverified = " (not verified: no server of yours is named in scoring.trusted_authserv_ids)" if result.get("trusted") is None else ""
            failures.append(f"{', '.join(bad)} according to {result.get('authserv_id') or 'a server that does not name itself'}{unverified}.")
    if results and all(r.get("trusted") is False for r in results):
        context.append("No Authentication-Results from one of your own servers: the sender's authentication is unknown.")
    mid = signals.get("message_id") or {}
    if mid and not mid.get("present"):
        odd.append("The mail has no Message-ID.")
    if (signals.get("thread") or {}).get("fake_thread"):
        odd.append("The subject says it is a reply, but there is no In-Reply-To or References header.")
    rec = signals.get("received") or {}
    if rec.get("hops") == 0:
        odd.append("The mail has no Received header.")
    if rec.get("times_out_of_order"):
        odd.append("A Received header is stamped more than two minutes before the one under it.")
    skew = rec.get("date_to_first_hop_seconds")
    if isinstance(skew, int) and abs(skew) > 86400:
        odd.append(f"The Date header is {abs(skew) // 86400} days away from the first server that saw the mail.")
    text = signals.get("text") or {}
    if text.get("subject_invisible_characters") or text.get("display_invisible_characters"):
        odd.append("The subject or the sender's name holds invisible characters.")
    if text.get("subject_mixed_script_words") or text.get("display_mixed_script_words"):
        odd.append("A word of the subject or the sender's name mixes alphabets (for example Latin and Cyrillic).")
    if text.get("from_count", 1) > 1:
        odd.append("The mail has more than one From header.")
    env = signals.get("envelope") or {}
    if env.get("reply_to_differs"):
        odd.append(f"Replies go to {env.get('reply_to_domain')}, not to the sender's domain.")
    plat = signals.get("platform") or {}
    if isinstance(plat.get("scl"), int) and plat["scl"] >= 5:
        odd.append(f"Microsoft 365 gave the mail a spam confidence level of {plat['scl']} (of 9).")
    if mid.get("matches_from") is False and (failures or odd):
        odd.append(f"The Message-ID was made by {mid.get('domain')}, not by the sender's domain.")
    if env.get("sender_differs") and (failures or odd):
        odd.append("The Sender header names another domain than From.")
    if env.get("return_path_differs") and (failures or odd):
        odd.append(f"Bounces go to {env.get('return_path_domain')}, not to the sender's domain.")
    if env.get("x_originating_ip"):
        context.append(f"The sender's own address was written in X-Originating-IP: {env['x_originating_ip']}.")
    if rec.get("authenticated_submission"):
        context.append("The mail entered through an authenticated submission (ESMTPSA).")
    auto = signals.get("automation") or {}
    if auto.get("kind") == "auto-generated":
        context.append("The mail says it was generated by a program (Auto-Submitted).")
    elif auto.get("kind") == "bulk":
        context.append("The mail looks like a mailing list or a newsletter (List-Unsubscribe or Precedence).")
    return (failures + odd + context)[:12]

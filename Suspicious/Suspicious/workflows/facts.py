"""Facts a mail gives, as points, from what the check blocks read. Pure: no network, no database.

Each fact belongs to a group and a group has a cap, so facts that tend to come together count once. The caps of the url
and mail-consistency checks are kept; the points here are a starting proposal, to be measured on real mail before they count.
"""
from __future__ import annotations

from dataclasses import dataclass

MAX_TEXT = 120
DEFAULT_CAP = 6
GROUP_CAPS = {
    # url_evidence
    "obfuscation": 15, "host": 12, "brand": 10, "target": 6, "nested": 12,
    # mail_consistency
    "thread": 15, "reply_to": 12, "history": 10, "self_reply": 12, "identity": 10, "attachment": 12,
    # this app
    "origin": 15, "auth": 6, "header": 8, "text": 8, "lookalike": 12, "attachment_file": 15,
    "content": 12,
    "misp": 12,
    "yara": 15,
}
# the results that say a mechanism failed; errors and policy results say nothing about the sender
_FAILS = {"dmarc": ("fail",), "spf": ("fail", "softfail"), "dkim": ("fail", "softfail")}
_ATTACHMENT_POINTS = {
    "double_extension": 15,
    "rtl_override": 12, "executable_attachment": 12, "macro_in_macro_free_name": 12,
    "type_mismatch": 10, "archive_with_executable": 10, "pdf_launch": 10, "padded_name": 10,
    "invisible_name": 6, "encrypted_archive": 4, "office_macros": 3, "pdf_active": 2, "carrier_attachment": 2,
}
_ATTACHMENT_NOTES = {
    "double_extension": "A program named like a document: a double extension.",
    "rtl_override": "The name holds a right-to-left control that hides the real extension.",
    "executable_attachment": "A program or a script sent as an attachment.",
    "macro_in_macro_free_name": "The name says a format without macros, but the file holds a macro project.",
    "type_mismatch": "The content of the file is not what its name says.",
    "archive_with_executable": "The archive holds a program or a script.",
    "pdf_launch": "The PDF can launch a program or a file.",
    "padded_name": "A long run of spaces pushes the real extension out of sight.",
    "invisible_name": "The name holds invisible characters.",
    "encrypted_archive": "The archive is password protected: its content cannot be scanned.",
    "office_macros": "The Office file holds a macro project.",
    "pdf_active": "The PDF carries JavaScript or an action at opening.",
    "carrier_attachment": "A file type that can carry pages or payloads past filters.",
    "declared_type": "The declared type and the content differ.",
    "archive_unlisted": "The archive lists too many entries to be opened.",
}
SHORTENERS = frozenset({"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
                        "rb.gy", "shorturl.at", "t.ly"})
_LOOKALIKE_POINTS = {"lookalike_characters": 12, "close_spelling": 10, "contains_company_name": 6, "other_tld": 3}
_CONTENT = {
    "password_form": (12, "The mail has a password field."),
    "form": (6, "The mail has a form."),
    "active_content": (6, "The HTML holds a script, a frame or an embedded object."),
    "data_link": (10, "A link or a form leads to a data: or javascript: address."),
    "ai_directed_text": (10, "The mail holds text addressed to an AI that the reader does not see."),
    "ai_directed_visible": (2, "The text the reader sees holds wording addressed to an AI."),
    "unicode_tags": (6, "The text holds Unicode tag characters."),
    "invisible_characters": (3, "The text holds many invisible characters."),
    "hidden_text": (2, "The HTML holds text that the reader does not see."),
    "plain_html_differ": (3, "The plain text and the HTML say different things."),
    "image_only": (4, "The HTML is pictures with almost no words."),
}
_WORDING = {
    "payment": ("asks_payment", 3, "The mail asks for a payment."),
    "credentials": ("asks_credentials", 3, "The mail asks to sign in, or for a password or an account check."),
    "urgency": ("urgent", 2, "The mail presses the reader to act quickly."),
}
_LOOKALIKE_HOW = {
    "other_tld": "the same name on another extension",
    "lookalike_characters": "the same name written with look-alike characters",
    "close_spelling": "a name one or two letters away",
    "contains_company_name": "a name that contains the other",
}


@dataclass(frozen=True)
class Fact:
    key: str
    group: str
    points: int
    note: str


def total(facts: list[Fact]) -> int:
    """The points of a set of facts: each group counts up to its cap, so correlated facts count once."""
    sums: dict[str, int] = {}
    for f in facts:
        sums[f.group] = sums.get(f.group, 0) + f.points
    return sum(min(v, GROUP_CAPS.get(g, DEFAULT_CAP)) for g, v in sums.items())


def _clip(value) -> str:
    """Text taken from a mail, shortened and without the invisible or direction-changing characters it may carry."""
    return "".join(c for c in str(value) if c.isprintable())[:MAX_TEXT]


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _auth_facts(results) -> list[Fact]:
    facts: dict[str, Fact] = {}
    for result in results if isinstance(results, list) else []:
        result = _dict(result)
        if result.get("trusted") is False:
            continue  # stamped by a server that is not ours: the sender may have written it
        result = {**result, **{k: str(result.get(k) or "").lower() for k in ("dmarc", "spf", "dkim")}}
        # DMARC passes when either SPF or DKIM passes for the sender's domain: the other one failing is then normal
        failed = [] if result["dmarc"] == "pass" else [k for k, bad in _FAILS.items() if result[k] in bad]
        if result.get("trusted") is True:
            for k in failed:
                facts[f"auth_{k}_fail"] = Fact(f"auth_{k}_fail", "auth", 6 if k == "dmarc" else 3,
                                               f"{k.upper()} failed ({_clip(result[k])}), according to {_clip(result.get('authserv_id') or 'a server of yours')}.")
        elif failed:
            says = ", ".join(f"{k.upper()} {_clip(result[k])}" for k in failed)
            # the server's name is not kept: the sender may have written it
            facts["auth_fail_unverified"] = Fact("auth_fail_unverified", "auth", 2,
                                                 f"{says} according to a server that is not named as one of yours, so it is not verified.")
    return list(facts.values())


def from_signals(signals: dict) -> list[Fact]:
    """Facts from ``mail_signals.signals.collect_signals``. A signal that is missing or of the wrong type gives none."""
    s = _dict(signals)
    facts = _auth_facts(s.get("authentication_results"))
    text, mid, thread = _dict(s.get("text")), _dict(s.get("message_id")), _dict(s.get("thread"))
    env, rec = _dict(s.get("envelope")), _dict(s.get("received"))
    if isinstance(text.get("from_count"), int) and text["from_count"] > 1:
        facts.append(Fact("many_from", "header", 6, "The mail has more than one From header."))
    if mid and mid.get("present") is False:
        facts.append(Fact("no_message_id", "header", 3, "The mail has no Message-ID."))
    if thread.get("fake_thread"):
        facts.append(Fact("fake_thread", "header", 3, "The subject says it is a reply, but there is no In-Reply-To or References header."))
    if env.get("reply_to_differs"):
        facts.append(Fact("reply_to_differs", "header", 2, f"Replies go to {_clip(env.get('reply_to_domain', ''))}, not to the sender's domain."))
    skew = rec.get("date_to_first_hop_seconds")
    if isinstance(skew, int) and not isinstance(skew, bool) and abs(skew) > 86400:
        facts.append(Fact("date_skew", "header", 2, f"The Date header is {abs(skew) // 86400} days away from the first server that saw the mail."))
    if rec.get("times_out_of_order"):
        facts.append(Fact("received_out_of_order", "header", 1, "A Received header is stamped more than two minutes before the one under it."))
    if any(isinstance(text.get(k), list) and text[k] for k in ("subject_mixed_script_words", "display_mixed_script_words")):
        # the words are not quoted: they are the mail's text
        facts.append(Fact("mixed_alphabets", "text", 6, "A word of the subject or the sender's name mixes alphabets."))
    hidden = sum(v for k in ("subject_invisible_characters", "display_invisible_characters")
                 if isinstance(v := text.get(k), int) and not isinstance(v, bool))
    if hidden:
        facts.append(Fact("invisible_text", "text", 5, "The subject or the sender's name holds invisible characters."))
    return facts


def from_padding() -> list[Fact]:
    """A header block over the size the checks read: filler that pushes the real headers out of sight."""
    return [Fact("padded_header_block", "header", 3, "The header block is padded past 64,000 bytes.")]


def from_origin(spoofed: bool, reply_elsewhere: str) -> list[Fact]:
    """Facts about a sender that says it is the company. ``reply_elsewhere`` is a Reply-To domain that is not ours."""
    facts = []
    if spoofed:
        facts.append(Fact("company_spoofed", "origin", 9, "The mail says it comes from the company, and DMARC failed."))
    if reply_elsewhere:
        facts.append(Fact("company_reply_elsewhere", "origin", 4,
                          f"The sender says it is the company, but replies go to {_clip(reply_elsewhere)}."))
    return facts


def from_link_text(shown_and_target: tuple[str, str] | None, qr_code: bool) -> list[Fact]:
    """``shown_and_target``: the two registered domains of one link that shows one and goes to the other."""
    facts = []
    if shown_and_target:
        shown, target = shown_and_target
        facts.append(Fact("shown_address_differs", "shown_address", 6, f"A link shows {_clip(shown)} and goes to {_clip(target)}."))
    if qr_code:
        facts.append(Fact("qr_code", "qr_code", 3, "The mail holds a QR code."))
    return facts


def from_shortener(host: str) -> list[Fact]:
    if host not in SHORTENERS:
        return []
    return [Fact("shortened_link", "shortener", 3, f"A link is shortened by {host}, which hides where it goes.")]


def from_findings(findings: list) -> dict[str, list[Fact]]:
    """Facts from ``attachment_checks`` findings, by file name. A type mismatch of level info is worth nothing.

    Attachments can share a name (or have none), so a name keeps one fact per kind, the one worth the most."""
    out: dict[str, dict[str, Fact]] = {}
    for f in findings:
        points = 0 if f.kind == "type_mismatch" and f.level == "info" else _ATTACHMENT_POINTS.get(f.kind, 0)
        kinds = out.setdefault(f.filename, {})
        if f.kind not in kinds or points > kinds[f.kind].points:
            # a fixed note: the finding's own text quotes the extension and the type the sender chose
            kinds[f.kind] = Fact(f.kind, "attachment_file", points, _ATTACHMENT_NOTES.get(f.kind, "The attachment was flagged."))
    return {name: list(kinds.values()) for name, kinds in out.items()}


def from_lookalike(found, host: str) -> list[Fact]:
    """The fact for a ``domain_intel.names.Lookalike`` of ``host``, or none when ``found`` is None."""
    if found is None:
        return []
    how = _LOOKALIKE_HOW.get(found.kind, "a name like")
    return [Fact(found.kind, "lookalike", _LOOKALIKE_POINTS.get(found.kind, 0),
                 f"{_clip(host)} is {how} {_clip(found.company)}.")]


def from_content(found: set[str]) -> list[Fact]:
    """Facts for what a body does, by name. The notes are fixed: nothing of the mail is in them."""
    if "password_form" in found:
        found = found - {"form"}
    return [Fact(key, "content", points, note) for key, (points, note) in _CONTENT.items() if key in found]


def from_wording(found: set[str]) -> list[Fact]:
    """Facts for ``wording.categories``. The notes are fixed: nothing of the mail is in them."""
    return [Fact(key, "wording", points, note) for name, (key, points, note) in _WORDING.items() if name in found]

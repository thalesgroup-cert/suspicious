"""Markdown version of the case report: verdict, why, and per-indicator evidence.

Every value that comes from outside (indicators, analyzer evidence, reporter text)
is escaped so a viewer cannot turn it into a link, a heading or a table break. Running
text is also defanged ("://", "www." and "@" are broken up) so viewers do not autolink
URLs or addresses; indicator values sit in code spans, which are never autolinked.
Screenshots and raw analyzer output stay in the HTML report.

Rendering is delegated to the shared hardened Jinja2 engine (`api/utils/case_report_jinja.py`)
backed by `templates/case_report/report.md.j2`, while `_text`, `_code`, `_table` and
`_verdict` remain exported here as the canonical Markdown escaping primitives.
"""
from __future__ import annotations

import re

from api.utils.case_report_model import CaseReport, IndicatorBlock
from api.utils.report_facts import LEGEND, band_icon

# Always special in running text and table cells. Parentheses are left alone: with
# "[" and "]" escaped, a link or image can never form.
_ALWAYS = re.compile(r"([\\`*\[\]<>|~])")
# An underscore only formats at a word edge ("Abuse_Finder_3_0" stays readable).
_EDGE_UNDERSCORE = re.compile(r"(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])")
# Block markers if they begin the line: heading, quote, list, ordered list.
_LEADING_MARKER = re.compile(r"^(\s*)([#>+=-])")
_LEADING_ORDERED = re.compile(r"^(\s*\d+)([.)])")


_WWW = re.compile(r"(?<![A-Za-z0-9])www\.", re.I)


def _text(value) -> str:
    """Defang and escape for use in running text or a table cell; one line."""
    one_line = " ".join(str(value if value is not None else "").split())
    one_line = _WWW.sub(lambda m: m.group()[:-1] + "[.]", one_line.replace("://", "[:]//")).replace("@", "[@]")
    escaped = _ALWAYS.sub(r"\\\1", one_line)
    escaped = _EDGE_UNDERSCORE.sub(r"\_", escaped)
    escaped = _LEADING_MARKER.sub(r"\1\\\2", escaped)
    return _LEADING_ORDERED.sub(r"\1\\\2", escaped)


def _code(value) -> str:
    """Inline code span that survives backticks in the value."""
    one_line = " ".join(str(value if value is not None else "").split())
    longest = max((len(run) for run in re.findall(r"`+", one_line)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if one_line.startswith("`") or one_line.endswith("`") else ""
    return f"{fence}{pad}{one_line}{pad}{fence}"


def _table_code(value) -> str:
    """Inline code span safe inside Markdown pipe tables."""
    return _code(value).replace("|", "\\|")


def _table(header: list[str], rows: list[list[str]]) -> list[str]:
    out = ["| " + " | ".join(header) + " |", "|" + "|".join(" --- " for _ in header) + "|"]
    out += ["| " + " | ".join(row) + " |" for row in rows]
    return out


def _verdict(band, confidence=None) -> str:
    text = f"{band_icon(band)} {_text(band or 'Inconclusive')}"
    return text + (f" · confidence {_text(confidence)}%" if confidence else "")


# Filter aliases re-exported for `api.utils.case_report_jinja` and external callers.
md_text = _text
md_code = _code
md_table_code = _table_code
md_verdict = _verdict


def _ai_section(ai: dict) -> list[str]:
    head = _text(ai.get("result"))
    if ai.get("sub_class"):
        head += f" ({_text(ai['sub_class'])})"
    if ai.get("tier"):
        head += f" · {_text(str(ai['tier']).title())} confidence"
    ru = ai.get("runner_up")
    if isinstance(ru, dict) and ru.get("result"):
        head += f" · runner-up: {_text(ru['result'])}"
    out = ["## AI model assessment", "", head, "",
           f"Model {_text(ai.get('model_version'))} · analysed {_text(ai.get('analysed_at'))}", "",
           f"Reads: {_text(ai.get('reads'))}", ""]
    camp = ai.get("campaign")
    if isinstance(camp, dict):
        line = f"Campaign {_text(camp.get('ref'))} · {_text(camp.get('size'))} mails"
        labels = camp.get("labels")
        if isinstance(labels, dict) and labels:
            line += " · labels " + ", ".join(f"{_text(k)} {_text(v)}" for k, v in labels.items())
        out += [line, ""]
    for sc in ai.get("similar_cases") or []:
        if isinstance(sc, dict):
            out += [f"Similar case #{_text(sc.get('case_id'))}: {_text(sc.get('label'))}", ""]
    cc = ai.get("cross_check")
    if isinstance(cc, dict):
        facts = [f for f in cc.get("facts") or [] if isinstance(f, dict)]
        if facts:
            out += [f"- {_text(f.get('text'))}" for f in facts] + [""]
        if cc.get("disagrees"):
            out += ["AI and evidence disagree", ""]
    return out


def _watcher_section(w: dict) -> list[str]:
    n = len(w["indicators"])
    out = ["## Watcher", "",
           f"{n} domain{'s' if n != 1 else ''} of this case {'are' if n != 1 else 'is'} known to Watcher, our external threat monitoring"
           + (": the details below are for analysts." if w.get("elevated") else "."), ""]
    for ind in w["indicators"]:
        where = "; ".join(f"{_text(s['label'])}: {_code(s['value'])}" for s in ind["sources"])
        out += [f"- {_code(ind['domain'])} ({where})"]
        out += [f"  - {_text(line)}" for line in ind["lines"]]
        for g in ind.get("groups") or []:
            out += [f"  - *{_text(g.title)}*: " + "; ".join(f"{_text(k)}: {_text(v)}" for k, v in g.rows)]
    return out + [""]


def _block(b: IndicatorBlock, heading: str) -> list[str]:
    out = [heading, "", f"Verdict: {_verdict(b.band, b.confidence)}", ""]
    if b.why:
        out += ["**Why this verdict**", ""] + [f"- {_text(w)}" for w in b.why] + [""]
    if b.derived_from:
        out += [f"Found in {_code(b.derived_from.get('value'))} by {_text(b.derived_from.get('via_analyzer'))}.", ""]
    if b.escalation_note:
        out += [_text(b.escalation_note), ""]
    if b.findings:
        out += ["**Key findings**", ""] + [f"- {_text(f)}" for f in b.findings] + [""]
    groups = [g for g in b.details if g.rows]
    if groups:
        out += ["**Details**", ""]
        for g in groups:
            out += [f"*{_text(g.title)}*", ""] + [f"- {_text(k)}: {_text(v)}" for k, v in g.rows] + [""]
    if b.vt_link:
        out += [f"VirusTotal: {_code(b.vt_link)}", ""]
    if b.connectors:
        out += ["**Connectors**", ""] + [f"- {c.icon} {_text(c.name)}: {_text(c.label)}" for c in b.connectors] + [""]
    return out


def build_markdown_report(report: CaseReport) -> str:
    """Render `report` using the shared hardened Jinja2 engine and built-in default template."""
    from api.utils.case_report_jinja import render_case_report_markdown

    rendered, _resolved = render_case_report_markdown(
        None,
        report,
        viewer=None,
        elevated=True,
        allow_user_override=False,
        config={},
        fallback_on_error=False,
    )
    return rendered


__all__ = [
    "LEGEND",
    "_ai_section",
    "_block",
    "_code",
    "_table",
    "_table_code",
    "_text",
    "_verdict",
    "build_markdown_report",
    "md_code",
    "md_table_code",
    "md_text",
    "md_verdict",
]

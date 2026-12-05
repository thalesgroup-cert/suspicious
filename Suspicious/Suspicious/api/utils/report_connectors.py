"""What the built-in connectors add to the case report: address checks, look-alike and domain-age facts, and Watcher.

Both formats (HTML and Markdown) are built from these rows, so they say the same thing. Everything here is data; escaping is the
job of the renderers. Watcher details (the name of the domain a look-alike imitates, the rating, registrar, takedown state) are
for analysts only, the same rule as the Watcher tab: a reporter who downloads the report gets the sentences.
"""
from __future__ import annotations

from api.utils.report_facts import DetailGroup

URL_EVIDENCE = "Suspicious_URL_Evidence"
LOOKALIKE = "Lookalike_Domain_1_0"
DOMAIN_AGE = "Domain_Age_RDAP_1_0"
WATCHER_DETECTION = "Watcher_Detection_1_0"

MAX_EXTRA_FINDINGS = 3

DETAIL_LABELS = {
    "registrar": "Registrar", "domain_created_at": "Registered", "domain_expiry": "Expires", "ip": "IP address",
    "web_status": "Web status", "takedown_request": "Takedown requested", "legal_team": "With the legal team",
    "blocking_request": "Blocking requested", "udrp_status": "UDRP",
}
KIND_TITLE = {"monitored": "Monitored by Watcher", "legitimate": "Legitimate domain", "detection": "Look-alike detection"}
SOURCE_LABEL = {"url": "Link", "domain": "Domain in the mail", "sender": "Sender"}


def _result(src: dict) -> dict:
    report = src.get("report")
    results = report.get("results") if isinstance(report, dict) else None
    first = results[0] if isinstance(results, list) and results else None
    return first if isinstance(first, dict) else {}


def _named(sources: list[dict], name: str) -> dict | None:
    for src in sources:
        if src.get("name") == name and not src.get("failed"):
            return _result(src) or None
    return None


def _points(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def connector_details(sources: list[dict], *, elevated: bool) -> list[DetailGroup]:
    """Detail tables for the built-in connectors that reported on an indicator."""
    groups: list[DetailGroup] = []
    ev = _named(sources, URL_EVIDENCE)
    if ev and ev.get("facts"):
        note = " (recorded, not counted in the verdict yet)" if ev.get("mode") == "log" else ""
        rows = [("Total", f"{_points(ev.get('points'))} points{note}")]
        rows += [(str(f.get("reason") or f.get("key") or ""), f"{_points(f.get('points'))} points")
                 for f in ev["facts"] if isinstance(f, dict)]
        groups.append(DetailGroup("Address checks", rows))
    look = _named(sources, LOOKALIKE)
    if look and look.get("company_domain"):
        groups.append(DetailGroup("Look-alike of our domains",
                                  [("Imitates", str(look["company_domain"])), ("Kind", str(look.get("kind") or ""))]))
    age = _named(sources, DOMAIN_AGE)
    if age and age.get("registered"):
        groups.append(DetailGroup("Domain age", [("Registered", str(age["registered"])), ("Age", f"{age.get('days')} days")]))
    det = _named(sources, WATCHER_DETECTION)
    if det:
        rows = [("Status", str(det.get("status") or "")), ("Detected by", str(det.get("source") or ""))]
        if elevated and det.get("imitates"):
            rows.append(("Imitates", str(det["imitates"])))
        rows.append(("Counts in the verdict", "Yes" if det.get("counts") else "No, recorded only"))
        groups.append(DetailGroup("Watcher detection", rows))
    return groups


def connector_findings(sources: list[dict]) -> list[str]:
    """One-line findings from the same connectors, for the key findings and the table."""
    out: list[str] = []
    det = _named(sources, WATCHER_DETECTION)
    if det and det.get("status") == "confirmed":
        out.append("Watcher has confirmed this domain as a look-alike of one of ours")
    look = _named(sources, LOOKALIKE)
    if look and look.get("company_domain"):
        out.append(f"Imitates our domain {look['company_domain']} ({look.get('kind') or 'look-alike'})")
    age = _named(sources, DOMAIN_AGE)
    if age and age.get("threat") == "young domain":
        out.append(f"Domain registered {age.get('days')} days ago")
    ev = _named(sources, URL_EVIDENCE)
    if ev and ev.get("facts"):
        top = max((f for f in ev["facts"] if isinstance(f, dict)), key=lambda f: _points(f.get("points")), default=None)
        if top and top.get("reason"):
            out.append(f"Address checks: {top['reason']}")
    return out[:MAX_EXTRA_FINDINGS]


def _fact_rows(fact: dict) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    if fact.get("kind") == "monitored":
        rating = fact.get("rating")
        rows.append(("Rating", f"{rating}: {fact.get('rating_label', '')}" if rating else "Not rated"))
        for key, value in (fact.get("details") or {}).items():
            rows.append((DETAIL_LABELS.get(key, key), "Yes" if value is True else str(value)))
    elif fact.get("kind") == "detection":
        rows.append(("Status", str(fact.get("status") or "")))
        if fact.get("source"):
            rows.append(("Detected by", str(fact["source"])))
        if fact.get("corporate"):
            rows.append(("Imitates", str(fact["corporate"])))
    return rows


def watcher_section(case, request) -> dict | None:
    """The domains of the case Watcher knows, for the report: ``{"elevated", "indicators": [...]}``, or None.

    Same data and the same split as the Watcher tab (``api.utils.domain_context``): sentences for everyone, details for analysts."""
    if request is None:
        return None
    from api.serializers.submissions import SubmissionDetailsSerializer
    from api.utils.domain_context import domain_context_for

    ctx = domain_context_for(case, request, SubmissionDetailsSerializer().get_url_artifacts(case))
    if not ctx["enabled"] or not ctx["indicators"]:
        return None
    indicators = []
    for ind in ctx["indicators"]:
        groups = [DetailGroup(KIND_TITLE.get(f.get("kind"), "Watcher"), rows)
                  for f in ind.get("details") or [] if (rows := _fact_rows(f))]
        indicators.append({
            "domain": ind["domain"], "lines": list(ind["lines"]), "groups": groups,
            "sources": [{"label": SOURCE_LABEL.get(s["kind"], s["kind"]), "value": s["value"]} for s in ind["sources"]],
        })
    return {"elevated": ctx["elevated"], "indicators": indicators}

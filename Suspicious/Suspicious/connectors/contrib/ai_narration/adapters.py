"""Turns a real Case's already-computed verdict into the dict shape
score_process.scoring.narration.{verdict_lock,prompt} expect. Never
re-derives the verdict -- reads only fields the scoring engines already
wrote."""
from __future__ import annotations

import re

from case_handler.models import Case

_KNOWN_BANDS = ("Safe", "Suspicious", "Dangerous", "Inconclusive")
_MAX_REPORTS = 20
_MAX_TAXONOMIES = 8
_EMAIL_RX = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_BAND_TOKEN_RX = re.compile(r"(?:^|(?<=[_\-\s]))(?:safe|inconclusive|suspicious|dangerous)(?=[_\-\s]|$)[_\-\s]*",
                            re.IGNORECASE)
# The abuse contact of a host is not evidence about the mail; the model read it as an abuse finding.
_LEFT_OUT_PREFIXES = ("Abuse_Finder",)
# Auth values the model read both ways ("none" as failed or as valid; "SPF ok" as a passed check).
_HEADER_NO_RESULT = "no result in the mail headers"
_TAG_WORDING = {
    **{("MailHeaderAnalyzer", p, "none"): _HEADER_NO_RESULT for p in ("SPF", "DKIM", "DMARC")},
    ("DomainMailSPF_DMARC", "SPF", "yes"): "domain publishes an SPF record",
    ("DomainMailSPF_DMARC", "SPF", "no"): "domain publishes no SPF record",
    ("DomainMailSPF_DMARC", "DMARC", "yes"): "domain publishes a DMARC record",
    ("DomainMailSPF_DMARC", "DMARC", "no"): "domain publishes no DMARC record",
}
_DOMAIN_AUTH_CATEGORY_RX = re.compile(r"\b(SPF|DMARC) (ok|missing/invalid)\b")


def _no_email(value) -> str:
    return _EMAIL_RX.sub("[email]", str(value or ""))


def _prompt_name(name: str) -> str:
    return _BAND_TOKEN_RX.sub("", _no_email(name)).strip("_- ") or "analyzer"


def _taxonomy_summary(taxonomy) -> str:
    """A few "namespace:predicate=value" tags of an analyzer's taxonomy; nothing else of its report."""
    items = taxonomy.get("taxonomies") if isinstance(taxonomy, dict) else taxonomy
    tags = []
    for t in (items or [])[:_MAX_TAXONOMIES]:
        if isinstance(t, dict):
            ns, pred, value = t.get("namespace", ""), t.get("predicate", ""), t.get("value", "")
            value = _TAG_WORDING.get((ns, pred, str(value).lower()), value)
            tags.append(f"{ns}:{pred}={value}")
    return "; ".join(tags)


def _category(report) -> str:
    category = _no_email(report.category)
    if report.analyzer.name.startswith("DomainMailSPFDMARC"):
        category = _DOMAIN_AUTH_CATEGORY_RX.sub(
            lambda m: f"domain publishes {'a valid' if m[2] == 'ok' else 'no valid'} {m[1]} record", category)
    return category


def analyzer_reports_for_prompt(case: Case) -> list[dict]:
    """Deduped, capped, allow-listed analyzer findings ready for build_prompt: name, level, category and a few
    taxonomy tags, e-mail addresses replaced by "[email]" and band words dropped from the analyzer name (the
    model echoes names, and the lock would read "Suspicious_..." as a band). Abuse_Finder is left out and the
    SPF/DKIM/DMARC values are worded so they cannot read as a passed check. The raw ``report_full`` is never
    passed on (it carries text an attacker wrote); build_prompt cleans and fences these strings. Shared by the
    manual test_ai_narration command and the on_case_finalised hook."""
    from api.utils.analyzer_reports import reports_for_case
    from api.views.investigations import _dedup_analyzer_reports

    kept = [r for r in _dedup_analyzer_reports(reports_for_case(case))
            if not r.analyzer.name.startswith(_LEFT_OUT_PREFIXES)]
    deduped = kept[:_MAX_REPORTS]
    return [
        {
            "analyzer": _prompt_name(r.analyzer.name),
            "level": _no_email(r.level),
            "category": _category(r),
            "summary": _no_email(_taxonomy_summary(r.report_taxonomy)),
            # Its level reads "info", like a clean result. Only the case question box shows this key.
            **({"status": "failed, gave no result"} if r.status == "Failure" else {}),
        }
        for r in deduped
    ]


def case_to_verdict_dict(case: Case) -> dict:
    if case.results not in _KNOWN_BANDS:
        raise ValueError(
            f"case {case.pk} has band {case.results!r}, which the narration "
            f"lock does not model (only {_KNOWN_BANDS}) -- cannot safely narrate"
        )
    rule = "unknown"
    if case.verdict_explanation:
        rule = case.verdict_explanation.get("decisive_rule", "unknown")
    return {
        "band": case.results,
        "score": case.final_score,
        "confidence": case.final_confidence,
        "rule": rule,
    }


def verdict_key(case) -> list:
    """The verdict a stored narration was written for: [results, final_score, rounded confidence]
    (JSON-friendly). A narration stored with an older, shorter key reads as stale."""
    return [str(case.results), case.final_score, round(case.final_confidence or 0)]


def current_narration(case) -> dict | None:
    """``case.narration`` while it still describes the case's verdict; None once the verdict changed
    (analyst override, re-analysis) or when there is none. Every reader goes through this."""
    stored = getattr(case, "narration", None)
    if isinstance(stored, dict) and stored.get("text") and stored.get("verdict") == verdict_key(case):
        return stored
    return None


def public_narration(case) -> dict | None:
    """What the API shows of the current narration: text, model and time."""
    stored = current_narration(case)
    if stored is None:
        return None
    return {"text": stored["text"], "model": stored.get("model") or "", "generated_at": stored.get("generated_at") or ""}

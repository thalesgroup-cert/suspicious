"""Turns a real Case's already-computed verdict into the dict shape
score_process.scoring.narration.{verdict_lock,prompt} expect. Never
re-derives the verdict -- reads only fields the scoring engines already
wrote."""
from __future__ import annotations

from case_handler.models import Case

_KNOWN_BANDS = ("Safe", "Suspicious", "Dangerous", "Inconclusive")
_MAX_REPORTS = 20
_MAX_TAXONOMIES = 8


def _taxonomy_summary(taxonomy) -> str:
    """A few "namespace:predicate=value" tags of an analyzer's taxonomy; nothing else of its report."""
    items = taxonomy.get("taxonomies") if isinstance(taxonomy, dict) else taxonomy
    tags = []
    for t in (items or [])[:_MAX_TAXONOMIES]:
        if isinstance(t, dict):
            tags.append(f"{t.get('namespace', '')}:{t.get('predicate', '')}={t.get('value', '')}")
    return "; ".join(tags)


def analyzer_reports_for_prompt(case: Case) -> list[dict]:
    """Deduped, capped, allow-listed analyzer findings ready for build_prompt: name, level, category and a few
    taxonomy tags. The raw ``report_full`` is never passed on (it carries text an attacker wrote); build_prompt
    cleans and fences these strings. Shared by the manual test_ai_narration command and the on_case_finalised hook."""
    from api.utils.analyzer_reports import reports_for_case
    from api.views.investigations import _dedup_analyzer_reports

    deduped = _dedup_analyzer_reports(reports_for_case(case))[:_MAX_REPORTS]
    return [
        {
            "analyzer": r.analyzer.name,
            "level": r.level,
            "category": r.category or "",
            "summary": _taxonomy_summary(r.report_taxonomy),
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

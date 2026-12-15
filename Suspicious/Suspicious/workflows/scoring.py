"""The verdict of a run, from the facts and the votes the checks gathered. Pure: it never reads the mail.

Points are the message's facts plus, for each kind of item (link, domain, attachment), the worst single item: three
hundred links in a newsletter weigh as much as the worst one, not three hundred times as much.
"""
from __future__ import annotations

from dataclasses import dataclass

from score_process.scoring.observable_engine import score_observable
from score_process.scoring.sources import SourceVerdict

from .facts import Fact, _clip, total

DANGEROUS_POINTS = 15
SUSPICIOUS_POINTS = 6
INCONCLUSIVE_SCORE = 5


@dataclass(frozen=True)
class RunInput:
    deny_reason: str
    sender_proven: bool
    message_facts: list[Fact]
    item_facts: dict[tuple[str, str], list[Fact]]  # (type, label); type is link, domain or attachment
    item_sources: dict[tuple[str, str], list[SourceVerdict]]
    unsatisfied: list[str]  # labels of required checks that failed or were skipped
    planned: int
    answered: int


@dataclass(frozen=True)
class RunVerdict:
    level: str
    score: float
    confidence: int
    points: int
    rule: str
    reason: str


def _points(data: RunInput) -> int:
    worst: dict[str, int] = {}
    for (kind, _), facts in data.item_facts.items():
        worst[kind] = max(worst.get(kind, 0), total(facts))
    return total(data.message_facts) + sum(worst.values())


def _score(level: str, points: int) -> int:
    if level == "Dangerous":
        return min(10, 8 + max(0, points - DANGEROUS_POINTS) // 5)
    if level == "Suspicious":
        return min(7, 5 + max(0, points - SUSPICIOUS_POINTS) // 3)
    if level == "Safe":
        return min(4, points)
    return INCONCLUSIVE_SCORE


def score_run(data: RunInput) -> RunVerdict:
    points = _points(data)
    confidence = min(100, round(100 * data.answered / data.planned)) if data.planned > 0 else 0

    def verdict(level: str, rule: str, reason: str) -> RunVerdict:
        return RunVerdict(level, _score(level, points), confidence, points, rule, reason)

    if data.deny_reason:
        return RunVerdict("Dangerous", 10, 100, points, "deny-listed", f"On a deny list: {_clip(data.deny_reason)}")
    bands = {key: score_observable(sources).band for key, sources in data.item_sources.items()}
    dangerous = next((key for key, band in bands.items() if band == "Dangerous"), None)
    if dangerous:
        return verdict("Dangerous", "item-dangerous", f"The sources agree that {dangerous[0]} {_clip(dangerous[1])} is dangerous.")
    if points >= DANGEROUS_POINTS:
        return verdict("Dangerous", "points-dangerous", f"The facts add up to {points} points.")
    suspicious = next((key for key, band in bands.items() if band == "Suspicious"), None)
    if suspicious and points < SUSPICIOUS_POINTS:
        return verdict("Suspicious", "item-suspicious", f"A source flags {suspicious[0]} {_clip(suspicious[1])}.")
    if points >= SUSPICIOUS_POINTS:
        return verdict("Suspicious", "points-suspicious", f"The facts add up to {points} points.")
    if data.unsatisfied:
        return verdict("Inconclusive", "not-checked", f"A required check did not answer: {', '.join(data.unsatisfied)}.")
    if data.sender_proven:
        return verdict("Safe", "sender-proven", "The sender is proven and nothing suspicious was found.")
    return verdict("Inconclusive", "nothing-found", "Nothing suspicious found, sender not proven.")

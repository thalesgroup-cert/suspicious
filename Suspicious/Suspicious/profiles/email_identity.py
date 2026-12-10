"""One definition of "the same address".

The same person can write from more than one domain: a login on ``au.example.com``, mail from ``example.com.au``. Every place
that looks a user up or creates one by address goes through ``normalize_email``, so both addresses name the same account.

``email.domain_aliases`` in settings.json maps an alias domain to its canonical one, for example
``{"meridiangroup.com.au": "au.meridiangroup.com"}``. Only the exact domain is mapped, never a subdomain or a suffix, and an
alias must point straight at a canonical domain (no chains, no cycles). The local part is lower-cased: no mail system in use
here tells ``Tom.Mehan`` from ``tom.mehan``, and the database collation does not either."""
from __future__ import annotations

import logging

logger = logging.getLogger(__name__)

_WARNED: set[str] = set()  # bad entries already reported, so a call per mail does not repeat the warning


def _clean(value) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def _problem(domain: str, canonical: str) -> str | None:
    for name, d in (("alias", domain), ("canonical", canonical)):
        if not d:
            return f"empty {name} domain"
        if any(c in d for c in "@/ \t"):
            return f"{name} domain {d!r} is not a bare domain"
    if domain == canonical:
        return "a domain cannot alias itself"
    return None


def check_aliases(mapping) -> tuple[dict[str, str], list[str]]:
    """The usable entries of ``mapping`` and a message for each unusable one. A chain (an alias that is also a target) or a
    cycle is unusable in every entry it touches, because it is not clear which end is meant."""
    if not isinstance(mapping, dict):
        return {}, ([] if mapping in (None, "") else [f"domain_aliases must be a mapping, not {type(mapping).__name__}"])
    entries = {_clean(k): _clean(v) for k, v in mapping.items()}
    problems = [f"{k!r}: {p}" for k, v in entries.items() if (p := _problem(k, v))]
    bad = {k for k, v in entries.items() if _problem(k, v)}
    ends = {k for k in entries if k not in bad} & {v for k, v in entries.items() if k not in bad}  # both an alias and a target
    for k, v in entries.items():
        if k not in bad and (k in ends or v in ends):
            bad.add(k)
            problems.append(f"{k!r}: {k} -> {v} is part of a chain or a cycle; point every alias straight at the canonical domain")
    return {k: v for k, v in entries.items() if k not in bad}, problems


def validate_aliases(mapping) -> dict[str, str]:
    """``check_aliases`` for the configuration schema: any problem is an error, so a bad map stops the start."""
    good, problems = check_aliases(mapping)
    if problems:
        raise ValueError("email.domain_aliases: " + "; ".join(problems))
    return good


def domain_aliases() -> dict[str, str]:
    """The usable alias map from the settings. A bad entry is logged once and ignored: a typo must not stop mail from being read."""
    from settings.config import get_section

    section = get_section("email")
    good, problems = check_aliases(section.get("domain_aliases") if isinstance(section, dict) else None)
    for message in problems:
        if message not in _WARNED:
            _WARNED.add(message)
            logger.warning("email.domain_aliases ignored an entry: %s", message)
    return good


def normalize_email(address) -> str:
    """Lower case, trimmed, with an aliased domain replaced by its canonical one. Anything that is not an address (an employee
    id, an empty value) comes back lower-cased and trimmed, never as an error."""
    text = address.strip().lower() if isinstance(address, str) else ""
    local, at, domain = text.rpartition("@")
    if not at:
        return text
    return f"{local}@{domain_aliases().get(domain, domain)}"


def same_address(a, b) -> bool:
    return bool(a and b) and normalize_email(a) == normalize_email(b)

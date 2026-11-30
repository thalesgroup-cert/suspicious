"""Phishing exercises: a case that refers to a domain of the campaign list (the authorised simulation domains,
Settings > Campaign domains) is an exercise, so the KPIs can report it apart from real threats.

The tag is set by the scoring path (``tag_exercise``) and can be decided by an analyst (``set_exercise``); an analyst's
choice is never overridden. Matching is on the domain or any of its subdomains, never on a look-alike: ``sim.test``
matches ``a.sim.test`` and not ``evil-sim.test`` or ``sim.test.evil.tld``, and credentials in a URL
(``https://sim.test@evil.tld/``) do not change the host."""
from __future__ import annotations

from email.utils import parseaddr
from urllib.parse import urlsplit

AUTO, ANALYST = "auto", "analyst"


def _host(address: str | None) -> str:
    value = (address or "").strip()
    if "//" not in value:
        value = "//" + value
    try:
        return (urlsplit(value).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _sender_domain(mail_from: str | None) -> str:
    address = parseaddr(mail_from or "")[1]
    return address.rsplit("@", 1)[1].lower().rstrip(".") if "@" in address else ""


def case_domains(case) -> set[str]:
    """Every domain the case refers to: the sender, the URL hosts, the domains and mail addresses of a mail, and
    the URLs and domains of an observable group or a single indicator."""
    from mail_feeder.models import ArtifactIsDomain, ArtifactIsMailAddress, ArtifactIsUrl

    found: set[str] = set()
    mail = getattr(case.fileOrMail, "mail", None) if case.fileOrMail_id else None
    if mail is not None:
        found.add(_sender_domain(mail.mail_from))
        found.update(_host(a) for a in ArtifactIsUrl.objects.filter(artifact__mail=mail).values_list("url__address", flat=True))
        found.update((v or "").lower().rstrip(".") for v in
                     ArtifactIsDomain.objects.filter(artifact__mail=mail).values_list("domain__value", flat=True))
        found.update(_sender_domain(a) for a in
                     ArtifactIsMailAddress.objects.filter(artifact__mail=mail).values_list("mail_address__address", flat=True))
    if case.observable_group_id:
        from case_handler.models import ObservableGroupArtifact

        rows = ObservableGroupArtifact.objects.filter(group_id=case.observable_group_id)
        found.update(_host(a) for a in rows.exclude(url=None).values_list("url__address", flat=True))
        found.update((v or "").lower().rstrip(".") for v in rows.exclude(domain=None).values_list("domain__value", flat=True))
    if case.nonFileIocs_id and getattr(case.nonFileIocs, "url_id", None):
        found.add(_host(case.nonFileIocs.url.address))
    found.discard("")
    return found


def campaign_domains() -> list[str]:
    from settings.models import CampaignDomainAllowList

    values = CampaignDomainAllowList.objects.values_list("domain__value", flat=True)
    return sorted({v.strip().lower().rstrip(".") for v in values if v})


def matching_domain(domains: set[str], campaign: list[str]) -> str:
    """The campaign domain the case refers to ("" for none): equal to one of the case's domains or a parent of it."""
    for c in campaign:
        if any(d == c or d.endswith("." + c) for d in domains):
            return c
    return ""


def _store(case, is_exercise: bool, domain: str, source: str) -> None:
    if (case.is_exercise, case.exercise_domain, case.exercise_source) == (is_exercise, domain, source):
        return
    case.is_exercise, case.exercise_domain, case.exercise_source = is_exercise, domain, source
    case.save(update_fields=["is_exercise", "exercise_domain", "exercise_source"])


def tag_exercise(case) -> None:
    """The automatic rule. A case an analyst decided on is left alone."""
    if case.exercise_source == ANALYST:
        return
    campaign = campaign_domains()
    domain = matching_domain(case_domains(case), campaign) if campaign else ""
    _store(case, bool(domain), domain, AUTO if domain else "")


def set_exercise(case, value: bool | None, user=None) -> None:
    """An analyst's decision: True or False is final; None hands the case back to the automatic rule."""
    if value is None:
        case.exercise_source = ""  # no longer an analyst decision
        tag_exercise(case)
        if not case.exercise_source:
            _store(case, False, "", "")
        return
    _store(case, bool(value), "", ANALYST)

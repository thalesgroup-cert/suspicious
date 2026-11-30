"""Pattern watch: tell the SOC when a finalised submission contains a pattern from a watch rule."""
from __future__ import annotations

import html
import logging

from case_handler.models import Case
from connectors.base import (
    EVENT_CASE_FINALISED,
    ConfigField,
    Connector,
    ConnectorManifest,
    HealthStatus,
)

from .matcher import case_texts, match_rule

logger = logging.getLogger("connectors.contrib.pattern_watch")


def _recipients(config) -> list[str]:
    return [a.strip() for a in str(config.get("recipients") or "").replace(";", ",").split(",") if a.strip()]


class PatternWatchConnector(Connector):
    manifest = ConnectorManifest(
        name="pattern_watch",
        version="1.0.0",
        author="Thales CERT",
        category="Notifications",
        description="Match the watch rules (Settings > Watch rules) against each finalised case. A hit is "
                    "shown on the case and mailed once to the recipients; it never changes the verdict.",
        config_schema=(
            ConfigField("recipients", "str", help="SOC addresses to mail on a hit, comma-separated. "
                                                  "Empty: hits are recorded on the case but nobody is mailed."),
        ),
        events=(EVENT_CASE_FINALISED,),
        enabled_by_default=False,
    )

    def health_check(self) -> HealthStatus:
        from settings.models import WatchRule

        rules = WatchRule.objects.filter(enabled=True).count()
        if not _recipients(self.config):
            return HealthStatus(ok=True, detail=f"{rules} active rule(s); no recipients, hits are recorded only")
        return HealthStatus(ok=True, detail=f"{rules} active rule(s)")

    def on_case_finalised(self, event) -> None:
        from settings.models import CaseWatchHit, WatchRule

        rules = list(WatchRule.objects.filter(enabled=True))
        if not rules:
            return
        case = Case.objects.select_related("fileOrMail__mail__mail_body", "nonFileIocs", "observable_group").get(pk=event.case_id)
        texts = case_texts(case)
        for rule in rules:
            found = match_rule(rule, texts)
            if found:
                CaseWatchHit.objects.get_or_create(
                    case=case, rule_name=rule.name,
                    defaults={"rule": rule, "field": found[0], "excerpt": found[1]},
                )
        pending = list(CaseWatchHit.objects.filter(case=case, alerted=False).order_by("id"))
        if pending and self._alert(case, [(h.rule_name, h.field, h.excerpt) for h in pending]):
            CaseWatchHit.objects.filter(pk__in=[h.pk for h in pending]).update(alerted=True)

    def _alert(self, case, hits) -> bool:
        """Mail the hits; True once every recipient got it. No recipients: nothing sent, False."""
        to = _recipients(self.config)
        if not to:
            return False
        from score_process.score_utils.send_mail.send_email_service import SendMailService
        from settings.config import get_section

        smtp = get_section("email.smtp") or {}
        sender = (get_section("branding") or {}).get("contact_email", "")
        rows = "".join(
            f"<li><b>{html.escape(name)}</b> in {html.escape(field)}: <code>{html.escape(excerpt)}</code></li>"
            for name, field, excerpt in hits
        )
        names = ", ".join(n for n, _, _ in hits)
        body = (f"<p>Case #{case.id} matches {len(hits)} watch rule(s).</p><ul>{rows}</ul>"
                f"<p>The verdict is unchanged. Open the case in Suspicious to review it.</p>")
        errors = []
        for addr in to:
            try:
                SendMailService.send_html(smtp, sender=sender, recipient=addr,
                                          subject=f"[Suspicious] Watch rule hit on case #{case.id}: {names}"[:200], html=body)
            except Exception as exc:  # noqa: BLE001
                logger.error("watch alert for case %s to %s failed: %s", case.id, addr, type(exc).__name__)
                errors.append(exc)
        if errors:
            raise RuntimeError(f"{len(errors)} of {len(to)} watch alert(s) failed for case {case.id}") from errors[0]
        return True

import logging

from django.contrib.auth.models import User
from django.db import transaction
from django.utils import timezone

from dashboard.models import UserCasesMonthlyStats
from connectors.contrib.thehive.challenge import ChallengeToTheHiveService
from connectors.contrib.thehive.ready import thehive_ready
from tasp.services.challenge_triage import triage

logger = logging.getLogger(__name__)


def _load_mail_config() -> dict:
    from settings.config import get_section
    return get_section("email")


def get_submissions_url() -> str:
    return _load_mail_config().get("links", {}).get("submissions", "/submissions/")


class CaseChallengeService:
    def __init__(self, case, logger, challenger=None):
        self.case = case
        self.logger = logger
        # Who pressed the button: the reporter, or a CISO acting for them.
        self.challenger = challenger or case.reporter

    def _on_behalf(self) -> str:
        return "" if self.challenger.pk == self.case.reporter_id else f" on behalf of {self.case.reporter.username}"

    def validate(self):
        if self.case.is_challenged or self.case.status == "Challenged":
            raise ValueError("Case already challenged")

    def mark_challenged(self, proposed: str = "", reason: str = ""):
        """Mark the case, keep the reporter's proposal and reason, and put the
        challenge on the case timeline, all or nothing. A second challenge of
        the same case (double submit, two tabs) is refused under the row lock."""
        from case_handler.lifecycle import LifecycleState, transition
        from case_handler.models import Case, CaseComment

        with transaction.atomic():
            fresh = Case.objects.select_for_update().get(pk=self.case.pk)
            if fresh.is_challenged or fresh.status == "Challenged":
                raise ValueError("Case already challenged")
            was = self.case.results
            self.case.is_challenged = True
            self.case.challenge_proposed_result = proposed
            self.case.challenge_reason = reason
            self.case.save(update_fields=["is_challenged", "challenge_proposed_result", "challenge_reason"])
            if self.case.lifecycle_state == LifecycleState.FINALIZED:
                transition(self.case, LifecycleState.CONTESTED)
            else:
                self.case.status = "Challenged"
                self.case.save(update_fields=["status"])
            CaseComment.objects.create(case=self.case, author=self.challenger,
                                       body=self._timeline_body(was, proposed, reason))
        self._record_proposal(proposed)

    def _timeline_body(self, was: str, proposed: str, reason: str) -> str:
        body = f"Challenged the {was} verdict{self._on_behalf()}"
        body += f", proposing {proposed}" if proposed else ""
        return body + (f": {reason}" if reason else ".")

    def _notify_header(self) -> str:
        mail_header = f"Case ID {self.case.id} challenged by {self.challenger.username}{self._on_behalf()}"
        proposed = getattr(self.case, "challenge_proposed_result", "")
        if proposed:
            mail_header += f" (reporter says it should be {proposed})"
            reason = getattr(self.case, "challenge_reason", "")
            if reason:
                mail_header += f" (reason: {reason})"
        return mail_header

    def _record_proposal(self, proposed: str) -> None:
        """The reporter's proposal in the label ledger; never fails the challenge. Runs after the
        challenge's own atomic block but possibly inside a caller's (the token view), so in its own
        savepoint: a DB error rolls back the ledger write only."""
        from ai_model import ledger
        try:
            with transaction.atomic():
                if proposed and ledger.enabled():
                    ledger.record_challenge(self.case, proposed)
        except Exception as exc:  # noqa: BLE001 -- the ledger is provenance, the challenge is saved
            logger.warning("label ledger challenge row not written for case %s: %s", self.case.pk,
                           type(exc).__name__)

    def update_user_stats(self):
        _update_case_challenge_stats(self.case.reporter)

    # A subclass whose alert must always go out (hypercare) sets this False: triage may only advise on a
    # reporter's own challenge.
    use_triage = True

    def notify(self):
        try:
            row = triage(self.case) if self.use_triage else None
        except Exception as exc:  # noqa: BLE001 -- triage is advice; a failure alerts as before
            logger.warning("challenge triage failed for case %s: %s", self.case.pk, type(exc).__name__)
            row = None
        if row and row.applied:
            self.logger.info("Challenge for case ID %s left to the analysts (%s); no alert sent",
                             self.case.id, row.reason_code)
            return
        send_to_thehive = thehive_ready()
        mail_header = self._notify_header()
        self.logger.info(
            "Notifying about challenge for case ID %s. Send to TheHive: %s",
            self.case.id,
            send_to_thehive,
        )
        if send_to_thehive:
            from tasp.tasks import push_challenge_to_thehive
            push_challenge_to_thehive.delay(self.case.id, mail_header)
            self.logger.info("Challenge notification to TheHive queued for case ID %s", self.case.id)
        else:
            cert_users = User.objects.filter(groups__name="CERT", is_active=True).exclude(email="")
            failure, told = None, False
            for cert_user in cert_users:
                try:
                    ChallengeToTheHiveService(self.case, cert_user.email, mail_header).send()
                    told = True
                except Exception as exc:  # noqa: BLE001 - one bad address must not stop the others
                    failure = exc
                    self.logger.error("Challenge mail for case ID %s failed for user %s: %s",
                                      self.case.id, cert_user.pk, type(exc).__name__)
            if failure and not told:
                raise failure


HYPERCARE_REASON = "Hypercare: the reporter is on the hypercare list."


class HypercareChallengeService(CaseChallengeService):
    """The automatic challenge of a hypercare reporter's case: same marking and same TheHive or CERT alert as a
    reporter's challenge, but worded as automatic and not counted in the reporter's own challenge statistics."""

    use_triage = False  # the SOC asked to see every case of this reporter: never suppressed as ANALYST

    def _timeline_body(self, was: str, proposed: str, reason: str) -> str:
        return f"Sent to the SOC automatically (hypercare): the {was} verdict is to be reviewed because the reporter is on the hypercare list."

    def _notify_header(self) -> str:
        return f"Case ID {self.case.id} sent by hypercare reporter {self.case.reporter.username}"


def run_hypercare_challenge(case, logger) -> bool:
    """Challenge ``case`` for its hypercare reporter. False when it was already challenged."""
    service = HypercareChallengeService(case, logger)
    try:
        service.validate()
        service.mark_challenged("", HYPERCARE_REASON)
    except ValueError:
        return False
    service.notify()
    return True


def send_challenge_to_thehive(case, mail_header: str) -> None:
    ChallengeToTheHiveService(case, None, mail_header).send_to_thehive()


def run_case_challenge(case, logger, proposed: str = "", reason: str = "") -> None:
    service = CaseChallengeService(case, logger)
    service.validate()
    service.mark_challenged(proposed, reason)
    service.update_user_stats()
    service.notify()


def notify_and_record_challenge(case, logger, challenger=None) -> None:
    """Stats + CERT/TheHive notification for an already-marked challenge.
    Unlike run_case_challenge, does NOT validate/mark: the caller (in-app
    view) has already marked the case, including the proposed verdict."""
    service = CaseChallengeService(case, logger, challenger=challenger)
    service.update_user_stats()
    service.notify()


def _update_case_challenge_stats(user):
    now = timezone.now()
    stats, _ = UserCasesMonthlyStats.objects.get_or_create(
        user=user,
        month=now.strftime("%m"),
        year=now.year,
        defaults={"challenged_cases": 0, "total_cases": 0},
    )
    stats.challenged_cases += 1
    stats.save()

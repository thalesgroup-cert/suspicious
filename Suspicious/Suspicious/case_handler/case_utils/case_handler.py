import logging
import os
import shutil
from uuid import uuid4
from pathlib import Path
from typing import Any, Optional, Tuple, Dict, Union

from cortex_job.models import AnalyzerReport
from case_handler.case_utils.case_creator import CaseCreator
from case_handler.models import Case
from common.mail_limits import NOT_ANALYZED

from hash_process.hash_utils.hash_handler import HashHandler
from file_process.file_utils.file_handler import FileHandler
from ip_process.ip_utils.ip_handler import IPHandler
from url_process.url_utils.url_handler import URLHandler

from case_handler.case_utils.form_handlers.mail.mail_form import MailFormHandler

from settings.allow_lists import is_ip_allow_listed, overrides_allow_list, subdomain_allow_listed
from settings.models import (
    AllowListDomain,
    AllowListFile,
    AllowListFiletype,
    WatcherLegitDomain,
)

logger = logging.getLogger(__name__)

_ARTIFACT_KEYS = (
    "file_instance", "mail_instance", "ip_instance", "url_instance", "hash_instance",
)

TAG_STATUS_TODO = "To Do_User"
TAG_KEY_STATUS = "Status"
TAG_RESEND = "to_resend"

DEFAULT_CASE_BASE_PATH = Path("/app/case")
TEMP_DIR = Path("/app/submissions")


class CaseHandler:
    """
    Orchestrates processing of file, URL, IP, hash, and mail inputs,
    including allow_listing, analysis, and case creation.
    """

    def __init__(
        self,
        request,
        file_form,
        url_form,
        other_form,
        base_case_path: Union[str, Path] = DEFAULT_CASE_BASE_PATH,
    ):
        self.request = request
        self.file_form = file_form
        self.url_form = url_form
        self.other_form = other_form
        self.base_case_path = Path(base_case_path)
        self.pending_dispatch_intents: list[tuple[Any, str]] = []
        self._adopted_case_pk = None

    def validate_forms(self) -> Dict[str, Optional[object]]:
        """
        Validate all forms and dispatch to handlers accordingly.
        Returns instances of each processed item along with allow_listing status.
        """
        result = dict(
            file_instance=None,
            mail_instance=None,
            ip_instance=None,
            url_instance=None,
            hash_instance=None,
            allow_listed=False,
            allow_reason="",
        )

        if self.file_form.is_valid():
            file = self.file_form.cleaned_data.get("file")
            if file and file.name.lower().endswith((".eml", ".msg")):
                result["mail_instance"] = MailFormHandler(
                    self.request.user, base_path=self.base_case_path
                ).handle(file)
            else:
                fi, hi, wl, reason = self._handle_file_form(result["allow_listed"])
                result.update(file_instance=fi, hash_instance=hi, allow_listed=wl, allow_reason=reason or result["allow_reason"])

        if self.url_form.is_valid():
            ui, wl, reason = self._handle_url_form(result["allow_listed"])
            result.update(url_instance=ui, allow_listed=wl, allow_reason=reason or result["allow_reason"])

        if self.other_form.is_valid():
            ii, hi, wl, reason = self._handle_other_form(result["allow_listed"])
            result.update(ip_instance=ii, hash_instance=hi, allow_listed=wl, allow_reason=reason or result["allow_reason"])

        return result

    def _handle_file_form(self, allow_listed: bool) -> Tuple[Optional[object], Optional[object], bool, str]:
        """
        Process non-email file input: scanning, hashing, allow_listing or analysis.
        """
        file = self.file_form.cleaned_data.get("file")
        if not file:
            return None, None, allow_listed, ""

        try:
            file_inst, hash_inst = FileHandler.handle_file(mail=self._keep_upload(file))
            if not file_inst or not hash_inst:
                return file_inst, hash_inst, allow_listed, ""

            if AllowListFile.objects.filter(linked_file_hash=hash_inst).exists():
                self._allow_list_file(file_inst, hash_inst)
                return file_inst, hash_inst, True, "File hash is allow-listed."

            if AllowListFiletype.objects.filter(filetype=file_inst.filetype).exists():
                self._allow_list_file(file_inst, hash_inst)
                return file_inst, hash_inst, True, f"File type '{file_inst.filetype}' is allow-listed."

            self._launch_analysis(file_inst, hash_inst, data_type="file")
            return file_inst, hash_inst, False, ""

        except Exception:
            logger.exception("Error processing file form")
            return None, None, allow_listed, ""

    def _keep_upload(self, file) -> str:
        """Copy the upload to the case directory the worker shares: the analyzers start there, after the
        request has ended and Django has deleted its temporary file."""
        directory = self.base_case_path / "files" / uuid4().hex
        directory.mkdir(parents=True)
        return str(shutil.copy(file.temporary_file_path(), directory / os.path.basename(file.name)))

    def _allow_list_file(self, file_inst, hash_inst):
        file_inst.update_allow_listed()
        hash_inst.update_allow_listed()
        logger.info("File and hash marked as allow_listed.")

    def _handle_url_form(self, allow_listed: bool) -> Tuple[Optional[object], bool, str]:
        """
        Process URL submission: parse, check allow_list, or analyze.
        """
        url = self.url_form.cleaned_data.get("url")
        if not url:
            return None, allow_listed, ""

        try:
            url_inst, domain = URLHandler().handle_url(url)
            if url_inst and domain:
                listed = (AllowListDomain.objects.filter(domain=domain).exists()
                          or WatcherLegitDomain.objects.filter(domain=domain).exists()
                          or subdomain_allow_listed(domain.value))
                if not listed or overrides_allow_list(domain):
                    self._launch_analysis(url_inst, None, data_type="url")
                    return url_inst, False, ""
                url_inst.update_allow_listed()
                return url_inst, True, f"Domain '{domain}' is allow-listed."
        except Exception:
            logger.exception("Error processing URL form")
        return None, allow_listed, ""

    def _handle_other_form(self, allow_listed: bool) -> Tuple[Optional[object], Optional[object], bool, str]:
        """
        Process IP or hash input depending on format.
        """
        other = self.other_form.cleaned_data.get("other")
        if not other:
            return None, None, allow_listed, ""

        try:
            is_ip = IPHandler().validate_ip(other)
            is_hash = HashHandler().validate_hash(other)
            if is_ip:
                ip_inst = IPHandler().handle_ip(other)
                if ip_inst:
                    if is_ip_allow_listed(ip_inst.address):
                        ip_inst.update_allow_listed()
                        return ip_inst, None, True, f"IP '{ip_inst.address}' is allow-listed."
                    self._launch_analysis(ip_inst, ip_inst, data_type="ip")
                return ip_inst, None, allow_listed, ""

            if is_hash:
                hash_inst = HashHandler().handle_hash(other)
                if hash_inst:
                    if AllowListFile.objects.filter(linked_file_hash=hash_inst).exists():
                        hash_inst.update_allow_listed()
                        return None, hash_inst, True, "File hash is allow-listed."
                    self._launch_analysis(hash_inst, None, data_type="hash")
                return None, hash_inst, False, ""

        except Exception:
            logger.exception("Error processing other form")
        return None, None, allow_listed, ""

    def handle_case(
        self,
        file_inst=None,
        ip_inst=None,
        url_inst=None,
        hash_inst=None,
        allow_listed=False,
        allow_reason="",
        mail_inst=None,
        external_ref="",
    ):
        """
        Create a case in the system using user and provided instances.
        """
        ctx = dict(
            file_instance=file_inst,
            mail_instance=mail_inst,
            ip_instance=ip_inst,
            url_instance=url_inst,
            hash_instance=hash_inst,
            allow_listed=allow_listed,
            allow_reason=allow_reason,
        )
        logger.debug("Creating case with: %s", ctx)
        # Nothing was produced (e.g. the mail could not be stored). A Case with no
        # artifact has no type, gets no analyzers and ends up "Failure", so report
        # the submission as failed instead of leaving that phantom case behind.
        if not any(ctx[k] for k in _ARTIFACT_KEYS):
            logger.error("No artifact produced for this submission; not creating a case")
            return None
        description = ""
        if self.file_form.is_valid():
            description = self.file_form.cleaned_data.get("context") or description
        if self.url_form.is_valid():
            description = self.url_form.cleaned_data.get("context") or description
        if self.other_form.is_valid():
            description = self.other_form.cleaned_data.get("context") or description
        try:
            case = self._case_for_mail(mail_inst)
            if case is not None:
                return self._adopt_mail_case(case, description, external_ref)
            case = CaseCreator(self.request.user).create_case(
                description=description, reporter_context=description,
                external_ref=external_ref, **ctx,
            )
            logger.info("Case created: %s", case)
            return case
        except Exception:
            logger.exception("Failed to create case")
            return None

    @staticmethod
    def _case_for_mail(mail_inst):
        """The case the mail pipeline already opened for this mail, if any.

        The upload goes through the same pipeline as the IMAP feeder, which
        creates the case and launches its analyzers; a second case for the
        same mail would be an empty shell that finalises as Safe at once.
        """
        if mail_inst is None:
            return None
        return Case.objects.filter(fileOrMail__mail=mail_inst).order_by("id").first()

    def _adopt_mail_case(self, case, description, external_ref):
        case.reporter = self.request.user
        case.reporter_context = description
        case.external_ref = external_ref or ""
        if description and case.description != NOT_ANALYZED:
            case.description = description
        case.save(update_fields=["reporter", "reporter_context", "external_ref", "description"])
        logger.info("Reusing case %s for the submitted mail", case)
        self._adopted_case_pk = case.pk
        return case

    def _launch_analysis(self, instance, hash_inst, data_type: str) -> None:
        """
        Queue a Cortex dispatch intent for (instance, data_type). Actual dispatch
        happens after the Case is created via `dispatch_pending(case)`.

        Skips queueing when an existing AnalyzerReport already covers this
        artifact (preserves prior idempotency behaviour).
        """
        if AnalyzerReport.objects.filter(**{data_type: instance}).exists():
            return
        self.pending_dispatch_intents.append((instance, data_type))
        if data_type == "file" and hash_inst:
            self._launch_analysis(hash_inst, None, "hash")

    def dispatch_pending(self, case) -> None:
        """Queue analyzer dispatch for the case; runs async (see
        tasp.tasks.dispatch_case_analysis) so the submit request returns as
        soon as the Case exists instead of blocking on Cortex round-trips."""
        if case is None:
            if self.pending_dispatch_intents:
                logger.warning(
                    "Dropping %d pending Cortex dispatch intents because no Case was created",
                    len(self.pending_dispatch_intents),
                )
            self.pending_dispatch_intents = []
            return

        if case.pk == self._adopted_case_pk:
            # The mail pipeline launches this case's jobs. An empty dispatch here would stamp the
            # case as launched and let it finalise before the real launch has started.
            self.pending_dispatch_intents = []
            return

        intents = [
            (f"{value._meta.app_label}.{value._meta.model_name}", value.pk, data_type)
            for value, data_type in self.pending_dispatch_intents
        ]
        self.pending_dispatch_intents = []

        from django.db import transaction
        from tasp.tasks import dispatch_case_analysis
        transaction.on_commit(lambda: dispatch_case_analysis.delay(case.id, intents))

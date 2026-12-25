import logging
from typing import List, Tuple, Optional
from mail_feeder.models import Mail
from mail_feeder.utils.define_email.email import EmailService
from mail_feeder.utils.email_observables.services import EmailObservablesService
from mail_feeder.utils.process_em_body.email_body import EmailBodyService
from mail_feeder.utils.process_em_header.email_header import EmailHeaderService
from .models import EmailDataModel
from .utils import safe_operation, increment_field
from pathlib import Path
from mail_feeder.utils.email_preview.eml2png_renderer import Eml2PngRenderer
import os

fetch_mail_logger = logging.getLogger("tasp.cron.fetch_and_process_emails")


class EmailHandlerService:
    """
    Service-oriented handler for processing, validating, and updating email objects.
    """

    def __init__(self):
        self.email_service = EmailService()
        self.body_service = EmailBodyService()
        self.header_service = EmailHeaderService()
        self.observables_service = EmailObservablesService()
        self.preview_renderer = Eml2PngRenderer()

    def handle_mail(
        self,
        email_data: dict,
        workdir: str,
        source_filename: Optional[str] = None,
    ) -> Optional[Mail]:
        """
        Handles a single email by validating, determining type, and processing it.

        `source_filename` is the basename of the .eml/.msg currently being
        processed inside `workdir`. When provided it takes precedence over
        the legacy resolver fallbacks in _generate_mail_preview_png so the
        preview renders the actual reported message (feeder ingestion:
        attached .eml) instead of the reporter wrapper (user_submission.eml).
        """
        fetch_mail_logger.debug(email_data)
        data = email_data
        email_list, email_body_list, email_header_list = self._check_existing_data(data)

        if not any([email_list, email_body_list, email_header_list]):
            fetch_mail_logger.debug("Handling new mail")
            return self._handle_new_mail(data, workdir, source_filename)

        fetch_mail_logger.debug("Handling existing mail")
        return self._handle_existing_mail(
            data, email_list, email_body_list, email_header_list, workdir, source_filename,
        )

    def _handle_new_mail(
        self,
        data: EmailDataModel,
        workdir: str,
        source_filename: Optional[str] = None,
    ) -> Optional[Mail]:
        with safe_operation("handle_new_mail"):
            fetch_mail_logger.debug("Creating new mail instance")
            try:
                mail_instance_result = self.email_service.create_mail_instance(data.dict())
            except Exception as e:
                fetch_mail_logger.error(f"Mail instance creation failed: {e}")
                return None

            if not mail_instance_result or not mail_instance_result.success:
                fetch_mail_logger.warning("Mail instance creation unsuccessful")
                return None

            try:
                mail_instance = Mail.objects.get(id=mail_instance_result.mail_id)
            except Mail.DoesNotExist:
                fetch_mail_logger.error(
                    f"Mail instance not found with ID: {mail_instance_result.mail_id}"
                )
                return None

            mail_instance = self._save_and_update_mail(mail_instance, data)

            self._generate_mail_preview_png(mail_instance, data, workdir, source_filename)

            self._process_rich_observables(mail_instance, data, workdir)
            self._update_times_sent(mail_instance)
            self._save_mail(mail_instance)
            return mail_instance

    def _handle_existing_mail(
        self,
        data: EmailDataModel,
        email_list: List[Mail],
        email_body_list: list,
        email_header_list: list,
        workdir: str,
        source_filename: Optional[str] = None,
    ) -> Optional[Mail]:
        with safe_operation("handle_existing_mail"):
            if email_list:
                mail_instance = email_list[0]
                mail_instance = self._update_existing_mail(
                    mail_instance, data, email_body_list, email_header_list
                )
                fetch_mail_logger.debug(f"Updated existing mail: {mail_instance.mail_id}")

                self._update_times_sent(mail_instance)
                self._save_mail(mail_instance)
                return mail_instance

        return self._handle_new_mail(data, workdir, source_filename)

    def _check_existing_data(self, data: EmailDataModel) -> Tuple[List[Mail], list, list]:
        email_list = list(Mail.objects.filter(mail_id=str(data.id)))
        email_body_list = self.body_service.check_email_bodies(data.reportedText) if data.reportedText else []
        email_header_list = self.header_service.check_email_headers(data.headers) if data.headers else []
        return email_list, email_body_list, email_header_list

    def _generate_mail_preview_png(
        self,
        mail_instance: Mail,
        data: EmailDataModel,
        workdir: str,
        source_filename: Optional[str] = None,
    ) -> None:
        """
        PNG preview generation.

        Resolution order for the source .eml/.msg:
          1. `source_filename` (the file currently being processed)
             this is the *attached* message in feeder ingestion and
             the renamed `<source_ref>.eml` in web submission. Always
             the right file to preview when provided.
          2. `data.id`-based filename (legacy fallback for callers that
             do not yet thread source_filename through).
          3. `user_submission.eml` / `.msg`: last-resort fallback so
             we still produce *some* preview rather than none.
        """
        with safe_operation("generate_mail_preview_png"):
            email_path: Optional[str] = None
            picked_via = "none"

            if source_filename:
                candidate = os.path.join(workdir, source_filename)
                if os.path.exists(candidate):
                    email_path = candidate
                    picked_via = "source_filename"
                else:
                    fetch_mail_logger.warning(
                        "preview: source_filename %r missing in workdir %s "
                        "falling back to legacy resolver",
                        source_filename, workdir,
                    )

            if email_path is None:
                try:
                    email_path = self._resolve_file_path(
                        filename=str(data.id),
                        workdir=workdir,
                    )
                    picked_via = "legacy_resolver"
                except FileNotFoundError:
                    fetch_mail_logger.debug(
                        "No email file found for preview (mail_id=%s, workdir=%s)",
                        mail_instance.mail_id,
                        workdir,
                    )
                    return

            fetch_mail_logger.info(
                "preview: mail_id=%s rendering %s (via=%s)",
                mail_instance.mail_id, email_path, picked_via,
            )

            png_bytes = self.preview_renderer.render_eml_path_to_png_bytes(
                Path(email_path)
            )
            if not png_bytes:
                return

            self.preview_renderer.save_preview_to_mail(mail_instance, png_bytes)
            self._record_qr_codes(mail_instance, png_bytes)

    def _record_qr_codes(self, mail_instance: Mail, png_bytes: bytes) -> None:
        """QR codes drawn in the rendered mail (table cells, block characters, inline images) never exist as an image
        attachment. Their web addresses become URL artifacts of the mail, so they are analysed like any link, and the
        case shows a "QR code" flag. The decoded text is only stored and shown, never fetched here."""
        texts = self.preview_renderer.scan_qr(png_bytes)
        if not texts:
            return
        urls = [t for t in texts if t.lower().startswith(("http://", "https://"))]
        if urls:
            from mail_feeder.utils.email_observables.models import Artifact
            from mail_feeder.utils.process_artifacts.artifacts import ArtifactService

            ArtifactService().handle_artifacts(
                [Artifact(dataType="url", data=u, tags=["QR code in the mail"]) for u in urls], mail_instance)
        try:
            from ioc_extract import store

            if store.enabled():
                store.save_qr(mail_instance, texts)
        except Exception as e:  # the record must not stop the flag below
            fetch_mail_logger.error("preview: QR sightings not saved: %s", type(e).__name__)
        flags = [f for f in (mail_instance.content_flags or []) if f.get("flag") != "qr_code"]
        flags.append({"flag": "qr_code", "detail": " | ".join(texts)[:500]})
        mail_instance.content_flags = flags
        mail_instance.save(update_fields=["content_flags"])
        fetch_mail_logger.info("preview: mail_id=%s has %d QR code(s)", mail_instance.mail_id, len(texts))

    def _resolve_file_path(self, filename: str, workdir: str) -> str:
        for ext in [".eml", ".msg"]:
            path = os.path.join(workdir, f"{filename}{ext}")
            if os.path.exists(path):
                return path

        for alt in ["user_submission.eml", "user_submission.msg"]:
            path = os.path.join(workdir, alt)
            if os.path.exists(path):
                return path

        raise FileNotFoundError(f"No email file found for {filename} in {workdir}")


    def _save_and_update_mail(self, mail_instance: Mail, data: EmailDataModel) -> Mail:
        """
        Saves the base Mail instance and attaches body and header.
        """
        mail_instance = self._save_mail(mail_instance)

        body = self.body_service.create_mail_body_instance(data.reportedText)
        if body:
            self.body_service.save_mail_body_instance(body)
            mail_instance.mail_body = body

        header = self.header_service.create_mail_header_instance(str(data.headers))
        if header:
            self.header_service.save_mail_header_instance(header)
            mail_instance.mail_header = header

        return self._save_mail(mail_instance)

    def _update_existing_mail(
        self, mail_instance: Mail, data: EmailDataModel, body_list: list, header_list: list
    ) -> Mail:
        """
        Updates an existing mail instance with new body/header data.
        """
        
        if body_list:
            fetch_mail_logger.info("Existing mail body found, updating times_sent.")
            self.body_service.update_mail_body_times_sent(body_list[0])
            mail_instance.mail_body = body_list[0]
        else:
            fetch_mail_logger.info("No existing mail body found, creating new one.")
            body = self.body_service.create_mail_body_instance(data.reportedText)
            if body:
                self.body_service.save_mail_body_instance(body)
                mail_instance.mail_body = body

        if header_list:
            fetch_mail_logger.info("Existing mail header found, updating times_sent.")
            self.header_service.update_mail_header_times_sent(header_list[0])
            mail_instance.mail_header = header_list[0]
        else:
            fetch_mail_logger.info("No existing mail header found, creating new one.")
            header = self.header_service.create_mail_header_instance(str(data.headers))
            if header:
                self.header_service.save_mail_header_instance(header)
                mail_instance.mail_header = header

        return self._save_mail(mail_instance)

    def _process_rich_observables(self, mail_instance: Mail, data: EmailDataModel, workdir: str) -> None:
        """
        Processes observables linked to the mail for further enrichment.
        """
        self.observables_service.handle_rich_observables(
            mail_instance.mail_id, mail_instance, data.dict(), workdir
        )

    def _save_mail(self, mail_instance: Mail) -> Optional[Mail]:
        """
        Safely saves the mail instance.
        """
        with safe_operation("save_mail"):
            mail_instance.save()
            return mail_instance

    def _update_times_sent(self, mail_instance: Mail) -> None:
        """
        Increments and persists the number of times an email was sent.
        """
        increment_field(mail_instance, "times_sent")
        with safe_operation("update_mail_times_sent"):
            mail_instance.save()

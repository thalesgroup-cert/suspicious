import os
import json
import logging
from typing import Dict, Any
from .models import ObservablesResult
from .utils import add_artifact, add_file_attachment, process_attachments
from mail_feeder.mail_utils.meioc import email_analysis
from mail_feeder.utils.process_artifacts.artifacts import ArtifactService
from mail_feeder.utils.process_attachments.attachments import AttachmentService

FILE_TEMP_PATH = "/tmp/files"
logger = logging.getLogger("tasp.cron.fetch_and_process_emails")
class EmailObservablesService:
    """Service for extracting observables from emails."""

    def __init__(self):
        self.logger = logger

    def handle_rich_observables(
        self,
        filename: str,
        mail_instance: Any,
        email_data: Dict[str, Any],
        workdir: str
    ) -> None:
        try:
            rich_observables = self.extract_observables(filename, email_data, workdir)
            changed = []
            if rich_observables.link_mismatches:
                mail_instance.link_mismatches = rich_observables.link_mismatches
                changed.append("link_mismatches")
            if rich_observables.content_flags:
                # Merged by name: the QR flag from the rendered preview is already there.
                merged = {f["flag"]: f for f in (mail_instance.content_flags or [])}
                merged.update({f["flag"]: f for f in rich_observables.content_flags})
                mail_instance.content_flags = list(merged.values())
                changed.append("content_flags")
            if changed:
                mail_instance.save(update_fields=changed)
            if rich_observables.artifacts:
                artifact_service = ArtifactService()
                artifact_service.handle_artifacts(rich_observables.artifacts, mail_instance)
            if rich_observables.findings is not None:
                self._save_sightings(mail_instance, rich_observables.findings)
            if rich_observables.files:
                attachment_service = AttachmentService()
                attachment_service.handle_attachments(rich_observables.files,mail_instance)
        except Exception as e:
            self.logger.error(f"Error handling rich observables: {e}")
            raise

    def extract_observables(self, filename: str, mail: Dict[str, Any], workdir: str) -> ObservablesResult:
        artifacts = []
        files = {}
        processed_files = set()
        filepath = self._resolve_file_path(filename, workdir)

        try:
            iocextract = json.loads(email_analysis(filepath, True, True, True, False))
        except Exception as e:
            self.logger.error(f"email_analysis failed: {e}")
            iocextract = {}

        result = self._new_observables(filepath, artifacts)
        if result is None or result.truncated:  # a mail read in part keeps what the old reading finds too
            self._extract_basic_observables(iocextract, artifacts)
            self._drop_company_addresses(artifacts)
            if result is not None:  # the old reading takes URL tokens for hashes
                refused = {f.value for f in result.findings if f.reason == "inside a URL"}
                artifacts[:] = [a for a in artifacts if not (a.dataType == "hash" and a.data.lower() in refused)]
        findings = self._recorded(filepath) if result is None else result.findings

        if mail.get("mailFormat") == "msg":
            os.remove(filepath)
            filepath = os.path.join(FILE_TEMP_PATH, filename, f"{filename}.msg")

        attachment_id = 0
        attachment_id = add_file_attachment(files, processed_files, artifacts, filepath, attachment_id, ["reported email"])
        attachment_id = self._process_related_attachments(workdir, mail, attachment_id, artifacts, files, processed_files)

        return ObservablesResult(artifacts=artifacts, files=files, link_mismatches=iocextract.get("link_mismatches") or [],
                                 content_flags=iocextract.get("content_flags") or [],
                                 findings=findings)

    def _new_observables(self, filepath: str, artifacts: list):
        """With ``ioc.extractor = new``: add its artifacts and return what it found. None keeps the old reading."""
        try:
            from ioc_extract import store

            if not store.enabled():
                return None
            with open(filepath, "rb") as handle:
                result = store.run(handle.read())
            found = store.artifacts(result)
        except Exception as e:
            self.logger.error(f"new IOC extraction failed, using the old one: {type(e).__name__}")
            return None
        if result.truncated:
            self.logger.warning("new IOC extraction left part of the mail unread; the old reading is added")
        for data_type, value, places in found:
            add_artifact(artifacts, data_type, value, places)
        return result

    def _recorded(self, filepath: str):
        """With ``ioc.extractor = record``: what the new extractor finds. It changes no artifact."""
        try:
            from ioc_extract import store

            if store.mode() != "record":
                return None
            with open(filepath, "rb") as handle:
                return store.run(handle.read()).findings
        except Exception as e:
            self.logger.error(f"IOC findings not recorded: {type(e).__name__}")
            return None

    def _drop_company_addresses(self, artifacts: list) -> None:
        try:
            from ioc_extract import store

            if store.enabled():
                artifacts[:] = store.without_company_addresses(artifacts)
        except Exception as e:
            self.logger.error(f"company addresses not filtered: {type(e).__name__}")

    def _save_sightings(self, mail_instance: Any, findings: list) -> None:
        try:
            from ioc_extract import store

            store.save(mail_instance, findings)
        except Exception as e:  # the record must not stop the analysis
            self.logger.error(f"IOC sightings not saved: {type(e).__name__}")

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

    def _extract_basic_observables(self, iocextract: Dict[str, Any], artifacts: list) -> None:
        
        for _, url in (iocextract.get("urls") or {}).items():
            if not url.startswith("mailto"):
                add_artifact(artifacts, "url", url)

        for _, domain in (iocextract.get("domains") or {}).items():
            add_artifact(artifacts, "domain", domain)

        for ip in (iocextract.get("body_ip") or []):
            add_artifact(artifacts, "ip", str(ip), ["Body"])

        for email in (iocextract.get("body_email") or []):
            add_artifact(artifacts, "mail", str(email), ["Body"])

        for hash_val in (iocextract.get("body_hash") or []):
            add_artifact(artifacts, "hash", str(hash_val), ["Body"])


    def _process_related_attachments(
        self,
        workdir: str,
        mail: Dict[str, Any],
        attachment_id: int,
        artifacts: list,
        files: dict,
        processed_files: set
    ) -> int:
        linked_att_path = os.path.join(workdir, "attachments")
        attachment_id = process_attachments(linked_att_path, attachment_id, artifacts, files, processed_files, ["from reported email"])

        if "parent" in mail:
            parent_directory = os.path.join(workdir, mail["parent"])
            attachment_id = process_attachments(parent_directory, attachment_id, artifacts, files, processed_files, ["from parent email"])

        return attachment_id

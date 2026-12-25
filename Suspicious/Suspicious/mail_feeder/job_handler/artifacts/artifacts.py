import logging
from typing import Any
from pydantic import ValidationError

from .models import ArtifactModel
from .utils import safe_execution
from connectors import engines
from settings.models import AllowListFile, AllowListDomain, WatcherLegitDomain, DenyListDomain
from settings.allow_lists import is_ip_allow_listed, is_watcher_denied, overrides_allow_list, subdomain_allow_listed
from url_process.url_utils.url_handler import URLHandler

fetch_mail_logger = logging.getLogger("tasp.cron.fetch_and_process_emails")


def _sender_domain_for_case(case) -> str | None:
    """Extract the registered domain of the sender from a mail-origin case.
    Returns None if not available (web submit, missing fields, any error)."""
    try:
        mail = getattr(getattr(case, "fileOrMail", None), "mail", None)
        if mail is None:
            return None
        mail_from = getattr(mail, "mail_from", None) or ""
        if "@" not in mail_from:
            return None
        host = mail_from.rsplit("@", 1)[1].strip().rstrip(">").strip()
        if not host:
            return None
        from url_process.url_utils.url_planner import _registered_domain_lower
        return _registered_domain_lower(host) or None
    except Exception:
        return None


class ArtifactJobLauncherService:
    """
    Service to launch Cortex jobs for various artifact types.
    """

    def __init__(self):
        self.pending_dispatch_intents: list[tuple[Any, str]] = []

    def process_artifacts(self, artifacts: list) -> "ArtifactJobLauncherService":
        """
        Validate artifacts and queue dispatch intents for later dispatch.
        Returns self so the caller can later call dispatch_pending(case).

        Deduplicates by (artifact_type, value) within a single call so the
        same URL / domain / hash extracted multiple times from one email
        does not trigger N×analyzer Cortex jobs.
        """
        handlers = {
            "IP": self._process_ip_artifact,
            "Hash": self._process_hash_artifact,
            "URL": self._process_url_artifact,
            "Domain": self._process_domain_artifact,
            "MailAddress": self._process_mail_artifact,
        }
        seen: set = set()
        for artifact in artifacts:
            try:
                artifact_data = ArtifactModel(artifact_type=artifact.artifact_type)
            except ValidationError as e:
                fetch_mail_logger.error(f"Artifact validation failed: {e}")
                continue

            value = self._artifact_value(artifact, artifact_data.artifact_type)
            if value is not None:
                key = (artifact_data.artifact_type, value)
                if key in seen:
                    fetch_mail_logger.debug(
                        "Skipping duplicate %s artifact: %s",
                        artifact_data.artifact_type, value,
                    )
                    continue
                seen.add(key)

            handler = handlers.get(artifact_data.artifact_type)
            if handler:
                with safe_execution(f"processing {artifact_data.artifact_type} artifact"):
                    handler(artifact)
            else:
                fetch_mail_logger.warning(f"No handler for artifact type {artifact_data.artifact_type}")

        return self

    def dispatch_pending(self, case) -> list:
        """Replay queued dispatch intents now that Case exists. Returns the
        flat list of Cortex job IDs returned across all dispatches.
        Intents are consumed (cleared) on success.
        """
        from url_process.url_utils.url_planner import filter_dispatch_intents
        job_ids: list = []
        sender_domain = _sender_domain_for_case(case)
        intents = filter_dispatch_intents(self.pending_dispatch_intents, sender_domain=sender_domain)
        for value, data_type in intents:
            try:
                job_ids.extend(engines.dispatch(value, data_type, case=case))
            except Exception as e:
                fetch_mail_logger.error(
                    "Failed to launch Cortex jobs (case=%s data_type=%s value=%r): %s",
                    getattr(case, "id", None),
                    data_type,
                    value,
                    e,
                )
        self.pending_dispatch_intents = []
        return job_ids

    @staticmethod
    def _artifact_value(artifact, artifact_type: str):
        """Return the comparable value for de-duplication, or None."""
        try:
            if artifact_type == "IP" and artifact.artifactIsIp:
                return artifact.artifactIsIp.ip.address
            if artifact_type == "URL" and artifact.artifactIsUrl:
                return artifact.artifactIsUrl.url.address
            if artifact_type == "Hash" and artifact.artifactIsHash:
                return artifact.artifactIsHash.hash.value
            if artifact_type == "Domain" and artifact.artifactIsDomain:
                return artifact.artifactIsDomain.domain.value
            if artifact_type == "MailAddress" and artifact.artifactIsMailAddress:
                return artifact.artifactIsMailAddress.mail_address.address
        except Exception:
            return None
        return None

    def _process_ip_artifact(self, artifact):
        if artifact.artifactIsIp:
            ip_obj = artifact.artifactIsIp.ip
            if is_ip_allow_listed(ip_obj.address):
                fetch_mail_logger.info(f"IP {ip_obj.address} is allow-listed")
                ip_obj.update_allow_listed()
                return
            fetch_mail_logger.info(f"Processing IP: {ip_obj.address}")
            self._launch_cortex_jobs(ip_obj, "ip")

    def _process_hash_artifact(self, artifact):
        if artifact.artifactIsHash:
            hash_obj = artifact.artifactIsHash.hash
            if self._is_hash_allow_listed(hash_obj):
                return
            self._launch_cortex_jobs(hash_obj, "hash")

    def _process_url_artifact(self, artifact):
        if artifact.artifactIsUrl:
            url_obj = artifact.artifactIsUrl.url
            domain_str = URLHandler().get_domain(url_obj.address)
            address = None if domain_str else URLHandler.address_link(url_obj.address)
            if address:
                if not is_ip_allow_listed(address):
                    self._launch_cortex_jobs(url_obj, "url")
                url_obj.save()
                return
            if not domain_str:
                fetch_mail_logger.warning(f"Invalid URL: {url_obj.address}")
                return

            from domain_process.models import Domain
            domain_instance = Domain.objects.filter(value=domain_str).first()

            if not self._is_domain_allow_listed(domain_instance, url_obj) and not self._is_domain_deny_listed(domain_instance, url_obj):
                self._launch_cortex_jobs(url_obj, "url")
            url_obj.save()

    def _process_domain_artifact(self, artifact):
        if artifact.artifactIsDomain:
            domain_obj = artifact.artifactIsDomain.domain
            if not self._is_domain_allow_listed(domain_obj) and not self._is_domain_deny_listed(domain_obj):
                self._launch_cortex_jobs(domain_obj, "domain")
            domain_obj.save()

    def _process_mail_artifact(self, artifact):
        if artifact.artifactIsMailAddress:
            mail_obj = artifact.artifactIsMailAddress.mail_address
            if mail_obj.is_internal:
                fetch_mail_logger.warning(f"Mail address is internal: {mail_obj.address}")
                return
            from email_process.email_utils.email_handler import get_domain, _create_or_update_domain
            domain_str = get_domain(mail_obj)
            domain_instance = _create_or_update_domain(domain_str)
            if not self._is_domain_allow_listed(domain_instance, mail_obj) and not self._is_domain_deny_listed(domain_instance, mail_obj):
                self._launch_cortex_jobs(mail_obj, "mail")
            mail_obj.save()

    def _launch_cortex_jobs(self, obj, artifact_type: str):
        """Queue a (value, data_type) intent. Dispatch happens after Case creation."""
        self.pending_dispatch_intents.append((obj, artifact_type))

    def _is_hash_allow_listed(self, hash_obj) -> bool:
        """
        Checks if a hash is allow-listed. Updates its IOC attributes if it is.
        """
        if hasattr(hash_obj, "linked_file_hash") and AllowListFile.objects.filter(linked_file_hash=hash_obj).exists():
            fetch_mail_logger.info(f"Hash {hash_obj} is allow-listed")
            hash_obj.ioc_score = 0
            hash_obj.ioc_confidence = 100
            hash_obj.ioc_level = "SAFE-ALLOW_LISTED"
            hash_obj.save()
            return True
        return False

    def _is_domain_allow_listed(self, domain_obj, related_obj=None) -> bool:
        """
        Checks if a domain is allow-listed. Updates its and optionally related object's IOC attributes if it is.
        """
        if domain_obj and (
            AllowListDomain.objects.filter(domain=domain_obj).exists()
            or WatcherLegitDomain.objects.filter(domain=domain_obj).exists()
            or subdomain_allow_listed(domain_obj.value)
        ) and not overrides_allow_list(domain_obj):
            fetch_mail_logger.info(f"Domain {domain_obj} is allow-listed")
            domain_obj.ioc_score = 0
            domain_obj.ioc_confidence = 100
            domain_obj.ioc_level = "SAFE-ALLOW_LISTED"
            domain_obj.save()

            if related_obj:
                related_obj.ioc_score = 0
                related_obj.ioc_confidence = 100
                related_obj.ioc_level = "SAFE-ALLOW_LISTED"
                related_obj.save()
            return True
        return False

    def _is_domain_deny_listed(self, domain_obj, related_obj=None) -> bool:
        """
        Checks if a domain is deny-listed. Updates its and optionally related object's IOC attributes if it is.
        """
        if domain_obj and (DenyListDomain.objects.filter(domain=domain_obj).exists() or is_watcher_denied(domain_obj)):
            fetch_mail_logger.info(f"Domain {domain_obj} is deny-listed")
            domain_obj.ioc_score = 100
            domain_obj.ioc_confidence = 100
            domain_obj.ioc_level = "dangerous"
            domain_obj.save()

            if related_obj:
                related_obj.ioc_score = 100
                related_obj.ioc_confidence = 100
                related_obj.ioc_level = "dangerous"
                related_obj.save()
            return True
        return False
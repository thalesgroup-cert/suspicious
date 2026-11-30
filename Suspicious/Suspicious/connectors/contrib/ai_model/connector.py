"""ai_model connector: the mail AI verdict as an analysis engine (data type ``mail_archive``).
A deferred job sends a case's mail text to the AI inference server's /v2 API and writes its
verdict to the case, so the case is classified without the Cortex AI analyzer. See docs/specs
for the ai_model design."""
from __future__ import annotations

import logging
from time import monotonic  # module-level so tests can patch the clock
from uuid import uuid4

from django.db import transaction
from django.utils import timezone

from ai_model import ledger, serversync
from ai_model.campaign_profile import COLLECTION_NAME
from ai_model.mailinfo import apply_mail_info, has_assessment, mark_ai_missing
from ai_model.models import AiAssessment, LabelSyncState, ModelVersion
from ai_model.taxonomy import FOLDERS, class_of
from ai_model.training_data import TRAINING_PREPROCESSING
from case_handler.models import Case
from connectors.base import (
    DATA_TYPE_MAIL_ARCHIVE,
    EVENT_CASE_FINALISED,
    FETCH_RESULT,
    PROVIDER_KIND_ANALYSIS,
    CatalogEntry,
    ConfigField,
    Connector,
    ConnectorManifest,
    FetchResult,
    HealthStatus,
    Schedule,
    StartResult,
    valid_url,
)
from connectors.contrib.ai_model import imap_sync
from connectors.contrib.ai_model.campaigns import collection_mismatch
from connectors.contrib.ai_model.client import AiInferenceClient
from connectors.contrib.ai_model.mailtext import is_synthetic_text, mail_archive_for, read_archive_body
from connectors.tasks import run_campaign_detection, run_shadow_campaign
from cortex_job.cortex_utils.cortex_and_job_management import ai_analyzer_name

logger = logging.getLogger("connectors.contrib.ai_model")

DEFAULT_URL = "http://ai_inference:8090"
DEFAULT_TIMEOUT = 20
# The CA file the compose files mount into the Django containers for the email feeder.
DEFAULT_IMAP_ROOT_CA = "/etc/private/rootcafile.pem"
FOLDER_BATCH = 500  # ruling D8: UIDs examined per folder per run (skipped and already-observed ones included)
CHUNK = 25  # mails fetched, matched, embedded and committed together; one chunk stays far under 540 s
TIME_BUDGET_SECONDS = 300  # a run stops between chunks and embed batches after this; Celery's soft limit is 540 s
EMBED_BATCH = 32  # the /v2/embed limit


MAIL_CLASSIFIER_ID = "mail_classifier"


def _result(result, score, confidence, category, model_version, assessment, reason="", shadow=None) -> dict:
    """The job payload handed to on_result.
    result: SAFE | UNWANTED | DANGEROUS | INCONCLUSIVE; score, confidence (percent) and category
    as the case stores them; assessment: the remaining AiAssessment fields under the model's
    names; reason: why, when there is no answer; shadow: the shadow model's answer, never scored."""
    return {"result": result, "score": score, "confidence": confidence, "category": category,
            "model_version": model_version, "assessment": assessment, "reason": reason, "shadow": shadow}


def _inconclusive(reason: str) -> dict:
    return _result("INCONCLUSIVE", 0, 0, "No subclass found", "", {}, reason=reason)


def to_fetch_result(result: dict) -> FetchResult:
    """A result without a model_version is the model's "no answer" (unreadable mail, a refusal):
    a Failure whose reason says so."""
    if result["model_version"]:
        return FetchResult(FETCH_RESULT, "Success", payload=result)
    reason = f"no model_version ({result['reason']})" if result["reason"] else "no model_version"
    return FetchResult(FETCH_RESULT, "Failure", payload={**result, "reason": reason})


def result_from_server(payload: dict) -> dict:
    """Map the /v2 classify answer to the job payload. Score and confidence are rounded
    the way the Cortex AI parser did (score_process ai_mail), so verdicts stay comparable."""
    answer = payload["results"]["active"]
    sub_class = str(answer["sub_class"])
    return _result(
        result=answer["class"],
        score=round(float(answer["score"])),
        confidence=round(float(answer["confidence"]) * 100),
        category=sub_class.capitalize()[:Case._meta.get_field("category_ai").max_length],
        model_version=answer["version"],
        assessment={
            "sub_class": sub_class[:AiAssessment._meta.get_field("sub_class").max_length],
            "probabilities": answer["probabilities"],
            "sub_probabilities": answer["sub_probabilities"],
            "tier": answer.get("tier") or "",
            "contributing_phrases": answer["contributing_phrases"],
            "similar_cases": answer["similar_cases"],
            "campaign_embedding": payload["campaign_embedding"],
            "embedding_version": payload["campaign_embedding_version"],
            "latency_ms": payload["latency_ms"],
        },
    )


class EmbedRefused(Exception):
    """The inference server refused a chunk's embed (4xx) or answered inconsistently: this folder only."""


class _BudgetSpent(Exception):
    pass


class LabelSyncIncomplete(Exception):
    """Raised after the run when some folders were skipped because their embed was refused (the
    other folders are committed), or before it when no configured folder is a known one. A retry
    would hit the same cause, so it waits for the next run or an operator."""

    retryable = False


def _embed(client, texts: list[str], started: float, budget) -> tuple[dict, dict]:
    """({profile: [vector, ...]}, versions) for both profiles, in batches of EMBED_BATCH; the
    classifier vectors in TRAINING_PREPROCESSING, the campaign ones in the server's first-128 form.
    The versions stored are the ones the server answered with.
    EmbedRefused on a 4xx, an answer that does not fit the batch or versions changing within it;
    _BudgetSpent when the time budget runs out before a later batch."""
    vectors = {"classifier": [], "campaign": []}
    seen = {"classifier": set(), "campaign": set()}
    for start in range(0, len(texts), EMBED_BATCH):
        if start and budget is not None and monotonic() - started >= budget:
            raise _BudgetSpent
        batch = texts[start:start + EMBED_BATCH]
        for profile in vectors:
            try:
                answer = (client.embed(batch, profile, preprocessing=TRAINING_PREPROCESSING)
                          if profile == "classifier" else client.embed(batch, profile))
            except ValueError as exc:  # the message is not kept: only the class
                raise EmbedRefused(type(exc).__name__) from None
            if len(answer["vectors"]) != len(batch):
                raise EmbedRefused("answer does not match the batch size")
            vectors[profile].extend(answer["vectors"])
            seen[profile].add((answer["preprocessing_version"], answer["embedding_version"]))
    if any(len(v) > 1 for v in seen.values()):
        raise EmbedRefused("versions changed within a chunk")
    classifier, campaign = (next(iter(seen[p]), ("", "")) for p in ("classifier", "campaign"))
    return vectors, {"preprocessing_version": classifier[0], "embedding_version": campaign[1]}


class AiModelConnector(Connector):
    manifest = ConnectorManifest(
        name="ai_model",
        version="1.0.0",
        author="Thales CERT",
        category="AI",
        description=(
            "Classifies a case's mail with the AI inference server instead of the Cortex AI "
            "analyzer, and keeps the full answer (probabilities, phrases, campaign embedding)."
        ),
        config_schema=(
            ConfigField("url", "url", required=True, default=DEFAULT_URL,
                        help="Base URL of the AI inference server."),
            ConfigField("token", "secret", required=True,
                        help="Bearer token the inference server expects (AI_INFERENCE_TOKEN)."),
            ConfigField("timeout_seconds", "int", default=DEFAULT_TIMEOUT),
            ConfigField("imap_host", "str",
                        help="IMAP server of the review mailbox. Empty: no label sync."),
            ConfigField("imap_port", "int", default=993),
            ConfigField("imap_user", "str"),
            ConfigField("imap_password", "secret"),
            ConfigField("imap_use_ssl", "bool", default=True),
            ConfigField("imap_rootcafile", "str", default=DEFAULT_IMAP_ROOT_CA,
                        help="CA file trusted for the IMAP server certificate, on top of the system "
                             "store (the email feeder's rootcafile). Ignored when the file is absent."),
            ConfigField("imap_folders", "str", default=",".join(FOLDERS),
                        help="Comma-separated review folders; the digit prefix gives the class."),
            ConfigField("retrain_enabled", "bool", default=False,
                        help="Start a retrain on its own when the newest model is older than the interval."),
            ConfigField("retrain_interval_days", "int", default=30),
        ),
        events=(EVENT_CASE_FINALISED,),
        schedules=(Schedule("label-sync", 86400),),
        enabled_by_default=False,
        provides=PROVIDER_KIND_ANALYSIS,
    )
    general_purpose = False  # analyses only mail_archive: never the last engine, never a fallback

    def _client(self) -> AiInferenceClient:
        token = self.config.get("token")
        if not token:
            raise ValueError("token not configured")
        url = self.config.get("url") or DEFAULT_URL
        if not valid_url(url):
            raise ValueError("url is not a valid http(s) URL")
        return AiInferenceClient(
            url,
            token,
            float(self.config.get("timeout_seconds") or DEFAULT_TIMEOUT),
        )

    def health_check(self) -> HealthStatus:
        client = None
        try:
            client = self._client()
            ok, detail = client.ready()
        except ValueError as exc:
            ok, detail = False, str(exc)
        # Campaign detection is a function of this connector too: say when the cleanup misses it.
        try:
            mismatch = collection_mismatch(COLLECTION_NAME)
        except Exception as exc:  # noqa: BLE001 — a health check must not raise
            logger.debug("Collection mismatch check failed: %s", type(exc).__name__)
            mismatch = None
        if mismatch:
            detail = f"{detail.rstrip('. ')}. {mismatch}" if detail else mismatch
        if self.config.get("imap_host") and self.config.get("imap_use_ssl", True) is False \
                and int(self.config.get("imap_port") or 993) == 993:
            # Port 993 is implicit TLS: a plain client there hangs, then the label sync fails.
            detail = (f"{detail.rstrip('. ')}. imap_use_ssl is false but port 993 is the TLS port: "
                      "the label sync will fail; set imap_use_ssl to true")
        if ok:
            try:
                if not serversync.server_matches(client):
                    detail = f"{detail.rstrip('. ')}. registry and server differ"
            except Exception as exc:  # noqa: BLE001 — a health check must not raise
                logger.debug("Registry sync check failed: %s", type(exc).__name__)
        return HealthStatus(ok=ok, detail=detail)

    def on_case_finalised(self, event) -> None:
        # Only queued: this hook runs under the connector's breaker, which the classification
        # calls share, and a Chroma outage during detection must not open it.
        run_campaign_detection.delay(event.case_id)
        try:
            if ModelVersion.objects.filter(status=ModelVersion.Status.SHADOW).exists():
                run_shadow_campaign.delay(event.case_id)
        except Exception as exc:  # noqa: BLE001 — a shadow failure never fails the live hook
            logger.warning("Shadow campaign check not queued for case %s: %s", event.case_id, type(exc).__name__)

    # ── analysis engine: one deferred job per mail ─────────────────────────

    def catalog(self, data_type: str | None = None, name: str | None = None) -> list[CatalogEntry]:
        ai_name = ai_analyzer_name()
        if name == ai_name or data_type == DATA_TYPE_MAIL_ARCHIVE:
            return [CatalogEntry(MAIL_CLASSIFIER_ID, ai_name, (DATA_TYPE_MAIL_ARCHIVE,))]
        return []

    def start(self, analyzer: CatalogEntry, data_type: str, value: str):
        if not str(value or "").strip():
            return None
        return StartResult(job_id=uuid4().hex[:24], deferred=True)

    def run(self, job_id: str, data_type: str, value: str) -> FetchResult:
        """Classify the case's mail. ProviderUnavailable from the client propagates (retried by
        run_engine_job when retryable); no archive, an unreadable one or a refusal is a Failure."""
        return to_fetch_result(self._classify(int(value)))

    def _classify(self, case_id: int) -> dict:
        case = Case.objects.select_related("fileOrMail__mail").get(pk=case_id)
        archive = mail_archive_for(case)
        if archive is None:
            return _inconclusive("no_mail_archive")
        body = read_archive_body(archive)
        if body is None:
            return _inconclusive("archive_unreadable")
        if is_synthetic_text(body):
            # Nothing a person wrote: no vote. The links and the other analyzers decide, and the AI stays missing.
            return _inconclusive("no_readable_body")
        client = self._client()
        has_shadow = ModelVersion.objects.filter(status=ModelVersion.Status.SHADOW).exists()
        # Always the case itself: smaller than a ledger lookup, and a no-op when it is not in
        # the bundle's neighbour index.
        extra = {"versions": ["active", "shadow"]} if has_shadow else {}
        try:
            payload = client.classify(body, exclude_case_ids=[case_id], **extra)
        except ValueError as exc:  # the server refused this mail: a verdict of "can't tell"
            logger.warning("ai_model: case %s refused by the inference server: %s", case_id, exc)
            return _inconclusive(str(exc))
        result = result_from_server(payload)
        shadow = payload.get("results", {}).get("shadow") if has_shadow else None
        if isinstance(shadow, dict) and "error" not in shadow:
            result["shadow"] = shadow
        return result

    def on_started(self, case, analyzer_name: str) -> None:
        # Only on_result replaces this: a row closed any other way (fail_stale_jobs, a lost or
        # failed enqueue, a dead worker) leaves the AI missing, not at the model default
        # "Suspicious". A case with an earlier assessment keeps that row's fields until this row
        # succeeds: they come from a real answer, and marking them missing now would lose them.
        if not has_assessment(case):
            mark_ai_missing(case)

    def on_result(self, case, analyzer_name: str, result: FetchResult) -> None:
        """Write the job's outcome to the case, inside run_engine_job's transaction. A Failure
        keeps the case's assessment and AI fields from an earlier successful row, else leaves
        the AI missing (Inconclusive)."""
        payload = result.payload or {}
        if result.status != "Success":
            if not has_assessment(case):
                mark_ai_missing(case)
            logger.warning("mail AI provider failed for case %s: %s", case.id, payload.get("reason", ""))
            return
        from mail_feeder.models import MailInfo

        case.results_ai = payload["result"].capitalize()
        case.score_ai = payload["score"]
        case.confidence_ai = payload["confidence"]
        case.category_ai = payload["category"][:Case._meta.get_field("category_ai").max_length]
        case.save(update_fields=["results_ai", "score_ai", "confidence_ai", "category_ai"])
        mail = getattr(case.fileOrMail, "mail", None)
        mail_info = MailInfo.objects.filter(mail=mail).first() if mail else None
        apply_mail_info(mail_info, case.category_ai, case.results_ai)
        # Every field, the model's default where the result has none: nothing of an older
        # assessment survives under the new result.
        fresh = {f.name: f.get_default() for f in AiAssessment._meta.concrete_fields
                 if not f.primary_key and f.name not in ("case", "created_at", "updated_at")}
        AiAssessment.objects.update_or_create(case=case, defaults={
            **fresh,
            **payload["assessment"],
            "model_version": payload["model_version"],
            "result": payload["result"],
            "score": payload["score"],
            "confidence": payload["confidence"],
        })
        if payload.get("shadow") is not None:
            # Before reconcile runs (it records the would-be verdict on this row), in its own
            # savepoint: a shadow problem never touches the live case.
            from ai_model.shadow import store_shadow_result

            try:
                with transaction.atomic():
                    store_shadow_result(case, payload["shadow"])
            except Exception as exc:  # noqa: BLE001
                logger.warning("shadow result not stored for case %s: %s", case.id, type(exc).__name__)

    def sync(self, *, unlimited: bool = False) -> None:
        """Nightly label sync: read the review folders (read-only) into the label ledger.

        Each folder is read in chunks of CHUNK mails, up to FOLDER_BATCH per run. A chunk is
        embedded first, then its rows and the folder checkpoint commit in one transaction, so a
        failure leaves earlier chunks committed and the next run resumes after them. The run
        stops cleanly once TIME_BUDGET_SECONDS have passed (checked between chunks), under
        Celery's 540 s soft limit, also between embed batches (the cut chunk is not committed);
        unlimited (the backfill command) lifts the per-folder cap and the time budget. A folder
        that cannot be read is skipped. A folder whose embed is refused (4xx, inconsistent answer) is skipped too, and once the other
        folders ran LabelSyncIncomplete (not retried) fails the delivery; so does a folder list
        with no known folder, before connecting. A failed login or TLS handshake (not retried), a
        lost connection or an unavailable embed endpoint raises at once and fails the run.
        """
        host = self.config.get("imap_host")
        if not host:
            return
        started = monotonic()
        cap = None if unlimited else FOLDER_BATCH
        budget = None if unlimited else TIME_BUDGET_SECONDS
        client = self._client()
        folders = [f.strip() for f in (self.config.get("imap_folders") or "").split(",") if f.strip()] or list(FOLDERS)
        unknown = [f for f in folders if class_of(f) is None]
        if len(unknown) == len(folders):  # a sync that can read nothing must not record a success
            names = ", ".join(ascii(f)[:64] for f in unknown)
            raise LabelSyncIncomplete(f"no known review folder: {len(unknown)} unknown name(s): {names}")
        imap = imap_sync.connect(
            host, int(self.config.get("imap_port") or 993), self.config.get("imap_user") or "",
            self.config.get("imap_password") or "", self.config.get("imap_use_ssl", True) is not False,
            cafile=self.config.get("imap_rootcafile", DEFAULT_IMAP_ROOT_CA) or None,
        )
        refused = []
        try:
            for folder in folders:
                if class_of(folder) is None:
                    logger.warning("ai_model sync: folder %s has no known class, skipped", ascii(folder)[:64])
                    continue
                try:
                    if not self._sync_folder(imap, client, folder, started, cap, budget):
                        logger.info("ai_model sync: time budget spent, stopping at %s", ascii(folder)[:64])
                        break
                except imap_sync.FolderUnavailable as exc:
                    logger.warning("ai_model sync: folder unavailable: %s", exc)
                except EmbedRefused as exc:
                    logger.warning("ai_model sync: embed refused for %s (%s), folder skipped", ascii(folder)[:64], exc)
                    refused.append(folder)
        finally:
            try:
                imap.logout()
            except Exception:  # noqa: BLE001 -- the connection may already be gone
                pass
        if refused:
            names = ", ".join(ascii(f)[:64] for f in refused)
            raise LabelSyncIncomplete(f"embed refused for {len(refused)} folder(s): {names}")

    def _sync_folder(self, imap, client, folder: str, started: float, cap, budget) -> bool:
        """Sync one folder chunk by chunk; False once the time budget is spent."""
        state, _ = LabelSyncState.objects.get_or_create(folder=folder)
        examined_total, skipped_total = 0, 0
        while cap is None or examined_total < cap:
            if budget is not None and monotonic() - started >= budget:
                return False
            mails, skipped, uidvalidity, last_uid = imap_sync.read_folder(
                imap, folder, since_uid=state.last_uid, limit=CHUNK if cap is None else min(CHUNK, cap - examined_total),
                known_uidvalidity=state.uidvalidity,
            )
            examined = len(mails) + skipped
            examined_total, skipped_total = examined_total + examined, skipped_total + skipped
            new = [o for o in map(ledger.prepare_folder_observation, mails) if o is not None]
            try:
                vectors, versions = _embed(client, [o.mail.text for o in new], started, budget)
            except _BudgetSpent:
                return False
            with transaction.atomic():
                state = LabelSyncState.objects.select_for_update().get(pk=state.pk)
                for i, observation in enumerate(new):
                    ledger.record_folder_observation(
                        observation, {p: v[i] for p, v in vectors.items()}, **versions,
                    )
                state.uidvalidity, state.last_uid, state.skipped = uidvalidity, last_uid, skipped_total
                state.last_run_at = timezone.now()
                state.save()
            if examined < CHUNK:
                break
        return True

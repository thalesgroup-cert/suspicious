"""Built-in connectors. Each entry is "module.path:ClassName"; the registry
imports them lazily and records (instead of raising) load failures."""

BUILTIN_CONNECTOR_PATHS: tuple[str, ...] = (
    "connectors.contrib.misp.connector:MISPConnector",
    "connectors.contrib.thehive.connector:TheHiveConnector",
    "connectors.contrib.watcher.connector:WatcherConnector",
    "connectors.contrib.smtp_notify.connector:SmtpNotifyConnector",
    "connectors.contrib.chromadb.connector:ChromaDBConnector",
    "connectors.contrib.ai_narration.connector:AiNarrationConnector",
    "connectors.contrib.case_search.connector:CaseSearchConnector",
    "connectors.contrib.elastic_siem.connector:ElasticSiemConnector",
    "connectors.contrib.xsoar.connector:XsoarConnector",
    "connectors.contrib.ai_model.connector:AiModelConnector",
    "connectors.contrib.cortex.connector:CortexConnector",
    "connectors.contrib.fixture.connector:FixtureEngineConnector",
    "connectors.contrib.pattern_watch.connector:PatternWatchConnector",
    "connectors.contrib.hypercare.connector:HypercareConnector",
    "connectors.contrib.domain_intel.connector:DomainIntelConnector",
    "connectors.contrib.mail_signals.connector:MailSignalsConnector",
    "connectors.contrib.attachment_checks.connector:AttachmentChecksConnector",
    "connectors.contrib.mail_consistency.connector:MailConsistencyConnector",
    "connectors.contrib.url_evidence.connector:UrlEvidenceConnector",
    "connectors.contrib.watcher_context.connector:WatcherContextConnector",
    "connectors.contrib.markdown_report.connector:MarkdownReportConnector",
    "connectors.contrib.case_assistant.connector:CaseAssistantConnector",
    "connectors.contrib.ocsf.connector:OcsfConnector",
)

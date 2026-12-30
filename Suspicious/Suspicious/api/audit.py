import logging

audit_logger = logging.getLogger("audit.cert_download")


def log_cert_download(*, user, case_id, object_name, ip):
    audit_logger.info(
        "CERT_DOWNLOAD",
        extra={
            "username": user.username,
            "case_id": case_id,
            "object_name": object_name,
            "ip_address": ip,
        },
    )


thehive_audit_logger = logging.getLogger("audit.thehive_push")


def log_thehive_push(*, user, case_id, alert_id, outcome, ip, error=""):
    """One line per manual TheHive push (outcome: created | updated | failed)."""
    thehive_audit_logger.info(
        "THEHIVE_PUSH",
        extra={
            "username": user.username,
            "case_id": case_id,
            "alert_id": alert_id or "",
            "outcome": outcome,
            "ip_address": ip,
            "error": error,
        },
    )


case_assistant_audit_logger = logging.getLogger("audit.case_assistant")


def log_case_question(*, user, case_id, outcome, ip):
    """One line per question sent to the model (outcome: answered | failed). Never the question or the answer."""
    case_assistant_audit_logger.info(
        "CASE_QUESTION",
        extra={"username": user.username, "case_id": case_id, "outcome": outcome, "ip_address": ip},
    )


workflow_audit_logger = logging.getLogger("audit.workflows")


def log_yara_rule_change(*, user, action, rule_id, ip):
    """One line per YARA rule created, changed, enabled, disabled or deleted. Never the rule's text."""
    workflow_audit_logger.info(
        "YARA_RULE_CHANGE",
        extra={"username": user.username, "action": action, "rule_id": rule_id, "ip_address": ip},
    )


def log_workflow_change(*, user, action, workflow_id, version, ip):
    """One line per workflow created, renamed, deleted, published or chosen
    (action: create | rename | describe |
    archive | unarchive | delete | publish | use). Never the definition."""
    workflow_audit_logger.info(
        "WORKFLOW_CHANGE",
        extra={"username": user.username, "action": action, "workflow_id": workflow_id, "version": version,
               "ip_address": ip},
    )

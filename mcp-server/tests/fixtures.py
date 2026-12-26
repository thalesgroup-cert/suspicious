"""Made-up API answers. Everything that must never reach the assistant carries the word SECRET."""
REPORTER = "rita.SECRET@corp.example"
VICTIM = "vic.SECRET@corp.example"

ROW = {
    "id": 7, "reporter_email": REPORTER, "status": "DONE", "created_at": "2026-12-20T10:00:00Z",
    "type": "mail", "result": "DANGEROUS", "watch_rules": ["CEO name"], "is_reviewed": False,
    "info": f"Invoice for {VICTIM} from billing@evil.example‮", "mail_preview_url": "/SECRET.png",
    "new_field": "SECRET",
}
SEARCH = {"count": 1, "next": None, "previous": None, "results": [ROW]}

DETAIL = {
    **ROW,
    "private_addresses": [REPORTER, VICTIM],
    "case_infos": {"score": 8.5, "confidence": 0.9, "reviewed_by": "SECRET@corp.example",
                   "watch_hits": [{"rule": "r", "field": "body", "excerpt": "SECRET body"}],
                   "verdict_explanation": "SECRET"},
    "raw": {"case": {"description": "SECRET", "reporter_email": REPORTER}},
    "reporter_note": "SECRET note", "challenge_reason": "SECRET", "narration": {"text": "SECRET"},
    "screenshot_url": "/SECRET", "new_field": "SECRET",
    "threat_classification": {"label": "phishing", "category": "credential", "source": "ai", "extra": "SECRET"},
    "analyzer_reports": [{
        "analyzer_name": "VirusTotal", "level": "malicious", "status": "Success",
        "report_summary": "SECRET", "report_taxonomy": "SECRET", "enrichment": "SECRET",
        "target": {"kind": "URL", "id": 3, "value": "SECRET"},
    }],
    "observable_group": {"observables": [
        {"value": "http://evil.example/a", "type": "url", "verdict": {"band": "Dangerous", "confidence": 0.8,
         "rationale": "SECRET"}, "sources": [{"report_summary": "SECRET"}], "escalation_note": "SECRET"},
        {"value": VICTIM, "type": "email", "verdict": None},
    ]},
}
FINDINGS = {"findings": [
    {"id": 1, "kind": "url", "value": "http://evil.example/x?u=vic.SECRET%40corp.example&t=1", "places": ["body"],
     "decision": "analyzed", "reason": "", "real": True},
    {"id": 2, "kind": "email", "value": VICTIM.upper(), "places": ["body"], "decision": "recorded", "real": None},
    {"id": 3, "kind": "email", "value": "billing@evil.example", "places": ["from"], "decision": "analyzed",
     "real": None, "new_field": "SECRET"},
]}
SUMMARY = {"campaigns": [{
    "name": "SECRET-ref-list", "ref": "261220-ab12c", "first_seen": "2026-12-01T00:00:00Z",
    "last_seen": "2026-12-20T00:00:00Z", "messages": 4, "dangerous": 3, "active": True,
    "sample_subject": f"Hello {VICTIM}", "case_ids": ["7", "8"], "new_field": "SECRET",
}], "mix": {"SECRET": 1}}
CAMPAIGN = {
    "ref": "261220-ab12c", "title": f"Invoice {VICTIM}", "members_total": 2, "dangerous": 1,
    "first_joined": "2026-12-01T00:00:00Z", "last_joined": "2026-12-20T00:00:00Z",
    "thehive_url": "http://SECRET/alerts/1", "outside_scope": 0,
    "members": [{"case_id": 7, "joined_at": "2026-12-01T00:00:00Z", "subject": f"Re: {VICTIM}",
                 "verdict": "Dangerous", "status": "Done", "new_field": "SECRET"}],
}

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("pr_evidence", Path(__file__).parent.parent / "pr_evidence.py")
pr_evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pr_evidence)

RUN = {"html_url": "https://github.com/o/r/actions/runs/1", "head_sha": "a" * 40}


def job(name, conclusion):
    return {"name": name, "conclusion": conclusion, "html_url": f"https://github.com/o/r/job/{name}",
            "started_at": "2026-12-30T10:00:00Z", "completed_at": "2026-12-30T10:02:05Z"}


def test_failures_come_first_and_skipped_jobs_are_only_counted():
    text = pr_evidence.render(RUN, [job("lint", "success"), job("backend", "failure"), job("ui", "skipped")], [])
    assert text.index("backend") < text.index("lint")
    assert "2 min 5 s" in text
    assert "1 skipped" in text and "| [ui]" not in text


def test_only_new_migrations_are_listed():
    base = "Suspicious/Suspicious/profiles/migrations/"
    text = pr_evidence.render(RUN, [], [
        {"filename": base + "0022_read_only.py", "status": "added"},
        {"filename": base + "0001_initial.py", "status": "modified"},
        {"filename": base + "__init__.py", "status": "added"}])
    assert "`" + base + "0022_read_only.py`" in text
    assert "0001_initial" not in text and "__init__" not in text


def test_text_from_the_pull_request_cannot_leave_its_code_block():
    text = pr_evidence.render(RUN, [], [
        {"filename": "CHANGELOG.md", "status": "modified", "patch": "@@ -1 +1,2 @@\n old\n+```\n+@someone <img src=x>"},
        {"filename": "a/migrations/0001_`x`<b>.py", "status": "added"}])
    assert "````text\n```\n@someone <img src=x>\n````" in text
    assert "`a/migrations/0001_x<b>.py`" in text


def test_a_changelog_too_large_for_the_api_is_named():
    text = pr_evidence.render(RUN, [], [{"filename": "CHANGELOG.md", "status": "modified"}])
    assert "too large" in text


def test_no_migration_and_no_changelog_are_said():
    text = pr_evidence.render(RUN, [], [])
    assert "No new migration." in text and "not changed" in text

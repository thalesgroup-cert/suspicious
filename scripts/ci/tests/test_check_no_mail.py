"""check-no-mail.sh: tracked mails and datasets must be on the allow-list.

Each test builds a throwaway git repository, tracks the given files and runs the
script inside it. The script inspects the index (git ls-files), so no commit is needed.
"""
import pathlib
import subprocess

import pytest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "check-no-mail.sh"
ALLOWED = "Suspicious/Suspicious/case_handler/demo_mails/01-password-expiry-phish.eml"


def run_check(tmp_path, paths, subdir=None):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    for rel in paths:
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"x\n")
    if paths:
        subprocess.run(["git", "add", "--", *paths], cwd=repo, check=True)
    cwd = repo / subdir if subdir else repo
    cwd.mkdir(parents=True, exist_ok=True)
    return subprocess.run(
        ["bash", str(SCRIPT)], cwd=cwd, capture_output=True, text=True
    )


def test_allowed_demo_mail_passes(tmp_path):
    result = run_check(tmp_path, [ALLOWED])
    assert result.returncode == 0, result.stdout + result.stderr


def test_allowed_sample_msg_passes(tmp_path):
    result = run_check(tmp_path, ["email-feeder/tests/fixtures/sample.msg"])
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    "rel",
    [
        "corpora/x.eml",
        "a.mbox",
        "b.msg",
        "c.7z",
        "Analyzers/AIMailAnalyzer/mailbox_dataset.csv",
        "notes/my mail.eml",  # spaces in the name
        "A.EML",  # upper case extension
        "a/B.Mbox",  # mixed case extension in a subfolder
        "Corpora/x.eml",  # upper case directory name
    ],
)
def test_forbidden_file_fails_and_is_named(tmp_path, rel):
    result = run_check(tmp_path, [ALLOWED, rel])
    assert result.returncode == 1, result.stdout + result.stderr
    assert rel in result.stdout + result.stderr


def test_demo_mail_outside_allow_list_fails(tmp_path):
    rel = "Suspicious/Suspicious/case_handler/demo_mails/07-extra.eml"
    result = run_check(tmp_path, [rel])
    assert result.returncode == 1
    assert rel in result.stdout + result.stderr


def test_not_a_git_repository_fails(tmp_path):
    # tmp_path sits outside any repository; a failing git must not read as "ok".
    result = subprocess.run(
        ["bash", str(SCRIPT)], cwd=tmp_path, capture_output=True, text=True
    )
    assert result.returncode != 0
    assert "ok:" not in result.stdout


def test_run_from_subfolder_checks_whole_repository(tmp_path):
    rel = "top/forbidden.eml"
    result = run_check(tmp_path, [rel], subdir="deep/inside")
    assert result.returncode == 1, result.stdout + result.stderr
    assert rel in result.stdout + result.stderr

"""Publish a "CI evidence" report on the Artifacts tab of the pull request a CI run tested.

Usage: pr_evidence.py RUN_ID   (needs gh, GH_TOKEN and GITHUB_REPOSITORY)

Run by pr-evidence.yml with a token that can write to pull requests, so it only reads the pull request through the
API and never checks out or runs its code. Text the author controls stays inside code spans and code blocks.
"""
import json
import os
import re
import subprocess
import sys
from datetime import datetime
from urllib.parse import quote

ORDER = {"failure": 0, "timed_out": 0, "cancelled": 1}


def _seconds(job):
    start, end = (datetime.fromisoformat(job[key]) for key in ("started_at", "completed_at"))
    return max(int((end - start).total_seconds()), 0)


def _block(text):
    fence = "`" * max(3, *(len(run) + 1 for run in re.findall("`+", text)), 3)
    return f"{fence}text\n{text}\n{fence}"


def render(run, jobs, files):
    ran = sorted((j for j in jobs if j["conclusion"] != "skipped"), key=lambda j: ORDER.get(j["conclusion"], 2))
    lines = [f"CI run on `{run['head_sha'][:12]}`: [open the run]({run['html_url']}).", "", "## Jobs", ""]
    if ran:
        lines += ["| Job | Result | Time |", "|---|---|---|"]
        for job in ran:
            minutes, seconds = divmod(_seconds(job), 60)
            name = re.sub(r"[^\w .()/-]", "", job["name"])
            lines.append(f"| [{name}]({job['html_url']}) | {job['conclusion']} | {minutes} min {seconds} s |")
        lines.append("")
    lines += [f"{len(jobs) - len(ran)} skipped (nothing they cover changed).", "", "## New migrations", ""]
    migrations = [f["filename"].replace("`", "") for f in files
                  if f["status"] == "added" and re.search(r"/migrations/\d{4}_[^/]*\.py$", f["filename"])]
    lines += [f"- `{name}`" for name in migrations] or ["No new migration."]
    lines += ["", "## Changelog", ""]
    changelog = next((f for f in files if f["filename"] == "CHANGELOG.md"), None)
    if changelog is None:
        lines.append("`CHANGELOG.md` is not changed.")
    elif "patch" not in changelog:
        lines.append("The change to `CHANGELOG.md` is too large to show here. Read it in the Files tab.")
    else:
        lines.append(_block("\n".join(line[1:] for line in changelog["patch"].splitlines() if line.startswith("+"))))
    return "\n".join(lines) + "\n"


def _api(path, *args):
    return subprocess.run(["gh", "api", path, *args], check=True, capture_output=True, text=True).stdout


def _pages(path, key=None):
    pages = json.loads(_api(path, "--paginate", "--slurp"))
    return [item for page in pages for item in (page[key] if key else page)]


def main(run_id):
    repo = f"repos/{os.environ['GITHUB_REPOSITORY']}"
    run = json.loads(_api(f"{repo}/actions/runs/{int(run_id)}"))
    # workflow_run.pull_requests is empty for forks, so look the pull request up by its branch.
    head = quote(f"{run['head_repository']['owner']['login']}:{run['head_branch']}", safe="")
    pull = next((p for p in json.loads(_api(f"{repo}/pulls?state=open&head={head}"))
                 if p["head"]["sha"] == run["head_sha"]), None)
    if pull is None:
        print("No open pull request is at this commit any more; nothing to publish.")
        return
    endpoint = f"{repo}/pulls/{pull['number']}"
    body = render(run, _pages(f"{repo}/actions/runs/{run['id']}/jobs?per_page=100", "jobs"),
                  _pages(f"{endpoint}/files?per_page=100"))
    subprocess.run(["gh", "api", "--method", "PUT", f"{endpoint}/artifacts/ci-evidence", "--silent",
                    "-f", "type=generic", "-f", f"commit_oid={run['head_sha']}", "-F", "body=@-"],
                   input=body, text=True, check=True)
    print(f"Published ci-evidence on pull request {pull['number']}.")


if __name__ == "__main__":
    main(sys.argv[1])

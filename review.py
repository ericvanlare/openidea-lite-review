"""Check public GitHub records without downloading or running any Lite code."""
from datetime import datetime, time, timedelta, timezone
import json
import os
import subprocess
from pathlib import Path
import re
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo

REPO = "ericvanlare/openidea-lite"
RID = 1498246632
FLOW = 456162247
# The commit pins the entire reviewed history, including both workflows and the entitlements.
# Changes since Nightly 20 are #57 (documentation), #58 (session scope), #59 (upload recovery) and #60 (Intel hosts).
TIP = "c5d7fa61cccfef474efcbb3912d4ea0f69730d5e"
TREE = "4004c6ff6dc729b8d83abe39ef8e3eeff1a0bc08"
CHECKS = {57: 158500453098, 58: 159029192709, 59: 161601926483, 60: 161621861594}
PT = ZoneInfo("America/Los_Angeles")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def get(path, repo=REPO):
    if os.environ.get("GITHUB_ACTIONS") == "true" and "GH_TOKEN" in os.environ:
        return json.loads(subprocess.check_output([
            "gh", "api", "--hostname", "github.com", "--method", "GET", f"repos/{repo}/{path}"
        ], timeout=20))
    req = Request(f"https://api.github.com/repos/{repo}/{path}", headers={"User-Agent": "lite-review"})
    with urlopen(req, timeout=20) as response:
        require(response.url == req.full_url, "unexpected redirect")
        return json.loads(response.read(2_000_000))


def green(record):
    return record["status"] == "completed" and record["conclusion"] == "success"


def advance(tip, tree):
    """Check routine source-only syncs. This is public build evidence, never release approval."""
    changes = []
    while tip != TIP:
        require(len(changes) < 7 and re.fullmatch("[a-f0-9]{40}", tip), "refresh reviewed baseline")
        rows = get(f"commits/{tip}/pulls?per_page=100")
        require(len(rows) < 100, "partial pull request list")
        row, = [r for r in rows if r["merge_commit_sha"] == tip and r["merged_at"] and r["base"]["ref"] == "lite"]
        n = row["number"]
        pr = get(f"pulls/{n}")
        head, base = pr["head"]["sha"], pr["base"]["sha"]
        branch = pr["head"]["ref"]
        require(pr["merged"] and pr["number"] == n and pr["merge_commit_sha"] == tip
                and pr["base"]["ref"] == "lite" and pr["base"]["repo"]["id"] == pr["head"]["repo"]["id"] == RID
                and re.fullmatch("[a-f0-9]{40}", head) and re.fullmatch(f"sync/{head}(-[0-9a-f]{{40}})?", branch),
                "nonstandard merge needs review")
        landed = get(f"git/commits/{tip}")
        checked = get(f"git/commits/{head}")
        require([x["sha"] for x in landed["parents"]] == [base, head]
                and landed["sha"] == tip and checked["sha"] == head
                and checked["tree"]["sha"] == landed["tree"]["sha"] == tree
                and len(checked["parents"]) == 2 and checked["parents"][0]["sha"] == base,
                "merge differs from reviewed sync")
        upstream = checked["parents"][1]["sha"]
        require(re.fullmatch("[0-9a-f]{40}", upstream) and branch in (f"sync/{head}", f"sync/{head}-{upstream}"), "wrong upstream snapshot")
        count = pr["changed_files"]
        require(0 < count <= 3000, "incomplete change list")
        files = [f for page in range(1, (count+99)//100+1)
                 for f in get(f"pulls/{n}/files?per_page=100&page={page}")]
        require(count == len(files) == len({f["filename"] for f in files}), "partial change needs review")
        for f in files:
            path = f["filename"]
            require(f["status"] in ("added", "modified") and "previous_filename" not in f
                    and re.fullmatch(r"(docs/.+\.md|src/.+\.(ts|tsx|css)|crates/[^/]+/src/.+\.rs)", path)
                    and not re.search(r"trust|sandbox|capabilit|permission|install|updat|signing|publish|release|auth|credential|build\.rs", path, re.I),
                    "sensitive change needs review")
        page = get(f"actions/runs?event=pull_request&head_sha={head}&per_page=100")
        require(page["total_count"] == len(page["workflow_runs"]), "partial CI history")
        ci, = [r for r in page["workflow_runs"] if r["workflow_id"] == 458542120]
        require(green(ci) and ci["event"] == "pull_request" and ci["run_attempt"] == 1
                and ci["path"] == ".github/workflows/lite-pr.yml" and ci["head_sha"] == head
                and ci["head_branch"] == branch and ci["repository"]["id"] == ci["head_repository"]["id"] == RID,
                "missing protected CI")
        jobs = get(f"actions/runs/{ci['id']}/attempts/1/jobs?per_page=100")
        job, = jobs["jobs"]
        require(jobs["total_count"] == 1 and job["name"] == "Lite checks" and green(job)
                and job["run_id"] == ci["id"] and job["run_attempt"] == 1 and job["head_sha"] == head
                and [s["conclusion"] for s in job["steps"] if s["name"] ==
                     "Verify the reviewed sync commit using the base branch policy"] == ["success"],
                "missing sync check")
        changes.append(dict(pr=n, merge=tip, head=head, upstream=upstream, check=job["id"]))
        tip, tree = base, get(f"git/commits/{base}")["tree"]["sha"]
    require(tree == TREE, "wrong baseline tree")
    return changes[::-1]


def check_source():
    branch = get("branches/lite")
    rules = branch["protection"]["required_status_checks"]
    require(branch["protected"] and rules["enforcement_level"] == "everyone" and
            {"app_id": 15368, "context": "Lite checks"} in rules["checks"], "branch controls changed")
    commit = branch["commit"]
    tip, tree = commit["sha"], commit["commit"]["tree"]["sha"]
    require(all(re.fullmatch("[a-f0-9]{40}", h) for h in (tip, tree)), "invalid branch identity")
    base = "e0b5dd1269eee4ecb264a3790b0ff433f20f6689"
    for number, check_id in CHECKS.items():
        pr = get(f"pulls/{number}")
        job = get(f"actions/jobs/{check_id}")
        require(pr["merged"] and pr["number"] == number and pr["base"]["ref"] == "lite" and
                pr["base"]["sha"] == base and pr["base"]["repo"]["id"] == pr["head"]["repo"]["id"] == RID
                and job["id"] == check_id and job["name"] == "Lite checks" and green(job)
                and job["head_sha"] == pr["head"]["sha"] and job["run_attempt"] == 1, "merge evidence changed")
        base = pr["merge_commit_sha"]
    require(base == TIP, "incomplete history")
    return tip, tree, advance(tip, tree)


def inspect(now, source=None):
    tip, tree, changes = source or (TIP, TREE, [])
    local = now.astimezone(PT)
    day = local.date() - timedelta(days=local.time() < time(22, 23))
    start = datetime.combine(day, time(22, 23), PT).astimezone(timezone.utc)
    end = datetime.combine(day + timedelta(days=1), time(8), PT)
    page = get(f"actions/workflows/{FLOW}/runs?branch=lite&event=schedule&created={start.date()}&per_page=100")
    require(page["total_count"] == len(page["workflow_runs"]), "partial run list")
    matches = [r for r in page["workflow_runs"] if start <= datetime.fromisoformat(r["created_at"]) < end]
    if not matches:
        return "No scheduled run in this window.", None
    require(len(matches) == 1, "ambiguous schedule")
    run, = matches
    rid, attempt = run["id"], run["run_attempt"]
    require(run["repository"]["id"] == run["head_repository"]["id"] == RID and
            run["event"] == "schedule" and run["workflow_id"] == FLOW and
            run["path"] == ".github/workflows/lite-nightly.yml" and run["head_branch"] == "lite" and
            run["head_sha"] == run["head_commit"]["id"] == tip and run["head_commit"]["tree_id"] == tree
            and run["run_number"] > 20 and 1 <= attempt <= 4, "unexpected build identity")
    if run["status"] != "completed":
        return "Build in progress.", None
    require(green(run), "workflow failed")
    jobs = get(f"actions/runs/{rid}/attempts/{attempt}/jobs?per_page=100")
    by_name = {j["name"]: j for j in jobs["jobs"]}
    require(jobs["total_count"] == len(jobs["jobs"]) == 3 and set(by_name) == {"plan", "verify", "build"}
            and all(green(j) and j["run_id"] == rid and j["run_attempt"] == attempt and
                    j["head_branch"] == "lite" and j["head_sha"] == tip for j in by_name.values()), "incomplete attempt")
    require(by_name["build"]["labels"] == ["macos-15-intel"], "unexpected build host")

    def step(job, name):
        result, = [v["conclusion"] for v in by_name[job]["steps"] if v["name"] == name]
        return result

    require(step("verify", "Gate the candidate on Lite behavior") ==
            step("build", "Compile without release credentials") ==
            step("build", "Check release privacy before artifact upload") == "success", "required step missing")
    seal = step("build", "Encrypt candidate for the local signer")
    retain = step("build", "Retain encrypted candidate")
    page = get(f"actions/runs/{rid}/artifacts?per_page=100")
    require(page["total_count"] == len(page["artifacts"]), "partial artifact list")
    items = [a for a in page["artifacts"] if a["name"] == f"lite-candidate-{attempt}"]
    if seal == retain == "skipped" and not items:
        return "Verification only. No candidate.", None
    require(seal == retain == "success" and len(items) == 1, "retention incomplete")
    item, = items
    origin = item["workflow_run"]
    require(origin["id"] == rid and origin["head_sha"] == tip and origin["head_branch"] == "lite" and
            origin["repository_id"] == origin["head_repository_id"] == RID and item["expired"] is False and
            now < datetime.fromisoformat(item["expires_at"]) and 0 < item["size_in_bytes"] <= 768 * 1024**2
            and re.fullmatch(r"sha256:[a-f0-9]{64}", item["digest"]), "invalid artifact")
    require(start <= datetime.fromisoformat(run["created_at"]) <= now < end, "review window closed")
    return "Candidate evidence matches.", dict(repo=RID, workflow=FLOW, commit=tip, tree=tree, sync=changes,
            run=rid, attempt=attempt, number=run["run_number"], artifact=item["id"], digest=item["digest"])


def encoded(evidence):
    return (json.dumps(evidence, sort_keys=True, separators=(",", ":")) + "\n").encode()


def review():
    source = check_source()
    message, evidence = inspect(datetime.now(timezone.utc), source)
    if evidence:
        require(check_source() == source and inspect(datetime.now(timezone.utc), source)[1] == evidence, "evidence moved")
        with Path("evidence.json").open("xb") as output:
            output.write(encoded(evidence))
    print("Reviewed source and checks match.", message)


if __name__ == "__main__":
    review()

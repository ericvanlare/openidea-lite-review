"""Recheck a public review from a separately pinned checkout. No release or signing operations."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import review

REVIEWER = "ericvanlare/openidea-lite-review"
WORKFLOW = ".github/workflows/review.yml"
FLOW = 471296463


def latest(pin, now):
    def get(path):
        return review.get(path, REVIEWER)

    review.require(get("commits/main")["sha"] == pin, "reviewer changed")
    runs = get(f"actions/workflows/{FLOW}/runs?event=schedule&branch=main&per_page=2")["workflow_runs"]
    review.require(runs, "no scheduled reviewer")
    run = runs[0]
    review.require(run["head_sha"] == pin and run["workflow_id"] == FLOW and run["path"] == WORKFLOW
                   and run["repository"]["id"] == run["head_repository"]["id"] == 1509115292
                   and run["head_branch"] == "main" and run["event"] == "schedule"
                   and run["run_attempt"] == 1 and review.green(run)
                   and timedelta(0) <= now - datetime.fromisoformat(run["created_at"]) < timedelta(hours=2),
                   "review unavailable or stale")
    return run["id"]


def match(records, pin, run, digest):
    url = f"https://github.com/{REVIEWER}/actions/runs/{run}/attempts/1"
    matches = 0
    for row in records:
        result = row["verificationResult"]
        cert = result["signature"]["certificate"]
        stmt = result["statement"]
        if (cert["sourceRepositoryIdentifier"] == "1509115292" and cert["sourceRepositoryOwnerIdentifier"] == "1350618"
                and cert["sourceRepositoryDigest"] == pin and cert["runnerEnvironment"] == "github-hosted"
                and cert["sourceRepositoryRef"] == "refs/heads/main" and cert["buildTrigger"] == "schedule"
                and cert["runInvocationURI"] == stmt["predicate"]["runDetails"]["metadata"]["invocationId"] == url
                and stmt["subject"] == [{"name": "evidence.json", "digest": {"sha256": digest}}]):
            matches += 1
    review.require(matches == 1, "missing or ambiguous hosted proof")


def verify(pin):
    review.require(re.fullmatch("[a-f0-9]{40}", pin), "missing installed pin")
    run = latest(pin, datetime.now(timezone.utc))
    source = review.check_source()
    reason, evidence = review.inspect(datetime.now(timezone.utc), source)
    review.require(evidence, reason)
    data = review.encoded(evidence)
    with tempfile.TemporaryDirectory() as tmp:
        file = Path(tmp) / "evidence.json"
        file.write_bytes(data)
        output = subprocess.check_output([
            "gh", "attestation", "verify", file, "--repo", REVIEWER, "--deny-self-hosted-runners",
            "--signer-workflow", f"{REVIEWER}/{WORKFLOW}", "--signer-digest", pin,
            "--source-digest", pin, "--source-ref", "refs/heads/main",
            "--predicate-type", "https://slsa.dev/provenance/v1", "--format", "json"
        ], timeout=60)
    match(json.loads(output), pin, run, hashlib.sha256(data).hexdigest())
    review.require(review.check_source() == source and review.inspect(datetime.now(timezone.utc), source)[1] == evidence
                   and latest(pin, datetime.now(timezone.utc)) == run, "source or review changed")
    return evidence


if __name__ == "__main__":
    print("Verified public build evidence for run", verify(sys.argv[1])["run"])

"""End-to-end approve, apply, and recheck on a sample repository, through the CLI."""

import json
import re
import subprocess
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid5

import pytest

from sentinel.approval import ApprovalLedger
from sentinel.cli import main
from sentinel.contracts import ScanBundle, SecurityReviewProposal, VerificationStatus
from sentinel.knowledge import curated_mvp_knowledge
from sentinel.module1 import ModuleOne
from sentinel.module2 import ModuleTwo
from sentinel.phase0 import NAMESPACE, RepositoryExtractor
from tests.test_module3 import _plan

LOADER = "services/loader.py"
FIX = f"""--- a/{LOADER}
+++ b/{LOADER}
@@ -1,3 +1,3 @@
-import pickle
+import json
 def load(data):
-    return pickle.loads(data)
+    return json.loads(data)
"""


class ScriptedReviewer:
    """Stands in for the model: supports the finding while the file still calls pickle."""

    is_deepagents = True

    def __init__(self, *_, **__) -> None:
        self.observed_evidence: dict = {}

    def review_candidate(self, candidate, graph, **_):
        from sentinel.agents.runtime import EvidenceToolbox

        toolbox = EvidenceToolbox(graph, mint_span_evidence=True)
        source = json.dumps(toolbox.read_source_span(candidate.node, 1, 3))
        span = next(iter(toolbox.span_evidence.values()))
        self.observed_evidence[span.evidence_id] = span
        present = "pickle.loads" in source
        return SecurityReviewProposal(
            candidate_id=candidate.candidate_id,
            primary_asset_id=candidate.asset_id,
            vulnerability_id=candidate.vulnerability_id,
            status=VerificationStatus.CONFIRMED if present else VerificationStatus.REFUTED,
            supporting_evidence_refs=(span.evidence_id,) if present else (),
            contradictory_evidence_refs=() if present else (span.evidence_id,),
            related_nodes=(),
            criticality="high",
            criticality_basis="scripted",
            relationship_explanation="scripted",
            assumptions=(),
            analyst_summary="scripted",
            specialist_reviews=("code-analysis", "evidence-review"),
        )


def _scan(repo, **extract) -> ScanBundle:
    graph = RepositoryExtractor().extract(repo, **extract)
    candidates = tuple(
        row
        for row in ModuleOne().run(graph, curated_mvp_knowledge())
        if row.vulnerability_id == "CWE-502" and row.node == LOADER
    )
    findings = ModuleTwo(ScriptedReviewer()).run(candidates, graph)
    assert [item.verification_status for item in findings] == [VerificationStatus.CONFIRMED]
    _, planning = _plan(graph)
    proposal = planning.remediations[0].model_copy(
        update={"finding_ids": (findings[0].finding_id,)}
    )
    planning = planning.model_copy(update={"remediations": (proposal,)})
    return ScanBundle(graph=graph, candidates=candidates, findings=findings, planning=planning)


@pytest.fixture
def flow(sample_repo, tmp_path_factory, monkeypatch):
    work = tmp_path_factory.mktemp("work")
    monkeypatch.chdir(work)
    monkeypatch.setenv("ENABLE_SOURCE_WRITES", "true")
    monkeypatch.setattr("sentinel.cli.DeepAgentsRuntime", ScriptedReviewer)
    monkeypatch.setattr("builtins.input", lambda _: "yes")
    patch = work / "fix.diff"
    patch.write_text(FIX)
    value = SimpleNamespace(repo=sample_repo, state=work / "state", patch=patch, work=work)

    def save(bundle: ScanBundle) -> None:
        value.bundle = bundle
        (work / "scan.json").write_text(bundle.model_dump_json())

    def run(command: str, *extra: str) -> int:
        arguments = [command, str(work / "scan.json"), "--state-dir", str(value.state)]
        arguments += ["--proposal", str(value.bundle.planning.remediations[0].proposal_id)]
        if command == "apply":
            arguments += ["--model", "test:scripted"]
        if "--decision" not in extra:
            arguments += ["--patch", str(patch)]
        return main([*arguments, *extra])

    def contents() -> dict[str, bytes]:
        return {
            str(item.relative_to(sample_repo)): item.read_bytes()
            for item in sample_repo.rglob("*")
            if item.is_file()
        }

    def refused(match: str) -> None:
        before = contents()
        with pytest.raises(SystemExit, match=match):
            run("apply")
        assert contents() == before
        assert not (value.state / "fixes").exists()

    value.save, value.run, value.contents, value.refused = save, run, contents, refused
    save(_scan(sample_repo))
    return value


def test_approved_fix_is_applied_to_a_copy_and_rechecked(flow, capsys):
    before = flow.contents()
    assert flow.run("approve") == 0
    assert "+    return json.loads(data)" in capsys.readouterr().out
    assert flow.run("apply") == 0
    assert "resolved_in_patch" in capsys.readouterr().out
    assert flow.contents() == before

    (run,) = (flow.state / "fixes").iterdir()
    assert "json.loads" in (run / "repository" / LOADER).read_text()
    report = json.loads((run / "post_remediation_assessment.json").read_text())
    assert [item["result"] for item in report["comparisons"]] == ["resolved_in_patch"]
    assert report["graph_changed"] and not report["deployed_resolved"]
    recheck = ScanBundle.model_validate_json((run / "recheck.json").read_text())
    assert recheck.graph.snapshot.repo_id == flow.bundle.graph.snapshot.repo_id
    known = {item.evidence_id for item in recheck.graph.evidence}
    assert set(report["comparisons"][0]["evidence_refs"]) <= known
    # The saved diff applies cleanly to the original.
    subprocess.run(["git", "apply", str(run / "fix.patch")], cwd=flow.repo, check=True)
    assert (flow.repo / LOADER).read_bytes() == (run / "repository" / LOADER).read_bytes()


def test_patch_that_does_not_fix_the_finding_is_reported(flow, capsys):
    flow.patch.write_text(
        FIX.replace("+import json", "+import pickle  # reviewed").replace(
            "+    return json.loads(data)", "+    return pickle.loads(data)"
        )
    )
    assert flow.run("approve") == 0
    assert flow.run("apply") == 3
    assert "still_present" in capsys.readouterr().out


def test_pinned_github_snapshot_keeps_its_repository_identity(flow, tmp_path_factory):
    root = tmp_path_factory.mktemp("cache") / "acme" / "shop" / ("a" * 40)
    root.parent.mkdir(parents=True)
    flow.repo.rename(root)
    flow.save(
        _scan(
            root,
            pinned_commit_sha="a" * 40,
            repository_identity="github:acme/shop",
            acquisition_mode="API_ONLY",
        )
    )
    assert flow.run("approve") == 0
    assert flow.run("apply") == 0
    (run,) = (flow.state / "fixes").iterdir()
    recheck = ScanBundle.model_validate_json((run / "recheck.json").read_text())
    assert recheck.graph.snapshot.repo_id == uuid5(NAMESPACE, "github:acme/shop")


@pytest.mark.parametrize("value", [None, "false"])
def test_writes_are_off_unless_the_setting_is_on(flow, monkeypatch, value):
    assert flow.run("approve") == 0
    if value is None:
        monkeypatch.delenv("ENABLE_SOURCE_WRITES")
    else:
        monkeypatch.setenv("ENABLE_SOURCE_WRITES", value)
    flow.refused("disabled")


def test_scanned_repository_cannot_enable_writes(flow, monkeypatch):
    assert flow.run("approve") == 0
    monkeypatch.delenv("ENABLE_SOURCE_WRITES")
    (flow.repo / ".env").write_text("ENABLE_SOURCE_WRITES=true\n")
    monkeypatch.chdir(flow.repo / "services")
    flow.refused("disabled")
    monkeypatch.chdir(flow.repo)
    flow.refused("disabled")


def test_state_inside_the_scanned_repository_is_refused(flow):
    flow.state = flow.repo / ".sentinel"
    flow.refused("outside the scanned repository")


def test_unconfirmed_patch_is_not_approved(flow, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "")
    assert flow.run("approve") == 1
    flow.refused("no recorded approval")


def test_latest_decision_wins(flow):
    assert flow.run("approve") == 0
    assert flow.run("approve", "--decision", "reject") == 0
    flow.refused("not accepted")


def test_expired_approval_is_refused(flow, monkeypatch):
    assert flow.run("approve") == 0

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(UTC) + timedelta(hours=25)

    monkeypatch.setattr("sentinel.approval.datetime", Later)
    flow.refused("expired")


def test_changed_patch_is_refused(flow):
    assert flow.run("approve") == 0
    flow.patch.write_text(FIX.replace("json.loads(data)", "eval(data)"))
    flow.refused("not the approved patch")


@pytest.mark.parametrize("path", [LOADER, "api/routes.py"])
def test_changed_source_is_refused(flow, path):
    assert flow.run("approve") == 0
    with (flow.repo / path).open("a") as stream:
        stream.write("# edited\n")
    flow.refused(f"changed since the scan: {re.escape(path)}")


def test_source_replaced_by_a_symlink_is_refused(flow):
    assert flow.run("approve") == 0
    target = flow.work / "loader.py"
    (flow.repo / LOADER).rename(target)
    (flow.repo / LOADER).symlink_to(target)
    flow.refused("symlink")


NEW_FILE = "--- /dev/null\n+++ b/services/extra.py\n@@ -0,0 +1 @@\n+import os\n"
DELETION = (
    f"--- a/{LOADER}\n+++ /dev/null\n@@ -1,3 +0,0 @@\n"
    "-import pickle\n-def load(data):\n-    return pickle.loads(data)\n"
)
OTHER_FILE = (
    "--- a/api/routes.py\n+++ b/api/routes.py\n@@ -1 +1 @@\n"
    "-from services.loader import load\n+load = eval\n"
)
OUTSIDE = "--- /dev/null\n+++ b/../escape.py\n@@ -0,0 +1 @@\n+import os\n"


@pytest.mark.parametrize("extra", [NEW_FILE, DELETION, OTHER_FILE, OUTSIDE])
def test_patch_beyond_the_proposal_cannot_be_approved(flow, extra):
    flow.patch.write_text(extra if extra == DELETION else FIX + extra)
    with pytest.raises(SystemExit, match="approve refused"):
        flow.run("approve")
    assert not ApprovalLedger(flow.state / "approvals.jsonl").events


def test_review_diff_exposes_hidden_characters(flow, capsys):
    flow.patch.write_text(FIX.replace("+import json", "+import json  # \u202e\x1b[2K"))
    assert flow.run("approve") == 0
    shown = capsys.readouterr().out
    assert "\\u202e\\x1b[2K" in shown
    assert "\x1b" not in shown


def test_missing_final_newline_round_trips(flow):
    flow.patch.write_text(FIX + "\\ No newline at end of file\n")
    assert flow.run("approve") == 0
    assert flow.run("apply") == 0
    (run,) = (flow.state / "fixes").iterdir()
    subprocess.run(["git", "apply", str(run / "fix.patch")], cwd=flow.repo, check=True)
    assert (flow.repo / LOADER).read_bytes().endswith(b"json.loads(data)")

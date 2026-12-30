"""Every refusal the design depends on, one case each: removing a check must fail a test."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from sentinel import approval, cli, telemetry
from sentinel.agentic_graph import AgenticRepositoryGraphBuilder, InvalidRepositoryGraphAgentOutput
from sentinel.agents.runtime import DeepAgentsRuntime, EvidenceToolbox
from sentinel.approval import (
    ApprovalError,
    ApprovalLedger,
    TextPatch,
    WriteGateway,
    proposal_digest,
)
from sentinel.contracts import (
    ApprovalScope,
    ModuleOneAgentOutput,
    ModuleOneCandidateProposal,
    ProposalDecision,
    RelatedAsset,
    SpecialistReview,
    VerificationStatus,
)
from sentinel.knowledge import curated_mvp_knowledge
from sentinel.knowledge_graph import load_predefined_graph
from sentinel.module1 import AgenticModuleOne, InvalidModuleOneAgentOutput, ModuleOne
from sentinel.module2 import (
    InvalidAgentProposal,
    ModuleTwo,
    reconcile_reviews,
    validate_security_review,
)
from sentinel.module3 import InvalidPlanningProposal, validate_planning_proposal
from sentinel.partitions import Partition
from sentinel.phase0 import RepositoryExtractor
from sentinel.pipeline import SentinelPipeline
from sentinel.telemetry import RunTelemetry, collecting, parallel_map
from tests.test_agent_inputs import MODEL
from tests.test_agentic_graph import _proposal
from tests.test_module2 import FakeDeepRuntime, _reviewed, _second
from tests.test_module3 import _plan

SECRET = "abcdefghij" + "klmnopqrstuvwxyz" + "0123456789"


# --- Approvals and writes -------------------------------------------------------------------


def _scope(graph, paths, *, operations=("patch_files",), hours=1.0):
    return ApprovalScope(
        repository_id="repo-1",
        base_commit_sha=graph.snapshot.commit_sha,
        paths=paths,
        permitted_operations=operations,
        expires_at=datetime.now(UTC) + timedelta(hours=hours),
    )


def _record(ledger, proposal, scope, **changes):
    settings = {
        "proposal": proposal,
        "proposal_sha256": proposal_digest(proposal),
        "actor_id": uuid4(),
        "actor_role": "Approver",
        "decision": ProposalDecision.ACCEPT,
        "scope": scope,
    }
    return ledger.record(**{**settings, **changes})


def test_only_an_exact_current_approval_can_be_recorded(sample_graph):
    proposal = _plan(sample_graph)[1].remediations[0]
    good = _scope(sample_graph, proposal.allowed_paths)
    ledger = ApprovalLedger()
    for scope, changes, reason in (
        (good, {"actor_role": "RepositoryMaintainer"}, "role"),
        (good, {"proposal_sha256": "0" * 64}, "stale"),
        (None, {}, "requires"),
        (_scope(sample_graph, ("other.py",)), {}, "expands"),
        (_scope(sample_graph, proposal.allowed_paths, hours=-1), {}, "expired"),
        (good, {"decision": ProposalDecision.REJECT}, "cannot grant"),
    ):
        with pytest.raises(ApprovalError, match=reason):
            _record(ledger, proposal, scope, **changes)
    assert ledger.events == ()


@pytest.fixture
def gateway(sample_graph, sample_repo):
    """Accept a proposal, then try to use that acceptance for a patch."""
    original = _plan(sample_graph)[1].remediations[0]

    def attempt(*, allowed=None, decision=None, used=None, patch_path=None, **scope):
        allowed = allowed or original.allowed_paths
        proposal = original.model_copy(update={"allowed_paths": allowed})
        ledger = ApprovalLedger()
        event = _record(ledger, proposal, _scope(sample_graph, allowed, **scope))
        if decision is not None:
            event = _record(ledger, proposal, None, decision=decision)
        path = patch_path or allowed[0]
        target = sample_repo / path
        before = target.read_bytes() if target.is_file() else b""
        return WriteGateway(ledger, enabled=True).apply_text_patch(
            root=sample_repo,
            proposal=proposal.model_copy(update=used or {}),
            event=event,
            repository_id="repo-1",
            base_commit_sha=sample_graph.snapshot.commit_sha,
            executor_actor_role="RepositoryMaintainer",
            patch=TextPatch(
                path=path,
                expected_sha256=hashlib.sha256(before).hexdigest(),
                replacement_text="changed = True\n",
            ),
        )

    return attempt


def test_the_gateway_refuses_everything_outside_the_approval(gateway, sample_repo, monkeypatch):
    outside = sample_repo.parent / "outside.py"
    outside.write_text("safe = True\n")
    before = {path: path.read_bytes() for path in sample_repo.rglob("*.py")}
    for case, reason in (
        ({"decision": ProposalDecision.REJECT}, "not accepted"),
        ({"used": {"version": 2}}, "does not bind"),
        ({"used": {"proposal_id": uuid4()}}, "does not bind"),
        ({"used": {"detailed_technical_spec": "Something else."}}, "changed after approval"),
        ({"operations": ("run_tests",)}, "operation is outside"),
        ({"patch_path": "api/routes.py"}, "path is outside"),
        ({"allowed": ("../outside.py",)}, "escapes"),
        ({"allowed": (str(outside),)}, "escapes"),
        ({"allowed": ("services/new.py",)}, "existing file"),
    ):
        with pytest.raises(ApprovalError, match=reason):
            gateway(**case)

    class Later(datetime):
        calls = 0

        @classmethod
        def now(cls, tz=None):
            # The first look is when the approval is recorded, the next when it is used.
            cls.calls += 1
            return datetime.now(tz) + timedelta(hours=2 * (cls.calls > 1))

    with monkeypatch.context() as patch:
        patch.setattr(approval, "datetime", Later)
        with pytest.raises(ApprovalError, match="expired"):
            gateway()
    assert outside.read_text() == "safe = True\n"
    assert {path: path.read_bytes() for path in sample_repo.rglob("*.py")} == before
    assert gateway(), "the unchanged approval still works"


def test_writes_are_off_unless_turned_on():
    assert WriteGateway().enabled is False


def test_a_new_version_needs_its_own_decision(sample_graph):
    proposal = _plan(sample_graph)[1].remediations[0]
    ledger = ApprovalLedger()
    _record(ledger, proposal, _scope(sample_graph, proposal.allowed_paths))
    assert ledger.latest(proposal.proposal_id, proposal.version)
    assert ledger.latest(proposal.proposal_id, proposal.version + 1) is None


# --- Verdicts -------------------------------------------------------------------------------


@pytest.mark.parametrize("first", ["strongly_supported", "refuted"])
def test_a_second_reviewer_that_shows_nothing_cannot_settle_a_verdict(sample_graph, first):
    candidate, proposal, read = _reviewed(sample_graph)
    proposal = proposal.model_copy(update={"status": VerificationStatus(first)})
    claimed = "refuted" if first == "refuted" else "supported"
    result = "contradicted" if first == "refuted" else "shown"
    review = _second(claimed, ("shown", ("S",)), (result, ("never-opened",)))
    settled = reconcile_reviews(proposal, review, candidate, read)
    assert settled.status is VerificationStatus.INCONCLUSIVE
    assert settled.independent_verdict == "not_shown"
    cited = {*settled.supporting_evidence_refs, *settled.contradictory_evidence_refs}
    assert "S" in cited and "never-opened" not in cited


def test_a_review_must_be_bound_complete_and_independent(sample_graph):
    candidate, _, _ = _reviewed(sample_graph)
    runtime = FakeDeepRuntime()
    good = runtime.review_candidate(candidate, sample_graph)
    known = runtime.observed_evidence
    validate_security_review(good, candidate, sample_graph, known)
    refuted = {
        "status": VerificationStatus.REFUTED,
        "independent_verdict": "refuted",
        "contradictory_evidence_refs": good.supporting_evidence_refs,
    }
    validate_security_review(good.model_copy(update=refuted), candidate, sample_graph, known)
    stranger = RelatedAsset(
        asset_id="asset:unknown",
        path="x.py",
        edge_types=(),
        graph_distance=1,
        evidence_refs=good.supporting_evidence_refs,
    )
    for update, reason in (
        ({"candidate_id": "candidate:other"}, "candidate binding"),
        ({"primary_asset_id": "asset:other"}, "coordinator-bound"),
        ({"vulnerability_id": "CWE-1"}, "vulnerability ID"),
        ({"related_nodes": (stranger,)}, "unknown asset"),
        ({"supporting_evidence_refs": ()}, "requires real evidence"),
        ({"independent_verdict": "not_shown"}, "independent evidence review"),
        ({"specialist_reviews": ("code-analysis", "other")}, "independent evidence review"),
        ({"specialist_reviews": ("evidence-review",)}, "specialist and independent"),
        ({**refuted, "independent_verdict": "not_shown"}, "independent review that agrees"),
        ({**refuted, "contradictory_evidence_refs": ()}, "counterevidence"),
    ):
        with pytest.raises(InvalidAgentProposal, match=reason):
            validate_security_review(good.model_copy(update=update), candidate, sample_graph, known)


# --- Agent answers in the graph, Module I and Module III --------------------------------------


def test_the_graph_refuses_edges_without_support(sample_graph):
    good = _proposal(sample_graph)
    edge = good.edges[0]
    path = {item.evidence_id: item.source_path for item in sample_graph.evidence}
    source = next(a for a in sample_graph.assets if a.asset_id == edge.source_asset_id)
    elsewhere = next(key for key, value in path.items() if value != source.path)

    def changed(**update):
        return good.model_copy(update={"edges": (edge.model_copy(update=update),)})

    for output, reason in (
        (changed(target_asset_id="asset:unknown"), "unknown asset"),
        (changed(target_asset_id=edge.source_asset_id), "self-referential"),
        (changed(evidence_refs=()), "observed evidence"),
        (changed(evidence_refs=(elsewhere,)), "source"),
        (good.model_copy(update={"specialist_reviews": ()}), "coverage"),
    ):
        with pytest.raises(InvalidRepositoryGraphAgentOutput, match=reason):
            AgenticRepositoryGraphBuilder._materialize(output, sample_graph)


def _discovery(graph, count=1, **update):
    loader = next(item for item in graph.assets if item.path == "services/loader.py")
    rows = tuple(
        ModuleOneCandidateProposal(
            primary_asset_id=loader.asset_id,
            vulnerability_id="CWE-502",
            vulnerability_name="Deserialization of Untrusted Data",
            hypothesis=f"Handler {index} may load untrusted data.",
            investigation_priority=0.1 + index / 100,
            observed_evidence_refs=loader.evidence_refs[:1],
            related_asset_ids=(),
            untested_preconditions=(),
            discovery_basis="pickle.loads observed",
        ).model_copy(update=update)
        for index in range(count)
    )
    return ModuleOneAgentOutput(
        candidates=rows,
        analyzed_asset_ids=(loader.asset_id,),
        coverage_warnings=(),
        summary="s",
        specialist_reviews=("repository-mapping", "candidate-discovery", "candidate-review"),
    )


def test_module_one_refuses_invented_or_decided_candidates(sample_graph):
    good = _discovery(sample_graph)

    def accept(output):
        return AgenticModuleOne._materialize(
            output,
            (),
            sample_graph,
            curated_mvp_knowledge(),
            load_predefined_graph(),
            max_candidates=1,
        )

    assert len(accept(good)) == 1
    for output, reason in (
        (_discovery(sample_graph, primary_asset_id="asset:unknown"), "unknown primary"),
        (_discovery(sample_graph, vulnerability_id="CWE-999999"), "unknown G_V"),
        (_discovery(sample_graph, observed_evidence_refs=()), "lacks observed"),
        (_discovery(sample_graph, observed_evidence_refs=("ev:made-up",)), "invents"),
        (_discovery(sample_graph, hypothesis="This is confirmed."), "verdict"),
        (_discovery(sample_graph, count=2), "budget"),
        (good.model_copy(update={"specialist_reviews": ()}), "incomplete"),
    ):
        with pytest.raises(InvalidModuleOneAgentOutput, match=reason):
            accept(output)


def test_the_budget_keeps_the_best_candidates_and_counts_all_it_cut(sample_graph):
    class Runtime:
        is_deepagents = True

        def discover_candidates(self, *_, **__):
            return _discovery(sample_graph, count=10)

    seen, knowledge = RunTelemetry(), curated_mvp_knowledge()
    with collecting(seen):
        rows = AgenticModuleOne(Runtime()).run(  # type: ignore[arg-type]
            sample_graph, knowledge, load_predefined_graph(), max_candidates=4
        )
    assert [row.hypothesis.split()[1] for row in rows] == ["9", "8", "7", "6"]
    details = [event.detail for event in seen.snapshot()[1] if event.kind == "leads_dropped"]
    assert any(detail.startswith("6 agent candidates") for detail in details)
    lead = next(
        row
        for row in ModuleOne().run(sample_graph, knowledge)
        if (row.node, row.vulnerability_id) == ("services/loader.py", "CWE-502")
    )
    # The agent's candidate for the same place takes over the lead with its evidence.
    assert rows[0].candidate_id == lead.candidate_id
    assert set(lead.observed_evidence_refs) <= set(rows[0].observed_evidence_refs)


def test_a_plan_may_only_use_supported_findings_and_known_files(sample_graph):
    finding, plan = _plan(sample_graph)
    validate_planning_proposal(plan, (finding,), sample_graph)
    weaker = finding.model_copy(update={"verification_status": VerificationStatus.INCONCLUSIVE})
    alone = {"attack_paths": (), "remediations": (), "governance": ()}
    shared = plan.remediations[0].model_copy(update={"expected_path_ids_blocked": ()})

    def only(field, item, **update):
        return plan.model_copy(update={**alone, field: (item.model_copy(update=update),)})

    path, control = plan.attack_paths[0], plan.governance[0]
    for part, findings, reason in (
        (only("attack_paths", path), (weaker,), "attack path includes an ineligible"),
        (only("remediations", shared), (weaker,), "remediation includes an ineligible"),
        (only("governance", control), (weaker,), "governance control includes an ineligible"),
        (
            only("attack_paths", path, prerequisite_evidence_refs=("ev:made-up",)),
            (finding,),
            "attack path includes unknown evidence",
        ),
        (only("remediations", shared, allowed_paths=("x.py",)), (finding,), "unknown path"),
        (
            only("remediations", shared, evidence_refs=("ev:made-up",)),
            (finding,),
            "remediation references unknown evidence",
        ),
    ):
        with pytest.raises(InvalidPlanningProposal, match=reason):
            validate_planning_proposal(part, findings, sample_graph)


def test_a_model_cannot_decide_its_own_plan_and_a_new_finding_needs_a_new_plan(
    sample_graph, tmp_path, monkeypatch
):
    finding, plan = _plan(sample_graph)
    accepted = {"human_decision": ProposalDecision.ACCEPT}
    plan = plan.model_copy(
        update={
            "remediations": tuple(p.model_copy(update=accepted) for p in plan.remediations),
            "governance": tuple(
                c.model_copy(update={"decision": ProposalDecision.ACCEPT}) for c in plan.governance
            ),
        }
    )
    runtime = DeepAgentsRuntime(MODEL, stage_cache_root=tmp_path)
    calls = []
    monkeypatch.setattr(runtime, "_invoke_typed", lambda *_: calls.append(1) or (plan, {}))
    for _ in range(2):
        made = runtime.synthesize_plan((finding,), sample_graph)
        assert {item.human_decision for item in made.remediations} == {ProposalDecision.PENDING}
        assert {item.decision for item in made.governance} == {ProposalDecision.PENDING}
    assert len(calls) == 1, "the same findings use the saved plan"
    runtime.synthesize_plan((finding.model_copy(update={"analyst_summary": "new"}),), sample_graph)
    fewer = sample_graph.model_copy(update={"edges": sample_graph.edges[1:], "digest": "0" * 64})
    runtime.synthesize_plan((finding,), fewer)
    assert len(calls) == 3


# --- Credentials ------------------------------------------------------------------------------


def test_no_credential_reaches_an_agent_or_a_result(tmp_path):
    (tmp_path / "id_rsa").write_text(f"KEY {SECRET}\n")
    (tmp_path / ".env").write_text(f"NAME={SECRET}\n")
    (tmp_path / "a.py").write_text(
        "import requests\n"
        f'requests.get(url, headers={{"Authorization": "Bearer {SECRET}"}})\n'
        f'password = "{SECRET}"\n'
    )
    graph = RepositoryExtractor().extract(tmp_path)
    assert SECRET not in graph.model_dump_json()
    assert any("[REDACTED]" in item.summary for item in graph.evidence)
    toolbox = EvidenceToolbox(graph)
    shown = [toolbox.read_source_span(path, 1, 9) for path in ("a.py", ".env", "id_rsa")]
    assert "password" in json.dumps(shown[0])
    assert all("holds credentials" in item["error"] for item in shown[1:])
    found = toolbox.search_source(SECRET[:12])
    assert {row["path"] for row in found["matches"]} == {"a.py"}
    assert SECRET not in json.dumps([shown, found], default=str)


def test_a_provider_error_is_saved_without_its_key(sample_graph):
    class Runtime:
        is_deepagents = True

        def review_candidate(self, *_, **__):
            raise RuntimeError("rejected key sk-" + "proj-" + SECRET)

    candidate = ModuleOne().run(sample_graph, curated_mvp_knowledge())[0]
    finding = ModuleTwo(Runtime()).run((candidate,), sample_graph)[0]  # type: ignore[arg-type]
    assert "provider_failure:RuntimeError" in finding.assumptions
    assert SECRET not in finding.model_dump_json()


def test_a_file_that_changed_since_the_snapshot_is_not_shown(sample_graph, sample_repo):
    toolbox = EvidenceToolbox(sample_graph)
    (sample_repo / "services/loader.py").write_text("import pickle  # changed\n")
    assert "drifted" in toolbox.read_source_span("services/loader.py", 1, 3)["error"]
    assert "drifted" in toolbox.search_source("pickle")["error"]


# --- Saved answers ------------------------------------------------------------------------------


def test_a_saved_answer_is_only_used_for_the_same_question(sample_graph, tmp_path):
    def runtime(model=MODEL, **options):
        return DeepAgentsRuntime(
            model, stage_cache_root=tmp_path, specialist_cache_root=tmp_path / "s", **options
        )

    others = {
        "code_model": "google_genai:gemini-2.5-pro",
        "review_model": "google_genai:gemini-2.5-pro",
        "reasoning_effort": "high",
    }
    variants = [
        runtime(),
        runtime("google_genai:gemini-2.5-pro"),
        *(runtime(**{name: value}) for name, value in others.items()),
    ]
    paths = {item._stage_cache_path("a", {"x": 1}) for item in variants}
    paths |= {variants[0]._stage_cache_path(*key) for key in (("b", {"x": 1}), ("a", {"x": 2}))}
    assert len(paths) == len(variants) + 2

    calls = []

    def ask(item, packet, name="traversal"):
        review = SpecialistReview(
            specialist=name,
            conclusions=(),
            supporting_evidence_refs=(),
            contradictory_evidence_refs=(),
            unknown_conditions=(),
        )
        item._invoke_typed = lambda *_: calls.append(1) or (review, {})
        item._invoke_specialist(
            name=name,
            model=None,
            tools=[],
            system_prompt="p",
            response_format=SpecialistReview,
            packet=packet,
            prior_reviews=[],
            tool_budget=1,
            stage="s",
        )

    for item in (*variants, *variants):
        ask(item, {"x": 1})
    assert len(calls) == len(variants)
    ask(variants[0], {"x": 2})
    ask(variants[0], {"x": 1}, "code-analysis")
    assert len(calls) == len(variants) + 2


def test_a_saved_code_map_belongs_to_one_model_and_one_state_of_the_files(sample_graph, tmp_path):
    def key(model, graph):
        runtime = type("Runtime", (), {"model": model, "is_deepagents": True})()
        pipeline = SentinelPipeline(runtime=runtime, agent_cache_root=tmp_path)
        return pipeline._agent_graph_checkpoint(graph)

    fewer = sample_graph.model_copy(update={"edges": sample_graph.edges[1:], "digest": "0" * 64})
    assert len({key("a:1", sample_graph), key("a:2", sample_graph), key("a:1", fewer)}) == 3


def test_parts_of_a_repository_never_share_a_saved_answer(sample_graph, tmp_path, monkeypatch):
    runtime = DeepAgentsRuntime(MODEL, stage_cache_root=tmp_path)
    asked = []

    class Asked(Exception):
        pass

    def record(kind, material):
        asked.append((kind, json.dumps(material, sort_keys=True, default=str)))
        raise Asked

    monkeypatch.setattr(runtime, "_stage_cache_path", record)
    for name in ("api/routes.py", "services/loader.py"):
        assets = frozenset(item.asset_id for item in sample_graph.assets if item.path == name)
        part = Partition("same name", assets, 1)
        with pytest.raises(Asked):
            runtime.build_repository_graph(sample_graph, focus=part)
        with pytest.raises(Asked):
            runtime.discover_candidates(
                (), sample_graph, load_predefined_graph(), max_candidates=5, focus=part
            )
    assert len(set(asked)) == 4


def test_a_changed_question_gets_a_new_review(sample_graph, tmp_path):
    from tests.test_resumability import _counting_runtime

    candidate = ModuleOne().run(sample_graph, curated_mvp_knowledge())[0]
    runtime, calls = _counting_runtime(tmp_path, candidate)
    ask = candidate.model_copy(update={"hypothesis": "Something else may happen."})
    for item in (candidate, candidate, ask, ask):
        runtime.review_candidate(item, sample_graph)
    assert len(calls) == 2
    others = tuple(
        edge
        for edge in sample_graph.edges
        if candidate.asset_id not in {edge.source_asset_id, edge.target_asset_id}
    )
    assert len(others) < len(sample_graph.edges)
    runtime.review_candidate(candidate, sample_graph.model_copy(update={"edges": others}))
    assert len(calls) == 3, "a link next to the file is gone"


# --- Stopping and coverage ------------------------------------------------------------------------


def test_ctrl_c_stops_agents_that_are_running(monkeypatch):
    seen = RunTelemetry()

    def interrupted(*_, **__):
        raise KeyboardInterrupt

    monkeypatch.setattr(telemetry, "wait", interrupted)
    with collecting(seen), pytest.raises(KeyboardInterrupt):
        parallel_map(lambda item: item, [1, 2, 3], 2)
    assert seen.stopped.is_set()


def test_ctrl_c_does_not_wait_for_open_model_calls(monkeypatch):
    left = []
    monkeypatch.setattr(cli, "main", lambda: 130)
    monkeypatch.setattr(cli.os, "_exit", left.append)
    with pytest.raises(SystemExit):
        cli.run()
    assert left == [130]


def test_files_a_download_left_out_are_reported(sample_repo):
    snapshot = RepositoryExtractor().extract(sample_repo, omitted=("too large: big.bin",)).snapshot
    assert snapshot.partial and "too large: big.bin" in snapshot.model_dump_json()


def test_a_file_that_cannot_be_read_is_reported(sample_repo, monkeypatch):
    read = RepositoryExtractor._read

    def locked(self, path):
        if path.name == "loader.py":
            raise PermissionError("locked")
        return read(self, path)

    monkeypatch.setattr(RepositoryExtractor, "_read", locked)
    snapshot = RepositoryExtractor().extract(sample_repo).snapshot
    assert snapshot.partial
    assert "could not be read: services/loader.py" in snapshot.model_dump_json()


def test_rules_give_no_leads_for_test_files(tmp_path):
    code = "import pickle\ndef load(data):\n    return pickle.loads(data)\n"
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/test_loader.py").write_text(code)
    (tmp_path / "loader.py").write_text(code)
    rows = ModuleOne().run(RepositoryExtractor().extract(tmp_path), curated_mvp_knowledge())
    assert {row.node for row in rows} == {"loader.py"}

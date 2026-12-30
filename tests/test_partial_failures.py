"""One failed step must not hide itself, or cost the work that was already done."""

from __future__ import annotations

import json

import pytest
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from sentinel.agents.runtime import MAX_PACKET_CHARS, ContractRepairFailed, DeepAgentsRuntime
from sentinel.cli import main
from sentinel.contracts import RepositoryGraphAgentOutput
from sentinel.knowledge import curated_mvp_knowledge
from sentinel.knowledge_graph import load_predefined_graph
from sentinel.module1 import AgenticModuleOne, ModuleOne
from sentinel.partitions import partition_assets, split_if_large, whole_repository
from sentinel.phase0 import RepositoryExtractor
from sentinel.pipeline import SentinelPipeline
from sentinel.profiles import PROFILES
from sentinel.telemetry import RunTelemetry, ScanStopped, TokenLimit, _StageCounter, collecting
from tests.test_agent_inputs import GENERATE, MODEL
from tests.test_resilience import _Runtime


@pytest.fixture
def scan(tmp_path, sample_repo, monkeypatch, capsys):
    """The scan command with a runtime whose steps fail when told to."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GOOGLE_API_KEY", "test-placeholder")

    def run(through, *broken):
        runtime = _Runtime(broken=broken)
        monkeypatch.setattr("sentinel.cli.DeepAgentsRuntime", lambda *_, **__: runtime)
        command = f"scan {sample_repo} --through {through} --model {MODEL} --output out.json"
        code = main(command.split())
        return code, capsys.readouterr().err, json.loads((tmp_path / "out.json").read_text())

    return run


def test_reviews_that_all_failed_do_not_look_like_a_finished_scan(scan):
    code, says, bundle = scan("module3", "graph", "discovery")
    total = len(bundle["findings"])
    assert code == 4 and total
    assert f"{total} of {total} reviews failed" in says and "no review in this test" in says
    assert f"{total} of {total} reviews did not finish" in bundle["planning"]["review_summary"]


def test_parts_of_the_repository_that_were_not_analyzed_are_named(scan):
    code, says, bundle = scan("module1", "graph", "discovery")
    assert code == 4
    assert "not analyzed" in says and "module1[" in says
    assert all(
        any("partition not analyzed" in note for note in row["coverage_warnings"])
        for row in bundle["candidates"]
    )


def test_leads_cut_after_every_partition_failed_are_reported(sample_graph):
    telemetry, knowledge = RunTelemetry(), curated_mvp_knowledge()
    assert len(ModuleOne().run(sample_graph, knowledge)) > 1
    with collecting(telemetry):
        rows = AgenticModuleOne(_Runtime(broken={"discovery"})).run(
            sample_graph,
            knowledge,
            load_predefined_graph(),
            max_candidates=1,
            partitions=partition_assets(sample_graph),
        )
    assert len(rows) == 1
    assert "leads_dropped" in [event.kind for event in telemetry.snapshot()[1]]


def test_a_repair_that_cannot_be_asked_for_still_removes_only_the_bad_parts(tmp_path, monkeypatch):
    runtime = DeepAgentsRuntime(MODEL, stage_cache_root=tmp_path / "c")
    empty = RepositoryGraphAgentOutput(
        asset_annotations=(),
        edges=(),
        unresolved=(),
        analyzed_asset_ids=("bad",),
        coverage_warnings=(),
        summary="s",
        specialist_reviews=(),
    )
    stages = []

    def invoke(make_agent, payload, stage):
        stages.append(stage)
        return {"structured_response": empty}

    monkeypatch.setattr(runtime, "_invoke_stage", invoke)
    result = runtime._synthesize(
        stage="graph",
        agent_factory=lambda: None,
        packet={"files": "x" * (MAX_PACKET_CHARS - 100)},
        schema=RepositoryGraphAgentOutput,
        finalize=lambda output: output,
        contract_errors=lambda output: ["unknown asset"] if output.analyzed_asset_ids else [],
        present=lambda value: value,
        repair_instruction="r",
        cache_path=tmp_path / "out.json",
        prepare=lambda: None,
        salvage=lambda output: output.model_copy(
            update={"analyzed_asset_ids": (), "coverage_warnings": ("removed one",)}
        ),
    )
    assert result.coverage_warnings == ("removed one",)
    assert stages == ["graph"], "the repair request was too large to send"


@pytest.mark.parametrize(
    ("layout", "profile"),
    [
        ("config/item_{:04d}.yaml", "balanced"),
        ("item_{:04d}.py", "balanced"),
        ("src/m_{:04d}.py", "fast"),
    ],
)
def test_many_small_files_are_split_into_requests_that_fit(tmp_path, monkeypatch, layout, profile):
    root = tmp_path / "repo"
    for number in range(1700):
        path = root / layout.format(number)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("a: 1\n" if path.suffix == ".yaml" else "import os\n")
    runtime = DeepAgentsRuntime(MODEL, stage_cache_root=tmp_path / "c")
    sizes = []

    def invoke(make_agent, payload, stage, schema):
        sizes.append(len(payload["messages"][0]["content"]))
        raise ContractRepairFailed("stop here")

    monkeypatch.setattr(runtime, "_invoke_typed", invoke)
    bundle = SentinelPipeline(runtime=runtime, agent_cache_root=tmp_path / "runs").scan(
        root, through="module1", profile=profile
    )
    assert len(bundle.graph.assets) == 1700
    assert len(sizes) >= 4 and max(sizes) < MAX_PACKET_CHARS - 40_000


def test_a_repository_of_normal_size_is_not_split(sample_graph):
    whole = whole_repository(sample_graph)
    assert split_if_large(whole, sample_graph) == (whole,)
    large = split_if_large(whole, sample_graph, max_chars=300)
    assert len(large) > 1
    assert sorted(item for part in large for item in part.asset_ids) == sorted(whole.asset_ids)
    assert len({part.partition_id for part in large}) == len(large)


def _delegating_review(tmp_path, monkeypatch, sample_graph, mistakes, delegations):
    """The real Module II agent. Each specialist run answers badly `mistakes` times first."""
    runtime = DeepAgentsRuntime(MODEL, stage_cache_root=tmp_path / "c")
    seen = []

    def reply(self, messages, stop=None, run_manager=None, **options):
        turn = sum(isinstance(message, AIMessage) for message in messages)
        if "SecurityReviewProposal" in str(options["tools"]):
            seen.append([m for m in messages if isinstance(m, ToolMessage)])
            if turn < delegations:
                name = "task"
                role = ("code-analysis", "traversal")[turn % 2] if mistakes > 4 else "code-analysis"
                args = {"description": "look", "subagent_type": role}
            else:
                name = "SecurityReviewProposal"
                args = {
                    "candidate_id": "C000001",
                    "primary_asset_id": "A000001",
                    "vulnerability_id": "CWE-22",
                    "status": "inconclusive",
                    "supporting_evidence_refs": [],
                    "contradictory_evidence_refs": [],
                    "related_nodes": [],
                    "criticality": "unknown",
                    "criticality_basis": "b",
                    "relationship_explanation": "r",
                    "assumptions": [],
                    "analyst_summary": "s",
                    "specialist_reviews": [],
                }
        else:
            name = "SpecialistReview"
            args = {
                "specialist": "code-analysis",
                "conclusions": ["c"],
                "supporting_evidence_refs": [],
                "contradictory_evidence_refs": [],
                "unknown_conditions": [],
            }
            if turn < mistakes:
                args = {"wrong": True}
        call = {"name": name, "args": args, "id": f"{name}-{turn}-{len(seen)}"}
        return ChatResult(
            generations=[ChatGeneration(message=AIMessage(content="", tool_calls=[call]))]
        )

    monkeypatch.setattr(GENERATE, reply)
    candidate = ModuleOne().run(sample_graph, curated_mvp_knowledge())[0]
    return runtime.review_candidate(candidate, sample_graph, profile=PROFILES["fast"]), seen[-1]


def test_mistakes_are_counted_for_each_delegation_alone(tmp_path, monkeypatch, sample_graph):
    proposal, results = _delegating_review(tmp_path, monkeypatch, sample_graph, 2, 3)
    assert proposal.status.value == "inconclusive"
    assert [message.status for message in results] == ["success"] * 3


def test_a_specialist_that_never_answers_does_not_end_the_review(
    tmp_path, monkeypatch, sample_graph
):
    proposal, results = _delegating_review(tmp_path, monkeypatch, sample_graph, 99, 2)
    assert proposal.status.value == "inconclusive"
    assert [message.status for message in results] == ["error"] * 2
    assert "no valid answer" in results[0].content
    assert proposal.specialist_reviews == (), "a failed delegation is not a review"


def test_another_partition_does_not_change_the_question_asked_about_this_one(
    tmp_path, monkeypatch, sample_graph
):
    runtime = DeepAgentsRuntime(MODEL, stage_cache_root=tmp_path / "c")
    paths = []
    monkeypatch.setattr(runtime, "_synthesize", lambda **settings: paths.append(settings))
    partition = partition_assets(sample_graph)[0]

    def ask(*warnings, edges=sample_graph.edges):
        snapshot = sample_graph.snapshot.model_copy(
            update={"warnings": warnings, "partial": bool(warnings)}
        )
        graph = sample_graph.model_copy(update={"snapshot": snapshot, "edges": edges})
        runtime.discover_candidates(
            (), graph, load_predefined_graph(), max_candidates=5, focus=partition
        )
        return paths[-1]["cache_path"], json.dumps(paths[-1]["packet"])

    before = ask()
    assert ask("[other/part] graph not built", edges=sample_graph.edges[:1]) == before
    own = ask(f"[{partition.partition_id}] graph not built")
    assert own[0] != before[0] and "graph not built" in own[1]


def test_a_call_that_waited_for_the_limit_is_not_sent_after_a_stop(monkeypatch):
    limit = TokenLimit(100)
    counter = _StageCounter(limit)
    original = limit.start

    def start(*args):
        original(*args)
        counter.stopped.set()  # Ctrl+C while this call was waiting for its turn

    monkeypatch.setattr(limit, "start", start)
    with pytest.raises(ScanStopped):
        counter.on_chat_model_start({}, [[]], run_id="1")
    assert limit.used == 0 and not limit._held


def test_leads_shown_to_the_agent_are_limited_by_size(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    for number in range(150):
        (root / f"m{number}.py").write_text(
            "import pickle\ndef load(data):\n    return pickle.loads(data)\n"
        )
    graph = RepositoryExtractor().extract(root)
    leads = ModuleOne().run(graph, curated_mvp_knowledge())
    runtime = DeepAgentsRuntime(MODEL, stage_cache_root=tmp_path / "c")
    packets = []
    monkeypatch.setattr(runtime, "_synthesize", lambda **kw: packets.append(kw["packet"]))
    runtime.discover_candidates(leads * 4, graph, load_predefined_graph(), max_candidates=500)
    shown = packets[0]["deterministic_leads"]
    assert shown and len(json.dumps(shown)) < 60_000

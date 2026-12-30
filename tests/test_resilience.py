"""What a scan keeps, repeats and reports when something goes wrong part of the way."""

from __future__ import annotations

import json
import threading
from types import SimpleNamespace

import pytest

from sentinel.agents.runtime import ContractRepairFailed, DeepAgentsRuntime
from sentinel.cache import read_cache, write_cache
from sentinel.cli import main
from sentinel.contracts import EvidenceRef, IndependentReview, VerificationStatus
from sentinel.knowledge import curated_mvp_knowledge
from sentinel.module1 import ModuleOne, evaluate_rule
from sentinel.phase0 import RULE_STRING_LITERALS
from sentinel.pipeline import SentinelPipeline
from sentinel.telemetry import RunTelemetry, collecting, parallel_map
from sentinel.version import code_version
from tests.test_module3 import _finding


@pytest.fixture
def runtime(tmp_path):
    return DeepAgentsRuntime("google_genai:gemini-2.5-flash", stage_cache_root=tmp_path / "c")


@pytest.mark.parametrize("saved", ["", "{", "[]", '{"other": 1}', "\x00"])
def test_a_damaged_saved_result_is_the_same_as_none(tmp_path, saved):
    path = tmp_path / "a/output.json"
    assert read_cache(path, json.loads) is None
    assert write_cache(path, '{"value": 1}')
    assert read_cache(path, lambda text: json.loads(text)["value"]) == 1
    path.write_text(saved, encoding="utf-8")
    assert read_cache(path, lambda text: json.loads(text)["value"]) is None
    assert [item.name for item in path.parent.iterdir()] == ["output.json"]


def test_a_result_that_cannot_be_saved_does_not_stop_the_scan(tmp_path):
    assert write_cache(tmp_path / "a/output.json", "half a character: \ud800") is False
    assert not list((tmp_path / "a").iterdir())
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 200_000)
    assert read_cache(deep, json.loads) is None
    (tmp_path / "file").write_text("x")
    assert write_cache(tmp_path / "file/output.json", "{}") is False


def test_two_scans_can_save_the_same_result(tmp_path):
    path, done = tmp_path / "output.json", []
    text = json.dumps(["x" * 100_000])
    workers = [
        threading.Thread(target=lambda: done.append(write_cache(path, text))) for _ in range(8)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    assert any(done) and path.read_text(encoding="utf-8") == text
    assert list(tmp_path.iterdir()) == [path]


def test_items_that_have_not_started_are_dropped_after_a_failure():
    started = []

    def work(item):
        started.append(item)
        if item == 0:
            raise ValueError("first")
        threading.Event().wait(0.05)

    with pytest.raises(ValueError, match="first"):
        parallel_map(work, range(200), 2)
    assert len(started) < 50


def test_a_retry_starts_with_a_new_agent(runtime, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda _: None)
    built = []

    def make_agent():
        built.append(1)

        def invoke(payload, config=None):
            if len(built) == 1:
                raise TimeoutError("timeout")
            return {"structured_response": "done"}

        return SimpleNamespace(invoke=invoke)

    assert runtime._invoke_stage(make_agent, {}, "s") == {"structured_response": "done"}
    assert len(built) == 2


def test_an_overloaded_provider_is_given_time(runtime, monkeypatch):
    waits, tries = [], []

    class Agent:
        def invoke(self, *_, **__):
            tries.append(1)
            if len(tries) == 1:
                raise RuntimeError("503 UNAVAILABLE. This model is experiencing high demand.")
            return {"done": True}

    monkeypatch.setattr("sentinel.agents.runtime.time.sleep", waits.append)
    assert runtime._invoke_stage(Agent, {}, "s") == {"done": True}
    assert waits == [60]


def test_an_answer_in_prose_is_asked_for_once_more(runtime, monkeypatch):
    review = IndependentReview(verdict="not_shown", conditions=(), summary="s")
    answers, asked = [None, review], []

    def invoke(make_agent, payload, stage):
        asked.append((stage, len(payload["messages"])))
        return {"structured_response": answers.pop(0)}

    monkeypatch.setattr(runtime, "_invoke_stage", invoke)
    payload = {"messages": [{"role": "user", "content": "q"}]}
    result, _ = runtime._invoke_typed(lambda: None, payload, "s", IndependentReview)
    assert result == review
    assert asked == [("s", 1), ("s:typed-response-retry", 2)]
    answers[:] = [None, None]
    with pytest.raises(ContractRepairFailed, match="no typed response twice"):
        runtime._invoke_typed(lambda: None, payload, "s", IndependentReview)


class _Runtime:
    """An agent runtime whose stages can be told to fail."""

    model = "test:agent"
    is_deepagents = True

    def __init__(self, broken=()):
        self.broken = set(broken)
        self.calls = []

    def _stage(self, name):
        self.calls.append(name)
        if name in self.broken:
            raise ContractRepairFailed(f"{name} stayed invalid")

    def build_repository_graph(self, *_, **__):
        self._stage("graph")

    def discover_candidates(self, *_, **__):
        self._stage("discovery")

    def review_candidate(self, candidate, graph, **_):
        self._stage("review")
        raise RuntimeError("no review in this test")

    def synthesize_plan(self, *_, **__):
        self._stage("plan")


def test_a_scan_goes_on_with_rule_leads_when_no_agent_answer_is_usable(sample_repo, tmp_path):
    runtime = _Runtime(broken={"graph", "discovery"})
    pipeline = SentinelPipeline(runtime=runtime, agent_cache_root=tmp_path / "runs")
    bundle = pipeline.scan(sample_repo, through="module2")
    offline = SentinelPipeline().scan(sample_repo)
    assert {(row.node, row.vulnerability_id) for row in bundle.candidates} == {
        (row.node, row.vulnerability_id) for row in offline.candidates
    }
    assert bundle.candidates and bundle.graph.snapshot.partial
    assert "stayed invalid" in " ".join(bundle.graph.snapshot.warnings)
    assert {row.verification_status for row in bundle.findings} == {VerificationStatus.NOT_ANALYZED}
    assert all(item.status == "not_examined" for item in bundle.module1_coverage)
    assert not list((tmp_path / "runs").rglob("repository-graph.json")), "failures are not saved"
    assert bundle.produced_by == {**code_version(), "model": "test:agent"}


@pytest.fixture
def planning_fails(sample_graph, monkeypatch):
    """Reviews succeed and give one supported issue; then planning fails."""
    finding = _finding(sample_graph)
    monkeypatch.setattr("sentinel.module2.ModuleTwo.run", lambda *_, **__: (finding,))

    def fail(*_, **__):
        raise RuntimeError("provider down, key sk-" + "proj-" + "a1" * 20)

    monkeypatch.setattr("sentinel.module3.ModuleThree.run", fail)
    monkeypatch.setattr(
        "sentinel.agentic_graph.AgenticRepositoryGraphBuilder.run",
        lambda self, graph, **_: setattr(self, "failed_partitions", 0) or graph,
    )
    monkeypatch.setattr(
        "sentinel.module1.AgenticModuleOne.run",
        lambda self, graph, knowledge, *_, **__: (
            setattr(self, "coverage_checklist", ()) or ModuleOne().run(graph, knowledge)
        ),
    )
    return finding


def test_reviews_are_kept_when_planning_fails(sample_repo, tmp_path, planning_fails, capsys):
    out = tmp_path / "result" / "scan.json"
    code = main(
        f"scan {sample_repo} --through module3 --model google_genai:gemini-2.5-flash "
        f"--output {out}".split()
    )
    bundle, says = json.loads(out.read_text(encoding="utf-8")), capsys.readouterr().err
    assert code == 4
    assert [row["finding_id"] for row in bundle["findings"]] == [str(planning_fails.finding_id)]
    assert bundle["planning"] is None
    assert "planning_failed" in [event["kind"] for event in bundle["run_events"]]
    assert "no fix plan was made" in says and "provider down" in says
    assert "sk-" + "proj" not in says + out.read_text(encoding="utf-8")


def test_readers_see_files_and_lines_instead_of_internal_numbers(sample_graph):
    from sentinel.agents.runtime import EvidenceToolbox

    toolbox = EvidenceToolbox(sample_graph, mint_span_evidence=True)
    span = toolbox.read_source_span("services/loader.py", 2, 3)["evidence_ref"]
    handle = next(
        handle
        for handle, asset_id in toolbox.asset_handles.items()
        if toolbox.assets[asset_id].path == "api/routes.py"
    )
    text = toolbox.readable(f"{handle} calls it at {span}; S999999 is unknown.")
    assert text == "api/routes.py calls it at services/loader.py:2-3; S999999 is unknown."


def test_every_literal_a_rule_looks_for_is_recorded_by_the_parser():
    wanted = {
        literal
        for rule in curated_mvp_knowledge().rules
        for literal in rule.required_features.get("any_string_literals", ())
    }
    assert wanted <= RULE_STRING_LITERALS


def test_rules_that_give_one_lead_twice_are_combined(sample_graph):
    knowledge = curated_mvp_knowledge()
    asset = next(item for item in sample_graph.assets if item.path == "services/loader.py")
    rule = next(rule for rule in knowledge.rules if evaluate_rule(asset, rule).result == "match")
    twin = rule.model_copy(update={"rule_id": "rule.twin.v1"})
    rows = ModuleOne().run(
        sample_graph, knowledge.model_copy(update={"rules": (*knowledge.rules, twin)})
    )
    keys = [(row.asset_id, row.vulnerability_id) for row in rows]
    assert len(keys) == len(set(keys)) == len({row.candidate_id for row in rows})
    row = next(row for row in rows if "rule.twin.v1" in row.rule_ids)
    assert rule.rule_id in row.rule_ids


def test_a_stopped_scan_makes_no_further_model_calls():
    from sentinel.telemetry import ScanStopped

    telemetry = RunTelemetry()
    with collecting(telemetry), telemetry.stage("s") as counter:
        counter.on_chat_model_start({}, [[]], run_id="1")
        telemetry.stopped.set()
        with pytest.raises(ScanStopped):
            counter.on_chat_model_start({}, [[]], run_id="2")


def test_evidence_record_shape_is_unchanged():
    # Saved scans are read by the page, so removing a field would break older files.
    assert {"evidence_id", "source_path", "start_line", "end_line"} <= set(EvidenceRef.model_fields)

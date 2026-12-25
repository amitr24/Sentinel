from __future__ import annotations

import dataclasses
import threading
import time
from typing import Any

import pytest

from sentinel.agents.runtime import DeepAgentsRuntime
from sentinel.agents.throttle import ModelCallThrottle, ThrottleMiddleware, is_rate_limit
from sentinel.cli import main
from sentinel.contracts import RepositoryGraphAgentOutput, RepositoryGraphSpecialistReview
from sentinel.profiles import PROFILES
from sentinel.telemetry import RunTelemetry, collecting


class RateLimitError(Exception):
    status_code = 429


def test_rate_limits_are_told_apart_from_permanent_failures():
    assert is_rate_limit(RateLimitError("slow down"))
    assert is_rate_limit(RuntimeError("429 RESOURCE_EXHAUSTED"))
    assert not is_rate_limit(RateLimitError("insufficient_quota: check your plan"))
    assert not is_rate_limit(RuntimeError("connection error"))


def test_rate_limited_call_is_resent_after_a_growing_wait():
    waits: list[float] = []
    throttle = ModelCallThrottle(sleep=waits.append)
    answers: list[Any] = [RateLimitError("slow down"), RateLimitError("slow down"), "ok"]

    def request() -> Any:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    telemetry = RunTelemetry()
    with collecting(telemetry):
        assert throttle.call(request) == "ok"
    assert waits == [5, 10]
    assert [event.kind for event in telemetry.snapshot()[1]] == ["rate_limited"] * 2


def test_throttle_gives_up_eventually_and_never_retries_other_errors():
    waits: list[float] = []
    throttle = ModelCallThrottle(max_retries=2, sleep=waits.append)

    def limited() -> None:
        raise RateLimitError("slow down")

    def broken() -> None:
        raise ValueError("bad request")

    with pytest.raises(RateLimitError):
        throttle.call(limited)
    assert waits == [5, 10]
    with pytest.raises(ValueError, match="bad request"):
        throttle.call(broken)
    assert waits == [5, 10]
    assert throttle._active == 0


def test_a_burst_of_rate_limits_halves_the_cap_once_and_success_restores_it():
    throttle = ModelCallThrottle(sleep=lambda _: None)
    everyone_in_flight = threading.Barrier(8, timeout=10)
    first_attempt = threading.local()
    lock = threading.Lock()
    active = 0
    peak_after_limit = 0

    def request() -> str:
        nonlocal active, peak_after_limit
        if not getattr(first_attempt, "done", False):
            first_attempt.done = True
            everyone_in_flight.wait()
            raise RateLimitError("slow down")
        with lock:
            active += 1
            peak_after_limit = max(peak_after_limit, active)
        time.sleep(0.01)
        with lock:
            active -= 1
        return "ok"

    threads = [threading.Thread(target=throttle.call, args=(request,)) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert throttle._reductions == 1
    assert peak_after_limit <= 6  # 4 after the halving, then one more per successful round
    for _ in range(60):
        throttle.call(lambda: "ok")
    assert throttle.limit is None


def test_every_agent_role_shares_the_runtime_throttle(sample_graph, monkeypatch):
    from sentinel.agents.runtime import EvidenceToolbox
    from sentinel.contracts import SecurityReviewProposal

    captured: list[dict[str, Any]] = []
    monkeypatch.setattr("deepagents.create_deep_agent", lambda **kwargs: captured.append(kwargs))
    runtime = DeepAgentsRuntime("openai:gpt-test")
    toolbox = EvidenceToolbox(sample_graph, runtime.vulnerability_graph)
    runtime._agent(toolbox=toolbox, response_format=SecurityReviewProposal, planning=False)
    runtime._module_one_synthesis_agent(toolbox, runtime.profile, "module1")
    stacks = [call["middleware"] for call in captured]
    stacks += [agent["middleware"] for agent in captured[0]["subagents"]]
    assert len(stacks) == 7
    for stack in stacks:
        throttles = [item for item in stack if isinstance(item, ThrottleMiddleware)]
        assert [item.throttle for item in throttles] == [runtime.throttle]


@pytest.mark.parametrize("name", ["balanced", "deep"])
def test_only_deep_runs_the_graph_specialists_in_sequence(
    name, sample_graph, tmp_path, monkeypatch
):
    monkeypatch.setenv("OPENAI_API_KEY", "test-only-not-a-real-secret")
    runtime = DeepAgentsRuntime("openai:gpt-test", stage_cache_root=tmp_path)
    seen: dict[str, list[str]] = {}

    def specialist(**kwargs: Any) -> RepositoryGraphSpecialistReview:
        seen[kwargs["name"]] = [review.specialist for review in kwargs["prior_reviews"]]
        return RepositoryGraphSpecialistReview(
            specialist=kwargs["name"],
            conclusions=(),
            supporting_evidence_refs=(),
            asset_ids=(),
            unknown_conditions=(),
        )

    output = RepositoryGraphAgentOutput(
        asset_annotations=(),
        edges=(),
        unresolved=(),
        analyzed_asset_ids=(),
        coverage_warnings=(),
        summary="",
        specialist_reviews=(),
    )
    runtime._invoke_specialist = specialist  # type: ignore[method-assign]
    runtime._invoke_stage = lambda *_: {"structured_response": output}  # type: ignore[method-assign]
    graph = runtime.build_repository_graph(sample_graph, profile=PROFILES[name])
    first_two = ["repository-scan", "dependency-graph-building"]
    assert seen == {
        "repository-scan": [],
        "dependency-graph-building": [] if name == "balanced" else first_two[:1],
        "graph-review": first_two,
    }
    assert graph.specialist_reviews == (*first_two, "graph-review")


def test_parallel_graph_specialists_do_not_reuse_sequential_graph_caches():
    balanced = PROFILES["balanced"]
    sequential = dataclasses.replace(balanced, parallel_graph_specialists=False)
    assert balanced.discovery_identity() != sequential.discovery_identity()
    assert "parallel_graph_specialists" not in PROFILES["deep"].discovery_identity()


def test_cli_concurrency_overrides_the_profile(monkeypatch):
    captured: dict[str, Any] = {}

    def runtime(model: str, **options: Any) -> None:
        captured.update(options)
        raise RuntimeError("stop before network")

    monkeypatch.setattr("sentinel.cli.DeepAgentsRuntime", runtime)
    with pytest.raises(RuntimeError, match="stop before network"):
        main(["scan", ".", "--model", "openai:gpt-test", "--concurrency", "3"])
    assert captured["profile"].review_concurrency == 3
    assert captured["profile"].partition_concurrency == 3
    with pytest.raises(SystemExit, match="at least 1"):
        main(["scan", ".", "--concurrency", "0"])

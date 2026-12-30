"""The scan token limit: checked before every model call, and finished work is kept."""

from __future__ import annotations

import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from sentinel.cli import main
from sentinel.knowledge import curated_mvp_knowledge
from sentinel.module1 import ModuleOne
from sentinel.module2 import ModuleTwo
from sentinel.profiles import PROFILES
from sentinel.telemetry import RunTelemetry, TokenLimit, TokenLimitReached, collecting

ROLES = (
    "RepositoryGraphSpecialistReview",
    "RepositoryGraphAgentOutput",
    "ModuleOneSpecialistReview",
    "ModuleOneAgentOutput",
    "SecurityReviewProposal",
    "PlanningProposal",
    "SpecialistReview",
    "IndependentReview",
)
REPLY = 50  # output tokens each scripted reply reports


def test_a_call_that_does_not_fit_ends_the_scan():
    stops = []
    limit = TokenLimit(100, stops.append)
    limit.start("a", 60)
    limit.finish("a", 50)
    limit.start("b", 50)
    limit.finish("b", 45)
    with pytest.raises(TokenLimitReached, match="95 of 100"):
        limit.start("c", 6)
    with pytest.raises(TokenLimitReached):
        limit.start("d", 1)  # would fit, but the scan has already stopped
    assert limit.used == 95
    assert len(stops) == 1


@pytest.mark.parametrize("bad", [0, -5])
def test_the_limit_must_be_positive(bad, capsys):
    with pytest.raises(ValueError, match="positive"):
        TokenLimit(bad)
    with pytest.raises(SystemExit) as stopped:
        main(["scan", ".", "--max-tokens", str(bad)])
    assert stopped.value.code == 2
    assert "positive" in capsys.readouterr().err


def test_calls_running_at_the_same_time_cannot_pass_the_limit_together():
    limit = TokenLimit(1_000)
    open_calls, most_open, lock = 0, 0, threading.Lock()
    together = threading.Barrier(2, timeout=10)

    def call(number):
        nonlocal open_calls, most_open
        try:
            limit.start(number, 400)
        except TokenLimitReached:
            return False
        with lock:
            open_calls += 1
            most_open = max(most_open, open_calls)
        if number < 2:
            together.wait()
        with lock:
            open_calls -= 1
        limit.finish(number, 300)
        return True

    with ThreadPoolExecutor(8) as pool:
        first = [pool.submit(call, number) for number in range(2)]
        assert all(item.result(timeout=20) for item in first)
        rest = [item.result(timeout=20) for item in [pool.submit(call, n) for n in range(2, 8)]]
    assert most_open == 2, "two calls of 400 fit in 1,000; a third has to wait"
    assert sum(rest) == 1
    assert limit.used == 900


def test_a_waiting_call_starts_when_another_reports_its_usage():
    limit = TokenLimit(100)
    limit.start("a", 80)
    started = threading.Event()
    waiting = threading.Thread(target=lambda: (limit.start("b", 40), started.set()), daemon=True)
    waiting.start()
    assert not started.wait(0.2)
    limit.finish("a", 10)
    assert started.wait(10)


def test_usage_the_provider_does_not_report_is_estimated():
    class ProviderError(Exception):
        status_code: int | None = None

    def spent_after(finish):
        telemetry = RunTelemetry(max_tokens=10_000)
        with telemetry.stage("probe") as counter:
            counter.on_chat_model_start({}, [[AIMessage(content="x" * 3_000)]], run_id="r")
            finish(counter)
        return telemetry.token_limit.used

    def answer(counter, **usage):
        message = AIMessage(content="y" * 300, **usage)
        response = SimpleNamespace(generations=[[ChatGeneration(message=message)]])
        counter.on_llm_end(response, run_id="r")

    usage = {"input_tokens": 700, "output_tokens": 50, "total_tokens": 750}
    assert spent_after(lambda counter: answer(counter, usage_metadata=usage)) == 750
    assert spent_after(answer) >= 1_100
    assert spent_after(lambda counter: counter.on_llm_error(TimeoutError(), run_id="r")) >= 1_000
    rejected = ProviderError()
    rejected.status_code = 429
    assert spent_after(lambda counter: counter.on_llm_error(rejected, run_id="r")) == 0


@pytest.fixture
def scan(sample_repo, tmp_path_factory, monkeypatch, capsys):
    """`sentinel scan` on the real agent library; only the provider's network reply is scripted."""
    calls: list[tuple[str, int]] = []

    def reply(self, messages, stop=None, run_manager=None, **options):
        bound = str(options["tools"])
        role = next(
            name for name in ROLES if re.search(rf"['\"]?name['\"]?[:=] ?['\"]{name}['\"]", bound)
        )
        text = "\n".join(str(message.content) for message in messages)
        turn = sum(isinstance(message, AIMessage) for message in messages)
        handles = re.findall(r"S\d{6}", str(messages[-1].content))
        # The file under review, as the packet or the delegation names it.
        named = re.search(r'"(?:node|primary_file)": "([^"]+)"|Target file: (\S+)', text)
        primary = (named.group(1) or named.group(2)) if named else "services/loader.py"
        name, args = role, {}
        if role in {"RepositoryGraphSpecialistReview", "ModuleOneSpecialistReview"}:
            args = {
                "specialist": re.search(r'"assigned_specialist": "([\w-]+)"', text).group(1),
                "conclusions": [],
                "supporting_evidence_refs": [],
                "asset_ids": [],
                "unknown_conditions": [],
            }
        elif role in {"RepositoryGraphAgentOutput", "ModuleOneAgentOutput"}:
            empty = (
                ("asset_annotations", "edges", "unresolved")
                if role == "RepositoryGraphAgentOutput"
                else ("candidates",)
            )
            empty += ("analyzed_asset_ids", "coverage_warnings", "specialist_reviews")
            args = {field: [] for field in empty} | {"summary": "s"}
        elif role == "SecurityReviewProposal" and turn == 0:
            name = "task"
            args = {"description": f"Target file: {primary}", "subagent_type": "code-analysis"}
        elif turn == 0:
            name = "read_source_span"
            args = {"path": primary, "start_line": 1, "end_line": 3}
        elif role == "SpecialistReview":
            args = {
                "specialist": "code-analysis",
                "conclusions": [],
                "supporting_evidence_refs": handles[:1],
                "contradictory_evidence_refs": [],
                "unknown_conditions": [],
            }
        elif role == "SecurityReviewProposal":
            args = {
                "candidate_id": "C000001",
                "primary_asset_id": re.search(r"primary_asset_id to '(A\d{6})'", text).group(1),
                "vulnerability_id": re.search(r"vulnerability_id to '([\w:-]+)'", text).group(1),
                "status": "strongly_supported",
                "supporting_evidence_refs": handles[:1],
                "contradictory_evidence_refs": [],
                "related_nodes": [],
                "criticality": "unknown",
                "criticality_basis": "b",
                "relationship_explanation": "r",
                "assumptions": [],
                "analyst_summary": "a",
                "specialist_reviews": [],
            }
        elif role == "IndependentReview":
            condition = {"condition": "c", "result": "shown", "evidence_refs": handles[:1]}
            args = {"verdict": "supported", "conditions": [condition], "summary": "second"}
        read = (len(text) + len(bound)) // 3
        calls.append((role, read + REPLY))
        message = AIMessage(
            content="",
            tool_calls=[{"name": name, "args": args, "id": f"{role}-{turn}"}],
            usage_metadata={
                "input_tokens": read,
                "output_tokens": REPLY,
                "total_tokens": read + REPLY,
            },
        )
        return ChatResult(generations=[ChatGeneration(message=message)])

    monkeypatch.setattr("langchain_openai.ChatOpenAI._generate", reply)
    monkeypatch.setenv("OPENAI_API_KEY", "test-placeholder")

    def run(limit=None, *, folder=None, through="module2", profile="fast"):
        folder = folder or tmp_path_factory.mktemp("work")
        monkeypatch.chdir(folder)
        calls.clear()
        output = folder / "scan.json"
        output.unlink(missing_ok=True)
        command = ["scan", str(sample_repo), "--through", through, "--model", "openai:test-model"]
        command += ["--profile", profile, "--output", str(output)]
        command += ["--max-tokens", str(limit)] if limit else []
        code = main(command)
        bundle = json.loads(output.read_text(encoding="utf-8")) if output.exists() else None
        return SimpleNamespace(
            code=code,
            bundle=bundle,
            calls=list(calls),
            used=sum(tokens for _, tokens in calls),
            folder=folder,
            says=capsys.readouterr().err,
            statuses=[row["verification_status"] for row in (bundle or {}).get("findings", [])],
            events=[row["kind"] for row in (bundle or {}).get("run_events", [])],
        )

    return run


def test_a_scan_that_fits_is_unchanged_and_reports_its_usage(scan):
    plain, limited = scan(), scan(10_000_000)
    assert plain.code == limited.code == 0
    assert plain.calls == limited.calls and len(plain.calls) > 10
    assert set(plain.statuses) == {"strongly_supported"} == set(limited.statuses)
    assert plain.says == ""
    assert f"Used {limited.used:,} of 10,000,000 tokens." in limited.says


def before(run, role):
    """A limit with room for everything up to the first call by `role`, but not for that call."""
    first = [name for name, _ in run.calls].index(role)
    return sum(tokens for _, tokens in run.calls[:first]) + 200


def test_stopping_early_writes_no_result_and_keeps_finished_steps(scan):
    full = scan()
    stopped = scan(before(full, "ModuleOneAgentOutput"))
    assert stopped.code == 3
    assert stopped.bundle is None
    assert "Token limit reached" in stopped.says and "no result was written" in stopped.says
    assert 0 < len(stopped.calls) < len(full.calls)
    resumed = scan(10_000_000, folder=stopped.folder)
    assert resumed.code == 0
    assert stopped.calls + resumed.calls == full.calls, "no finished step is paid for twice"


@pytest.mark.parametrize("role", ["SecurityReviewProposal", "SpecialistReview"])
def test_stopping_in_a_review_marks_it_not_reviewed(scan, role):
    full = scan()
    stopped = scan(before(full, role))
    assert stopped.code == 3
    assert set(stopped.statuses) == {"not_analyzed"}
    for finding in stopped.bundle["findings"]:
        assert finding["analyst_summary"].startswith("Not reviewed: the scan reached")
        assert finding["assumptions"][0] == "token_limit:TokenLimitReached"
    count = len(stopped.statuses)
    assert f"{count} of {count} issues were not reviewed" in stopped.says
    assert stopped.events.count("token_limit_reached") == 1


def test_stopping_before_the_second_review_does_not_give_a_verdict(scan):
    full = scan()
    stopped = scan(before(full, "IndependentReview"))
    assert stopped.code == 3
    assert stopped.statuses == ["inconclusive", *["not_analyzed"] * (len(full.statuses) - 1)]
    assert "1 did not get their second review" in stopped.says
    assert scan(10_000_000, folder=stopped.folder).statuses == full.statuses


def test_a_plan_that_does_not_fit_keeps_the_reviews(scan):
    reviews = scan()
    stopped = scan(reviews.used + 200, through="module3")
    assert stopped.code == 3
    assert stopped.statuses == reviews.statuses
    assert stopped.bundle["planning"] is None
    assert "No fix plan was made." in stopped.says


@pytest.mark.parametrize("profile", ["fast", "balanced"])
def test_no_limit_is_ever_passed_and_repeating_the_command_finishes(scan, profile):
    full = scan(profile=profile)
    # Room for one whole review, which is the largest step that is saved only when it is complete.
    limit = max(tokens for _, tokens in full.calls) * 8
    assert limit < full.used
    folder, runs = None, 0
    while True:
        part = scan(limit, folder=folder, profile=profile)
        folder, runs = part.folder, runs + 1
        assert part.used <= limit + REPLY * 8, "only replies in progress can go over"
        if part.code == 0:
            break
        assert runs < 20, "no progress"
    assert runs > 1
    assert part.statuses == full.statuses


def test_under_a_limit_the_first_unsaved_review_runs_alone(sample_graph):
    """Several reviews sharing the last tokens could all stop unfinished, on every repeat."""
    candidate = ModuleOne().run(sample_graph, curated_mvp_knowledge())[0]
    candidates = tuple(
        candidate.model_copy(update={"candidate_id": f"candidate:{number}"}) for number in range(5)
    )
    telemetry, running, seen = RunTelemetry(max_tokens=1_000), [], []

    class Runtime:
        is_deepagents = True

        def review_candidate(self, candidate, graph, **_):
            running.append(candidate)
            time.sleep(0.1)
            seen.append((candidate.candidate_id[-1], len(running)))
            if candidate.candidate_id != "candidate:0":  # the first one is saved already
                telemetry.token_limit.used += 10
            running.remove(candidate)
            raise RuntimeError("not needed here")

    with collecting(telemetry):
        found = ModuleTwo(Runtime()).run(candidates, sample_graph, profile=PROFILES["balanced"])
    assert [row.candidate_id for row in found] == [row.candidate_id for row in candidates]
    assert seen[:2] == [("0", 1), ("1", 1)]
    assert max(count for _, count in seen[2:]) > 1, "the others still run at the same time"

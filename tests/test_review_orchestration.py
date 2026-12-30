"""Module II rounds: investigate, one follow-up for unread source, then a blind second review."""

from __future__ import annotations

import dataclasses
import json
import re
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from sentinel.agents.runtime import DeepAgentsRuntime
from sentinel.contracts import (
    ConditionCheck,
    EvidenceGap,
    IndependentReview,
    SecurityReviewProposal,
)
from sentinel.knowledge import curated_mvp_knowledge
from sentinel.module1 import ModuleOne
from sentinel.module2 import ModuleTwo
from sentinel.profiles import PROFILES
from sentinel.telemetry import RunTelemetry, collecting

FIRST, REPAIR, FOLLOW_UP, SECOND = (
    "module2-candidate-review",
    "module2-review-repair",
    "module2-review-follow-up",
    "module2-independent-review",
)


@pytest.fixture
def scripted(sample_graph, tmp_path, monkeypatch):
    """A real runtime whose model turns are scripted; its tools, checks and cache are real."""
    candidate = next(
        row
        for row in ModuleOne().run(sample_graph, curated_mvp_knowledge())
        if row.node == "services/loader.py"
    )
    runtime = DeepAgentsRuntime("google_genai:gemini-2.5-flash", stage_cache_root=tmp_path / "c")
    calls, packets, script, telemetry = [], [], {}, RunTelemetry()
    toolboxes = []

    def invoke(make_agent, payload, stage):
        agent = make_agent()
        # The supervisor's tools belong to its specialists; the second reviewer has its own.
        tools = agent["tools"] or agent["subagents"][0]["tools"]
        toolbox = tools[0].func.__self__
        calls.append(stage)
        packets.append(json.loads(payload["messages"][0]["content"]))
        toolboxes.append(toolbox)
        return {"structured_response": script[stage](toolbox), "messages": []}

    monkeypatch.setattr("deepagents.create_deep_agent", lambda **settings: settings)
    monkeypatch.setattr(runtime, "_invoke_stage", invoke)

    def decide(status, *, path="services/loader.py", refs=None, gaps=()):
        def answer(toolbox):
            handle = toolbox.read_source_span(path, 1, 3)["evidence_ref"] if path else None
            cited = refs if refs is not None else (handle,) if handle else ()
            return SecurityReviewProposal(
                candidate_id="C000001",
                primary_asset_id=candidate.asset_id,
                vulnerability_id=candidate.vulnerability_id,
                status=status,
                supporting_evidence_refs=() if status == "refuted" else cited,
                contradictory_evidence_refs=cited if status == "refuted" else (),
                related_nodes=(),
                criticality="unknown",
                criticality_basis="b",
                relationship_explanation="r",
                assumptions=(),
                analyst_summary="FIRST-REVIEW-REASONING",
                specialist_reviews=(),
                evidence_gaps=gaps,
                independent_verdict="supported",
            )

        return answer

    def second(verdict, result, *, also=()):
        def answer(toolbox):
            handle = toolbox.read_source_span("services/loader.py", 2, 3)["evidence_ref"]
            return IndependentReview(
                verdict=verdict,
                conditions=(
                    ConditionCheck(
                        condition="input reaches the sink",
                        result=result,
                        evidence_refs=(handle,),
                    ),
                    *(
                        ConditionCheck(condition="other", result=result, evidence_refs=(ref,))
                        for ref in also
                    ),
                ),
                summary="second",
            )

        return answer

    def run(profile=PROFILES["balanced"]):
        with collecting(telemetry):
            return ModuleTwo(runtime).run((candidate,), sample_graph, profile=profile)[0]

    return SimpleNamespace(
        run=run,
        script=script,
        calls=calls,
        packets=packets,
        toolboxes=toolboxes,
        decide=decide,
        second=second,
        events=lambda: [event.kind for event in telemetry.snapshot()[1]],
    )


def test_agreeing_reviews_give_a_finding_that_is_cached(scripted):
    scripted.script |= {
        FIRST: scripted.decide("strongly_supported"),
        SECOND: scripted.second("supported", "shown"),
    }
    finding = scripted.run()
    assert finding.verification_status.value == "strongly_supported"
    assert finding.independent_verdict == "supported"
    assert len(finding.source_sink_evidence_refs) == 2, "both reviewers' lines are cited"
    assert scripted.run() == finding
    assert scripted.calls == [FIRST, SECOND], "the rerun came from the cache"


def test_second_reviewer_is_not_told_the_first_verdict(scripted):
    scripted.script |= {
        FIRST: scripted.decide("strongly_supported"),
        SECOND: scripted.second("supported", "shown"),
    }
    scripted.run()
    packet = scripted.packets[1]
    assert set(packet) == {
        "hypothesis",
        "vulnerability_id",
        "vulnerability_name",
        "primary_file",
        "preconditions",
        "weakness_documentation",
        "places_to_start",
        "instruction",
    }
    assert "FIRST-REVIEW-REASONING" not in json.dumps(packet)
    assert packet["places_to_start"] == ["services/loader.py:1-3"]
    assert scripted.toolboxes[0] is not scripted.toolboxes[1]


@pytest.mark.parametrize(
    ("status", "answer"),
    [
        ("strongly_supported", ("not_shown", "not_shown")),
        ("strongly_supported", ("refuted", "contradicted")),
        ("refuted", ("supported", "shown")),
    ],
)
def test_disagreement_is_inconclusive_without_another_round(scripted, status, answer):
    scripted.script |= {FIRST: scripted.decide(status), SECOND: scripted.second(*answer)}
    finding = scripted.run()
    assert finding.verification_status.value == "inconclusive"
    assert finding.independent_verdict == answer[0]
    assert scripted.calls == [FIRST, SECOND]
    assert "review_disagreement" in scripted.events()


@pytest.mark.parametrize("reference", ["S000009", "E000001"])
def test_second_reviewer_cannot_cite_what_it_did_not_open(scripted, reference):
    # S000009 was never minted, and E000001 is an inventory record, not source lines.
    scripted.script |= {
        FIRST: scripted.decide("strongly_supported"),
        SECOND: scripted.second("supported", "shown", also=(reference,)),
        f"{SECOND}:repair": scripted.second("supported", "shown", also=(reference,)),
    }
    finding = scripted.run()
    assert finding.verification_status.value == "inconclusive"
    assert finding.independent_verdict == "not_shown"
    assert scripted.calls == [FIRST, SECOND, f"{SECOND}:repair"]


def test_what_only_the_first_reviewer_read_does_not_count_for_the_second(scripted):
    def from_the_first(toolbox):
        reference = next(iter(scripted.toolboxes[0].span_evidence))
        check = ConditionCheck(condition="c", result="shown", evidence_refs=(reference,))
        return IndependentReview(verdict="supported", conditions=(check,), summary="second")

    scripted.script |= {
        FIRST: scripted.decide("strongly_supported"),
        SECOND: from_the_first,
        f"{SECOND}:repair": from_the_first,
    }
    assert scripted.run().verification_status.value == "inconclusive"


def test_unread_source_gets_one_follow_up(scripted):
    gap = EvidenceGap(path="api/routes.py", question="Is the caller checked?")
    scripted.script |= {
        FIRST: scripted.decide("inconclusive", gaps=(gap,)),
        FOLLOW_UP: scripted.decide("strongly_supported"),
        SECOND: scripted.second("supported", "shown"),
    }
    assert scripted.run().verification_status.value == "strongly_supported"
    assert scripted.calls == [FIRST, FOLLOW_UP, SECOND]
    assert scripted.packets[1]["unread_source"][0]["path"] == "api/routes.py"
    assert "review_follow_up" in scripted.events()

    # Still unsure: the review ends, and no second reviewer is paid for.
    scripted.calls.clear()
    scripted.script[FOLLOW_UP] = scripted.decide("inconclusive", gaps=(gap,))
    other = dataclasses.replace(PROFILES["balanced"], subagent_tool_calls=9)
    assert scripted.run(other).verification_status.value == "inconclusive"
    assert scripted.calls == [FIRST, FOLLOW_UP]


@pytest.mark.parametrize(
    "gap",
    [
        {"path": "not/in/repository.py"},
        {"path": "services/loader.py"},
        {"path": "services/loader.py", "start_line": 2, "end_line": 3},
    ],
)
def test_questions_the_repository_cannot_answer_cost_nothing(scripted, gap):
    gaps = (EvidenceGap(question="q", **gap),)
    scripted.script |= {FIRST: scripted.decide("inconclusive", gaps=gaps)}
    assert scripted.run().verification_status.value == "inconclusive"
    assert scripted.calls == [FIRST]


def test_unread_lines_of_a_partly_read_file_are_a_gap(sample_graph):
    from sentinel.agents.runtime import EvidenceToolbox

    toolbox = EvidenceToolbox(sample_graph, mint_span_evidence=True)
    toolbox.read_source_span("api/routes.py", 1, 2)
    toolbox.read_source_span("api/routes.py", 3, 3)

    def open_gap(start, end):
        return toolbox.can_answer(
            EvidenceGap(path="api/routes.py", question="q", start_line=start, end_line=end)
        )

    assert [open_gap(1, 3), open_gap(3, 4), open_gap(4, None)] == [False, True, True]


def test_fast_profile_has_no_follow_up(scripted):
    gaps = (EvidenceGap(path="api/routes.py", question="q"),)
    scripted.script |= {FIRST: scripted.decide("inconclusive", gaps=gaps)}
    scripted.run(PROFILES["fast"])
    assert scripted.calls == [FIRST]


def test_a_broken_follow_up_keeps_the_valid_review(scripted):
    gaps = (EvidenceGap(path="api/routes.py", question="q"),)
    scripted.script |= {
        FIRST: scripted.decide("inconclusive", gaps=gaps),
        FOLLOW_UP: scripted.decide("strongly_supported", refs=("S000099",)),
    }
    assert scripted.run().verification_status.value == "inconclusive"
    assert scripted.calls == [FIRST, FOLLOW_UP]


def test_an_unsupported_claim_is_repaired_before_paying_for_a_second_review(scripted):
    scripted.script |= {
        FIRST: scripted.decide("strongly_supported", path="api/routes.py"),
        REPAIR: scripted.decide("inconclusive"),
    }
    assert scripted.run().verification_status.value == "inconclusive"
    assert scripted.calls == [FIRST, REPAIR]


def test_a_crashed_follow_up_keeps_the_valid_review_and_is_retried(scripted):
    def crash(_):
        raise RuntimeError("provider timeout")

    gaps = (EvidenceGap(path="api/routes.py", question="q"),)
    scripted.script |= {FIRST: scripted.decide("inconclusive", gaps=gaps), FOLLOW_UP: crash}
    finding = scripted.run()
    assert finding.verification_status.value == "inconclusive"
    assert finding.analyst_summary == "FIRST-REVIEW-REASONING"
    assert "review_round_failed" in scripted.events()
    scripted.run()
    assert scripted.calls == [FIRST, FOLLOW_UP] * 2, "a failed round is not cached"


@pytest.mark.parametrize("status", ["strongly_supported", "refuted"])
def test_a_crashed_second_review_leaves_the_verdict_unconfirmed(scripted, status):
    def crash(_):
        raise RuntimeError("provider timeout")

    scripted.script |= {FIRST: scripted.decide(status), SECOND: crash}
    finding = scripted.run()
    assert finding.verification_status.value == "inconclusive"
    assert finding.independent_verdict is None
    assert finding.source_sink_evidence_refs or finding.contradictory_evidence_refs
    assert "FIRST-REVIEW-REASONING" in finding.analyst_summary
    assert any(item.startswith("second_review_failed") for item in finding.assumptions)
    assert "review_round_failed" in scripted.events()
    scripted.script[SECOND] = scripted.second("supported", "shown")
    scripted.run()
    assert scripted.calls == [FIRST, SECOND] * 2, "a failed second review is not cached"


def test_a_crashed_first_review_is_not_analyzed(scripted):
    def crash(_):
        raise RuntimeError("provider timeout")

    scripted.script |= {FIRST: crash}
    assert scripted.run().verification_status.value == "not_analyzed"


@pytest.mark.parametrize(
    ("model_id", "client_class", "key"),
    [
        ("openai:gpt-5.6-luna", "langchain_openai.ChatOpenAI", "OPENAI_API_KEY"),
        (
            "google_genai:gemini-2.5-flash",
            "langchain_google_genai.ChatGoogleGenerativeAI",
            "GOOGLE_API_KEY",
        ),
    ],
)
@pytest.mark.parametrize(
    ("second_verdict", "result", "expected"),
    [("supported", "shown", "strongly_supported"), ("refuted", "contradicted", "inconclusive")],
)
def test_the_whole_review_runs_on_real_agents(
    model_id,
    client_class,
    key,
    second_verdict,
    result,
    expected,
    sample_graph,
    tmp_path,
    monkeypatch,
):
    """Only the provider's network reply is scripted: the agents, delegation, tool calls, schema
    conversion and structured answers all go through the installed libraries."""
    monkeypatch.setenv(key, "test-placeholder")
    candidate = next(
        row
        for row in ModuleOne().run(sample_graph, curated_mvp_knowledge())
        if row.node == "services/loader.py"
    )
    offered: dict[str, set[str]] = {}
    seen: dict[str, str] = {}
    known = (
        "SecurityReviewProposal",
        "SpecialistReview",
        "IndependentReview",
        "task",
        "read_source_span",
        "graph_neighbors",
        "write_file",
        "edit_file",
        "execute",
        "ls",
        "glob",
        "grep",
    )

    def reply(self, messages, stop=None, run_manager=None, **options):
        text = "\n".join(str(message.content) for message in messages)
        bound = str(options["tools"])
        tools = {
            name for name in known if re.search(rf"['\"]?name['\"]?[:=] ?['\"]{name}['\"]", bound)
        }
        role = next(name for name in known[:3] if name in tools)
        offered[role] = tools
        seen[role] = text
        turn = sum(isinstance(message, AIMessage) for message in messages)
        handles = re.findall(r"S\d{6}", str(messages[-1].content))
        if role == "SecurityReviewProposal" and turn == 0:
            name = "task"
            args = {"description": "Read services/loader.py", "subagent_type": "code-analysis"}
        elif turn == 0:
            name = "read_source_span"
            args = {"path": "services/loader.py", "start_line": 1, "end_line": 3}
        elif role == "SpecialistReview":
            name = role
            args = {
                "specialist": "code-analysis",
                "conclusions": ["FIRST-REVIEW-REASONING"],
                "supporting_evidence_refs": handles[:1],
                "contradictory_evidence_refs": [],
                "unknown_conditions": [],
            }
        elif role == "SecurityReviewProposal":
            name = role
            args = {
                "candidate_id": "C000001",
                "primary_asset_id": re.search(r"A\d{6}", text).group(),
                "vulnerability_id": candidate.vulnerability_id,
                "status": "strongly_supported",
                "supporting_evidence_refs": handles[:1],
                "contradictory_evidence_refs": [],
                "related_nodes": [],
                "criticality": "unknown",
                "criticality_basis": "b",
                "relationship_explanation": "r",
                "assumptions": [],
                "analyst_summary": "FIRST-REVIEW-REASONING",
                "specialist_reviews": [],
            }
        else:
            name = role
            condition = {"condition": "c", "result": result, "evidence_refs": handles[:1]}
            args = {"verdict": second_verdict, "conditions": [condition], "summary": "second"}
        call = {"name": name, "args": args, "id": f"{role}-{turn}"}
        message = AIMessage(content="", tool_calls=[call])
        return ChatResult(generations=[ChatGeneration(message=message)])

    monkeypatch.setattr(f"{client_class}._generate", reply)
    runtime = DeepAgentsRuntime(model_id, stage_cache_root=tmp_path / "c")
    finding = ModuleTwo(runtime).run((candidate,), sample_graph)[0]

    assert finding.verification_status.value == expected
    assert finding.independent_verdict == second_verdict
    assert set(offered) == set(known[:3]), "supervisor, specialist and second reviewer all ran"
    assert "task" in offered["SecurityReviewProposal"]
    assert "read_source_span" in offered["IndependentReview"]
    assert "task" not in offered["IndependentReview"]
    for role, tools in offered.items():
        assert not tools & set(known[6:]), f"{role} was offered a write, shell or filesystem tool"
    assert "FIRST-REVIEW-REASONING" in seen["SecurityReviewProposal"]
    assert "FIRST-REVIEW-REASONING" not in seen["IndependentReview"]
    assert "strongly_supported" not in seen["IndependentReview"].split('"hypothesis"', 1)[1]


def test_a_change_elsewhere_in_the_graph_does_not_repeat_a_review(
    scripted, sample_graph, monkeypatch
):
    scripted.script |= {
        FIRST: scripted.decide("strongly_supported"),
        SECOND: scripted.second("supported", "shown"),
    }
    original, change = ModuleTwo.run, {}
    monkeypatch.setattr(
        ModuleTwo,
        "run",
        lambda self, rows, graph, **options: original(
            self, rows, graph.model_copy(update=change), **options
        ),
    )
    first = scripted.run()
    change["digest"] = "0" * 64
    assert scripted.run() == first and scripted.calls == [FIRST, SECOND]
    change["edges"] = ()
    scripted.run()
    assert scripted.calls == [FIRST, SECOND] * 2, "its own neighborhood changed"


def test_a_second_review_survives_a_failed_repair(scripted):
    def crash(_):
        raise RuntimeError("503")

    repair = f"{SECOND}:repair"
    scripted.script |= {
        FIRST: scripted.decide("strongly_supported"),
        SECOND: scripted.second("supported", "not_shown"),
        repair: crash,
    }
    finding = scripted.run()
    assert finding.verification_status.value == "inconclusive"
    assert finding.independent_verdict == "not_shown"
    assert not any("second_review_failed" in note for note in finding.assumptions)
    assert "review_round_failed" in scripted.events()
    scripted.run()
    assert scripted.calls == [FIRST, SECOND, repair] * 2, "it is tried again next time"


def test_the_supervisor_is_not_told_to_use_tools_it_does_not_have(scripted):
    scripted.script |= {FIRST: scripted.decide("inconclusive")}
    scripted.run(PROFILES["fast"])
    assert "have them read" in scripted.packets[0]["instruction"]
    assert not re.search(r"handles, read targeted", scripted.packets[0]["instruction"])

"""What each agent is shown: complete, small enough to be read, and only what it needs."""

from __future__ import annotations

import json
import re

import pytest
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from sentinel.agents.runtime import (
    AGENT_SKILLS,
    MAX_PACKET_CHARS,
    MAX_REJECTED_ANSWERS,
    MAX_RESULT_CHARS,
    ContractRepairFailed,
    DeepAgentsRuntime,
    EvidenceToolbox,
)
from sentinel.contracts import IndependentReview
from sentinel.knowledge_graph import load_predefined_graph
from sentinel.phase0 import RepositoryExtractor
from sentinel.profiles import PROFILES

MODEL = "google_genai:gemini-2.5-flash"
GENERATE = "langchain_google_genai.ChatGoogleGenerativeAI._generate"


@pytest.fixture(scope="module")
def big_graph(tmp_path_factory):
    """260 files with long paths and about 1,000 relationships, like a mid-sized service."""
    root = tmp_path_factory.mktemp("big")
    folder = root / "services/community/internal/application"
    folder.mkdir(parents=True)
    (folder / "__init__.py").write_text("")
    for number in range(260):
        targets = [(number * 7 + step * 13) % 260 for step in range(4)]
        lines = [
            f"from services.community.internal.application.component_{t:03d} import run"
            for t in targets
        ]
        (folder / f"component_{number:03d}.py").write_text("\n".join(lines) + "\n")
    return RepositoryExtractor().extract(root)


def test_the_graph_agent_gets_every_hint_in_a_request_that_is_not_cut(big_graph):
    toolbox = EvidenceToolbox(big_graph)
    assert len(big_graph.edges) > 900
    packet = toolbox.hint_packet()
    shown = {row[0] for rows in packet["by_source_file"].values() for row in rows}
    assert shown == set(toolbox.hint_handles)
    assert len(json.dumps(packet)) < 0.6 * len(json.dumps(toolbox.hint_table()))
    first = next(iter(packet["by_source_file"].values()))[0]
    assert dict(zip(packet["columns"], first, strict=True))["target"] in toolbox.asset_handles
    small = toolbox.hint_packet(with_evidence=False)
    assert {row[0] for rows in small["by_source_file"].values() for row in rows} == shown


def test_paging_through_a_lookup_returns_every_row_and_never_a_preview(big_graph):
    toolbox = EvidenceToolbox(big_graph)
    for tool, field, key in (
        (toolbox.edge_hints, "edge_hints", "hint_ref"),
        (toolbox.list_assets, "assets", "asset_id"),
    ):
        seen, pages = [], 0
        while True:
            page = tool(offset=len(seen), limit=200)
            assert len(json.dumps(page)) < MAX_RESULT_CHARS + 2_000
            seen += [row[key] for row in page[field]]
            pages += 1
            if not page["truncated"]:
                break
        assert len(seen) == len(set(seen)) == page.get("total_hints", page.get("total_matching"))
        assert pages <= PROFILES["fast"].specialist_tool_calls


def test_neighbors_list_each_edge_once_and_keep_the_requested_file(big_graph):
    toolbox = EvidenceToolbox(big_graph)
    for handle in list(toolbox.asset_handles)[-3:]:
        result = toolbox.graph_neighbors(handle, depth=3)
        assert handle in {node["asset_id"] for node in result["nodes"]}
        hints = [edge["hint_ref"] for edge in result["edges"]]
        assert hints and len(hints) == len(set(hints))


def test_a_search_never_shows_a_line_of_a_private_key(tmp_path):
    body = "MIIabcdefghijklmnopqrstuvwxyz0123456789"
    text = "KEY = (\n-----BEGIN " + f"PRIVATE KEY-----\n{body}\n-----END\n)\nafter = body\n"
    (tmp_path / "a.py").write_text(text)
    toolbox = EvidenceToolbox(RepositoryExtractor().extract(tmp_path))
    result = toolbox.search_source("MIIabc")
    assert len(result["matches"]) == 1 and body not in json.dumps(result)
    assert toolbox.search_source("after")["matches"][0]["untrusted_source"] == "after = body"


def test_a_request_the_agent_could_not_read_is_never_sent(tmp_path, monkeypatch):
    runtime = DeepAgentsRuntime(MODEL, stage_cache_root=tmp_path)
    monkeypatch.setattr(runtime, "_invoke_stage", lambda *_: pytest.fail("a call was paid for"))
    payload = {"messages": [{"role": "user", "content": "x" * (MAX_PACKET_CHARS + 1)}]}
    with pytest.raises(ContractRepairFailed, match="too large"):
        runtime._invoke_typed(lambda: None, payload, "graph", IndependentReview)


def test_weakness_documentation_names_the_controls_to_look_for(sample_graph):
    toolbox = EvidenceToolbox(sample_graph, load_predefined_graph())
    for weakness in ("CWE-89", "CWE-79", "CWE-639", "CWE-918"):
        related = toolbox.weakness_documentation(weakness)["related"]
        kinds = [row["relation"] for row in related]
        assert len(related) <= 25 and not any("MEMBER_OF" in kind for kind in kinds)
        known = toolbox.knowledge.neighborhood(weakness, limit=10_000)
        if any(row.relation_type == "MITIGATED_BY" for row in known):
            assert kinds[0] == "MITIGATED_BY", weakness


def _run(runtime, monkeypatch, answer, *, skill="independent-review"):
    """One agent on the real library; `answer(turn)` is the provider's reply."""
    prompts = []

    def reply(self, messages, stop=None, run_manager=None, **_):
        prompts.append(str(messages[0].content))
        call = {"name": "IndependentReview", "args": answer(len(prompts)), "id": f"c{len(prompts)}"}
        return ChatResult(
            generations=[ChatGeneration(message=AIMessage(content="", tool_calls=[call]))]
        )

    monkeypatch.setattr(GENERATE, reply)

    def make_agent():
        return runtime._typed_agent(
            model=runtime.review_client,
            tools=[],
            system_prompt="s",
            response_format=IndependentReview,
            skill=skill,
        )

    payload = {
        "messages": [{"role": "user", "content": "q"}],
        "files": runtime._skill_files(),
    }
    return prompts, lambda: runtime._invoke_typed(make_agent, payload, "s", IndependentReview)


def test_an_agent_that_never_gives_a_valid_answer_is_stopped(tmp_path, monkeypatch):
    runtime = DeepAgentsRuntime(MODEL, stage_cache_root=tmp_path)
    prompts, run = _run(runtime, monkeypatch, lambda _: {"verdict": "maybe"})
    with pytest.raises(ContractRepairFailed, match="failed validation more than"):
        run()
    assert len(prompts) == MAX_REJECTED_ANSWERS + 1


@pytest.mark.parametrize("agent", ["independent-review", "module1", "code-analysis"])
def test_an_agent_sees_its_own_skill_and_can_repair_an_answer(tmp_path, monkeypatch, agent):
    runtime = DeepAgentsRuntime(MODEL, stage_cache_root=tmp_path)
    good = {"verdict": "not_shown", "conditions": [], "summary": "s"}
    answers = {1: {"verdict": "maybe"}, 2: good}
    prompts, run = _run(runtime, monkeypatch, answers.get, skill=agent)
    assert run()[0].verdict == "not_shown"
    assert len(prompts) == 2
    listed = set(re.findall(r"/skills/[\w-]+/([\w-]+)/SKILL\.md", prompts[0]))
    assert listed == {AGENT_SKILLS[agent]}


def test_every_skill_belongs_to_an_agent_and_exists():
    files = DeepAgentsRuntime._skill_files()
    assert set(files) == {f"/skills/{role}/{name}/SKILL.md" for role, name in AGENT_SKILLS.items()}
    from pathlib import Path

    import sentinel

    packaged = {path.parent.name for path in Path(sentinel.__file__).parent.rglob("SKILL.md")}
    assert packaged == set(AGENT_SKILLS.values())

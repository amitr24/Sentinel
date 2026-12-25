"""Time a full scan with a scripted model that answers after a fixed delay.

No API key, network, or paid model is used. The script answers every agent role with a valid typed
response after a realistic number of tool calls, so the run exercises the real pipeline, agent
framework, tools, validators, and scheduling. Use it to compare scheduling and framework changes;
the absolute times depend on --call-seconds and are not a prediction for any real provider.

    python scripts/benchmark_scan_speed.py path/to/repo --profile balanced --call-seconds 0.5
"""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
import time
from pathlib import Path
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from sentinel.agents.runtime import DeepAgentsRuntime
from sentinel.contracts import ScanBundle
from sentinel.pipeline import SentinelPipeline

SPECIALIST_READS = 5  # tool-calling turns before a graph or Module I specialist answers
REVIEWER_READS = 3  # tool-calling turns before a Module II specialist answers
REVIEW_TEAM = ("traversal", "code-analysis", "evidence-review")


class ScriptedModel(BaseChatModel):
    """Answers each SENTINEL agent role deterministically, `call_seconds` after every request."""

    model_name: str = "scripted-benchmark"
    call_seconds: float = 0.5
    offered: tuple[str, ...] = ()

    @property
    def _llm_type(self) -> str:
        return "scripted-benchmark"

    def _get_ls_params(self, stop: Any = None, **_: Any) -> Any:
        return {"ls_provider": "scripted", "ls_model_name": self.model_name}

    def bind_tools(self, tools: Any, **_: Any) -> ScriptedModel:
        names = tuple(
            tool["function"]["name"]
            if isinstance(tool, dict) and "function" in tool
            else getattr(tool, "name", "")
            for tool in tools
        )
        return self.model_copy(update={"offered": names})

    def _generate(self, messages: Any, stop: Any = None, run_manager: Any = None, **_: Any) -> Any:
        turn = sum(isinstance(message, AIMessage) for message in messages)
        request = next(m for m in messages if isinstance(m, HumanMessage)).content
        # Vary each call by up to 50% either way, reproducibly, as real calls are uneven.
        seed = hashlib.sha256(f"{request}:{turn}".encode()).digest()[0] / 255
        time.sleep(self.call_seconds * (0.5 + seed))
        name, arguments = self._answer(str(request), turn, messages)
        call = {"name": name, "args": arguments, "id": f"call-{turn}", "type": "tool_call"}
        return ChatResult(
            generations=[ChatGeneration(message=AIMessage(content="", tool_calls=[call]))]
        )

    def _answer(self, request: str, turn: int, messages: Any) -> tuple[str, dict[str, Any]]:
        if "SecurityReviewProposal" in self.offered:
            return self._supervise(json.loads(request), turn)
        if "SpecialistReview" in self.offered:
            return self._review(json.loads(request), turn, messages)
        packet = json.loads(request)
        paths = [entry["path"] for entry in packet["asset_catalog"].values()]
        if turn < SPECIALIST_READS and any(
            name.endswith("SpecialistReview") for name in self.offered
        ):
            if turn % 2:
                return "search_source", {"query": "password"}
            return "read_source_span", {"path": paths[turn % len(paths)], "end_line": 120}
        for schema in ("RepositoryGraphSpecialistReview", "ModuleOneSpecialistReview"):
            if schema in self.offered:
                return schema, {
                    "specialist": packet["assigned_specialist"],
                    "conclusions": ["scripted"],
                    "supporting_evidence_refs": [],
                    "asset_ids": [],
                    "unknown_conditions": [],
                }
        common = {
            "analyzed_asset_ids": [],
            "coverage_warnings": [],
            "summary": "scripted",
            "specialist_reviews": [],
        }
        if "RepositoryGraphAgentOutput" in self.offered:
            return "RepositoryGraphAgentOutput", {
                **common,
                "asset_annotations": [],
                "edges": [],
                "unresolved": [],
                "accepted_hint_refs": [row["hint_ref"] for row in packet["parser_edge_hints"]],
            }
        return "ModuleOneAgentOutput", {
            **common,
            "candidates": [
                {
                    "primary_asset_id": lead["primary_asset_id"],
                    "vulnerability_id": lead["vulnerability_id"],
                    "vulnerability_name": lead["vulnerability_name"],
                    "hypothesis": "Scripted hypothesis",
                    "investigation_priority": 0.5,
                    "observed_evidence_refs": lead["observed_evidence_refs"],
                    "untested_preconditions": lead["untested_preconditions"],
                    "discovery_basis": "scripted",
                }
                for lead in packet["deterministic_leads"][: packet["max_final_candidates"]]
            ],
            "coverage_checklist": [
                {"entity_id": risk["entity_id"], "status": "not_examined", "note": "scripted"}
                for risk in packet["owasp_api_top10"]
            ],
        }

    @staticmethod
    def _supervise(packet: dict[str, Any], turn: int) -> tuple[str, dict[str, Any]]:
        candidate = packet["candidate"]
        if turn < len(REVIEW_TEAM):
            return "task", {
                "subagent_type": REVIEW_TEAM[turn],
                "description": json.dumps({"path": candidate["node"], "role": REVIEW_TEAM[turn]}),
            }
        return "SecurityReviewProposal", {
            "candidate_id": candidate["candidate_id"],
            "primary_asset_id": candidate["asset_id"],
            "vulnerability_id": candidate["vulnerability_id"],
            "status": "strongly_supported",
            "supporting_evidence_refs": ["S000001"],
            "contradictory_evidence_refs": [],
            "related_nodes": [],
            "criticality": "unknown",
            "criticality_basis": "scripted",
            "relationship_explanation": "scripted",
            "assumptions": [],
            "analyst_summary": "scripted",
            "specialist_reviews": [],
        }

    @staticmethod
    def _review(packet: dict[str, Any], turn: int, messages: Any) -> tuple[str, dict[str, Any]]:
        if turn < REVIEWER_READS and packet["role"] == "traversal":
            return "graph_neighbors", {"asset_id": packet["path"], "depth": 1}
        if turn < REVIEWER_READS:
            return "read_source_span", {
                "path": packet["path"],
                "start_line": 1 + 10 * turn,
                "end_line": 30 + 10 * turn,
            }
        handles = [
            json.loads(message.content)["evidence_ref"]
            for message in messages
            if isinstance(message, ToolMessage) and message.name == "read_source_span"
        ]
        return "SpecialistReview", {
            "specialist": packet["role"],
            "conclusions": ["scripted"],
            "supporting_evidence_refs": handles,
            "contradictory_evidence_refs": [],
            "unknown_conditions": [],
        }


def result_digest(bundle: ScanBundle) -> str:
    """Digest of everything a scan reports except when it ran and how long it took."""
    value = bundle.model_dump(mode="json", exclude={"run_metrics", "run_events"})
    value["graph"]["snapshot"].pop("created_at", None)
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("repository", type=Path)
    parser.add_argument("--profile", choices=("balanced", "deep"), default="balanced")
    parser.add_argument("--call-seconds", type=float, default=0.5)
    parser.add_argument("--max-candidates", type=int, default=None)
    arguments = parser.parse_args()
    with tempfile.TemporaryDirectory() as cache:
        root = Path(cache)
        runtime = DeepAgentsRuntime(
            "openai:scripted-benchmark",
            profile=arguments.profile,
            specialist_cache_root=root / "specialists",
            stage_cache_root=root / "stages",
        )
        client = ScriptedModel(call_seconds=arguments.call_seconds)
        runtime.supervisor_client = runtime.code_client = runtime.review_client = client
        # Same tool lock-down that a real client's own model identifier receives.
        runtime._register_locked_profile(runtime._resolved_profile_key(client))
        began = time.monotonic()
        marks: dict[str, float] = {}

        def progress(line: str) -> None:
            stage = next((s for s in ("graph", "module1", "module2") if f" {s}" in line), None)
            if stage:
                marks[stage] = time.monotonic() - began

        bundle = SentinelPipeline(runtime=runtime, agent_cache_root=root / "graphs").scan(
            arguments.repository,
            through="module2",
            profile=arguments.profile,
            max_candidates=arguments.max_candidates,
            progress=progress,
        )
        total = time.monotonic() - began
    statuses: dict[str, int] = {}
    for finding in bundle.findings:
        status = finding.verification_status.value
        statuses[status] = statuses.get(status, 0) + 1
    print(
        json.dumps(
            {
                "profile": arguments.profile,
                "call_seconds": arguments.call_seconds,
                "graph_done_s": round(marks["graph"], 1),
                "candidates_done_s": round(marks["module1"], 1),
                "reviews_done_s": round(marks["module2"], 1),
                "total_s": round(total, 1),
                "model_calls": sum(metric.model_calls for metric in bundle.run_metrics),
                "findings": statuses,
                "result_digest": result_digest(bundle),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()

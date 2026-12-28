import pytest

from sentinel.contracts import (
    ConditionCheck,
    IndependentReview,
    SecurityReviewProposal,
    VerificationStatus,
)
from sentinel.knowledge import curated_mvp_knowledge
from sentinel.module1 import ModuleOne
from sentinel.module2 import ModuleTwo


class FakeDeepRuntime:
    runtime_name = "langchain-deepagents-test-double"
    is_deepagents = True

    def __init__(self, invalid_evidence: bool = False) -> None:
        self.invalid_evidence = invalid_evidence
        self.observed_evidence: dict = {}

    def review_candidate(self, candidate, graph, **_):
        from sentinel.agents.runtime import EvidenceToolbox

        # A narrow, hash-verified span in the candidate's own file, as a real review would cite.
        toolbox = EvidenceToolbox(graph, mint_span_evidence=True)
        toolbox.read_source_span(candidate.node, 1, 3)
        span = next(iter(toolbox.span_evidence.values()))
        self.observed_evidence[span.evidence_id] = span
        evidence = "ev:missing" if self.invalid_evidence else span.evidence_id
        return SecurityReviewProposal(
            candidate_id=candidate.candidate_id,
            primary_asset_id=candidate.asset_id,
            vulnerability_id=candidate.vulnerability_id,
            status=VerificationStatus.CONFIRMED,
            supporting_evidence_refs=(evidence,),
            contradictory_evidence_refs=(),
            related_nodes=candidate.related_nodes[:1],
            criticality="high",
            criticality_basis="Application-specific agent assessment",
            relationship_explanation="The linked file supplies an evidenced static import corridor.",
            assumptions=("runtime deployment remains unknown",),
            analyst_summary="Typed test-double review for contract testing.",
            specialist_reviews=("code-analysis", "evidence-review"),
            independent_verdict="supported",
        )

    def synthesize_plan(self, findings, graph, **_):
        raise NotImplementedError


def test_valid_agent_review_becomes_finding(sample_graph):
    candidate = next(
        row
        for row in ModuleOne().run(sample_graph, curated_mvp_knowledge())
        if row.vulnerability_id == "CWE-502"
    )
    findings = ModuleTwo(FakeDeepRuntime()).run((candidate,), sample_graph)
    assert findings[0].verification_status is VerificationStatus.CONFIRMED
    assert findings[0].source_sink_evidence_refs


def test_unknown_evidence_fails_closed(sample_graph):
    candidate = ModuleOne().run(sample_graph, curated_mvp_knowledge())[0]
    findings = ModuleTwo(FakeDeepRuntime(invalid_evidence=True)).run((candidate,), sample_graph)
    assert findings[0].verification_status is VerificationStatus.NOT_ANALYZED
    assert findings[0].source_sink_evidence_refs == ()


def test_non_deep_runtime_is_rejected():
    class WrongRuntime:
        is_deepagents = False

    try:
        ModuleTwo(WrongRuntime())
    except TypeError as exc:
        assert "Deep Agents" in str(exc)
    else:
        raise AssertionError("non-DeepAgents runtime was accepted")


def test_positive_verdict_requires_line_level_source_evidence(sample_graph):
    candidate = ModuleOne().run(sample_graph, curated_mvp_knowledge())[0]

    class InventoryOnly(FakeDeepRuntime):
        def review_candidate(self, candidate, graph, **_):
            proposal = super().review_candidate(candidate, graph)
            return proposal.model_copy(
                update={"supporting_evidence_refs": candidate.observed_evidence_refs[:1]}
            )

    findings = ModuleTwo(InventoryOnly()).run((candidate,), sample_graph)
    assert findings[0].verification_status is VerificationStatus.NOT_ANALYZED
    assert any("line-level source evidence" in item for item in findings[0].assumptions)


def test_source_spans_read_in_review_become_citable_evidence(sample_graph):
    from sentinel.agents.runtime import EvidenceToolbox

    plain = EvidenceToolbox(sample_graph).read_source_span("services/loader.py", 1, 3)
    assert "evidence_ref" not in plain
    toolbox = EvidenceToolbox(sample_graph, mint_span_evidence=True)
    first = toolbox.read_source_span("services/loader.py", 1, 3)
    again = toolbox.read_source_span("services/loader.py", 1, 3)
    other = toolbox.read_source_span("services/loader.py", 2, 3)
    assert first["evidence_ref"] == again["evidence_ref"] == "S000001"
    assert other["evidence_ref"] == "S000002"
    evidence_id = toolbox.resolve_evidence_reference("S000001")
    record = toolbox.span_evidence[evidence_id]
    assert (record.source_path, record.start_line, record.end_line) == ("services/loader.py", 1, 3)
    assert record.assertion_origin == "observed"
    assert toolbox.read_evidence("S000001")["start_line"] == 1


def test_cited_spans_validate_and_are_published_with_findings(sample_graph):
    from sentinel.agents.runtime import EvidenceToolbox

    candidate = ModuleOne().run(sample_graph, curated_mvp_knowledge())[0]
    toolbox = EvidenceToolbox(sample_graph, mint_span_evidence=True)
    toolbox.read_source_span(candidate.node, 1, 3)
    span = next(iter(toolbox.span_evidence.values()))

    class SpanRuntime(FakeDeepRuntime):
        def __init__(self) -> None:
            super().__init__()
            self.observed_evidence = {span.evidence_id: span}

        def review_candidate(self, candidate, graph, **_):
            proposal = super().review_candidate(candidate, graph)
            return proposal.model_copy(update={"supporting_evidence_refs": (span.evidence_id,)})

    module_two = ModuleTwo(SpanRuntime())
    findings = module_two.run((candidate,), sample_graph)
    assert findings[0].verification_status is VerificationStatus.CONFIRMED
    assert module_two.cited_evidence == (span,)


def test_positive_verdict_needs_a_narrow_span_in_the_primary_file(sample_graph):
    from sentinel.agents.runtime import EvidenceToolbox
    from sentinel.module2 import InvalidAgentProposal, validate_security_review

    candidate = next(
        row
        for row in ModuleOne().run(sample_graph, curated_mvp_knowledge())
        if row.node == "services/loader.py"
    )
    toolbox = EvidenceToolbox(sample_graph, mint_span_evidence=True)
    toolbox.read_source_span("api/routes.py", 1, 3)
    elsewhere = next(iter(toolbox.span_evidence.values()))
    proposal = FakeDeepRuntime().review_candidate(candidate, sample_graph)
    other_file = proposal.model_copy(update={"supporting_evidence_refs": (elsewhere.evidence_id,)})
    try:
        validate_security_review(
            other_file, candidate, sample_graph, {elsewhere.evidence_id: elsewhere}
        )
    except InvalidAgentProposal as exc:
        assert "in the primary file services/loader.py" in str(exc)
    else:
        raise AssertionError("a span only in another file must not support a positive verdict")
    whole_file = elsewhere.model_copy(
        update={"source_path": "services/loader.py", "start_line": 1, "end_line": 400}
    )
    try:
        validate_security_review(
            other_file, candidate, sample_graph, {elsewhere.evidence_id: whole_file}
        )
    except InvalidAgentProposal as exc:
        assert "at most 60 lines" in str(exc)
    else:
        raise AssertionError("a whole-file read must not support a positive verdict")


def _reviewed(sample_graph):
    """A decided first review, and the spans a second reviewer opened: S is narrow, W is not."""
    from sentinel.agents.runtime import EvidenceToolbox

    candidate = ModuleOne().run(sample_graph, curated_mvp_knowledge())[0]
    proposal = (
        FakeDeepRuntime()
        .review_candidate(candidate, sample_graph)
        .model_copy(update={"independent_verdict": None, "specialist_reviews": ("code-analysis",)})
    )
    toolbox = EvidenceToolbox(sample_graph, mint_span_evidence=True)
    toolbox.read_source_span(candidate.node, 2, 3)
    narrow = next(iter(toolbox.span_evidence.values()))
    read = {
        "S": narrow.model_copy(update={"evidence_id": "S"}),
        "W": narrow.model_copy(update={"evidence_id": "W", "start_line": 1, "end_line": 400}),
        "O": narrow.model_copy(update={"evidence_id": "O", "source_path": "other.py"}),
    }
    return candidate, proposal, read


def _second(verdict, *checks):
    return IndependentReview(
        verdict=verdict,
        conditions=tuple(
            ConditionCheck(condition=f"condition {index}", result=result, evidence_refs=refs)
            for index, (result, refs) in enumerate(checks)
        ),
        summary="Second look.",
    )


@pytest.mark.parametrize(
    ("claimed", "checks", "expected"),
    [
        ("supported", [("shown", ("S",)), ("shown", ("O",))], "supported"),
        # The claim alone never counts: each case below is missing something it needs.
        ("supported", [], "not_shown"),
        ("supported", [("shown", ("S",)), ("not_shown", ())], "not_shown"),
        ("supported", [("shown", ("S",)), ("contradicted", ("S",))], "not_shown"),
        ("supported", [("shown", ("S",)), ("shown", ("never-opened",))], "not_shown"),
        ("supported", [("shown", ("W",))], "not_shown"),
        ("supported", [("shown", ("O",))], "not_shown"),
        ("refuted", [("shown", ("S",)), ("contradicted", ("S",))], "refuted"),
        ("refuted", [("contradicted", ())], "not_shown"),
        ("refuted", [("not_shown", ("S",))], "not_shown"),
        ("not_shown", [("shown", ("S",))], "not_shown"),
    ],
)
def test_second_verdict_is_recomputed_from_what_the_reviewer_read(
    sample_graph, claimed, checks, expected
):
    from sentinel.module2 import independent_verdict

    candidate, _, read = _reviewed(sample_graph)
    assert independent_verdict(_second(claimed, *checks), candidate, read) == expected


@pytest.mark.parametrize("first", ["confirmed", "strongly_supported", "refuted"])
def test_a_decided_verdict_survives_only_when_both_reviews_agree(sample_graph, first):
    from sentinel.module2 import reconcile_reviews

    candidate, proposal, read = _reviewed(sample_graph)
    proposal = proposal.model_copy(update={"status": VerificationStatus(first)})
    supported = _second("supported", ("shown", ("S",)))
    refuted = _second("refuted", ("contradicted", ("S",)))
    agrees, disagrees = (refuted, supported) if first == "refuted" else (supported, refuted)

    kept = reconcile_reviews(proposal, agrees, candidate, read)
    assert kept.status.value == first
    assert "evidence-review" in kept.specialist_reviews
    assert kept.assumptions == proposal.assumptions

    for other in (disagrees, _second("not_shown", ("not_shown", ()))):
        undecided = reconcile_reviews(proposal, other, candidate, read)
        assert undecided.status is VerificationStatus.INCONCLUSIVE
        assert any(first in item for item in undecided.assumptions if "disagreement" in item)
        # Neither side's evidence or reasoning is lost.
        assert set(proposal.supporting_evidence_refs) <= set(undecided.supporting_evidence_refs)
        assert proposal.analyst_summary in undecided.analyst_summary
        assert "Second look." in undecided.analyst_summary


def test_refutation_without_an_agreeing_second_review_fails_closed(sample_graph):
    candidate = ModuleOne().run(sample_graph, curated_mvp_knowledge())[0]

    class Refutes(FakeDeepRuntime):
        verdict = None

        def review_candidate(self, candidate, graph, **_):
            proposal = super().review_candidate(candidate, graph)
            return proposal.model_copy(
                update={
                    "status": VerificationStatus.REFUTED,
                    "contradictory_evidence_refs": proposal.supporting_evidence_refs,
                    "independent_verdict": self.verdict,
                }
            )

    runtime = Refutes()
    finding = ModuleTwo(runtime).run((candidate,), sample_graph)[0]
    assert finding.verification_status is VerificationStatus.NOT_ANALYZED
    runtime.verdict = "refuted"
    finding = ModuleTwo(runtime).run((candidate,), sample_graph)[0]
    assert finding.verification_status is VerificationStatus.REFUTED
    assert finding.independent_verdict == "refuted"

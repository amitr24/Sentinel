from __future__ import annotations

from collections.abc import Mapping
from uuid import UUID, uuid5

from sentinel.agents.runtime import SemanticRuntime
from sentinel.contracts import (
    DetectedVulnerabilityRow,
    EvidenceRef,
    IndependentReview,
    IndependentVerdict,
    PotentialVulnerabilityRow,
    RepositoryAssetGraph,
    SecurityReviewProposal,
    VerificationStatus,
)
from sentinel.phase0 import NAMESPACE
from sentinel.profiles import ScanProfile
from sentinel.secrets import redact_secrets
from sentinel.telemetry import TokenLimitReached, current, parallel_map


class InvalidAgentProposal(ValueError):
    pass


# A positive verdict must point at specific lines, not a whole-file read.
MAX_CITED_SPAN_LINES = 60
POSITIVE = frozenset({VerificationStatus.CONFIRMED, VerificationStatus.STRONGLY_SUPPORTED})


def _narrow_primary_span(record: EvidenceRef | None, path: str) -> bool:
    if record is None or record.start_line is None or record.source_path != path:
        return False
    return (record.end_line or record.start_line) - record.start_line < MAX_CITED_SPAN_LINES


def independent_verdict(
    review: IndependentReview, candidate: PotentialVulnerabilityRow, read: Mapping[str, EvidenceRef]
) -> IndependentVerdict:
    """What the reviewer's own checks establish, which can be weaker than what it claims.

    `read` holds the source spans the reviewer itself opened, so evidence it did not read never
    counts. Every condition must be shown to support a finding; one contradicted one refutes it.
    """

    def cites(refs: tuple[str, ...]) -> bool:
        return any(ref in read for ref in refs)

    checks = review.conditions
    if review.verdict == "refuted":
        refuted = any(
            item.result == "contradicted" and cites(item.evidence_refs) for item in checks
        )
        return "refuted" if refuted else "not_shown"
    if (
        review.verdict == "supported"
        and checks
        and all(item.result == "shown" and cites(item.evidence_refs) for item in checks)
        and any(
            _narrow_primary_span(read.get(ref), candidate.node)
            for item in checks
            for ref in item.evidence_refs
        )
    ):
        return "supported"
    return "not_shown"


def reconcile_reviews(
    proposal: SecurityReviewProposal,
    review: IndependentReview,
    candidate: PotentialVulnerabilityRow,
    read: Mapping[str, EvidenceRef],
) -> SecurityReviewProposal:
    """Keep a decided verdict only when both reviews agree; a disagreement is an abstention.

    The reviews never discuss it: a debate tends to erase the disagreement worth recording.
    """
    verdict = independent_verdict(review, candidate, read)
    shown, contradicted = (
        tuple(
            ref
            for item in review.conditions
            if item.result == result
            for ref in item.evidence_refs
            if ref in read
        )
        for result in ("shown", "contradicted")
    )
    wanted = {
        **dict.fromkeys(POSITIVE, "supported"),
        VerificationStatus.REFUTED: "refuted",
    }.get(proposal.status)
    update: dict[str, object] = {
        "independent_verdict": verdict,
        "specialist_reviews": tuple(
            dict.fromkeys((*proposal.specialist_reviews, "evidence-review"))
        ),
        "supporting_evidence_refs": tuple(
            dict.fromkeys((*proposal.supporting_evidence_refs, *shown))
        ),
        "contradictory_evidence_refs": tuple(
            dict.fromkeys((*proposal.contradictory_evidence_refs, *contradicted))
        ),
    }
    if wanted is not None and verdict != wanted:
        open_conditions = "; ".join(
            item.condition for item in review.conditions if item.result != "shown"
        )
        update |= {
            "status": VerificationStatus.INCONCLUSIVE,
            "assumptions": (
                *proposal.assumptions,
                f"review_disagreement: first review {proposal.status.value}, independent review "
                f"{verdict}" + (f" ({open_conditions})" if open_conditions else ""),
            ),
            "analyst_summary": (
                (
                    "Both reviews reached the same verdict, but the second one did not show every "
                    "condition in the source, so this is inconclusive."
                    if review.verdict == wanted
                    else "The two reviews disagree, so this is inconclusive."
                )
                + f" Second review: {review.summary} First review: {proposal.analyst_summary}"
            ),
        }
    return proposal.model_copy(update=update)


def unconfirmed(proposal: SecurityReviewProposal) -> SecurityReviewProposal:
    """A decided verdict whose second review did not finish: kept, but not as a decision."""
    return proposal.model_copy(
        update={
            "status": VerificationStatus.INCONCLUSIVE,
            "assumptions": (
                *proposal.assumptions,
                f"second_review_failed: first review {proposal.status.value}, never checked",
            ),
            "analyst_summary": (
                "The second review did not finish, so this is inconclusive. First review: "
                f"{proposal.analyst_summary}"
            ),
        }
    )


def validate_security_review(
    proposal: SecurityReviewProposal,
    candidate: PotentialVulnerabilityRow,
    graph: RepositoryAssetGraph,
    extra_evidence: Mapping[str, EvidenceRef] | None = None,
    *,
    awaiting_independent_review: bool = False,
) -> None:
    """`extra_evidence` holds hash-verified source spans read during reviews.

    `awaiting_independent_review` checks everything else before that review is paid for.
    """
    if proposal.candidate_id != candidate.candidate_id:
        raise InvalidAgentProposal("candidate binding mismatch")
    if proposal.primary_asset_id != candidate.asset_id:
        raise InvalidAgentProposal("primary asset is coordinator-bound")
    if proposal.vulnerability_id != candidate.vulnerability_id:
        raise InvalidAgentProposal("vulnerability ID mismatch")
    assets = {asset.asset_id for asset in graph.assets}
    records = {item.evidence_id: item for item in graph.evidence}
    records.update(extra_evidence or {})
    evidence = set(records)
    referenced = {
        *proposal.supporting_evidence_refs,
        *proposal.contradictory_evidence_refs,
        *(ref for node in proposal.related_nodes for ref in node.evidence_refs),
    }
    if not referenced <= evidence:
        raise InvalidAgentProposal("proposal references unknown evidence")
    if any(item.asset_id not in assets for item in proposal.related_nodes):
        raise InvalidAgentProposal("proposal references unknown asset")
    if proposal.status in POSITIVE:
        if not proposal.supporting_evidence_refs:
            raise InvalidAgentProposal("positive verdict requires real evidence")
        spans = [
            records[item]
            for item in proposal.supporting_evidence_refs
            if records[item].start_line is not None
        ]
        if not spans:
            # File inventory records only show that a file exists.
            raise InvalidAgentProposal("positive verdict requires line-level source evidence")
        if not any(_narrow_primary_span(span, candidate.node) for span in spans):
            raise InvalidAgentProposal(
                "positive verdict requires a cited source span of at most "
                f"{MAX_CITED_SPAN_LINES} lines in the primary file {candidate.node}; whole-file "
                "reads and spans only in other files do not show the weakness there"
            )
    if not awaiting_independent_review:
        if proposal.status in POSITIVE and (
            "evidence-review" not in proposal.specialist_reviews
            or proposal.independent_verdict != "supported"
        ):
            raise InvalidAgentProposal(
                "positive verdict requires independent evidence review that agrees"
            )
        if (
            proposal.status is VerificationStatus.REFUTED
            and proposal.independent_verdict != "refuted"
        ):
            raise InvalidAgentProposal("refutation requires an independent review that agrees")
    if proposal.status is VerificationStatus.CONFIRMED and len(set(proposal.specialist_reviews)) < (
        1 if awaiting_independent_review else 2
    ):
        raise InvalidAgentProposal("confirmed verdict requires specialist and independent review")
    if proposal.status is VerificationStatus.REFUTED and not proposal.contradictory_evidence_refs:
        raise InvalidAgentProposal("refutation requires counterevidence")


def finding_id(graph: RepositoryAssetGraph, candidate: PotentialVulnerabilityRow) -> UUID:
    """A finding is one review of one candidate in one snapshot; its ID is stable across reruns
    so cached reviews and plans keep referring to the same findings."""
    return uuid5(NAMESPACE, f"finding:{graph.snapshot.snapshot_id}:{candidate.candidate_id}")


class ModuleTwo:
    def __init__(self, runtime: SemanticRuntime) -> None:
        if not runtime.is_deepagents:
            raise TypeError("Module II requires a LangChain Deep Agents semantic runtime")
        self.runtime = runtime
        self.cited_evidence: tuple[EvidenceRef, ...] = ()

    def run(
        self,
        candidates: tuple[PotentialVulnerabilityRow, ...],
        graph: RepositoryAssetGraph,
        *,
        profile: ScanProfile | None = None,
    ) -> tuple[DetectedVulnerabilityRow, ...]:
        by_id = {asset.asset_id: asset for asset in graph.assets}
        observed: Mapping[str, EvidenceRef] = getattr(self.runtime, "observed_evidence", {})

        def review(candidate: PotentialVulnerabilityRow) -> DetectedVulnerabilityRow:
            try:
                proposal = self.runtime.review_candidate(candidate, graph, profile=profile)
                validate_security_review(proposal, candidate, graph, observed)
                return DetectedVulnerabilityRow(
                    finding_id=finding_id(graph, candidate),
                    snapshot_id=graph.snapshot.snapshot_id,
                    candidate_id=candidate.candidate_id,
                    primary_asset_id=candidate.asset_id,
                    node=by_id[candidate.asset_id].path,
                    detected_vulnerability=(
                        f"{candidate.vulnerability_id}: {candidate.vulnerability_name}"
                    ),
                    verification_status=proposal.status,
                    criticality=proposal.criticality,
                    criticality_basis=proposal.criticality_basis,
                    related_nodes=proposal.related_nodes,
                    relationship_explanation=proposal.relationship_explanation,
                    source_sink_evidence_refs=proposal.supporting_evidence_refs,
                    contradictory_evidence_refs=proposal.contradictory_evidence_refs,
                    assumptions=proposal.assumptions,
                    analyst_summary=proposal.analyst_summary,
                    independent_verdict=proposal.independent_verdict,
                )
            except Exception as exc:
                over_limit = isinstance(exc, TokenLimitReached)
                failure = "token_limit" if over_limit else "provider_failure"
                return DetectedVulnerabilityRow(
                    finding_id=finding_id(graph, candidate),
                    snapshot_id=graph.snapshot.snapshot_id,
                    candidate_id=candidate.candidate_id,
                    primary_asset_id=candidate.asset_id,
                    node=candidate.node,
                    detected_vulnerability=(
                        f"{candidate.vulnerability_id}: {candidate.vulnerability_name}"
                    ),
                    verification_status=VerificationStatus.NOT_ANALYZED,
                    criticality="unknown",
                    criticality_basis=(
                        "Not reviewed" if over_limit else "Agent transaction failed closed"
                    ),
                    related_nodes=(),
                    relationship_explanation="No semantic relationship accepted",
                    source_sink_evidence_refs=(),
                    contradictory_evidence_refs=(),
                    assumptions=(
                        f"{failure}:{type(exc).__name__}",
                        f"failure_detail:{redact_secrets(str(exc), limit=500)}",
                    ),
                    analyst_summary=(
                        "Not reviewed: the scan reached its token limit first."
                        if over_limit
                        else "No verdict was accepted because the typed review failed."
                    ),
                )

        # Reviews are isolated transactions; run them concurrently and keep candidate order.
        workers = profile.review_concurrency if profile else 1
        findings: tuple[DetectedVulnerabilityRow, ...] = ()
        telemetry = current()
        if telemetry is not None and (limit := telemetry.token_limit) is not None:
            # Only a whole review is saved. If several shared the last tokens, none might finish,
            # and repeating the command would never get further. So the first one that is not
            # saved yet runs alone.
            before = limit.used
            while len(findings) < len(candidates) and limit.used == before:
                findings += (review(candidates[len(findings)]),)
        findings += tuple(parallel_map(review, candidates[len(findings) :], workers))
        known = {item.evidence_id for item in graph.evidence}
        cited = dict.fromkeys(
            reference
            for finding in findings
            for reference in (
                *finding.source_sink_evidence_refs,
                *finding.contradictory_evidence_refs,
                *(ref for node in finding.related_nodes for ref in node.evidence_refs),
            )
            if reference not in known and reference in observed
        )
        # Source spans cited by accepted findings; the pipeline adds them to the graph evidence.
        self.cited_evidence = tuple(observed[reference] for reference in cited)
        return findings

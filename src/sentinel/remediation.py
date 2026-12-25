from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Mapping
from typing import Literal
from uuid import UUID

from sentinel.contracts import (
    DetectedVulnerabilityRow,
    FindingReverification,
    PostRemediationAssessment,
    RepositoryAssetGraph,
    VerificationStatus,
)

POSITIVE = frozenset({VerificationStatus.CONFIRMED, VerificationStatus.STRONGLY_SUPPORTED})


def finding_fingerprint(finding: DetectedVulnerabilityRow) -> str:
    """Identify a weakness in a file. IDs contain colons themselves (OWASP-API:API1:2023), so the
    ID ends at the first colon followed by a space."""
    weakness = finding.detected_vulnerability.split(": ", 1)[0]
    material = f"{finding.node}:{weakness}"
    return hashlib.sha256(material.encode()).hexdigest()


def assess_post_remediation(
    before_graph: RepositoryAssetGraph,
    after_graph: RepositoryAssetGraph,
    original_findings: tuple[DetectedVulnerabilityRow, ...],
    rerun_findings: tuple[DetectedVulnerabilityRow, ...],
    *,
    rerun_of: Mapping[UUID, UUID] | None = None,
) -> PostRemediationAssessment:
    """Compare two independent Module II runs without declaring deployed resolution.

    `rerun_of` maps an original finding ID to the ID of its own re-review. Without it, findings are
    matched by fingerprint, and a match that is not one-to-one is never reported as resolved.
    """

    by_id = {item.finding_id: item for item in rerun_findings}
    by_fingerprint: dict[str, list[DetectedVulnerabilityRow]] = {}
    for item in rerun_findings:
        by_fingerprint.setdefault(finding_fingerprint(item), []).append(item)
    originals = Counter(finding_fingerprint(item) for item in original_findings)
    comparisons: list[FindingReverification] = []
    for original in original_findings:
        fingerprint = finding_fingerprint(original)
        if rerun_of is not None:
            rerun_id = rerun_of.get(original.finding_id)
            matches = [by_id[rerun_id]] if rerun_id in by_id else []
            ambiguous = False
        else:
            matches = by_fingerprint.get(fingerprint, [])
            ambiguous = len(matches) > 1 or originals[fingerprint] > 1
        # A finding that is still supported outranks any other match.
        current = next(
            (item for item in matches if item.verification_status in POSITIVE),
            matches[0] if matches else None,
        )
        result: Literal["resolved_in_patch", "still_present", "regressed", "not_verifiable"]
        evidence: tuple[str, ...] = ()
        new_id = current.finding_id if current else None
        if current is None:
            result = "not_verifiable"
            explanation = "The new Module II run produced no matching, reviewable hypothesis."
        elif current.verification_status in POSITIVE:
            evidence = current.source_sink_evidence_refs
            if original.verification_status is VerificationStatus.REFUTED:
                result = "regressed"
                explanation = (
                    "The hypothesis was refuted before the patch and is supported after it."
                )
            else:
                result = "still_present"
                explanation = (
                    "The post-patch Deep Agents review still supports the original hypothesis."
                )
        elif current.verification_status is VerificationStatus.REFUTED:
            evidence = current.contradictory_evidence_refs
            if ambiguous:
                result = "not_verifiable"
                new_id = None
                explanation = "Several findings share this file and weakness; none can be matched."
            elif original.verification_status not in POSITIVE:
                result = "not_verifiable"
                explanation = (
                    "The hypothesis was not established before the patch, so its refutation is "
                    "not evidence of a fix."
                )
            else:
                result = "resolved_in_patch"
                explanation = "The post-patch Deep Agents review refuted the original hypothesis."
        else:
            result = "not_verifiable"
            evidence = current.source_sink_evidence_refs + current.contradictory_evidence_refs
            explanation = "The post-patch Deep Agents review was inconclusive or not analyzed."
        comparisons.append(
            FindingReverification(
                original_finding_id=original.finding_id,
                original_snapshot_id=before_graph.snapshot.snapshot_id,
                new_snapshot_id=after_graph.snapshot.snapshot_id,
                fingerprint=fingerprint,
                result=result,
                new_finding_id=new_id,
                evidence_refs=evidence,
                explanation=explanation,
            )
        )
    return PostRemediationAssessment(
        before_snapshot_id=before_graph.snapshot.snapshot_id,
        after_snapshot_id=after_graph.snapshot.snapshot_id,
        comparisons=tuple(comparisons),
        graph_changed=before_graph.digest != after_graph.digest,
        coverage_warnings=after_graph.snapshot.warnings,
        deployed_resolved=False,
    )

from uuid import uuid4

import pytest

from sentinel.contracts import VerificationStatus
from sentinel.remediation import assess_post_remediation
from tests.test_module3 import _finding

API1 = "OWASP-API:API1:2023: Broken Object Level Authorization"
API8 = "OWASP-API:API8:2023: Security Misconfiguration"
CONFIRMED = VerificationStatus.CONFIRMED
REFUTED = VerificationStatus.REFUTED


def _row(graph, status=CONFIRMED, weakness=None):
    original = _finding(graph)
    update = {"finding_id": uuid4(), "verification_status": status}
    if weakness:
        update["detected_vulnerability"] = weakness
    if status is REFUTED:
        update["source_sink_evidence_refs"] = ()
        update["contradictory_evidence_refs"] = original.source_sink_evidence_refs
    return original.model_copy(update=update)


def _results(graph, originals, reruns, **options):
    assessment = assess_post_remediation(graph, graph, originals, reruns, **options)
    assert not assessment.deployed_resolved
    return [item.result for item in assessment.comparisons]


def test_post_remediation_requires_new_module_two_result(sample_graph):
    original = _row(sample_graph)
    assert _results(sample_graph, (original,), (_row(sample_graph, REFUTED),)) == [
        "resolved_in_patch"
    ]
    assert _results(sample_graph, (original,), ()) == ["not_verifiable"]


@pytest.mark.parametrize("reverse", [False, True])
def test_api_risks_in_one_file_are_compared_separately(sample_graph, reverse):
    originals = (_row(sample_graph, weakness=API1), _row(sample_graph, weakness=API8))
    reruns = (_row(sample_graph, weakness=API1), _row(sample_graph, REFUTED, API8))
    if reverse:
        reruns = reruns[::-1]
    assert _results(sample_graph, originals, reruns) == ["still_present", "resolved_in_patch"]


@pytest.mark.parametrize("reverse", [False, True])
def test_same_risk_twice_in_one_file_needs_an_explicit_match(sample_graph, reverse):
    originals = (_row(sample_graph, weakness=API1), _row(sample_graph, weakness=API1))
    present, fixed = _row(sample_graph, weakness=API1), _row(sample_graph, REFUTED, API1)
    reruns = (fixed, present) if reverse else (present, fixed)
    assert _results(sample_graph, originals, reruns) == ["still_present", "still_present"]
    assert _results(sample_graph, originals, (fixed,)) == ["not_verifiable", "not_verifiable"]
    rerun_of = {
        originals[0].finding_id: present.finding_id,
        originals[1].finding_id: fixed.finding_id,
    }
    assert _results(sample_graph, originals, reruns, rerun_of=rerun_of) == [
        "still_present",
        "resolved_in_patch",
    ]


def test_only_a_previously_supported_finding_can_be_resolved(sample_graph):
    refuted = _row(sample_graph, REFUTED)
    assert _results(sample_graph, (refuted,), (_row(sample_graph),)) == ["regressed"]
    assert _results(sample_graph, (refuted,), (_row(sample_graph, REFUTED),)) == ["not_verifiable"]

from sentinel.contracts import VerificationStatus
from sentinel.remediation import assess_post_remediation
from tests.test_module3 import _finding


def test_post_remediation_requires_new_module_two_result(sample_graph):
    original = _finding(sample_graph)
    refuted = original.model_copy(
        update={
            "verification_status": VerificationStatus.REFUTED,
            "source_sink_evidence_refs": (),
            "contradictory_evidence_refs": (original.source_sink_evidence_refs[0],),
        }
    )
    assessment = assess_post_remediation(
        sample_graph,
        sample_graph,
        (original,),
        (refuted,),
    )
    assert assessment.comparisons[0].result == "resolved_in_patch"
    assert not assessment.deployed_resolved


def test_a_file_with_one_refuted_and_one_supported_match_is_not_resolved(sample_graph):
    original = _finding(sample_graph)
    refuted = original.model_copy(update={"verification_status": VerificationStatus.REFUTED})
    unsure = original.model_copy(update={"verification_status": VerificationStatus.INCONCLUSIVE})
    for rerun, expected in (
        ((original, refuted), "still_present"),
        ((refuted, original), "still_present"),
        ((refuted, unsure), "not_verifiable"),
        ((refuted, refuted), "resolved_in_patch"),
        ((), "not_verifiable"),
    ):
        result = assess_post_remediation(sample_graph, sample_graph, (original,), rerun)
        assert result.comparisons[0].result == expected


def test_weakness_ids_that_contain_a_colon_are_told_apart(sample_graph):
    original, other = (
        _finding(sample_graph).model_copy(update={"detected_vulnerability": name})
        for name in ("ATLAS:AML.T0051: Prompt injection", "ATLAS:AML.T0053: Plugin compromise")
    )
    result = assess_post_remediation(sample_graph, sample_graph, (original,), (other,))
    assert result.comparisons[0].result == "not_verifiable"

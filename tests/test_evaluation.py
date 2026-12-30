from sentinel.contracts import DetectedVulnerabilityRow, VerificationStatus
from sentinel.evaluation import GroundTruth, score_findings
from tests.test_module3 import _finding


def test_scorecard_counts_abstentions_as_false_negatives(sample_graph):
    positive = _finding(sample_graph)
    abstention = DetectedVulnerabilityRow(
        **{
            **positive.model_dump(),
            "finding_id": positive.finding_id,
            "candidate_id": "candidate:2",
            "node": "api/routes.py",
            "verification_status": VerificationStatus.INCONCLUSIVE,
        }
    )
    truth = (
        GroundTruth("A", "CWE-502", positive.node, True),
        GroundTruth("B", "CWE-862", "api/routes.py", True),
    )
    score = score_findings((positive, abstention), truth)
    assert score.true_positives == 1
    assert score.false_negatives == 1
    assert score.abstentions == 1
    assert score.recall == 0.5


def test_challenge_coverage_matches_service_and_official_owasp_links():
    from pathlib import Path

    from sentinel.evaluation import ChallengeTruth, load_challenge_truth, score_challenge_coverage
    from sentinel.knowledge_graph import KnowledgeGraphIndex, load_predefined_graph

    index = KnowledgeGraphIndex(load_predefined_graph())
    truth = (
        ChallengeTruth("bola", "BOLA", "services/identity/", ("OWASP-API:API1:2023",)),
        ChallengeTruth("nosql", "NoSQL", "services/community/", ("CWE-943",)),
        ChallengeTruth("any", "Unauthenticated", None, ("CWE-306",)),
    )
    rows = [
        # CWE-639 is officially referenced by API1:2023, so it covers the BOLA challenge.
        ("services/identity/src/VehicleController.java", "CWE-639"),
        # Right weakness, wrong service: does not count.
        ("services/workshop/crapi/shop/views.py", "CWE-943"),
    ]
    score = score_challenge_coverage(rows, truth, index)
    assert set(score.covered) == {"bola"}
    assert score.missed == ("nosql", "any")
    assert score.recall == 1 / 3
    packaged = load_challenge_truth(Path("benchmarks/crapi/challenges.json"))
    assert len(packaged) == 18
    assert all(index.entity(item) for challenge in packaged for item in challenge.expected_ids)


def test_scoring_keeps_entity_ids_that_contain_colons(sample_graph):
    finding = _finding(sample_graph).model_copy(
        update={"detected_vulnerability": "OWASP-API:API1:2023: Broken Object Level Authorization"}
    )
    truth = (GroundTruth("A", "OWASP-API:API1:2023", finding.node, True),)
    assert score_findings((finding,), truth).true_positives == 1


def _issue(path, weakness, priority, status, looks_valid=None):
    from sentinel.evaluation import ReviewedIssue

    return ReviewedIssue(path, weakness, priority, VerificationStatus(status), looks_valid)


def test_repeated_file_and_weakness_scores_the_same_in_any_order(sample_graph):
    positive = _finding(sample_graph)
    weaker = positive.model_copy(update={"verification_status": VerificationStatus.INCONCLUSIVE})
    truth = (GroundTruth("A", "CWE-502", positive.node, True),)
    assert score_findings((positive, weaker), truth) == score_findings((weaker, positive), truth)
    assert score_findings((positive, weaker), truth).true_positives == 1


def test_run_report_follows_each_known_problem_to_its_verdict():
    from sentinel.evaluation import KnownProblem, evaluate_run

    issues = (
        _issue("a.py", "CWE-89", 0.9, "strongly_supported", True),
        _issue("b.py", "CWE-639", 0.8, "inconclusive"),
        _issue("b.py", "CWE-639", 0.7, "refuted", True),
        _issue("c.py", "CWE-20", 0.6, "strongly_supported", False),
        _issue("d.py", "CWE-20", 0.5, "not_analyzed"),
    )
    problems = tuple(
        KnownProblem(name, name, frozenset({file}), frozenset({weakness}))
        for name, file, weakness in (
            ("found", "a.py", "CWE-89"),
            ("unsure", "b.py", "CWE-639"),
            ("wrong weakness", "a.py", "CWE-20"),
        )
    )
    report = evaluate_run(issues, problems, cutoffs=(1, 2, 3))
    known = report["known_problems"]
    assert [item["outcome"] for item in known["outcomes"]] == [
        "strongly_supported",
        "inconclusive",
        "not_listed",
    ]
    assert (known["listed"]["count"], known["supported"]["count"]) == (2, 1)
    assert known["listed_in_top"] == {"1": 1, "2": 1, "3": 2}, "supported ones first"
    assert report["undecided"]["count"] == 2
    assert report["priority_verdict_agreement"] == 0.5
    triage = report["human_triage"]
    assert (triage["supported_and_valid"]["count"], triage["supported_and_valid"]["of"]) == (1, 2)
    assert triage["ruled_out_but_valid"]["count"] == 1
    # Without human labels, no claim is made about false alarms.
    assert "human_triage" not in evaluate_run(issues[1:2])


def test_proportion_interval_matches_published_wilson_values():
    from sentinel.evaluation import proportion

    # Newcombe (1998), 81 of 263: 0.2553 to 0.3662.
    assert (proportion(81, 263)["low"], proportion(81, 263)["high"]) == (0.2553, 0.3662)
    assert proportion(0, 5)["low"] == 0.0 and proportion(5, 5)["high"] == 1.0
    assert proportion(0, 0)["rate"] is None


def test_stability_compares_issues_and_verdicts_separately():
    from sentinel.evaluation import compare_stability

    first = (_issue("a", "1", 1, "refuted"), _issue("b", "1", 1, "inconclusive"))
    second = (_issue("a", "1", 1, "refuted"), _issue("c", "1", 1, "inconclusive"))
    third = (_issue("a", "1", 1, "confirmed"),)
    assert compare_stability((first, first)) == {
        "runs": 2,
        "same_issues": 1.0,
        "same_verdict": 1.0,
    }
    result = compare_stability((first, second))
    assert (result["same_issues"], result["same_verdict"]) == (0.3333, 1.0)
    assert compare_stability((first, third))["same_verdict"] == 0.0


def test_runs_load_from_a_bundle_or_a_review_page_export(tmp_path):
    import json

    import pytest

    from sentinel.evaluation import load_reviewed_issues

    bundle, export, other = (tmp_path / name for name in ("a.json", "b.json", "c.json"))
    candidate = {"node": "a.py", "vulnerability_id": "CWE-89", "investigation_priority": 0.5}
    bundle.write_text(
        json.dumps(
            {
                "candidates": [
                    {**candidate, "candidate_id": "1"},
                    {**candidate, "candidate_id": "2"},
                ],
                "findings": [{"candidate_id": "1", "verification_status": "refuted"}],
            }
        )
    )
    assert [item.status.value for item in load_reviewed_issues(bundle)] == [
        "refuted",
        "not_analyzed",
    ]
    row = {"path": "a.py", "cwe": "CWE-89", "priority": 0.5, "verification_status": "refuted"}
    triage = (
        {"status": "looks_valid"},
        {"status": "false_alarm"},
        {"status": "investigating"},
        None,
    )
    export.write_text(
        json.dumps({"format": "sentinel-review", "issues": [{**row, "triage": t} for t in triage]})
    )
    assert [item.looks_valid for item in load_reviewed_issues(export)] == [True, False, None, None]
    other.write_text("[]")
    with pytest.raises(ValueError, match="neither a scan bundle"):
        load_reviewed_issues(other)


def test_evaluate_command_reads_saved_runs_and_writes_a_report(tmp_path):
    import json

    from sentinel.cli import main

    run, truth, report = (tmp_path / name for name in ("run.json", "truth.json", "out/report.json"))
    row = {"path": "a.py", "cwe": "CWE-89", "priority": 0.5, "verification_status": "refuted"}
    run.write_text(json.dumps({"format": "sentinel-review", "issues": [row]}))
    truth.write_text(json.dumps([{"id": "1", "title": "t", "files": ["a.py"], "cwes": ["CWE-89"]}]))
    assert (
        main(["evaluate", str(run), str(run), "--truth", str(truth), "--output", str(report)]) == 0
    )
    saved = json.loads(report.read_text(encoding="utf-8"))
    assert saved["stability"]["same_verdict"] == 1.0
    assert saved["runs"][str(run)]["known_problems"]["outcomes"][0]["outcome"] == "refuted"


def test_evaluate_command_explains_an_unreadable_file(tmp_path, capsys):
    from sentinel.cli import main

    broken = tmp_path / "broken.json"
    broken.write_text("{}", encoding="utf-8")
    for path in (broken, tmp_path / "missing.json"):
        assert main(["evaluate", str(path)]) == 2
        assert path.name in capsys.readouterr().err

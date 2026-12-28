"""Offline review UI checks. The bundle here is synthetic and describes no real code."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build_website_data  # noqa: E402

STATUSES = ("strongly_supported", "inconclusive", "refuted", None)


def synthetic_bundle() -> dict:
    assets, candidates, findings = [], [], []
    for index, status in enumerate(STATUSES):
        candidate_id = f"candidate:synthetic-{index}"
        assets.append(
            {"asset_id": f"asset-{index}", "language": "python", "node_type": "SOURCE_FILE"}
        )
        candidates.append(
            {
                "candidate_id": candidate_id,
                "asset_id": f"asset-{index}",
                "node": f"services/example/synthetic_{index}.py",
                "vulnerability_id": f"CWE-{990000 + index}",
                "vulnerability_name": "Synthetic weakness",
                "hypothesis": "Synthetic hypothesis.",
                "investigation_priority": 0.9 - index / 10,
                "candidate_status": "potential",
                "observed_evidence_refs": ["synthetic-evidence"],
                "untested_preconditions": ["synthetic precondition"],
                "coverage_warnings": [
                    "[services/other] Warning about another service.",
                    "[services/example] Warning about this service.",
                    "[services/example/{src,tests}] Warning about part of this service.",
                    "[services/example-two] Warning about a similarly named service.",
                    "Warning about the whole scan.",
                ],
            }
        )
        if status:
            findings.append(
                {
                    "finding_id": f"finding-{index}",
                    "candidate_id": candidate_id,
                    "verification_status": status,
                    "analyst_summary": "Synthetic review.",
                    "source_sink_evidence_refs": ["synthetic-evidence"],
                    "criticality": "low",
                }
            )
    return {
        "graph": {
            "assets": assets,
            "edges": [],
            "snapshot": {"snapshot_id": "synthetic", "commit_sha": "0" * 40},
        },
        "candidates": candidates,
        "findings": findings,
    }


def _build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, expected: int) -> None:
    (tmp_path / "bundle.json").write_text(json.dumps(synthetic_bundle()), encoding="utf-8")
    _run(tmp_path, monkeypatch, expected)


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, expected: int) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "build_website_data.py",
            str(tmp_path / "bundle.json"),
            "--assets",
            str(tmp_path / "assets-data.js"),
            "--module-one",
            str(tmp_path / "module1-data.js"),
            "--expected-high-evidence",
            str(expected),
        ],
    )
    build_website_data.main()


def test_builder_never_promotes_unsupported_results(tmp_path, monkeypatch):
    _build(tmp_path, monkeypatch, expected=1)
    issues = json.loads(
        (tmp_path / "assets-data.js")
        .read_text(encoding="utf-8")
        .removeprefix("const assetFindings = ")
        .strip()
        .removesuffix(";")
    )
    assert [row["status"] for row in issues] == ["strongly_supported"]
    rows = json.loads(
        (tmp_path / "module1-data.js")
        .read_text(encoding="utf-8")
        .split("const moduleOneRows = ")[1]
        .strip()
        .removesuffix(";")
    )
    assert [row["verification_status"] for row in rows] == [
        "strongly_supported",
        "inconclusive",
        "refuted",
        "not_analyzed",
    ]
    assert [row["high_evidence"] for row in rows] == [True, False, False, False]


def _rows(tmp_path: Path) -> tuple[dict, list[dict]]:
    text = (tmp_path / "module1-data.js").read_text(encoding="utf-8")
    summary, rows = text.split(";\nconst moduleOneRows = ")
    return (
        json.loads(summary.removeprefix("const scanSummary = ")),
        json.loads(rows.strip().removesuffix(";")),
    )


def _build_bundle(tmp_path, monkeypatch, bundle: object, expected: int = 1) -> tuple[dict, list]:
    text = bundle if isinstance(bundle, str) else json.dumps(bundle)
    (tmp_path / "bundle.json").write_text(text, encoding="utf-8")
    _run(tmp_path, monkeypatch, expected)
    return _rows(tmp_path)


def test_builder_output_does_not_depend_on_input_order(tmp_path, monkeypatch):
    bundle = synthetic_bundle()
    for candidate in bundle["candidates"]:
        candidate.update(
            investigation_priority=0.5, node="services/example/a.py", vulnerability_id="CWE-990000"
        )
    first = _build_bundle(tmp_path, monkeypatch, bundle)
    content = (tmp_path / "module1-data.js").read_bytes()
    bundle["candidates"].reverse()
    bundle["findings"].reverse()
    second = _build_bundle(tmp_path, monkeypatch, bundle)
    assert [row["id"] for row in first[1]] == [f"candidate:synthetic-{i}" for i in range(4)]
    assert first == second
    assert (tmp_path / "module1-data.js").read_bytes() == content


def test_builder_stores_each_warning_once(tmp_path, monkeypatch):
    bundle = synthetic_bundle()
    summary, rows = _build_bundle(tmp_path, monkeypatch, bundle)
    table = summary["coverage_warnings"]
    assert len(table) == len(set(table)) == 5
    expected = bundle["candidates"][0]["coverage_warnings"]
    assert all([table[i] for i in row["coverage_warnings"]] == expected for row in rows)


def test_builder_links_evidence_to_its_lines_and_counts_broken_links(tmp_path, monkeypatch):
    bundle = synthetic_bundle()
    assert "evidence" not in _build_bundle(tmp_path, monkeypatch, bundle)[1][0]
    bundle["graph"]["evidence"] = [
        {
            "evidence_id": "synthetic-evidence",
            "source_path": "services/example/synthetic_0.py",
            "start_line": 4,
            "end_line": 6,
            "assertion_origin": "observed",
            "summary": "Synthetic text that stays in the bundle.",
        }
    ]
    bundle["findings"][0]["source_sink_evidence_refs"] = ["synthetic-evidence", "gone"]
    bundle["findings"][2]["contradictory_evidence_refs"] = ["synthetic-evidence"]
    bundle["findings"][0]["assumptions"] = ["Synthetic assumption."]
    bundle["findings"][0]["independent_verdict"] = "supported"
    bundle["findings"][2]["independent_verdict"] = None
    _, rows = _build_bundle(tmp_path, monkeypatch, bundle)
    assert rows[0]["evidence"] == [
        {
            "id": "synthetic-evidence",
            "path": "services/example/synthetic_0.py",
            "start": 4,
            "end": 6,
            "origin": "observed",
        }
    ]
    assert rows[0]["unmatched_evidence_count"] == 1
    assert rows[0]["assumptions"] == ["Synthetic assumption."]
    assert rows[0]["independent_verdict"] == "supported"
    assert "independent_verdict" not in rows[2]
    assert len(rows[2]["contradicting_evidence"]) == 1
    assert "stays in the bundle" not in json.dumps(rows)


def test_builder_keeps_a_scan_that_stopped_before_review(tmp_path, monkeypatch):
    bundle = synthetic_bundle()
    del bundle["findings"]
    bundle["graph"]["snapshot"]["partial"] = True
    summary, rows = _build_bundle(tmp_path, monkeypatch, bundle, expected=0)
    assert summary["partial"] is True
    assert {row["verification_status"] for row in rows} == {"not_analyzed"}


def test_builder_reports_gaps_it_can_work_around(tmp_path, monkeypatch, capsys):
    bundle = synthetic_bundle()
    del bundle["graph"]["assets"][1]
    bundle["findings"].append({**bundle["findings"][0], "candidate_id": "candidate:missing"})
    summary, rows = _build_bundle(tmp_path, monkeypatch, bundle)
    assert len(rows) == 4
    assert len(summary["data_notes"]) == 2
    assert "their issue is not in the scan" in capsys.readouterr().err


def _without(bundle: dict, *path: object) -> dict:
    target = bundle
    for key in path[:-1]:
        target = target[key]
    del target[path[-1]]
    return bundle


@pytest.mark.parametrize(
    ("bundle", "message"),
    [
        ('{"graph": {', "not valid JSON"),
        ([], "graph.snapshot is missing"),
        (_without(synthetic_bundle(), "graph", "snapshot"), "graph.snapshot is missing"),
        (_without(synthetic_bundle(), "graph", "assets"), "graph.assets is missing"),
        (_without(synthetic_bundle(), "candidates"), "candidates is missing"),
        (_without(synthetic_bundle(), "candidates", 1, "node"), r"candidates\[1\] has no node"),
        (
            _without(synthetic_bundle(), "findings", 0, "verification_status"),
            r"findings\[0\] has no verification_status",
        ),
        (
            {**synthetic_bundle(), "candidates": synthetic_bundle()["candidates"][:1] * 2},
            "repeats candidate_id",
        ),
        (
            {**synthetic_bundle(), "findings": synthetic_bundle()["findings"][:1] * 2},
            "repeats candidate_id",
        ),
    ],
)
def test_builder_refuses_broken_bundles_and_keeps_existing_files(
    tmp_path, monkeypatch, bundle, message
):
    (tmp_path / "module1-data.js").write_text("previous", encoding="utf-8")
    text = bundle if isinstance(bundle, str) else json.dumps(bundle)
    (tmp_path / "bundle.json").write_text(text, encoding="utf-8")
    with pytest.raises(SystemExit, match=message):
        _run(tmp_path, monkeypatch, expected=1)
    assert (tmp_path / "module1-data.js").read_text(encoding="utf-8") == "previous"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["bundle.json", "module1-data.js"]


def test_builder_writes_nothing_when_the_expected_count_differs(tmp_path, monkeypatch):
    with pytest.raises(SystemExit, match="expected 2 high-evidence findings, found 1"):
        _build(tmp_path, monkeypatch, expected=2)
    assert not (tmp_path / "assets-data.js").exists()


def test_page_reads_counts_from_the_dataset_and_keeps_the_approval_step():
    html = (ROOT / "website/index.html").read_text(encoding="utf-8")

    assert not re.search(r"<strong>\d+</strong>", html)
    assert "obtain maintainer approval before applying the change" in html
    assert "Resolve the evidence gap before approving a code change" in html
    for name in ("review-core.js", "assets-data.js", "module1-data.js", "graphs-data.js"):
        assert f"missingData('{name}')" in html


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is not installed")
def test_review_logic():
    """Loading, filters, pages, comparison, notes and exports: tests/review_ui/core.test.mjs."""
    result = subprocess.run(
        ["node", "--test", "tests/review_ui/core.test.mjs"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr

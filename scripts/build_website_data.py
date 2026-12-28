"""Build the immutable website datasets from one completed SENTINEL scan bundle.

A bundle that contradicts itself or lacks a required field is refused and nothing is written.
Smaller gaps are kept, printed, and saved as ``data_notes`` so the page can show them.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

HIGH_EVIDENCE_STATUS = "strongly_supported"


CANDIDATE_FIELDS = (
    "candidate_id",
    "asset_id",
    "node",
    "vulnerability_id",
    "vulnerability_name",
    "hypothesis",
    "investigation_priority",
    "candidate_status",
    "observed_evidence_refs",
    "untested_preconditions",
    "coverage_warnings",
)
FINDING_FIELDS = (
    "finding_id",
    "candidate_id",
    "verification_status",
    "analyst_summary",
    "source_sink_evidence_refs",
    "criticality",
)


def _records(value: Any, name: str, fields: tuple[str, ...], key: str) -> list[dict[str, Any]]:
    """Check one list from the bundle: every record has its fields and a key of its own."""
    if not isinstance(value, list):
        raise SystemExit(f"incomplete scan bundle: {name} is missing or is not a list")
    seen = set()
    for index, record in enumerate(value):
        if not isinstance(record, dict):
            raise SystemExit(f"incomplete scan bundle: {name}[{index}] is not an object")
        missing = [field for field in fields if record.get(field) is None]
        if missing:
            raise SystemExit(f"incomplete scan bundle: {name}[{index}] has no {', '.join(missing)}")
        if record[key] in seen:
            raise SystemExit(f"inconsistent scan bundle: {name} repeats {key} {record[key]}")
        seen.add(record[key])
    return value


def load_bundle(path: Path) -> tuple[dict[str, Any], list[str]]:
    """Read and check a bundle. Returns it with notes about gaps that do not block the build."""
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise SystemExit(f"cannot read {path}: {error.strerror}") from None
    except ValueError:
        raise SystemExit(f"{path} is not valid JSON; the scan may have been interrupted") from None
    graph = bundle.get("graph") if isinstance(bundle, dict) else None
    snapshot = graph.get("snapshot") if isinstance(graph, dict) else None
    if not isinstance(snapshot, dict) or not {"snapshot_id", "commit_sha"} <= snapshot.keys():
        raise SystemExit("incomplete scan bundle: graph.snapshot is missing")
    assets = _records(graph.get("assets"), "graph.assets", ("asset_id",), "asset_id")
    if not isinstance(graph.get("edges"), list):
        raise SystemExit("incomplete scan bundle: graph.edges is missing or is not a list")
    candidates = _records(
        bundle.get("candidates"), "candidates", CANDIDATE_FIELDS, "candidate_id"
    )
    # A scan that stopped before the detailed review has no findings; its rows stay not_analyzed.
    findings = _records(bundle.get("findings") or [], "findings", FINDING_FIELDS, "candidate_id")

    notes = []
    asset_ids = {asset["asset_id"] for asset in assets}
    candidate_ids = {candidate["candidate_id"] for candidate in candidates}
    unknown_files = sum(candidate["asset_id"] not in asset_ids for candidate in candidates)
    if unknown_files:
        notes.append(f"{unknown_files} issue(s) refer to a file that is not in the scanned files.")
    bundle["findings"] = [row for row in findings if row["candidate_id"] in candidate_ids]
    if orphans := len(findings) - len(bundle["findings"]):
        notes.append(f"{orphans} review result(s) were left out: their issue is not in the scan.")
    return bundle, notes


def _asset_metadata(bundle: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {asset["asset_id"]: asset for asset in bundle["graph"]["assets"]}


def _file_role(asset: dict[str, Any]) -> str:
    agent_graph = (asset.get("features") or {}).get("agent_graph") or {}
    return agent_graph.get("file_role") or (asset.get("node_type") or "file").lower()


def _evidence_index(bundle: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Where each evidence record points. Its text stays in the bundle."""
    return {
        record["evidence_id"]: {
            "id": record["evidence_id"],
            "path": record["source_path"],
            "start": record.get("start_line"),
            "end": record.get("end_line"),
            "origin": record.get("assertion_origin") or "unknown",
        }
        for record in bundle["graph"].get("evidence") or []
        if isinstance(record, dict) and record.get("evidence_id") and record.get("source_path")
    }


def _finding_rows(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    candidates = {row["candidate_id"]: row for row in bundle["candidates"]}
    assets = _asset_metadata(bundle)
    rows: list[dict[str, Any]] = []
    for finding in bundle["findings"]:
        if finding["verification_status"] != HIGH_EVIDENCE_STATUS:
            continue
        candidate = candidates[finding["candidate_id"]]
        asset = assets.get(candidate["asset_id"], {})
        rows.append(
            {
                "path": candidate["node"],
                "language": asset.get("language") or "asset",
                "role": _file_role(asset),
                "id": candidate["candidate_id"],
                "finding_id": finding["finding_id"],
                "cwe": candidate["vulnerability_id"],
                "name": candidate["vulnerability_name"],
                "hypothesis": candidate["hypothesis"],
                "status": finding["verification_status"],
                "summary": finding["analyst_summary"],
                "preconditions": candidate["untested_preconditions"],
                "priority": candidate["investigation_priority"],
                "evidence_count": len(finding["source_sink_evidence_refs"]),
                "criticality": finding["criticality"],
            }
        )
    return sorted(rows, key=_row_order)


def _row_order(row: dict[str, Any]) -> tuple[Any, ...]:
    # The ID settles ties, so the order never depends on the order inside the bundle.
    return (-row["priority"], row["path"], row["cwe"], row["id"])


def _module_one_rows(bundle: dict[str, Any], warnings: dict[str, int]) -> list[dict[str, Any]]:
    """One row per candidate. Warnings repeat across rows, so rows hold positions in `warnings`."""
    evidence = _evidence_index(bundle)
    has_evidence = bool(evidence)
    findings = {row["candidate_id"]: row for row in bundle["findings"]}
    assets = _asset_metadata(bundle)
    rows: list[dict[str, Any]] = []
    for candidate in bundle["candidates"]:
        asset = assets.get(candidate["asset_id"], {})
        finding = findings.get(candidate["candidate_id"])
        supporting = finding["source_sink_evidence_refs"] if finding else []
        contradicting = (finding.get("contradictory_evidence_refs") or []) if finding else []
        located = {
            "evidence": [evidence[ref] for ref in supporting if ref in evidence],
            "contradicting_evidence": [evidence[ref] for ref in contradicting if ref in evidence],
            "unmatched_evidence_count": sum(
                ref not in evidence for ref in [*supporting, *contradicting]
            ),
        }
        rows.append(
            {
                "id": candidate["candidate_id"],
                "path": candidate["node"],
                "service": (
                    candidate["node"].split("/")[1]
                    if candidate["node"].startswith("services/")
                    else "Repository"
                ),
                "language": asset.get("language") or "asset",
                "role": _file_role(asset),
                "cwe": candidate["vulnerability_id"],
                "name": candidate["vulnerability_name"],
                "hypothesis": candidate["hypothesis"],
                "priority": candidate["investigation_priority"],
                "candidate_status": candidate["candidate_status"],
                "verification_status": (
                    finding["verification_status"] if finding else "not_analyzed"
                ),
                "high_evidence": bool(
                    finding and finding["verification_status"] == HIGH_EVIDENCE_STATUS
                ),
                "observed_evidence_count": len(candidate["observed_evidence_refs"]),
                "source_sink_evidence_count": (
                    len(finding["source_sink_evidence_refs"]) if finding else 0
                ),
                "preconditions": candidate["untested_preconditions"],
                "assumptions": (finding.get("assumptions") or []) if finding else [],
                "coverage_warnings": [
                    warnings.setdefault(item, len(warnings))
                    for item in candidate["coverage_warnings"]
                ],
                "summary": finding["analyst_summary"] if finding else "Not reviewed by Module II.",
                # Scans from before the second review have no answer to show.
                **(
                    {"independent_verdict": finding["independent_verdict"]}
                    if finding and finding.get("independent_verdict")
                    else {}
                ),
                **(located if has_evidence else {}),
            }
        )
    return sorted(rows, key=_row_order)


def _write_all(files: dict[Path, str]) -> None:
    """Finish every file before replacing any, so a failure cannot leave a mismatched pair."""
    drafts = {path: path.with_name(path.name + ".tmp") for path in files}
    try:
        for path, text in files.items():
            drafts[path].write_text(text, encoding="utf-8")
        for path, draft in drafts.items():
            draft.replace(path)
    finally:
        for draft in drafts.values():
            draft.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--assets", type=Path, default=Path("website/assets-data.js"))
    parser.add_argument("--module-one", type=Path, default=Path("website/module1-data.js"))
    parser.add_argument("--expected-high-evidence", type=int, default=24)
    args = parser.parse_args()

    bundle, notes = load_bundle(args.bundle)
    warnings: dict[str, int] = {}
    finding_rows = _finding_rows(bundle)
    module_rows = _module_one_rows(bundle, warnings)
    if len(finding_rows) != args.expected_high_evidence:
        raise SystemExit(
            f"expected {args.expected_high_evidence} high-evidence findings, "
            f"found {len(finding_rows)}; "
            "for a different scan, pass its own count with --expected-high-evidence"
        )

    status_counts = Counter(row["verification_status"] for row in module_rows)
    summary = {
        "source_artifact": args.bundle.name,
        "snapshot_id": bundle["graph"]["snapshot"]["snapshot_id"],
        "commit_sha": bundle["graph"]["snapshot"]["commit_sha"],
        "module_one_candidates": len(module_rows),
        "high_evidence_findings": len(finding_rows),
        "repository_assets": len(bundle["graph"]["assets"]),
        "repository_edges": len(bundle["graph"]["edges"]),
        "verification_statuses": dict(sorted(status_counts.items())),
        "partial": bool(bundle["graph"]["snapshot"].get("partial")),
        "data_notes": notes,
    }

    def compact(value: Any) -> str:
        return json.dumps(value, sort_keys=True, separators=(",", ":"))

    saved_summary = {**summary, "coverage_warnings": list(warnings)}
    _write_all(
        {
            args.assets: f"const assetFindings = {compact(finding_rows)};\n",
            args.module_one: f"const scanSummary = {compact(saved_summary)};\n"
            f"const moduleOneRows = {compact(module_rows)};\n",
        }
    )
    for note in notes:
        print(f"note: {note}", file=sys.stderr)
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

from __future__ import annotations

import json
import math
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path
from typing import Any

from sentinel.contracts import DetectedVulnerabilityRow, VerificationStatus
from sentinel.knowledge_graph import KnowledgeGraphIndex

# Strongest first. Used to pick one verdict when several issues match the same thing.
STATUS_ORDER = (
    VerificationStatus.CONFIRMED,
    VerificationStatus.STRONGLY_SUPPORTED,
    VerificationStatus.INCONCLUSIVE,
    VerificationStatus.REFUTED,
    VerificationStatus.NOT_ANALYZED,
)
POSITIVE = frozenset(STATUS_ORDER[:2])


@dataclass(frozen=True)
class GroundTruth:
    case_id: str
    weakness_id: str
    primary_asset_path: str
    vulnerable: bool


@dataclass(frozen=True)
class Scorecard:
    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int
    abstentions: int
    precision: float
    recall: float
    f1: float


def score_findings(
    findings: tuple[DetectedVulnerabilityRow, ...],
    truth: tuple[GroundTruth, ...],
) -> Scorecard:
    # detected_vulnerability is "<entity_id>: <name>"; entity IDs may themselves contain ":"
    # (ATLAS:AML.T0051, OWASP-API:API1:2023), so split on the ": " separator.
    predictions: dict[tuple[str, str], VerificationStatus] = {}
    for row in findings:
        key = (row.node, row.detected_vulnerability.split(": ", 1)[0])
        # Several candidates can share a file and weakness; the strongest verdict counts, so the
        # score does not depend on their order.
        known = predictions.get(key, row.verification_status)
        predictions[key] = min(known, row.verification_status, key=STATUS_ORDER.index)
    tp = fp = fn = tn = abstain = 0
    positive = {VerificationStatus.CONFIRMED, VerificationStatus.STRONGLY_SUPPORTED}
    for item in truth:
        status = predictions.get((item.primary_asset_path, item.weakness_id))
        if status is None or status in {
            VerificationStatus.INCONCLUSIVE,
            VerificationStatus.NOT_ANALYZED,
        }:
            abstain += 1
            if item.vulnerable:
                fn += 1
            continue
        predicted = status in positive
        if item.vulnerable and predicted:
            tp += 1
        elif item.vulnerable:
            fn += 1
        elif predicted:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return Scorecard(tp, fp, fn, tn, abstain, precision, recall, f1)


@dataclass(frozen=True)
class ChallengeTruth:
    challenge_id: str
    title: str
    service_prefix: str | None
    expected_ids: tuple[str, ...]


@dataclass(frozen=True)
class ChallengeCoverage:
    covered: dict[str, tuple[tuple[str, str], ...]]
    missed: tuple[str, ...]
    recall: float


def load_challenge_truth(path: Path) -> tuple[ChallengeTruth, ...]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return tuple(
        ChallengeTruth(
            challenge_id=item["challenge_id"],
            title=item["title"],
            service_prefix=item["service_prefix"],
            expected_ids=tuple(item["expected_ids"]),
        )
        for item in data["challenges"]
    )


def _related_ids(vulnerability_id: str, index: KnowledgeGraphIndex) -> set[str]:
    """The ID itself plus the OWASP API risks it is officially linked to, in either direction."""
    related = {vulnerability_id}
    related.update(risk.entity_id for risk in index.owasp_api_risks(vulnerability_id))
    related.update(
        relation.target_id
        for relation in index.outgoing.get(vulnerability_id, [])
        if relation.relation_type == "REFERENCES_WEAKNESS"
    )
    return related


def score_challenge_coverage(
    rows: Iterable[tuple[str, str]],
    truth: tuple[ChallengeTruth, ...],
    index: KnowledgeGraphIndex,
) -> ChallengeCoverage:
    """Category-level recall: rows are (asset path, vulnerability ID) pairs.

    A challenge is covered when a row lies under its service prefix and the row's ID equals, or is
    REFERENCES_WEAKNESS-linked to, an expected ID. This is coarser than endpoint-level matching
    and is meant for comparing runs, not for claiming a vulnerability was found.
    """
    materialized = [(path, vulnerability_id) for path, vulnerability_id in rows]
    covered: dict[str, tuple[tuple[str, str], ...]] = {}
    for challenge in truth:
        expected = set(challenge.expected_ids)
        matches = tuple(
            sorted(
                {
                    (path, vulnerability_id)
                    for path, vulnerability_id in materialized
                    if (
                        challenge.service_prefix is None
                        or path.startswith(challenge.service_prefix)
                    )
                    and _related_ids(vulnerability_id, index) & expected
                }
            )
        )
        if matches:
            covered[challenge.challenge_id] = matches
    missed = tuple(item.challenge_id for item in truth if item.challenge_id not in covered)
    return ChallengeCoverage(covered, missed, len(covered) / len(truth) if truth else 0.0)


@dataclass(frozen=True)
class ReviewedIssue:
    path: str
    weakness_id: str
    priority: float
    status: VerificationStatus
    # A person's triage from the review page: True looks valid, False false alarm.
    looks_valid: bool | None = None


@dataclass(frozen=True)
class KnownProblem:
    """A documented vulnerability: the files it lives in and the weakness IDs that describe it."""

    problem_id: str
    title: str
    files: frozenset[str]
    weakness_ids: frozenset[str]

    def matches(self, issue: ReviewedIssue) -> bool:
        return issue.path in self.files and issue.weakness_id in self.weakness_ids


def load_known_problems(path: Path) -> tuple[KnownProblem, ...]:
    return tuple(
        KnownProblem(item["id"], item["title"], frozenset(item["files"]), frozenset(item["cwes"]))
        for item in json.loads(path.read_text(encoding="utf-8"))
    )


def load_reviewed_issues(path: Path) -> tuple[ReviewedIssue, ...]:
    """Read a scan bundle, or a JSON export from the review page (which adds human triage)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and str(data.get("format", "")).startswith("sentinel-review"):
        labels = {"looks_valid": True, "false_alarm": False}
        issues = [
            ReviewedIssue(
                item["path"],
                item["cwe"],
                float(item["priority"]),
                VerificationStatus(item["verification_status"]),
                labels.get(str((item.get("triage") or {}).get("status"))),
            )
            for item in data["issues"]
        ]
    elif isinstance(data, dict) and "candidates" in data:
        statuses = {
            item["candidate_id"]: item["verification_status"] for item in data.get("findings", ())
        }
        issues = [
            ReviewedIssue(
                item["node"].replace("\\", "/"),
                item["vulnerability_id"],
                float(item["investigation_priority"]),
                VerificationStatus(statuses.get(item["candidate_id"], "not_analyzed")),
            )
            for item in data["candidates"]
        ]
    else:
        raise ValueError(f"{path} is neither a scan bundle nor a review page export")
    return tuple(sorted(issues, key=lambda item: (-item.priority, item.path, item.weakness_id)))


def proportion(successes: int, total: int) -> dict[str, Any]:
    """A share with its 95% Wilson interval, which stays honest for small counts."""
    if not total:
        return {"count": 0, "of": 0, "rate": None, "low": None, "high": None}
    z = 1.959964
    rate = successes / total
    scale = 1 + z * z / total
    middle = (rate + z * z / (2 * total)) / scale
    margin = z * math.sqrt(rate * (1 - rate) / total + z * z / (4 * total * total)) / scale
    return {
        "count": successes,
        "of": total,
        "rate": round(rate, 4),
        "low": round(max(0.0, middle - margin), 4),
        "high": round(min(1.0, middle + margin), 4),
    }


def priority_verdict_agreement(issues: Iterable[ReviewedIssue]) -> float | None:
    """Chance that an issue Sentinel supported was ranked above one it did not (0.5 is a coin toss).

    Both sides are Sentinel's own output, so this shows whether it reviews its best leads first. It
    does not show whether either is right."""
    reviewed = [item for item in issues if item.status is not VerificationStatus.NOT_ANALYZED]
    good = [item.priority for item in reviewed if item.status in POSITIVE]
    rest = [item.priority for item in reviewed if item.status not in POSITIVE]
    if not good or not rest:
        return None
    wins = sum((a > b) + 0.5 * (a == b) for a in good for b in rest)
    return round(wins / (len(good) * len(rest)), 4)


def evaluate_run(
    issues: Sequence[ReviewedIssue],
    problems: Sequence[KnownProblem] = (),
    *,
    cutoffs: Sequence[int] = (10, 20, 50),
) -> dict[str, Any]:
    """Measure one run. Issues that match no known problem are not counted as wrong: the list of
    known problems is not complete, so only human triage can show a false alarm."""
    counts = Counter(item.status.value for item in issues)
    undecided = counts["inconclusive"] + counts["not_analyzed"]
    report: dict[str, Any] = {
        "issues": len(issues),
        "verdicts": {status.value: counts[status.value] for status in STATUS_ORDER},
        "undecided": proportion(undecided, len(issues)),
        "priority_verdict_agreement": priority_verdict_agreement(issues),
    }
    if problems:
        outcomes = []
        for problem in problems:
            matched = [item.status for item in issues if problem.matches(item)]
            best = min(matched, key=STATUS_ORDER.index).value if matched else "not_listed"
            outcomes.append({"id": problem.problem_id, "title": problem.title, "outcome": best})
        listed = sum(item["outcome"] != "not_listed" for item in outcomes)
        supported = sum(item["outcome"] in POSITIVE for item in outcomes)
        # The order in which the review page lists them: supported, open, ruled out; each by priority.
        queue = sorted(
            issues,
            key=lambda item: (
                item.status is VerificationStatus.REFUTED,
                item.status not in POSITIVE,
            ),
        )
        report["known_problems"] = {
            "listed": proportion(listed, len(problems)),
            "supported": proportion(supported, len(problems)),
            "listed_in_top": {
                str(cutoff): sum(
                    any(problem.matches(item) for item in queue[:cutoff]) for problem in problems
                )
                for cutoff in cutoffs
            },
            "outcomes": outcomes,
        }
    labeled = [item for item in issues if item.looks_valid is not None]
    if labeled:
        positive = [item for item in labeled if item.status in POSITIVE]
        refuted = [item for item in labeled if item.status is VerificationStatus.REFUTED]
        report["human_triage"] = {
            "labeled": len(labeled),
            "supported_and_valid": proportion(
                sum(bool(item.looks_valid) for item in positive), len(positive)
            ),
            "ruled_out_but_valid": proportion(
                sum(bool(item.looks_valid) for item in refuted), len(refuted)
            ),
        }
    return report


def compare_stability(runs: Sequence[Sequence[ReviewedIssue]]) -> dict[str, Any]:
    """How far repeated scans of the same code agree, averaged over every pair of runs."""
    verdicts = []
    for run in runs:
        best: dict[tuple[str, str], VerificationStatus] = {}
        for item in run:
            key = (item.path, item.weakness_id)
            best[key] = min(best.get(key, item.status), item.status, key=STATUS_ORDER.index)
        verdicts.append(best)
    overlap, agreement = [], []
    for left, right in combinations(verdicts, 2):
        shared = left.keys() & right.keys()
        if union := left.keys() | right.keys():
            overlap.append(len(shared) / len(union))
        if shared:
            agreement.append(sum(left[key] == right[key] for key in shared) / len(shared))
    return {
        "runs": len(runs),
        "same_issues": round(sum(overlap) / len(overlap), 4) if overlap else None,
        "same_verdict": round(sum(agreement) / len(agreement), 4) if agreement else None,
    }

"""Apply one human-approved patch to a copy of a scanned repository, then recheck it.

The scanned repository is only ever read. Nothing here generates a patch or an approval.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import subprocess
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid5

from sentinel.agents.runtime import SemanticRuntime
from sentinel.approval import (
    ApprovalError,
    ApprovalLedger,
    PatchSet,
    TextPatch,
    WriteGateway,
    regular_file,
)
from sentinel.contracts import (
    ApprovalEvent,
    DetectedVulnerabilityRow,
    PostRemediationAssessment,
    PotentialVulnerabilityRow,
    RemediationProposal,
    RepositoryAssetGraph,
    RepositorySnapshot,
    ScanBundle,
    VerificationStatus,
)
from sentinel.module2 import ModuleTwo, finding_id
from sentinel.phase0 import NAMESPACE, RepositoryExtractor
from sentinel.profiles import get_profile
from sentinel.remediation import assess_post_remediation


@dataclass(frozen=True)
class FixResult:
    event: ApprovalEvent
    workspace: Path
    diff_path: Path
    report_path: Path
    rescan_path: Path
    assessment: PostRemediationAssessment
    # Results for the findings the proposal addresses, not for neighbors in the same files.
    addressed_resolved: bool


def find_proposal(bundle: ScanBundle, proposal_id: UUID) -> RemediationProposal:
    for item in bundle.planning.remediations if bundle.planning else ():
        if item.proposal_id == proposal_id:
            return item
    raise ApprovalError("proposal not found in this scan")


def source_root(bundle: ScanBundle) -> Path:
    root = Path(bundle.graph.snapshot.source)
    if not root.is_dir():
        raise ApprovalError(
            f"the scanned folder is not available, so its files cannot be verified: {root}"
        )
    return root.resolve()


def _repository_identity(snapshot: RepositorySnapshot, root: Path) -> str:
    """The identity string the snapshot's repo_id was derived from."""
    identity = str(root)
    if snapshot.acquisition_mode == "API_ONLY":
        # PinnedGitHubArchiveAcquirer stores archives at <cache>/<owner>/<repository>/<commit>.
        identity = f"github:{root.parent.parent.name}/{root.parent.name}"
    if uuid5(NAMESPACE, identity) != snapshot.repo_id:
        raise ApprovalError("the scan does not match the folder it names")
    return identity


def _scanned_bytes(graph: RepositoryAssetGraph, root: Path, path: str) -> bytes:
    asset = next((item for item in graph.assets if item.path == path), None)
    if asset is None:
        raise ApprovalError(f"file is not part of the scan: {path}")
    content = regular_file(root, path).read_bytes()
    if hashlib.sha256(content).hexdigest() != asset.content_sha256:
        raise ApprovalError(f"file changed since the scan: {path}")
    return content


def _text(content: bytes, path: str) -> str:
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ApprovalError(f"only UTF-8 text files can be patched: {path}") from exc


def build_patch_set(bundle: ScanBundle, proposal: RemediationProposal, diff: Path) -> PatchSet:
    """Turn a unified diff into exact file replacements, using only the proposal's own files.

    Git applies the diff in a scratch folder that holds nothing but those files. Creating,
    deleting, or renaming files is refused.
    """
    root = source_root(bundle)
    before = {path: _scanned_bytes(bundle.graph, root, path) for path in proposal.allowed_paths}
    with tempfile.TemporaryDirectory(prefix="sentinel-patch-") as name:
        scratch = Path(name).resolve()
        for path, content in before.items():
            target = scratch / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        environment = {key: val for key, val in os.environ.items() if not key.startswith("GIT_")}
        environment["GIT_CEILING_DIRECTORIES"] = str(scratch.parent)
        applied = subprocess.run(
            [
                "git",
                "-c",
                "core.autocrlf=false",
                "-c",
                "apply.whitespace=nowarn",
                "apply",
                str(diff.resolve()),
            ],
            cwd=scratch,
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if applied.returncode:
            raise ApprovalError(
                "the patch does not apply to the files this proposal allows: "
                + applied.stderr.strip()
            )
        present = {
            item.relative_to(scratch).as_posix()
            for item in scratch.rglob("*")
            if item.is_symlink() or not item.is_dir()
        }
        if present != set(before):
            raise ApprovalError("the patch may only edit existing files the proposal allows")
        patches = []
        for path, content in before.items():
            after = regular_file(scratch, path).read_bytes()
            if after != content:
                _text(content, path)
                patches.append(
                    TextPatch(
                        path=path,
                        expected_sha256=hashlib.sha256(content).hexdigest(),
                        replacement_text=_text(after, path),
                    )
                )
    if not patches:
        raise ApprovalError("the patch changes nothing")
    return PatchSet(patches=tuple(patches))


def render_diff(bundle: ScanBundle, patch_set: PatchSet) -> str:
    """The unified diff of a patch set, computed from content rather than copied from input."""
    root = source_root(bundle)

    def lines(text: str) -> list[str]:
        # Split on "\n" only: str.splitlines also splits on characters git keeps inside a line.
        parts = text.split("\n")
        return [f"{part}\n" for part in parts[:-1]] + ([parts[-1]] if parts[-1] else [])

    output: list[str] = []
    for patch in patch_set.patches:
        before = _text(_scanned_bytes(bundle.graph, root, patch.path), patch.path)
        for line in difflib.unified_diff(
            lines(before),
            lines(patch.replacement_text),
            f"a/{patch.path}",
            f"b/{patch.path}",
        ):
            output.append(
                line if line.endswith("\n") else f"{line}\n\\ No newline at end of file\n"
            )
    return "".join(output)


def _rebind_candidate(
    candidate: PotentialVulnerabilityRow,
    before: RepositoryAssetGraph,
    after: RepositoryAssetGraph,
) -> PotentialVulnerabilityRow | None:
    """Carry one hypothesis to a new snapshot, whose asset and evidence IDs all differ."""
    assets = {item.path: item for item in after.assets}
    asset = assets.get(candidate.node)
    if asset is None:
        return None
    kinds = {item.evidence_id: (item.producer, item.source_path) for item in before.evidence}
    available: dict[tuple[str, str], list[str]] = {}
    for item in after.evidence:
        available.setdefault((item.producer, item.source_path), []).append(item.evidence_id)

    def evidence(references: Iterable[str]) -> list[str]:
        return [
            new
            for reference in references
            if reference in kinds
            for new in available.get(kinds[reference], ())
        ]

    digest = hashlib.sha256(
        f"recheck:{after.snapshot.snapshot_id}:{candidate.candidate_id}".encode()
    ).hexdigest()
    return candidate.model_copy(
        update={
            "candidate_id": f"candidate:{digest}",
            "snapshot_id": after.snapshot.snapshot_id,
            "asset_id": asset.asset_id,
            "related_nodes": tuple(
                node.model_copy(
                    update={
                        "asset_id": assets[node.path].asset_id,
                        "evidence_refs": tuple(dict.fromkeys(evidence(node.evidence_refs))),
                    }
                )
                for node in candidate.related_nodes
                if node.path in assets
            ),
            "observed_evidence_refs": tuple(
                dict.fromkeys((*asset.evidence_refs, *evidence(candidate.observed_evidence_refs)))
            ),
        }
    )


def recheck(
    bundle: ScanBundle,
    after: RepositoryAssetGraph,
    originals: tuple[DetectedVulnerabilityRow, ...],
    runtime: SemanticRuntime,
) -> tuple[PostRemediationAssessment, ScanBundle]:
    """Review the original hypotheses again on the patched snapshot, one review per finding.

    The returned bundle holds the new reviews and the evidence the assessment refers to.
    """
    candidates = {item.candidate_id: item for item in bundle.candidates}
    rebound: list[PotentialVulnerabilityRow] = []
    rerun_of: dict[UUID, UUID] = {}
    for original in originals:
        candidate = candidates.get(original.candidate_id)
        moved = _rebind_candidate(candidate, bundle.graph, after) if candidate else None
        if moved is not None:
            rebound.append(moved)
            rerun_of[original.finding_id] = finding_id(after, moved)
    module_two = ModuleTwo(runtime)
    findings = module_two.run(tuple(rebound), after, profile=get_profile(bundle.scan_profile))
    after = after.model_copy(update={"evidence": (*after.evidence, *module_two.cited_evidence)})
    return (
        assess_post_remediation(bundle.graph, after, originals, findings, rerun_of=rerun_of),
        ScanBundle(
            graph=after,
            candidates=tuple(rebound),
            findings=findings,
            scan_profile=bundle.scan_profile,
        ),
    )


def apply_approved_fix(
    bundle: ScanBundle,
    proposal: RemediationProposal,
    diff: Path,
    *,
    ledger: ApprovalLedger,
    gateway: WriteGateway,
    runtime: SemanticRuntime,
    output_dir: Path,
    executor_actor_role: str,
) -> FixResult:
    """Patch a fresh copy of the scanned files under `output_dir` and recheck the findings."""
    if not gateway.enabled:
        raise ApprovalError("source writes are disabled")
    event = ledger.latest(proposal.proposal_id, proposal.version)
    if event is None:
        raise ApprovalError("proposal has no recorded approval")
    root = source_root(bundle)
    if output_dir.resolve().is_relative_to(root):
        raise ApprovalError("the output folder must be outside the scanned repository")
    before = bundle.graph
    identity = _repository_identity(before.snapshot, root)
    patch_set = build_patch_set(bundle, proposal, diff)
    rendered = render_diff(bundle, patch_set)

    def authorize_all() -> None:
        for path in patch_set.paths:
            gateway.authorize(
                proposal=proposal,
                event=event,
                repository_id=str(before.snapshot.repo_id),
                base_commit_sha=before.snapshot.commit_sha,
                executor_actor_role=executor_actor_role,
                operation="patch_files",
                path=path,
                patch_sha256=patch_set.digest,
            )

    # Refuse before leaving any files behind; the gateway repeats these checks when it writes.
    authorize_all()
    # The copy holds exactly the scanned files, each verified against its scanned hash.
    contents = {item.path: _scanned_bytes(before, root, item.path) for item in before.assets}
    output_dir.mkdir(parents=True, exist_ok=True)
    run_dir = Path(tempfile.mkdtemp(prefix=f"{proposal.proposal_id}-", dir=output_dir)).resolve()
    workspace = run_dir / "repository"
    workspace.mkdir()
    for path, content in contents.items():
        target = workspace / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    gateway.apply_patch_set(
        root=workspace,
        proposal=proposal,
        event=event,
        repository_id=str(before.snapshot.repo_id),
        base_commit_sha=before.snapshot.commit_sha,
        executor_actor_role=executor_actor_role,
        patch_set=patch_set,
    )
    diff_path = run_dir / "fix.patch"
    diff_path.write_bytes(rendered.encode("utf-8"))
    after = RepositoryExtractor().extract(workspace, repository_identity=identity)
    originals = tuple(
        item
        for item in bundle.findings
        if item.finding_id in proposal.finding_ids
        or (
            item.node in patch_set.paths
            and item.verification_status is not VerificationStatus.NOT_ANALYZED
        )
    )
    assessment, rescan = recheck(bundle, after, originals, runtime)
    report_path = run_dir / "post_remediation_assessment.json"
    report_path.write_text(assessment.model_dump_json(indent=2) + "\n", encoding="utf-8")
    rescan_path = run_dir / "recheck.json"
    rescan_path.write_text(rescan.model_dump_json(indent=2) + "\n", encoding="utf-8")
    results = {item.original_finding_id: item.result for item in assessment.comparisons}
    return FixResult(
        event=event,
        workspace=workspace,
        diff_path=diff_path,
        report_path=report_path,
        rescan_path=rescan_path,
        assessment=assessment,
        addressed_resolved=bool(proposal.finding_ids)
        and all(results.get(item) == "resolved_in_patch" for item in proposal.finding_ids),
    )

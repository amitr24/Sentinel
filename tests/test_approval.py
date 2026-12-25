import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from sentinel.approval import (
    ApprovalError,
    ApprovalLedger,
    PatchSet,
    TextPatch,
    WriteGateway,
    proposal_digest,
)
from sentinel.contracts import ApprovalScope, ProposalDecision
from tests.test_module3 import _plan


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _replace(path: str, expected_sha256: str, text: str) -> PatchSet:
    return PatchSet(
        patches=(TextPatch(path=path, expected_sha256=expected_sha256, replacement_text=text),)
    )


def _accept(proposal, graph, patch_set: PatchSet | None):
    return ApprovalLedger().record(
        proposal=proposal,
        proposal_sha256=proposal_digest(proposal),
        actor_id=uuid4(),
        actor_role="Approver",
        decision=ProposalDecision.ACCEPT,
        scope=ApprovalScope(
            repository_id="repo-1",
            base_commit_sha=graph.snapshot.commit_sha,
            paths=proposal.allowed_paths,
            permitted_operations=("patch_files",),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
            patch_sha256=patch_set.digest if patch_set else None,
        ),
    )


def test_approval_is_digest_version_and_scope_bound(sample_graph):
    _, planning = _plan(sample_graph)
    proposal = planning.remediations[0]
    scope = ApprovalScope(
        repository_id="repo-1",
        base_commit_sha=sample_graph.snapshot.commit_sha,
        paths=proposal.allowed_paths,
        permitted_operations=("patch_files",),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    event = ApprovalLedger().record(
        proposal=proposal,
        proposal_sha256=proposal_digest(proposal),
        actor_id=uuid4(),
        actor_role="Approver",
        decision=ProposalDecision.ACCEPT,
        scope=scope,
    )
    assert event.scope == scope


def test_scope_expansion_and_disabled_writes_are_denied(sample_graph):
    _, planning = _plan(sample_graph)
    proposal = planning.remediations[0]
    scope = ApprovalScope(
        repository_id="repo-1",
        base_commit_sha=sample_graph.snapshot.commit_sha,
        paths=("other.py",),
        permitted_operations=("patch_files",),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    with pytest.raises(ApprovalError):
        ApprovalLedger().record(
            proposal=proposal,
            proposal_sha256=proposal_digest(proposal),
            actor_id=uuid4(),
            actor_role="Approver",
            decision=ProposalDecision.ACCEPT,
            scope=scope,
        )
    gateway = WriteGateway(enabled=False)
    with pytest.raises(ApprovalError, match="disabled"):
        gateway.authorize(
            proposal=proposal,
            event=proposal.model_copy(),  # type: ignore[arg-type]
            repository_id="repo-1",
            base_commit_sha=sample_graph.snapshot.commit_sha,
            executor_actor_role="RepositoryMaintainer",
            operation="patch_files",
            path=proposal.allowed_paths[0],
        )


def test_enabled_gateway_applies_only_exact_approved_patch(sample_graph, sample_repo: Path):
    _, planning = _plan(sample_graph)
    proposal = planning.remediations[0]
    path = proposal.allowed_paths[0]
    target = sample_repo / path
    original_hash = _sha(target)
    patch_set = _replace(path, original_hash, "def load(data):\n    raise ValueError\n")
    event = _accept(proposal, sample_graph, patch_set)

    def apply(changes: PatchSet) -> dict[str, str]:
        return WriteGateway(enabled=True).apply_patch_set(
            root=sample_repo,
            proposal=proposal,
            event=event,
            repository_id="repo-1",
            base_commit_sha=sample_graph.snapshot.commit_sha,
            executor_actor_role="RepositoryMaintainer",
            patch_set=changes,
        )

    with pytest.raises(ApprovalError, match="not the approved patch"):
        apply(_replace(path, original_hash, "import os\n"))
    assert _sha(target) == original_hash
    assert apply(patch_set) == {path: _sha(target)}
    assert _sha(target) != original_hash
    with pytest.raises(ApprovalError, match="drifted"):
        apply(patch_set)
    with pytest.raises(ApprovalError, match="commit"):
        WriteGateway(enabled=True).authorize(
            proposal=proposal,
            event=event,
            repository_id="repo-1",
            base_commit_sha="0" * 40,
            executor_actor_role="RepositoryMaintainer",
            operation="patch_files",
            path=proposal.allowed_paths[0],
        )


def test_approval_without_a_patch_digest_never_authorizes_a_write(sample_graph):
    _, planning = _plan(sample_graph)
    proposal = planning.remediations[0]
    with pytest.raises(ApprovalError, match="not the approved patch"):
        WriteGateway(enabled=True).authorize(
            proposal=proposal,
            event=_accept(proposal, sample_graph, None),
            repository_id="repo-1",
            base_commit_sha=sample_graph.snapshot.commit_sha,
            executor_actor_role="RepositoryMaintainer",
            operation="patch_files",
            path=proposal.allowed_paths[0],
        )


@pytest.mark.parametrize("link", ["file", "folder"])
def test_symlink_cannot_redirect_an_approved_write(sample_graph, sample_repo: Path, link: str):
    _, planning = _plan(sample_graph)
    proposal = planning.remediations[0]
    path = sample_repo / proposal.allowed_paths[0]
    other = sample_repo / "elsewhere"
    other.mkdir()
    victim = other / path.name
    path.rename(victim)
    if link == "file":
        path.symlink_to(victim)
    else:
        (path.parent / "__init__.py").unlink()
        path.parent.rmdir()
        path.parent.symlink_to(other)
    before = _sha(victim)
    patch_set = _replace(proposal.allowed_paths[0], before, "changed\n")
    with pytest.raises(ApprovalError, match="symlink"):
        WriteGateway(enabled=True).apply_patch_set(
            root=sample_repo,
            proposal=proposal,
            event=_accept(proposal, sample_graph, patch_set),
            repository_id="repo-1",
            base_commit_sha=sample_graph.snapshot.commit_sha,
            executor_actor_role="RepositoryMaintainer",
            patch_set=patch_set,
        )
    assert _sha(victim) == before


def test_ledger_file_survives_a_restart_and_rejects_corruption(sample_graph, tmp_path: Path):
    _, planning = _plan(sample_graph)
    proposal = planning.remediations[0]
    path = tmp_path / "state" / "approvals.jsonl"
    event = ApprovalLedger(path).record(
        proposal=proposal,
        proposal_sha256=proposal_digest(proposal),
        actor_id=uuid4(),
        actor_role="Approver",
        decision=ProposalDecision.REJECT,
    )
    assert ApprovalLedger(path).latest(proposal.proposal_id, proposal.version) == event
    with path.open("a") as stream:
        stream.write("{\n")
    with pytest.raises(ApprovalError, match="unreadable"):
        ApprovalLedger(path)

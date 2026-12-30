import hashlib
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from sentinel.approval import (
    ApprovalError,
    ApprovalLedger,
    TextPatch,
    WriteGateway,
    proposal_digest,
)
from sentinel.contracts import ApprovalScope, ProposalDecision
from tests.test_module3 import _plan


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


@pytest.fixture
def approved(sample_graph, sample_repo: Path):
    """An accepted proposal and a function that tries to apply it."""
    _, planning = _plan(sample_graph)
    proposal = planning.remediations[0]
    ledger = ApprovalLedger()

    def decide(decision, **scope):
        return ledger.record(
            proposal=proposal,
            proposal_sha256=proposal_digest(proposal),
            actor_id=uuid4(),
            actor_role="Approver",
            decision=decision,
            scope=ApprovalScope(
                repository_id="repo-1",
                base_commit_sha=sample_graph.snapshot.commit_sha,
                paths=proposal.allowed_paths,
                permitted_operations=("patch_files",),
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
            if decision is ProposalDecision.ACCEPT
            else None,
        )

    target = sample_repo / proposal.allowed_paths[0]
    event = decide(ProposalDecision.ACCEPT)
    before = hashlib.sha256(target.read_bytes()).hexdigest()

    def apply(*, ledger=ledger, **changes):
        settings = {
            "root": sample_repo,
            "proposal": proposal,
            "event": event,
            "repository_id": "repo-1",
            "base_commit_sha": sample_graph.snapshot.commit_sha,
            "executor_actor_role": "RepositoryMaintainer",
            "patch": TextPatch(
                path=proposal.allowed_paths[0],
                expected_sha256=before,
                replacement_text="def load(data):\n    raise ValueError('disabled')\n",
            ),
        }
        return WriteGateway(ledger, enabled=True).apply_text_patch(**{**settings, **changes})

    return apply, decide, target, before


def test_enabled_gateway_applies_only_the_exact_approved_patch(approved):
    apply, _, target, before = approved
    for changes, reason in (
        ({"base_commit_sha": "0" * 40}, "commit"),
        ({"repository_id": "repo-2"}, "repository"),
        ({"executor_actor_role": "Approver"}, "RepositoryMaintainer"),
        ({"ledger": None}, "latest recorded"),
        ({"ledger": ApprovalLedger()}, "latest recorded"),
    ):
        with pytest.raises(ApprovalError, match=reason):
            apply(**changes)
    assert hashlib.sha256(target.read_bytes()).hexdigest() == before
    assert apply() == hashlib.sha256(target.read_bytes()).hexdigest() != before
    assert {item.name for item in target.parent.iterdir()} == {"__init__.py", "loader.py"}
    with pytest.raises(ApprovalError, match="drifted"):
        apply()


@pytest.mark.skipif(os.name == "nt", reason="Windows files have no execute permission")
def test_a_patched_file_keeps_its_permissions(approved):
    apply, _, target, _ = approved
    target.chmod(0o750)
    apply()
    assert target.stat().st_mode & 0o777 == 0o750


def test_a_later_rejection_withdraws_an_acceptance(approved):
    apply, decide, target, before = approved
    decide(ProposalDecision.REJECT)
    with pytest.raises(ApprovalError, match="latest recorded"):
        apply()
    assert hashlib.sha256(target.read_bytes()).hexdigest() == before


def test_a_patch_never_goes_through_a_link(approved, tmp_path_factory):
    apply, _, target, before = approved
    elsewhere = tmp_path_factory.mktemp("elsewhere")
    (elsewhere / target.name).write_bytes(target.read_bytes())
    target.parent.rename(target.parent.with_name("moved"))
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(elsewhere), str(target.parent))
    else:
        target.parent.symlink_to(elsewhere, target_is_directory=True)
    with pytest.raises(ApprovalError, match="link"):
        apply()
    assert hashlib.sha256((elsewhere / target.name).read_bytes()).hexdigest() == before

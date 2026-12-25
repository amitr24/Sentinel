from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from sentinel.contracts import (
    ApprovalEvent,
    ApprovalScope,
    ProposalDecision,
    RemediationProposal,
)


def proposal_digest(proposal: RemediationProposal) -> str:
    data = proposal.model_dump(mode="json")
    data["human_decision"] = ProposalDecision.PENDING.value
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class ApprovalError(PermissionError):
    pass


class ApprovalLedger:
    """Append-only per-proposal approval history, optionally kept in a JSON Lines file."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path
        self._events: list[ApprovalEvent] = []
        if path is not None and path.exists():
            try:
                self._events = [
                    ApprovalEvent.model_validate_json(line)
                    for line in path.read_text(encoding="utf-8").splitlines()
                ]
            except (ValidationError, UnicodeDecodeError) as exc:
                raise ApprovalError(f"approval ledger is unreadable: {path}") from exc

    @property
    def events(self) -> tuple[ApprovalEvent, ...]:
        return tuple(self._events)

    def record(
        self,
        *,
        proposal: RemediationProposal,
        proposal_sha256: str,
        actor_id: UUID,
        actor_role: str,
        decision: ProposalDecision,
        scope: ApprovalScope | None = None,
        reason: str | None = None,
    ) -> ApprovalEvent:
        if actor_role != "Approver":
            raise ApprovalError("actor role cannot decide technical proposals")
        expected = proposal_digest(proposal)
        if proposal_sha256 != expected:
            raise ApprovalError("proposal digest or version is stale")
        if decision is ProposalDecision.ACCEPT:
            if scope is None:
                raise ApprovalError("acceptance requires immutable execution scope")
            if set(scope.paths) - set(proposal.allowed_paths):
                raise ApprovalError("approval scope expands the reviewed proposal")
            if scope.expires_at <= datetime.now(UTC):
                raise ApprovalError("approval scope is expired")
        elif scope is not None:
            raise ApprovalError("non-accept decisions cannot grant execution scope")
        event = ApprovalEvent(
            proposal_id=proposal.proposal_id,
            proposal_version=proposal.version,
            proposal_sha256=expected,
            actor_id=actor_id,
            actor_role=actor_role,
            decision=decision,
            scope=scope,
            reason=reason,
        )
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as stream:
                stream.write(event.model_dump_json() + "\n")
        self._events.append(event)
        return event

    def latest(self, proposal_id: UUID, version: int) -> ApprovalEvent | None:
        matching = [
            event
            for event in self._events
            if event.proposal_id == proposal_id and event.proposal_version == version
        ]
        return matching[-1] if matching else None


class TextPatch(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    path: str
    expected_sha256: str
    replacement_text: str = Field(max_length=2_000_000)


class PatchSet(BaseModel):
    """The complete, ordered set of file replacements one approval covers."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    patches: tuple[TextPatch, ...] = Field(min_length=1)

    @field_validator("patches")
    @classmethod
    def unique_paths(cls, values: tuple[TextPatch, ...]) -> tuple[TextPatch, ...]:
        if len({item.path for item in values}) != len(values):
            raise ValueError("a patch set may replace each file only once")
        return tuple(sorted(values, key=lambda item: item.path))

    @property
    def paths(self) -> tuple[str, ...]:
        return tuple(item.path for item in self.patches)

    @property
    def digest(self) -> str:
        return hashlib.sha256(
            json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()


def regular_file(root: Path, path: str) -> Path:
    """Resolve a repository path to an existing file without following any symlink below root."""
    pure = PurePosixPath(path)
    if pure.is_absolute() or not pure.parts or ".." in pure.parts:
        raise ApprovalError(f"path escapes repository root: {path}")
    resolved_root = root.resolve()
    target = resolved_root
    for part in pure.parts:
        target = target / part
        if target.is_symlink():
            raise ApprovalError(f"path contains a symlink: {path}")
    if not target.is_file():
        raise ApprovalError(f"path is not an existing file: {path}")
    if not target.resolve().is_relative_to(resolved_root):
        raise ApprovalError(f"path escapes repository root: {path}")
    return target


class WriteGateway:
    """Independent source-write gate. Disabled unless explicitly configured."""

    def __init__(self, *, enabled: bool = False) -> None:
        self.enabled = enabled

    def authorize(
        self,
        *,
        proposal: RemediationProposal,
        event: ApprovalEvent,
        repository_id: str,
        base_commit_sha: str,
        executor_actor_role: str,
        operation: str,
        path: str,
        patch_sha256: str | None = None,
    ) -> None:
        if not self.enabled:
            raise ApprovalError("source writes are disabled")
        if executor_actor_role != "RepositoryMaintainer":
            raise ApprovalError("execution requires a separate RepositoryMaintainer")
        if event.decision is not ProposalDecision.ACCEPT or event.scope is None:
            raise ApprovalError("proposal is not accepted for execution")
        if event.proposal_id != proposal.proposal_id or event.proposal_version != proposal.version:
            raise ApprovalError("approval does not bind this proposal version")
        if event.proposal_sha256 != proposal_digest(proposal):
            raise ApprovalError("proposal content changed after approval")
        scope = event.scope
        if scope.expires_at <= datetime.now(UTC):
            raise ApprovalError("approval expired")
        if scope.repository_id != repository_id or scope.base_commit_sha != base_commit_sha:
            raise ApprovalError("repository or base commit drifted")
        if operation not in scope.permitted_operations:
            raise ApprovalError("operation is outside approved scope")
        if path not in scope.paths or path not in proposal.allowed_paths:
            raise ApprovalError("path is outside approved scope")
        if operation == "patch_files" and (
            scope.patch_sha256 is None or scope.patch_sha256 != patch_sha256
        ):
            raise ApprovalError("patch content is not the approved patch")

    def apply_patch_set(
        self,
        *,
        root: Path,
        proposal: RemediationProposal,
        event: ApprovalEvent,
        repository_id: str,
        base_commit_sha: str,
        executor_actor_role: str,
        patch_set: PatchSet,
    ) -> dict[str, str]:
        """Write an approved patch set and return the new hash of each file.

        Every file is authorized and checked before the first one is written.
        """
        targets: list[tuple[TextPatch, Path]] = []
        for patch in patch_set.patches:
            self.authorize(
                proposal=proposal,
                event=event,
                repository_id=repository_id,
                base_commit_sha=base_commit_sha,
                executor_actor_role=executor_actor_role,
                operation="patch_files",
                path=patch.path,
                patch_sha256=patch_set.digest,
            )
            target = regular_file(root, patch.path)
            if hashlib.sha256(target.read_bytes()).hexdigest() != patch.expected_sha256:
                raise ApprovalError(f"patch target drifted: {patch.path}")
            targets.append((patch, target))
        written: dict[str, str] = {}
        for patch, target in targets:
            # An unpredictable, exclusively created name cannot be pre-planted as a symlink.
            handle, name = tempfile.mkstemp(prefix=".sentinel-", dir=target.parent)
            temporary = Path(name)
            try:
                with os.fdopen(handle, "wb") as stream:
                    stream.write(patch.replacement_text.encode("utf-8"))
                shutil.copymode(target, temporary)
                temporary.replace(target)
            finally:
                temporary.unlink(missing_ok=True)
            written[patch.path] = hashlib.sha256(target.read_bytes()).hexdigest()
        return written

from __future__ import annotations

import argparse
import getpass
import json
import logging
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5

from dotenv import load_dotenv

from sentinel.agents.runtime import DeepAgentsRuntime
from sentinel.approval import ApprovalError, ApprovalLedger, WriteGateway, proposal_digest
from sentinel.config import Settings, get_settings
from sentinel.contracts import ApprovalScope, ProposalDecision, ScanBundle
from sentinel.fixes import (
    apply_approved_fix,
    build_patch_set,
    find_proposal,
    render_diff,
    source_root,
)
from sentinel.phase0 import NAMESPACE
from sentinel.pipeline import SentinelPipeline
from sentinel.profiles import PROFILES, get_profile


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Run the immutable repository analysis pipeline")
    scan.add_argument("source", help="Local path or canonical public GitHub URL")
    scan.add_argument("--ref", default="HEAD")
    scan.add_argument("--through", choices=("module1", "module2", "module3"), default="module1")
    scan.add_argument(
        "--model",
        help=(
            "LangChain provider:model identifier; enables agent-owned Module I and is required "
            "for Modules II/III"
        ),
    )
    scan.add_argument(
        "--profile",
        choices=sorted(PROFILES),
        default=None,
        help="Scan budget profile (default: DEFAULT_SCAN_PROFILE, else balanced)",
    )
    scan.add_argument(
        "--max-candidates",
        type=int,
        default=None,
        help="Final Module I candidate budget (default: the profile's budget)",
    )
    scan.add_argument(
        "--reasoning-effort",
        default="auto",
        choices=("auto", "provider-default", "none", "minimal", "low", "medium", "high"),
        help=(
            "auto: 'none' for OpenAI (required by GPT-5.6 Luna with tools), provider default "
            "elsewhere; provider-default: never send the parameter"
        ),
    )
    scan.add_argument(
        "--progress",
        action="store_true",
        help="Print one line per stage, repair, salvage, cache hit, and budget event to stderr",
    )
    scan.add_argument("--provider-timeout", type=float, help="Model request timeout in seconds")
    scan.add_argument("--output", type=Path)
    # Outside any repository by default, so a scanned repository cannot supply its own approvals.
    state_dir = Path.home() / ".sentinel"
    approve = sub.add_parser("approve", help="Record a decision on one proposal and exact patch")
    approve.add_argument("scan", type=Path, help="Saved output of scan --through module3")
    approve.add_argument("--proposal", type=UUID, required=True, help="Proposal ID in the scan")
    approve.add_argument("--patch", type=Path, help="Unified diff to approve (required to accept)")
    approve.add_argument("--decision", choices=("accept", "reject", "defer"), default="accept")
    approve.add_argument("--reason")
    approve.add_argument("--expires-hours", type=float, default=24)
    approve.add_argument("--state-dir", type=Path, default=state_dir)
    apply = sub.add_parser(
        "apply",
        help="Apply an approved patch to a copy of the scanned files and recheck it "
        "(requires ENABLE_SOURCE_WRITES=true)",
    )
    apply.add_argument("scan", type=Path, help="The scan the approval was recorded against")
    apply.add_argument("--proposal", type=UUID, required=True)
    apply.add_argument("--patch", type=Path, required=True, help="The approved unified diff")
    apply.add_argument("--model", required=True, help="LangChain provider:model for the recheck")
    apply.add_argument("--state-dir", type=Path, default=state_dir)
    api = sub.add_parser("api", help="Run the FastAPI service")
    api.add_argument("--host", default="127.0.0.1")
    api.add_argument("--port", type=int, default=8000)
    return parser


def _printable(text: str) -> str:
    """Escape terminal control and text-direction characters that could disguise a patch."""
    return "".join(
        char if char in "\n\t" or char.isprintable() else char.encode("unicode_escape").decode()
        for char in text
    )


def _load_scan(args: argparse.Namespace) -> tuple[ScanBundle, Path]:
    try:
        bundle = ScanBundle.model_validate_json(args.scan.read_bytes())
    except ValueError as exc:
        raise ApprovalError(f"not a saved SENTINEL scan: {args.scan}") from exc
    root = source_root(bundle)
    if args.state_dir.resolve().is_relative_to(root):
        raise ApprovalError("--state-dir must be outside the scanned repository")
    return bundle, root


def _approve(args: argparse.Namespace) -> int:
    bundle, _ = _load_scan(args)
    proposal = find_proposal(bundle, args.proposal)
    decision = ProposalDecision(args.decision)
    print(_printable(f"Proposal: {proposal.title}\n{proposal.proposed_change_natural_language}"))
    for label, others in (
        ("Depends on", proposal.depends_on),
        ("Conflicts with", proposal.conflicts_with),
    ):
        if others:
            print(f"{label}: {', '.join(map(str, others))}")
    scope = None
    if decision is ProposalDecision.ACCEPT:
        if args.patch is None:
            raise ApprovalError("--patch is required to accept a proposal")
        if not 0 < args.expires_hours <= 24 * 365:
            raise ApprovalError("--expires-hours must be positive and at most one year")
        patch_set = build_patch_set(bundle, proposal, args.patch)
        scope = ApprovalScope(
            repository_id=str(bundle.graph.snapshot.repo_id),
            base_commit_sha=bundle.graph.snapshot.commit_sha,
            paths=patch_set.paths,
            permitted_operations=("patch_files",),
            expires_at=datetime.now(UTC) + timedelta(hours=args.expires_hours),
            patch_sha256=patch_set.digest,
        )
        print(f"\n{_printable(render_diff(bundle, patch_set))}")
        print(f"Expires: {scope.expires_at.isoformat(timespec='minutes')}")
        try:
            answer = input("Type 'yes' to approve exactly this patch: ")
        except EOFError:
            answer = ""
        if answer.strip().lower() != "yes":
            print("Nothing was approved.")
            return 1
    event = ApprovalLedger(args.state_dir / "approvals.jsonl").record(
        proposal=proposal,
        proposal_sha256=proposal_digest(proposal),
        # The local account name, not an authenticated identity.
        actor_id=uuid5(NAMESPACE, f"local-user:{getpass.getuser()}"),
        actor_role="Approver",
        decision=decision,
        scope=scope,
        reason=args.reason,
    )
    print(f"Recorded {decision.value} as {event.event_id}")
    return 0


def _apply(args: argparse.Namespace) -> int:
    bundle, root = _load_scan(args)
    if Path.cwd().resolve().is_relative_to(root):
        # That .env belongs to the scanned repository, which must not be able to enable writes.
        print("Ignoring .env inside the scanned repository", file=sys.stderr)
        settings = Settings(_env_file=None)  # type: ignore[call-arg]
    else:
        load_dotenv(Path.cwd() / ".env", override=False)
        settings = Settings()
    if not settings.enable_source_writes:
        raise ApprovalError("source writes are disabled; set ENABLE_SOURCE_WRITES=true to apply")
    result = apply_approved_fix(
        bundle,
        find_proposal(bundle, args.proposal),
        args.patch,
        ledger=ApprovalLedger(args.state_dir / "approvals.jsonl"),
        gateway=WriteGateway(enabled=settings.enable_source_writes),
        runtime=DeepAgentsRuntime(
            args.model,
            specialist_cache_root=args.state_dir / "agent-runs" / "specialists",
            stage_cache_root=args.state_dir / "agent-runs" / "stages",
        ),
        output_dir=args.state_dir / "fixes",
        executor_actor_role="RepositoryMaintainer",
    )
    nodes = {item.finding_id: item for item in bundle.findings}
    for item in result.assessment.comparisons:
        finding = nodes[item.original_finding_id]
        print(_printable(f"{item.result}: {finding.node}: {finding.detected_vulnerability}"))
    print(f"Diff: {result.diff_path}")
    print(f"Patched copy: {result.workspace}")
    print(f"Report: {result.report_path}")
    print("The scanned repository was not changed.")
    return 0 if result.addressed_resolved else 3


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command in {"approve", "apply"}:
        try:
            return _approve(args) if args.command == "approve" else _apply(args)
        except OSError as exc:  # ApprovalError included
            raise SystemExit(f"{args.command} refused: {exc}") from exc
    load_dotenv(Path.cwd() / ".env", override=False)
    if args.command == "api":
        import uvicorn

        uvicorn.run("sentinel.api:app", host=args.host, port=args.port)
        return 0
    if args.progress:
        logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(message)s")
        logging.getLogger("sentinel.agents.runtime").setLevel(logging.INFO)
    if args.provider_timeout is not None and not 0 < args.provider_timeout < float("inf"):
        raise SystemExit("--provider-timeout must be a finite positive number")
    profile = get_profile(args.profile or get_settings().default_scan_profile)
    # Only non-default options are passed, so the runtime's own defaults stay authoritative.
    runtime_options: dict[str, Any] = {}
    if profile.name != "balanced":
        runtime_options["profile"] = profile
    if args.reasoning_effort != "auto":
        runtime_options["reasoning_effort"] = args.reasoning_effort
    if args.provider_timeout is not None:
        runtime_options["provider_timeout_seconds"] = args.provider_timeout
        runtime_options["max_provider_retries"] = 0
    runtime = DeepAgentsRuntime(args.model, **runtime_options) if args.model else None
    if args.through != "module1" and runtime is None:
        raise SystemExit("--model is required for Module II or III")
    bundle = SentinelPipeline(runtime=runtime).scan(
        args.source,
        ref=args.ref,
        through=args.through,
        max_candidates=args.max_candidates,
        profile=profile,
        progress=(lambda line: print(line, file=sys.stderr, flush=True)) if args.progress else None,
    )
    rendered = json.dumps(bundle.model_dump(mode="json"), indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

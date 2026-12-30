from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from pydantic import ValidationError

from sentinel.agents.runtime import DeepAgentsRuntime, model_problem
from sentinel.config import env_file_encoding, get_settings
from sentinel.contracts import ScanBundle
from sentinel.evaluation import (
    compare_stability,
    evaluate_run,
    load_known_problems,
    load_reviewed_issues,
)
from sentinel.github import parse_github_url
from sentinel.pipeline import SentinelPipeline
from sentinel.profiles import PROFILES, get_profile
from sentinel.secrets import redact_secrets
from sentinel.telemetry import TokenLimitReached

LAST_RESULT = Path(".sentinel/last-result.json")
RESUME = (
    "Finished steps are saved, and the step in progress starts over. Run the same command from "
    "this folder to continue."
)
RESUME_LIMIT = (
    " Each run counts its tokens from zero. If a repeat gets no further, raise --max-tokens."
)
# How every file that this command writes begins, because its keys are sorted.
OWN_RESULT = re.compile(r'\s*\{\s*"(?:candidates|runs)"')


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
        "--max-tokens",
        type=int,
        help=(
            "Stop the scan before a model call that would take it past this many input plus "
            "output tokens (default: no limit)"
        ),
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
    evaluate = sub.add_parser("evaluate", help="Measure saved scans; runs no scan and no model")
    evaluate.add_argument(
        "runs", nargs="+", type=Path, help="Scan bundles, or JSON exports from the review page"
    )
    evaluate.add_argument(
        "--truth",
        type=Path,
        help="Known problems, such as proposals/crapi-recall/crapi_ground_truth.json",
    )
    evaluate.add_argument("--output", type=Path)
    api = sub.add_parser("api", help="Run the FastAPI service")
    api.add_argument("--host", default="127.0.0.1")
    api.add_argument("--port", type=int, default=8000)
    return parser


def _output_problem(output: Path | None) -> str | None:
    """Why the result could not be written there. Checked first: a scan can take hours."""
    if output is None:
        return None
    if os.name == "nt" and ":" in output.name:
        return f"--output {output}: a file name cannot contain a colon on Windows"
    try:
        if output.is_dir():
            return f"--output {output} is a folder; name a file inside it"
        output.parent.mkdir(parents=True, exist_ok=True)
        if output.exists():
            with output.open("a+", encoding="utf-8", errors="replace") as file:
                file.seek(0)
                start = file.read(200)
            if start.strip() and not OWN_RESULT.match(start):
                return f"--output {output} exists and is not a Sentinel result; name another file"
        else:
            with tempfile.TemporaryFile(dir=output.parent):
                pass
    except OSError as exc:
        return f"cannot write to --output {output}: {exc.strerror or exc}"
    return None


def _scan_problem(args: argparse.Namespace) -> str | None:
    """The first mistake in the options, found before anything is downloaded or paid for."""
    if not args.source.strip():
        return "the source is empty. Give a folder, a file or a GitHub address"
    try:
        exists = Path(args.source).exists()
    except OSError as exc:
        return f"cannot read {args.source}: {exc.strerror or exc}"
    if "github.com" in args.source.casefold() and not exists:
        try:
            parse_github_url(args.source)
        except ValueError:
            return f"{args.source} is not a GitHub address like https://github.com/owner/repository"
    elif not exists:
        return f"{args.source} does not exist. Give a folder, a file or a GitHub address"
    elif args.ref != "HEAD":
        return "--ref only works with a GitHub address; a folder is scanned as it is"
    if args.max_candidates is not None and args.max_candidates < 1:
        return "--max-candidates must be at least 1"
    if args.max_tokens is not None and args.max_tokens < 1:
        return "--max-tokens must be a positive number"
    if args.provider_timeout is not None and not 0 < args.provider_timeout < float("inf"):
        return "--provider-timeout must be a finite positive number"
    if args.model is None:
        if args.through != "module1":
            return "--model is required for Module II or III"
        if args.max_tokens is not None:
            return "--max-tokens needs --model; a scan without a model uses no tokens"
        return None
    return model_problem(args.model)


def _noted(bundle: ScanBundle, note: str) -> int:
    """How many findings carry a note that starts like this."""
    return sum(any(n.startswith(note) for n in item.assumptions) for item in bundle.findings)


def _failures(bundle: ScanBundle) -> list[str]:
    """What the scan could not do, one line each. Reaching the token limit is reported apart."""
    lines = []
    parts = [item for item in bundle.run_events if item.kind == "partition_failed_closed"]
    if parts:
        named = ", ".join(item.stage for item in parts[:5]) + (", ..." if len(parts) > 5 else "")
        lines.append(f"{len(parts)} parts were not analyzed: {named}. First: {parts[0].detail}")
    failed = [
        next(
            (n.partition(":")[2] for n in finding.assumptions if n.startswith("failure_detail:")),
            "",
        )
        for finding in bundle.findings
        if any(note.startswith("provider_failure:") for note in finding.assumptions)
    ]
    if failed:
        lines.append(f"{len(failed)} of {len(bundle.findings)} reviews failed. First: {failed[0]}")
    limited = any(item.kind == "token_limit_reached" for item in bundle.run_events)
    if not limited and (count := _noted(bundle, "second_review_failed:")):
        lines.append(f"{count} of {len(bundle.findings)} issues did not get their second review")
    lines += [
        f"no fix plan was made: {item.detail}"
        for item in bundle.run_events
        if item.kind == "planning_failed"
    ]
    return lines


def _write_json(value: Any, output: Path | None, *, spare: Path | None = None) -> bool:
    """Write the result, or never lose it: the file may have been opened elsewhere meanwhile.
    False means that it is not where the user asked for it."""
    rendered = json.dumps(value, indent=2, sort_keys=True)
    if output is None:
        print(rendered)
        return True
    for path in (output, spare):
        if path is None:
            continue
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"Cannot write {path}: {exc.strerror or exc}.", file=sys.stderr)
            continue
        if path is not output:
            print(f"Saved to {path} instead.", file=sys.stderr)
        return path is output
    print("The result is printed instead.", file=sys.stderr)
    print(rendered)
    return False


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    env_file = Path.cwd() / ".env"
    try:
        load_dotenv(env_file, override=False, encoding=env_file_encoding(env_file))
    except UnicodeError:
        parser.error(f"cannot read {env_file}: save it as UTF-8 text")
    if args.command == "api":
        import uvicorn

        uvicorn.run("sentinel.api:app", host=args.host, port=args.port)
        return 0
    if args.command == "evaluate":
        inputs = {path.resolve() for path in (*args.runs, args.truth) if path}
        if args.output and args.output.resolve() in inputs:
            parser.error(f"--output {args.output} is also an input; name another file")
        if problem := _output_problem(args.output):
            parser.error(problem)
        path = args.truth
        try:
            problems = load_known_problems(path) if path else ()
            runs = []
            for path in args.runs:
                runs.append(load_reviewed_issues(path))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"cannot read {path}: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        report: dict[str, Any] = {
            "runs": {
                str(path): evaluate_run(run, problems)
                for path, run in zip(args.runs, runs, strict=True)
            }
        }
        if len(runs) > 1:
            report["stability"] = compare_stability(runs)
        return 0 if _write_json(report, args.output) else 4
    if args.progress:
        logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(message)s")
        logging.getLogger("sentinel.agents.runtime").setLevel(logging.INFO)
    # The output comes last, because checking it creates its folder.
    if problem := _scan_problem(args) or _output_problem(args.output):
        parser.error(problem)
    try:
        profile = get_profile(args.profile or get_settings().default_scan_profile)
    except ValidationError as exc:
        first = exc.errors()[0]
        parser.error(f"the setting {str(first['loc'][0]).upper()} is wrong: {first['msg']}")
    resume = (RESUME if args.model else "") + (RESUME_LIMIT if args.max_tokens else "")
    # Only non-default options are passed, so the runtime's own defaults stay authoritative.
    runtime_options: dict[str, Any] = {}
    if profile.name != "balanced":
        runtime_options["profile"] = profile
    if args.reasoning_effort != "auto":
        runtime_options["reasoning_effort"] = args.reasoning_effort
    if args.provider_timeout is not None:
        runtime_options["provider_timeout_seconds"] = args.provider_timeout
        runtime_options["max_provider_retries"] = 0
    try:
        runtime = DeepAgentsRuntime(args.model, **runtime_options) if args.model else None
    except Exception as exc:  # each provider's library raises its own kinds
        logging.getLogger(__name__).debug("model not usable", exc_info=True)
        reason = " ".join(redact_secrets(str(exc), limit=300).split())
        parser.error(f"cannot use --model {args.model}: {reason}")
    try:
        bundle = SentinelPipeline(runtime=runtime).scan(
            args.source,
            ref=args.ref,
            through=args.through,
            max_candidates=args.max_candidates,
            profile=profile,
            progress=(
                (lambda line: print(line, file=sys.stderr, flush=True)) if args.progress else None
            ),
            max_tokens=args.max_tokens,
            exclude=(args.output,) if args.output else (),
        )
    except TokenLimitReached as exc:
        print(
            f"{exc}\nThe scan stopped before its list of issues was finished, so no result was "
            f"written. {resume}",
            file=sys.stderr,
        )
        return 3
    except KeyboardInterrupt:
        print(f"\nStopped; no result was written. {resume}", file=sys.stderr)
        return 130
    except Exception as exc:
        logging.getLogger(__name__).debug("scan failed", exc_info=True)
        detail = redact_secrets(str(exc), limit=1_000)
        print(
            f"The scan failed: {type(exc).__name__}: {detail}\nNo result was written. {resume}",
            file=sys.stderr,
        )
        return 1
    written = _write_json(bundle.model_dump(mode="json"), args.output, spare=LAST_RESULT)
    failures = _failures(bundle)
    if failures:
        lines = "\n".join(f"- {line}" for line in failures)
        print(f"The scan finished, but part of it failed:\n{lines}", file=sys.stderr)
    stopped = next(
        (event.detail for event in bundle.run_events if event.kind == "token_limit_reached"), None
    )
    if stopped is None:
        if args.max_tokens is not None:
            used = sum(item.input_tokens + item.output_tokens for item in bundle.run_metrics)
            print(f"Used {used:,} of {args.max_tokens:,} tokens.", file=sys.stderr)
        if failures:
            print(resume, file=sys.stderr)
        return 4 if failures or not written else 0
    skipped = _noted(bundle, "token_limit:")
    unchecked = _noted(bundle, "second_review_failed:")
    saved = "The result so far was written. " if written else ""
    half = f" {unchecked} did not get their second review." if unchecked else ""
    no_plan = " No fix plan was made." if args.through == "module3" and not bundle.planning else ""
    print(
        f"{stopped}\n{skipped} of {len(bundle.findings)} issues were not reviewed.{half}{no_plan} "
        f"{saved}{resume}",
        file=sys.stderr,
    )
    return 3


def run() -> None:
    """Entry point of the `sentinel` command."""
    code = main()
    if code == 130:
        # Ctrl+C: do not wait for model calls that are still running. Saved results are written in
        # one step, so none can be left half-written.
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(code)
    raise SystemExit(code)


if __name__ == "__main__":
    run()

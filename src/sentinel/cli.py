from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from sentinel.agents.runtime import DeepAgentsRuntime
from sentinel.config import get_settings
from sentinel.evaluation import (
    compare_stability,
    evaluate_run,
    load_known_problems,
    load_reviewed_issues,
)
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


def _write_json(value: Any, output: Path | None) -> None:
    rendered = json.dumps(value, indent=2, sort_keys=True)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    load_dotenv(Path.cwd() / ".env", override=False)
    if args.command == "api":
        import uvicorn

        uvicorn.run("sentinel.api:app", host=args.host, port=args.port)
        return 0
    if args.command == "evaluate":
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
        _write_json(report, args.output)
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
    _write_json(bundle.model_dump(mode="json"), args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

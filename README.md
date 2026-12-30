# SENTINEL

SENTINEL reads a code repository and lists places that may have a security weakness. AI agents then
check each one against the source, and a second reviewer who is not told the first answer checks
again. An issue counts as supported only when both agree and point at the lines that show it. It never
runs the code it reads, and no command changes source files.

**What is known about its quality:** on one saved scan of OWASP crAPI, a training app with 18 documented
problems, it listed 10 and marked 4 as high confidence. That scan was made by an older version. The
current version has not been measured with a real model yet. Details are in [REPORT.md](REPORT.md).

The code follows four rules from the [design document](SENTINEL_FULL_TECHNICAL_IMPLEMENTATION.md):

1. The repository graph contains files and assets only.
2. Module I lists potential issues, never verdicts. Fixed rules give leads, and agents add more.
3. Modules II (review) and III (fix plan) accept only typed, checked answers from the agents.
4. Accepting a proposed fix does not write it. A separate gateway checks the exact approved change. It is
   off by default, and no command or API route turns it on.

## Review the saved scan offline

The review UI is a static page with saved results. It needs no installation, network, or model key:

```powershell
python -m http.server 8080 --bind 127.0.0.1 --directory website
```

Then open <http://127.0.0.1:8080>. Opening `website/index.html` directly also works. A short tour,
the meaning of each result, and help with common problems are in [website/README.md](website/README.md).

## Local setup

The Python package needs Python 3.12, 3.13, or 3.14. Check with `python --version` first; on Windows,
`py -3.12 -m venv .venv` selects a specific installed version.

```powershell
python -m venv .venv
.venv/Scripts/Activate.ps1
python -m pip install -e ".[dev]"
python -m pytest
sentinel scan . --output artifacts/scan.json
```

On Linux or macOS, activate with `source .venv/bin/activate` instead. The other commands are the same,
and the examples below assume the environment is active.

Without `--model`, `scan` reads the files and lists leads from fixed rules. It is free and offline.
`--through module2` adds the reviews and `--through module3` adds a fix plan. Both need a model.

For an OpenAI-backed scan, copy `.env.example` to `.env` and set `OPENAI_API_KEY`.
The CLI loads `.env` from the current directory and preserves existing environment variables. A scan with
a model sends parts of the repository's source to that provider. Known credential formats and files
such as `.env` are left out, but no filter catches everything.

To use Kimi, add `MOONSHOT_API_KEY` to `.env` and pass `--model moonshot:kimi-k2.5`.
For OpenRouter, add `OPENROUTER_API_KEY` and pass its model name, such as
`--model openrouter:openai/gpt-5.6-luna`.

```powershell
sentinel scan https://github.com/OWASP/crAPI --through module2 --model openai:gpt-5.6-luna --profile fast --max-candidates 10 --max-tokens 4000000 --progress --output artifacts/trial.json
```

**Expect a few million tokens.** In simulations with scripted answers, a scan of a repository about this
size used 1 to 4 million tokens like this, and 5 to 20 million or more with `--profile balanced`. Set
`--max-candidates` and `--max-tokens`, and a spending limit at the provider.

Discovery, verification, and remediation agents can search the pinned MITRE CWE definitions
and read related mitigations through `search_weaknesses` and `knowledge_neighborhood`.
The catalog includes alternate terms, extended descriptions, consequences, detection guidance,
platforms, and mapping notes where supplied by MITRE. Agents must assess applicability against
repository evidence. The candidate limit bounds this run's scope, and coverage gaps appear in
the report.

## Scan profiles and models

`--profile fast|balanced|deep` (default `DEFAULT_SCAN_PROFILE`, else `balanced`) sets enforced
tool-call budgets for every agent, the candidate budget, and whether the graph and Module I agents
run once per repository component. `balanced` and `deep` partition the repository by service
(the shallowest folder holding a manifest or Dockerfile), so each service gets its own budget. `fast`
sends one request for everything. In every profile, a part that is too large for one request (about
900 files) is split further.

```powershell
sentinel scan https://github.com/OWASP/crAPI --through module3 --model openai:gpt-5.6-luna --profile balanced
```

`--model` takes any LangChain `provider:model` ID. OpenAI-compatible providers are routed through
the OpenAI client; `moonshot:kimi-k3` reads `MOONSHOT_API_KEY` (and optional `MOONSHOT_BASE_URL`).
Validated stage outputs (graph and Module I partitions, Module II reviews, the Module III plan) are
cached under `.sentinel/agent-runs`, keyed by inputs, models, and every profile field, so an
interrupted scan resumes where it stopped. `--progress` prints per-stage usage and repair, salvage,
cache, and budget events; the same data is saved as `run_metrics` and `run_events` in the output.
`--max-tokens 1000000` stops a scan before a model call that would take it past that many input plus
output tokens. There is no limit by default. If the limit is reached during the reviews, the result so
far is written and the rest is marked not reviewed. If it is reached earlier, no result is written.
Running the same command again continues from the finished steps.
`--reasoning-effort` (default `auto`: `none` for OpenAI, provider default elsewhere) controls
model reasoning.

| Exit code | Meaning |
|---|---|
| 0 | Finished |
| 1 | The scan failed; finished steps are saved |
| 2 | A mistake in the command; nothing ran |
| 3 | The token limit was reached |
| 4 | Finished, but part of the scan failed, or the result had to be saved elsewhere; the message says which |
| 130 | Stopped with Ctrl+C; finished steps are saved |

If the output file cannot be written at the end, the result goes to `.sentinel/last-result.json`.
`--output` never replaces a file that is not an earlier Sentinel result.

## Vulnerability knowledge graph

SENTINEL ships a checksum-verified predefined `G_V` built from the complete MITRE CWE 5.0,
CAPEC 3.9, ATLAS 2026.10, and D3FEND 1.6.0 catalogs, plus the OWASP API Security Top 10 (2023)
with its published CWE references (CC BY-SA 4.0; see `src/sentinel/knowledge_data/SOURCES.md`). Module I uses the same immutable knowledge
snapshot ID as its reviewed applicability rules and enriches candidates with exact typed catalog
relationships. CVEs are intentionally added only as targeted product/package overlays; the graph
never fabricates CVE-to-CVE attack chains.

Regenerate the packaged graph from official sources with:

```powershell
python scripts/build_vulnerability_graph.py
```

For a previously downloaded cache, add `--offline`; add `--refresh owasp_api` to fetch only the
OWASP source. Source URLs, versions, SHA-256 hashes, entity
counts, relation counts, and the parser version are embedded in every snapshot.

## Measuring coverage

`benchmarks/crapi/challenges.json` encodes the 18 challenges documented by OWASP crAPI at a pinned
commit. Score any scan bundle against it with:

```powershell
python scripts/score_challenge_coverage.py artifacts/scan.json
```

Scoring is category-level per service (a candidate or finding in the right service whose ID equals,
or is `REFERENCES_WEAKNESS`-linked to, an expected OWASP API risk or CWE). It compares runs; it does
not prove any finding.

`sentinel evaluate` goes further on saved results. It runs no scan and calls no model:

```powershell
sentinel evaluate artifacts/scan.json --truth proposals/crapi-recall/crapi_ground_truth.json
```

It reports how each known problem ended (supported, inconclusive, ruled out, or never listed), the
share of undecided issues, and whether the issues it supported had been ranked first, with 95%
intervals. Give it
several scans of the same code to see how far they agree. Give it a JSON export from the review page
to score verdicts against a person's triage.

See [architecture](docs/architecture/overview.md), the
[vulnerability graph contract](docs/architecture/vulnerability-graph.md), and the
[API contract](docs/api/v1.md).

## Hackathon website

The interactive asset graph demo is in [website/](website/README.md). Open `website/index.html` with `assets-data.js` in the same directory. The run button replays saved results; presentation labels and original verification outcomes are documented in the website README.

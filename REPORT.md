# Sentinel report, 2026-12-28

Two pieces of work are ready for review: changes to the AI review agents (part 1) and the offline review
page (part 2). No scan ran, no model was called, and the saved data files are unchanged. The
work is on the local branch `review-agents-and-offline-ui` and has not been pushed.

# Part 1: the review agents

**The agent changes are tested with scripted model answers, not with a real model. Whether they improve
real scans is not known yet.**

## What the saved scan showed

Measured with the new `sentinel evaluate` on the saved crAPI scan (58 issues, 18 known problems):

| Measure | Result | 95% interval |
|---|---|---|
| Known problems the scan listed | 10 of 18 | 34% to 75% |
| Known problems it marked high confidence | 4 of 18 | 9% to 45% |
| Issues left undecided | 32 of 58 | 42% to 67% |
| Chance that a high-confidence issue ranks above another reviewed one | 66% (50% is a coin toss) | not computed |

- One of the two "ruled out" verdicts covers two known problems, so it is probably wrong.
- Several inconclusive reviews say that a named file or function was never read.
- An issue that matches no known problem is not counted as wrong, because the list is not complete.

## What changed

- **Blind second review.** Before, the code checked that a reviewer ran, not what it concluded, and the
  lead agent passed its own claims to that reviewer. Now the reviewer is not told the first verdict, and
  code requires both to agree. Otherwise the issue becomes inconclusive, with both views kept.
- **One follow-up for unread files.** An inconclusive review that names an unread file in the repository
  gets one more round to read it. The `fast` profile skips this.
- **Author claims are not evidence.** Reviewers are told that comments such as "this is safe" count for
  nothing.
- **Room for rule-based leads.** Up to a fifth of the issue budget is kept for leads that only the rules
  found, and the run log now records how many were dropped.
- **`sentinel evaluate`.** Scores saved scans, repeated scans, and your triage from the review page.
- **Scoring fix.** `score_findings` gave different answers when two issues shared a file and weakness,
  depending on their order. It now uses the strongest verdict.

**Fixed on 2026-12-28:**

- **Lost reviews.** If the follow-up or the second review crashed, for example on a timeout, the finished
  first review was thrown away. It is now kept as inconclusive and retried on the next scan.
- **Second reviewer on the page.** The details panel shows its answer. The saved scan is older than this
  feature, so nothing appears for it yet.
- **`sentinel evaluate`** names the file it cannot read instead of printing a Python error.

**Tried and left out:** mixing areas and weakness types in the queue. It put at most one more known
problem in the top 20, which is too little to justify on one scan.

**Cost:** each undecided review that names an unread file can add one round. The second review replaces
one that the lead agent used to request, and undecided issues now skip it. Real cost is not measured.

**Research behind it:**

- [Telling a model that code is bug-free cut detection by 16% to 93%](https://arxiv.org/html/2603.18740v1).
  The models tested are older ones.
- [One debate round raised agreement from 39.5% to 95.2% with under one point of accuracy change](https://arxiv.org/abs/2609.26145).
  Only the abstract was read.
- [The best agent for filtering false alarms still dismissed 22% of real vulnerabilities](https://arxiv.org/html/2601.22952v3),
  which is why ruling an issue out now needs agreement too.

## Checks

Run on Python 3.12.16 with the real libraries, at the versions pinned in `uv.lock`. Internet access was
refused and model keys were removed, so no paid call was possible.

| Check | Result |
|---|---|
| Full Python suite, 19 files | 173 passed, none failed or skipped |
| Browser checks of the page | 13 of 13 groups passed |
| New crash tests on the code before the fix | fail, as they should |
| `ruff check` and `ruff format --check` | clean, after fixing issues in 5 of the changed files |
| `mypy` | clean, after fixing one error in `evaluation.py` |
| Four broken versions of the review code, run with stand-in libraries | all caught |
| Three broken versions, run with the real libraries | all caught |

The first tests for the two-reviewer flow replaced the function that builds agents, so they could not show
that it runs on the real library. A new test, `test_the_whole_review_runs_on_real_agents`, now does. It uses
the real OpenAI and Google clients and scripts only the model's replies. It also checks that no agent is
offered a file-writing or shell tool.

Not tested: Python 3.13 and 3.14, and any real model.

## Next step

Start with one small real scan to see that the new flow works with a real model:

```powershell
sentinel scan https://github.com/OWASP/crAPI --through module2 --model openai:gpt-5.6-luna --profile fast --max-candidates 10 --progress --output artifacts\trial.json
```

- **Cost is unknown.** No earlier scan's cost is recorded here, and Sentinel has no spending limit. Set one
  in the model provider's account first.
- `--max-candidates 10` limits only the reviews. The earlier steps still look at the whole repository.
- It needs `OPENAI_API_KEY` in `.env`. No `.env` file or key variable was found for this project.
- `fast` skips the follow-up round, so this does not test that part.

To measure quality, run a full `balanced` scan and compare it with the saved one using `sentinel evaluate`. Saved Module II reviews are not reused, because the review process
changed. One scan each is a weak comparison; three each would show how much results vary by chance.

## Files

- `src/sentinel/module2.py`: the agreement rules
- `src/sentinel/agents/runtime.py`: `review_candidate` and `_independent_review`
- `src/sentinel/evaluation.py` and `src/sentinel/cli.py`: the evaluate command
- `src/sentinel/module1.py`, `profiles.py`, `contracts.py`, `skills/evidence-adjudication/SKILL.md`
- `tests/test_review_orchestration.py` (new), and additions to four other test files
- `docs/architecture/overview.md`: the review flow in four steps

# Part 2: the offline review page

This part was finished on 2026-12-25, before part 1. It now has triage notes, exports and run comparison,
and it stays quick with thousands of issues.

## Look at these first

1. `website/README.md`: how to open the page, with a five-minute tour
2. `website/index.html`: the page
3. `website/review-core.js` (new): loading, filters, comparison, notes and exports
4. `scripts/build_website_data.py`: turns a saved scan into the page's data files
5. `tests/review_ui/` (new) and `tests/test_website_review_ui.py`: checks and timings

Edits from before this work are also in these commits: `tests/conftest.py`, and parts of `Makefile` and
`README.md`.

## What changed

- **Review queue:** opens on all areas, shows 100 issues per page, and filters by result or triage.
- **Evidence:** the details panel separates supporting evidence, contradicting evidence, assumptions,
  unverified conditions and next steps, and names the scan and code version. When line locations were
  not saved, it says so.
- **Triage:** status, note and code lines for each issue, kept in this browser. It never changes a
  scan result or approves a fix.
- **Export:** JSON or Markdown, always with every issue. The same notes give the same file.
- **Compare runs:** matches issues by file and weakness, because issue IDs differ between scans. It
  can also restore notes from an export of the same scan.
- **Replay:** four steps you control, built from saved totals. The old version ran on a timer.
- **Addresses:** reload, Back and copied links keep the view, filters, page and open issue.
- **Damaged data:** the page names the file and the problem. The data script refuses a broken scan and
  leaves the existing files alone.
- **Wording:** the graphs use plain phrases, such as "app.py imports config.py".

## Timings

Milliseconds, p50 / p95, on this laptop in headless Chrome. "Before" is the page before this work.

| Action | 58 saved issues: before | after | 1,000 synthetic: before | after | 5,000 synthetic: before | after |
|---|---|---|---|---|---|---|
| Clear a filter | 20.7 / 28.2 | 17.7 / 29.3 | 287.5 / 372.3 | 36.8 / 59.5 | 1346.3 / 1730.9 | 19.9 / 29.6 |
| Search | 4.3 / 18.8 | 4.6 / 16.2 | 49.4 / 345.1 | 33.5 / 53.7 | 788.7 / 1968.6 | 21.4 / 25.5 |
| Filter by result | 12.2 / 17.5 | 13.7 / 20.9 | 71.9 / 78.0 | 37.6 / 71.6 | 327.5 / 347.0 | 20.7 / 24.0 |
| Open an issue | 20.2 / 28.6 | 19.2 / 40.2 | 6.9 / 10.7 | 33.2 / 51.2 | 26.9 / 34.5 | 7.6 / 11.3 |
| Code map, first draw | 23.4 / 27.9 | 24.4 / 33.9 | 770.6 / 842.1 | 137.5 / 155.2 | 757.9 / 762.7 | 65.4 / 90.9 |
| Attack paths, first draw | 27.4 / 32.5 | 30.3 / 41.0 | 753.1 / 763.3 | 136.9 / 142.1 | 768.1 / 854.1 | 93.6 / 103.4 |
| Issues map | 3.4 / 6.1 | 3.5 / 5.9 | 9.3 / 13.7 | 12.0 / 14.7 | 43.8 / 50.4 | 47.3 / 153.6 |
| Load the page | 123.4 / 452.3 | 208.0 / 1065.7 | 404.4 / 640.6 | 261.2 / 963.0 | 1475.0 / 1751.4 | 164.8 / 1534.5 |
| Replay step | none | 8.5 / 9.9 | none | 8.2 / 9.5 | none | 8.4 / 11.2 |

- **Biggest bottleneck, fixed:** the page drew every queue row at once. It now draws one page of rows.
- **Second:** graph layout. Large graphs take fewer steps, and a layout is reused until the size
  changes. A repeat draw took 15 to 28 ms at the two larger sizes.
- **No gain on the 58 saved issues.** They were already quick. When the two pages took turns loading,
  the new one took 103 / 130 ms and the old one 94 / 112 ms.
- **Samples:** 40, 20 and 20 for the three sizes; 8 for the old page at 5,000, because it was too slow
  for 20; at most 10 for loading. With so few samples, p95 is close to the slowest one, and for loading
  that includes the first cold start.
- **Synthetic data:** 36 warnings per issue and 300-node graphs. The "after" files store each warning
  once, as the data script now does, so part of the loading gain comes from the smaller file.
- **Opening an issue may be slightly slower**, up to about 26 ms at p50, because the panel shows more.
- **Noise:** before and after ran at different times on a laptop in normal use, so small differences are
  not reliable.

The data script now writes 7.47 MB instead of 40.83 MB for 5,000 issues, and 0.09 MB instead of 0.47 MB
for 58. In two alternating rounds at 5,000 issues, its p50 was 2,046 and 1,762 ms before, and 1,425 and
997 ms after. Earlier runs showed no clear difference, so treat its speed as unchanged.

## Checks on the final files

| Check | Result |
|---|---|
| `node tests/review_ui/check.mjs`: real clicks and keys in Chrome, outside network blocked | 13 of 13 groups passed |
| `node --test tests/review_ui/core.test.mjs` | 17 passed |
| `python -m pytest tests/test_website_review_ui.py tests/test_website_data.py --noconftest`, Python 3.10 | 22 passed |
| axe-core 4.14.1 accessibility scan: every view, 1366 and 390 px wide | 0 violations |

What they cover:

- **Same input, same output:** issue order, IDs, exports and data files do not depend on input order.
- **Filters and pages:** counts match the rows shown, and no issue is lost or repeated across pages.
- **Bad input:** missing, cut-off, partial and contradictory files.
- **Evidence:** each reference stays with its own issue and keeps its file, lines and origin.
- **Layout:** every view at 8 widths from 320 to 1920 px, with no sideways scrolling.

The full Python 3.12 run in part 1 covers these Python tests too.

## Not verified

- **The data script on the real scan.** `artifacts/crapi-full-v7.json` is not on this laptop, so the
  script was tested only with synthetic scans.
- **Screen readers, Firefox and Safari.**

## Known limits

- The saved data has the number of code references for each issue, not their lines. Rebuilding it from
  the original scan file would add the lines that scan recorded.
- There is only one saved scan, so comparison was tested with synthetic runs and altered copies.
- Triage notes stay in one browser until they are exported.
- The Issues view lists only `strongly_supported` results, so a `confirmed` result would appear only in
  the review queue. The saved scan has none.

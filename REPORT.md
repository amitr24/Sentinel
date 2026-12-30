# Sentinel report, 2026-12-28

Sentinel reads a code repository and lists places that may have a security weakness. This report covers
the review round of 2026-12-28 (part 1), the AI agents (part 2) and the offline review page (part 3).

**Nothing here has been tried with a real model.** All tests use scripted answers. No scan ran, no model
was called, nothing was pushed, and the saved data files are unchanged.

# Part 1: the review round

Seven reviewers read the whole project, and four more then checked the fixes. Each reported problem was
reproduced before it was fixed, and almost every fix has a test. The second round mattered: it found
mistakes in the first round's own fixes.

## What was wrong and is now fixed

**A failed scan could look like a good one**

- With a wrong model key, a repeated scan could end as "successful" with nothing reviewed. The command now
  says how many reviews failed and why, and exits with code 4.
- Parts of the repository that no agent could analyze were easy to miss. The command now names them, and
  their issues carry a note.
- A second review that had finished could be recorded as "never done" if a later step failed.

**Finished work was lost or paid for twice**

- One damaged saved file, a file open in another program, or a failed fix plan could end a scan.
- Repairing one part of the code map repeated every review. Now only the reviews near it are repeated.
- A few bad answers from one specialist ended the whole review. Now the others continue.
- Repositories with many small files made requests that were refused every time. They are now split.
- With a token limit, several reviews could share the last tokens and all stop unfinished, on every repeat.
  The first unfinished review now runs alone, so each repeat gets further if the limit has room for one
  review.
- `--output` could replace a source file or the scan being measured. It now refuses any file that is not an
  earlier Sentinel result.
- Ctrl+C now stops further paid calls, also those that were waiting for the token limit.

**Weaknesses could be missed**

- A search pattern such as `/[/*]/` in JavaScript made Sentinel treat the rest of the file as a comment.
- Several kinds of imports between files were not followed, in Python, Java, Go, JavaScript and
  TypeScript.
- Text in comments could create leads. Longer files that were cut are now reported as partly read.

**Safety**

- The filter that removes passwords and keys missed common forms, including every settings file with
  Windows line endings. It also hid ordinary code. On 6,000 real library files it now changes 485 lines;
  the 45 of them I looked at were all quoted credential values or passwords in web addresses.
- A crafted file could stall a scan: 40 KB took 3.6 seconds, and the time grew fourfold with each doubling.
- A crafted GitHub address could create folders outside Sentinel's own.
- The local API could be reached by other web pages through a false host name, and one caller could reuse
  another's request key.
- An approved patch could be written through a link to another folder, and a withdrawn approval still worked.
  Writing stays off by default.

**The command**

- A `.env` file saved by Windows PowerShell stopped every command. It is now read.
- An empty folder name scanned the current folder. That, a wrong setting and an unknown model now give one
  line that says what to change.

**The tests**

- One reviewer deleted safety checks one at a time to see whether a test would fail. For 106 of them, none
  did, including several approval checks. After adding tests, at least 87 of those are caught.
  The rest are mostly minor or covered by a second check. A few concern scores and token estimates.

**The review page**

- Notes could be lost when the browser refused to save, or when two tabs were open.
- The Result column was cut off at common window sizes, and the page was unusable at 200% zoom on a laptop.
- Some wording claimed too much. The first screen now says that 5 of 58 checks did not finish.

## Cost

Measured with scripted answers on a repository about the size of crAPI, at an assumed 3.5 characters per
token, before the second round of fixes. Real use will differ.

| Scan | Before | After |
|---|---|---|
| `fast`, one tool call per turn | 4.8 million tokens | 4.0 million |
| `fast`, several calls per turn | 1.3 million | 1.2 million |
| `balanced`, 58 issues, several calls per turn | 7.3 million | 5.5 million |
| `balanced`, 10 issues, one call per turn | 10.9 million | 9.4 million |

In `fast`, the agent that builds the code map now sees all 778 relationship hints. Before, it saw none.

## Checks on the final files

Python 3.12.16 with the real libraries. Internet access was refused and model keys were removed, so no paid
call was possible.

| Check | Result |
|---|---|
| Full Python suite, 25 files | 493 passed; 1 skipped, because it only applies outside Windows |
| `node tests/review_ui/check.mjs`: real clicks and keys in Chrome | 13 of 13 groups passed |
| `node --test tests/review_ui/core.test.mjs` | 18 passed |
| `ruff check`, `ruff format --check`, `mypy` | clean |

## Not verified

- **Any real model.** Whether the agents find more, or cost less, is unknown.
- Python 3.13 and 3.14, Linux and macOS.
- `uv.lock`: I changed one version limit by hand to match `pyproject.toml`, and `uv` is not installed here.
- The automatic checks on GitHub do not run the browser checks.

# Part 2: the AI agents

## What the saved scan showed

The saved crAPI scan has 58 issues, and crAPI documents 18 known problems. **That scan is an old baseline:**
it was made by code that has since changed, so it does not show how the current version performs.

| Measure | Result | 95% interval |
|---|---|---|
| Known problems it marked high confidence | 4 of 18 | 9% to 45% |
| Known problems it listed at all, among 58 issues | 10 of 18 | 34% to 75% |
| Issues left undecided | 32 of 58 | 42% to 67% |

- One of the two "ruled out" verdicts covers two known problems, so it is probably wrong.
- An issue that matches no known problem is not counted as wrong, because the list is not complete.
- `sentinel evaluate` also prints `priority_verdict_agreement` (66% here). It compares Sentinel's priorities
  with Sentinel's own verdicts, so it says nothing about being right.

## How a review works now

- **Blind second review.** The second reviewer is not told the first verdict. Code, not a model, requires
  both to agree. Otherwise the issue is inconclusive, and both views are kept.
- **One follow-up for unread files.** An inconclusive review that names an unread file gets one more round.
  `fast` skips this.
- **Comments are not evidence.** Reviewers are told that "this is safe" in the code counts for nothing.
- **Room for fixed rules.** Up to a fifth of the issue budget is kept for leads that only the rules found.
- **`sentinel evaluate`** scores saved scans, repeated scans, and your triage from the review page.
- **`--max-tokens N`** stops before a model call that would take the scan past N tokens. Finished steps are
  saved, and the same command continues. It counts tokens, not money, and the API has no such limit.

**Research behind it:**

- [Telling a model that code is bug-free cut detection by 16% to 93%](https://arxiv.org/html/2603.18740v1).
  The models tested are older ones.
- [One debate round raised agreement from 39.5% to 95.2% with under one point of accuracy change](https://arxiv.org/abs/2609.26145).
  Only the abstract was read.
- [The best agent for filtering false alarms still dismissed 22% of real vulnerabilities](https://arxiv.org/html/2601.22952v3),
  which is why ruling an issue out now needs agreement too.

## Next step

One small real scan, to see that this works with a real model:

```powershell
sentinel scan https://github.com/OWASP/crAPI --through module2 --model openai:gpt-5.6-luna --profile fast --max-candidates 10 --max-tokens 4000000 --progress --output artifacts/trial.json
```

- It needs `OPENAI_API_KEY` in `.env`, and it costs money: at most about 4 million tokens at your
  provider's price. Set a spending limit there as well.
- With 1 million, it would probably stop before the first review.
- `--max-candidates 10` limits only the reviews. The earlier steps still read the whole repository.

To measure quality, run a full `balanced` scan and compare it with the saved one using `sentinel evaluate`.
One scan each is a weak comparison; three each would show how much results vary by chance.

## Files

- `src/sentinel/agents/runtime.py`: the agents, their requests and the review rounds
- `src/sentinel/module1.py`, `module2.py`, `module3.py`: leads, agreement rules and fix plans
- `src/sentinel/partitions.py`, `pipeline.py`, `cache.py`, `version.py`: splitting, order and saved work
- `src/sentinel/phase0.py`, `signals.py`, `secrets.py`: reading files, finding patterns, hiding credentials
- `src/sentinel/github.py`, `api.py`, `approval.py`: downloads, the local API and the write gate
- `src/sentinel/cli.py`, `telemetry.py`, `evaluation.py`: commands, token limit and scoring
- `tests/test_safety_checks.py`, `test_partial_failures.py`, `test_resilience.py`, `test_agent_inputs.py`, `test_signals.py`: new tests
- `docs/architecture/overview.md`: how the parts work together

# Part 3: the offline review page

This part was finished on 2026-12-25 and corrected in the review round of part 1. It has
triage notes, exports and run comparison, and it stays quick with thousands of issues.

## Look at these first

1. `website/README.md`: how to open the page, with a five-minute tour
2. `website/index.html`: the page
3. `website/review-core.js` (new): loading, filters, comparison, notes and exports
4. `scripts/build_website_data.py`: turns a saved scan into the page's data files
5. `tests/review_ui/` (new) and `tests/test_website_review_ui.py`: checks and timings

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

Measured on 2026-12-25, before the review round. Milliseconds, p50 / p95, on this
laptop in headless Chrome. "Before" is the page before this work.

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

## What the checks cover

An axe-core 4.14.1 accessibility scan of every view, 1366 and 390 px wide, found no violations on
2026-12-25. It was not repeated after the review round.

- **Same input, same output:** issue order, IDs, exports and data files do not depend on input order.
- **Filters and pages:** counts match the rows shown, and no issue is lost or repeated across pages.
- **Bad input:** missing, cut-off, partial and contradictory files.
- **Evidence:** each reference stays with its own issue and keeps its file, lines and origin.
- **Layout:** every view at 8 widths from 320 to 1920 px, with no sideways scrolling. The queue also at 11
  window sizes, with and without the details panel, including 200% zoom.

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

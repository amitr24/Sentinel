# Sentinel review page

This page shows the saved results of a finished security scan, so a person can decide what is real.
The scan was of [OWASP crAPI](https://github.com/OWASP/crAPI), an app built with known weaknesses for
training. The page only reads saved files. It cannot run a scan, contact a target, or change code.

## Open it

You need a browser and nothing else. Open `website/index.html`, or serve the folder from the
repository root and open <http://127.0.0.1:8080>:

```powershell
python -m http.server 8080 --bind 127.0.0.1 --directory website
```

If something looks wrong:

- **"Scan data could not be loaded"**: the page cannot see its data files. Keep every file in
  `website` together. Some editors preview one file on its own; use the command above instead.
- **"Address already in use"**: change `8080` to another number, such as `8090`, in both places.
- **`python` is not found**: open `website/index.html` directly.

## A five-minute tour

1. **Replay scan results** shows what the scan did in four steps, using its saved totals. Each step
   has its own address, and nothing moves until you press a button.
2. **Review queue** lists all 58 potential issues, most urgent first. Select one to see why it was
   flagged, what is still uncertain, what to do next, and which scan and code version it came from.
3. Under **Your triage**, set a status, add a note, and record the code lines you checked.
4. **Export JSON** or **Export Markdown** saves every issue with your notes.
5. **Compare runs** shows what differs between this scan and another. To try it, choose the JSON file
   you just exported: all 58 issues should have the same result.

**Issues** groups the 24 high-confidence issues by file. **Code map** shows how files connect.
**Attack paths** shows how public catalogs relate these weaknesses; it does not show that an attack
works on this app.

## What the results mean

| Result | Meaning |
|---|---|
| High confidence | The source code shows every code-level condition. Not confirmed in a running app. |
| Needs more evidence | At least one condition could not be verified. A lead, not a finding. |
| Awaiting review | The detailed review did not finish, so there is no result. |
| Ruled out | The review found code that prevents the issue, or that a condition it needs is false. |

None of these is certain. The scan listed 10 of the 18 problems crAPI documents and marked 4 of them high
confidence. One of the two issues it ruled out covers two documented problems, so that verdict is
probably wrong. The scan was made by an older version of Sentinel.

- **Evidence:** this saved scan has the number of code references for each issue, not their lines. Data
  built with the current script from a scan that recorded them also lists the exact lines.
- **Your triage** is your own note. It never changes a result or approves a fix. It is kept in this
  browser, for this scan only, so export it before you clear browser data. To get notes back, choose
  the export in **Compare runs** and select **Restore**. That adds missing notes and never replaces one
  you already have; it says how many differ.
- **Comparing:** issue IDs differ between scans, so issues are matched by file and weakness. An issue
  missing from one scan is not proof that it was fixed.
- **Damaged or partial data** is described in a box above the results and included in exports.

Everything works from the keyboard: Tab to move, Enter or Space to select, Escape to close the details
and return to where you were. The address keeps your view, filters, and open issue, so reload, Back,
and copied links return to the same place. Only the GitHub, catalog, and ChatOverflow links need a
network connection.

## Data files

`assets-data.js` and `module1-data.js` come from one scan file. The page's text and design started as
the HackPrinceton demo in commit `d16ac1d`.

```powershell
python scripts/build_website_data.py artifacts/crapi-full-v7.json
python scripts/build_website_graphs.py artifacts/crapi-full-v7.json
```

The scan file is not in the repository. The first script refuses a scan that is damaged or contradicts
itself, and then leaves the existing files alone. By default it also expects exactly 24 high-confidence
issues; for another scan, pass its own count with `--expected-high-evidence`. To compare scans, use
`--assets` and `--module-one` to write the second one to a different folder.

`graphs-data.js` holds a sample of the file graph for each application area, and the part of the
packaged vulnerability graph around the weaknesses shown in **Issues**.

## Checks

These need Node 22 or newer and an installed Chrome or Edge. They use made-up data with no real code.

```powershell
node --test tests/review_ui/core.test.mjs
node tests/review_ui/check.mjs
node tests/review_ui/bench.mjs website saved
```

They cover the review logic, the page in a real browser, and timings, in that order. The logic tests
also run as part of `pytest` when Node is installed.

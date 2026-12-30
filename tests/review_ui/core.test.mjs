// node --test tests/review_ui/core.test.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
import { dataFile, summaryFor, syntheticRows } from './fixtures.mjs';

// Load it as the page does: a plain script, whatever package settings surround this folder.
const core = new Function(`${fs.readFileSync(new URL('../../website/review-core.js', import.meta.url), 'utf8')};return ReviewCore`)();
const run = (count, options) => { const rows = syntheticRows(count, options); return core.normalizeRun(summaryFor(rows), rows); };
const saved = core.parseRun(fs.readFileSync(new URL('../../website/module1-data.js', import.meta.url), 'utf8'));
const ids = (rows) => rows.map((row) => row.id);

test('the saved scan loads completely, in order, with unique IDs', () => {
  assert.deepEqual(saved.problems, []);
  assert.equal(saved.rows.length, 58);
  assert.equal(new Set(ids(saved.rows)).size, 58);
  assert.deepEqual(saved.statuses, { inconclusive: 27, not_analyzed: 5, refuted: 2, strongly_supported: 24 });
});

test('loading the same data twice gives identical results and does not change its input', () => {
  const rows = syntheticRows(200), before = JSON.stringify(rows);
  assert.deepEqual(core.normalizeRun(summaryFor(rows), rows), core.normalizeRun(summaryFor(rows), rows));
  assert.equal(JSON.stringify(rows), before);
});

test('shared warnings read the same as repeated ones', () => {
  const rows = syntheticRows(30), table = [...new Set(rows.flatMap((row) => row.coverage_warnings))];
  const packed = rows.map((row) => ({ ...row, coverage_warnings: row.coverage_warnings.map((item) => table.indexOf(item)) }));
  assert.deepEqual(core.normalizeRun({ coverage_warnings: table }, packed).rows, core.normalizeRun({}, rows).rows);
});

test('partial and malformed reports are reported, never hidden or promoted', () => {
  const [good, noPath, duplicate, noResult, promoted, badValues] = syntheticRows(6);
  delete noPath.path; duplicate.id = good.id; delete noResult.verification_status; noResult.high_evidence = true;
  promoted.verification_status = 'inconclusive'; promoted.high_evidence = true;
  Object.assign(badValues, { priority: 'high', observed_evidence_count: -1, preconditions: null, coverage_warnings: [99, null, 'kept'], evidence: [{ start: 1 }, { path: 'a.py', start: 3 }] });
  const result = core.normalizeRun({ module_one_candidates: 7, partial: true }, [good, noPath, duplicate, noResult, promoted, badValues, null]);
  assert.deepEqual(ids(result.rows), ids([good, noResult, promoted, badValues]));
  assert.deepEqual(result.rows.map((row) => row.high_evidence), [true, false, false, true]);
  const last = result.rows.at(-1);
  assert.deepEqual([last.priority, last.observed_evidence_count, last.preconditions, last.coverage_warnings], [null, null, [], ['kept']]);
  assert.deepEqual(last.evidence, [{ id: '', path: 'a.py', start: 3, end: 3, origin: 'unknown' }]);
  for (const expected of ['partial', 'Issue 2 was left out: it has no path', 'Issue 3 was left out: its ID', 'Issue 4 has no result', 'Issue 5 was marked high', 'Issue 6 has no valid', 'Issue 7 was left out', 'reports 7 issues but 4']) {
    assert.ok(result.problems.some((problem) => problem.includes(expected)), expected);
  }
  assert.throws(() => core.normalizeRun({}, undefined), /no list of issues/);
});

test('missing evidence locations stay distinct from no evidence', () => {
  const [row] = syntheticRows(1);
  assert.equal(core.normalizeRun({}, [row]).rows[0].evidence, undefined);
  assert.deepEqual(core.normalizeRun({}, [{ ...row, evidence: [] }]).rows[0].evidence, []);
});

test('totals that disagree with the rows are reported', () => {
  const rows = syntheticRows(10), summary = summaryFor(rows);
  summary.verification_statuses = { strongly_supported: 10 };
  assert.match(core.normalizeRun(summary, rows).problems[0], /do not match/);
});

test('filters, counts and pages agree and cover every issue once', () => {
  for (const { rows } of [saved, run(1234)]) {
    const index = core.buildIndex(rows), all = core.filterIndex(index);
    assert.equal(all.total, rows.length);
    let byResult = 0;
    for (const [result, count] of Object.entries(all.counts)) { assert.equal(core.filterIndex(index, { result }).rows.length, count); byResult += count; }
    assert.equal(byResult, rows.length);
    const areas = [...new Set(rows.map((row) => row.service))];
    assert.equal(areas.reduce((sum, area) => sum + core.filterIndex(index, { area }).total, 0), rows.length);
    for (const size of [1, 7, 100]) {
      const paged = [], pages = core.paginate(rows.length, 1, size).pages;
      for (let page = 1; page <= pages; page++) { const { start, end } = core.paginate(rows.length, page, size); paged.push(...all.rows.slice(start, end)); }
      assert.deepEqual(ids(paged), ids(rows));
    }
  }
  assert.deepEqual(core.paginate(0, 5, 100), { page: 1, pages: 1, start: 0, end: 0 });
  assert.equal(core.paginate(150, 99, 100).page, 2);
  assert.equal(core.paginate(150, NaN, 100).page, 1);
});

test('search ignores case and word order, stays in the area, and treats symbols as text', () => {
  const index = core.buildIndex(run(40).rows, () => 'Plain Name');
  assert.equal(core.filterIndex(index, { query: ' NAME plain ' }).total, 40);
  const area = core.filterIndex(index, { area: 'area-0' }).total;
  assert.ok(area < 40);
  assert.equal(core.filterIndex(index, { query: 'plain', area: 'area-0' }).total, area);
  assert.equal(core.filterIndex(index, { query: 'plain missing' }).total, 0);
  assert.equal(core.filterIndex(index, { query: '.*' }).total, 0);
  assert.equal(core.filterIndex(index, { query: '<b>inert' }).total, 40);
});

test('comparing a run with itself finds no differences', () => {
  const result = core.compareRuns(saved, saved);
  assert.deepEqual(result, { changed: [], onlyCurrent: [], onlyOther: [], unchanged: 58 });
});

test('comparison matches by file and weakness although IDs differ, and is symmetric', () => {
  const current = run(6), rows = syntheticRows(6).map((row) => ({ ...row, id: `${row.id}-other` }));
  rows[1].verification_status = 'refuted'; rows[2].path = 'moved.py';
  const other = core.normalizeRun({}, rows.reverse()), forward = core.compareRuns(current, other), back = core.compareRuns(other, current);
  assert.deepEqual(forward.changed.map(({ row, before }) => [row.path, before.verification_status, row.verification_status]), [['services/area-1/synthetic_1.py', 'refuted', 'inconclusive']]);
  assert.deepEqual([forward.unchanged, ids(forward.onlyCurrent).length, forward.onlyOther[0].path], [4, 1, 'moved.py']);
  assert.deepEqual([ids(back.onlyOther), ids(back.onlyCurrent)], [ids(forward.onlyCurrent), ids(forward.onlyOther)]);
});

test('a weakness reported twice in one file is paired by description', () => {
  const [row] = syntheticRows(1), make = (id, hypothesis, verification_status) => ({ ...row, id, hypothesis, verification_status });
  const a = core.normalizeRun({}, [make('1', 'first', 'refuted'), make('2', 'second', 'inconclusive')]);
  const b = core.normalizeRun({}, [make('3', 'second', 'inconclusive'), make('4', 'first', 'refuted'), make('5', 'third', 'refuted')]);
  const result = core.compareRuns(a, b);
  assert.deepEqual([result.unchanged, result.changed.length, ids(result.onlyOther)], [2, 0, ['5']]);
  // Every scan words its descriptions anew: the same two results in new words are not a change.
  const c = core.normalizeRun({}, [make('6', 'a new wording', 'inconclusive'), make('7', 'one more', 'refuted')]);
  assert.deepEqual([core.compareRuns(a, c).unchanged, core.compareRuns(a, c).changed.length], [2, 0]);
});

test('an export is repeatable and loads back with the same issues and notes', () => {
  const triage = { [saved.rows[0].id]: { status: 'investigating', note: 'Check the owner lookup.', lines: '40-52' } };
  const text = core.exportJson(saved, triage), again = core.parseRun(text);
  assert.equal(text, core.exportJson(saved, triage));
  assert.deepEqual(again.rows, saved.rows);
  assert.deepEqual(again.triage, triage);
  assert.deepEqual(again.problems, []);
  assert.equal(core.exportJson(again, again.triage), text);
});

test('an export of a damaged run still says it was damaged', () => {
  const rows = syntheticRows(3); delete rows[1].cwe;
  const damaged = core.normalizeRun({ module_one_candidates: 3 }, rows), again = core.parseRun(core.exportJson(damaged, {}));
  assert.deepEqual(again.problems, damaged.problems);
  assert.match(core.exportMarkdown(damaged, {}), /Problems in the saved data/);
});

test('notes never change results, and malformed notes are dropped', () => {
  const [first, second] = saved.rows;
  const before = JSON.stringify(saved.rows);
  core.exportJson(saved, { [first.id]: { status: 'looks_valid', note: 'x' } });
  assert.equal(JSON.stringify(saved.rows), before);
  assert.deepEqual(core.cleanTriage({ [first.id]: { status: 'approved', note: '', lines: '' }, [second.id]: { status: 'constructor', note: 'kept', lines: '9-2' }, bad: null }), { [second.id]: { status: '', note: 'kept', lines: '' } });
  assert.deepEqual(core.cleanTriage('nonsense'), {});
  assert.equal(core.cleanTriage({ a: { note: 'x'.repeat(5000) } }).a.note.length, core.NOTE_LIMIT);
});

test('importing notes adds missing ones, keeps existing ones, and counts the ones that differ', () => {
  const [a, b, c] = saved.rows.map((row) => row.id), note = (text) => ({ status: '', note: text, lines: '' });
  const { added, differing } = core.mergeNotes(saved, { [a]: note('mine'), [b]: note('same') }, { [a]: note('theirs'), [b]: note('same'), [c]: note('new'), unknown: note('x') });
  assert.deepEqual([added, differing], [{ [c]: note('new') }, 1]);
});

test('line ranges', () => {
  assert.deepEqual(core.parseLines('40-52'), { start: 40, end: 52 });
  assert.deepEqual(core.parseLines(' 7 '), { start: 7, end: 7 });
  for (const bad of ['', '0', '5-2', 'L5', '1-2-3', undefined]) assert.equal(core.parseLines(bad), null);
});

test('Markdown export keeps data as text', () => {
  const rows = syntheticRows(1); rows[0].path = 'a|b.py'; rows[0].name = '<img src=x> [link](x)';
  const text = core.exportMarkdown(core.normalizeRun({}, rows), { [rows[0].id]: { note: '# not a heading\n| cell |' } });
  assert.ok(text.includes('a\\|b.py') && text.includes('\\<img src=x\\>') && text.includes('\\# not a heading \\| cell \\|'));
});

test('other files are refused with a clear reason and never executed', () => {
  assert.throws(() => core.parseRun('{"graph":{},"candidates":[]}'), /raw scan/);
  assert.throws(() => core.parseRun('[]'), /not a saved Sentinel run/);
  assert.throws(() => core.parseRun('{"format":"sentinel-review","version":2,"issues":[]}'), /newer version/);
  const rows = syntheticRows(2), file = dataFile(summaryFor(rows), rows);
  assert.equal(core.parseRun(file).rows.length, 2);
  assert.throws(() => core.parseRun(file.slice(0, -40)), /damaged/);
  assert.throws(() => core.parseRun('const scanSummary = globalThis.ran=true;\nconst moduleOneRows = [];'), /damaged/);
  assert.equal(globalThis.ran, undefined);
});

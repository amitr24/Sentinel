// Review logic with no page code, so it can be tested on its own (tests/review_ui/core.test.mjs).
// It only reads saved results. Nothing here can run a scan, approve a fix, or change a result.
const ReviewCore = (() => {
  const HIGH_CONFIDENCE = 'strongly_supported';
  const EXPORT_FORMAT = 'sentinel-review';
  const TRIAGE_STATUSES = {
    investigating: 'Investigating',
    needs_info: 'Needs more information',
    looks_valid: 'Looks valid',
    false_alarm: 'Looks like a false alarm',
  };
  const NOTE_LIMIT = 2000;

  const isText = (value) => typeof value === 'string' && value.trim() !== '';
  const texts = (value) => (Array.isArray(value) ? value.filter(isText) : []);
  const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
  const count = (value) => (Number.isInteger(value) && value >= 0 ? value : null);
  const serviceOf = (path) => (/^services\/([^/]+)\//.exec(path) || ['', 'Repository'])[1];
  const compareText = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

  function evidenceList(value) {
    return (Array.isArray(value) ? value : []).filter((item) => isObject(item) && isText(item.path)).map((item) => ({
      id: isText(item.id) ? item.id : '',
      path: item.path,
      start: count(item.start) || null,
      end: count(item.end) || count(item.start) || null,
      origin: isText(item.origin) ? item.origin : 'unknown',
    }));
  }

  // Check one saved run. Rows that cannot be identified are left out and every repair is reported,
  // so a partial file is never shown as if it were complete.
  function normalizeRun(summary, rows) {
    if (!Array.isArray(rows)) throw new Error('This file has no list of issues.');
    const scan = isObject(summary) ? summary : {};
    const table = Array.isArray(scan.coverage_warnings) ? scan.coverage_warnings : [];
    const problems = [...texts(scan.data_notes)], seen = new Set(), kept = [];
    if (scan.partial === true) problems.push('The scan itself was partial, so some files were not examined.');
    rows.forEach((row, index) => {
      const label = `Issue ${index + 1}`;
      const missing = isObject(row) ? ['id', 'path', 'cwe'].filter((key) => !isText(row[key])) : ['data'];
      if (missing.length) { problems.push(`${label} was left out: it has no ${missing.join(' or ')}.`); return; }
      if (seen.has(row.id)) { problems.push(`${label} was left out: its ID is already used.`); return; }
      seen.add(row.id);
      const status = isText(row.verification_status) ? row.verification_status : 'not_analyzed';
      if (!isText(row.verification_status)) problems.push(`${label} has no result, so it is shown as awaiting review.`);
      if (row.high_evidence === true && status !== HIGH_CONFIDENCE) problems.push(`${label} was marked high confidence, but its result is "${status}". The result is used.`);
      const priority = typeof row.priority === 'number' && row.priority >= 0 && row.priority <= 1 ? row.priority : null;
      if (priority === null) problems.push(`${label} has no valid review priority.`);
      kept.push({
        id: row.id, path: row.path, cwe: row.cwe,
        service: isText(row.service) ? row.service : serviceOf(row.path),
        language: isText(row.language) ? row.language : 'asset',
        name: isText(row.name) ? row.name : row.cwe,
        hypothesis: isText(row.hypothesis) ? row.hypothesis : 'No description was saved.',
        summary: isText(row.summary) ? row.summary : 'No review summary was saved.',
        priority, verification_status: status, high_evidence: status === HIGH_CONFIDENCE,
        observed_evidence_count: count(row.observed_evidence_count),
        source_sink_evidence_count: count(row.source_sink_evidence_count),
        preconditions: texts(row.preconditions),
        assumptions: texts(row.assumptions),
        coverage_warnings: texts((Array.isArray(row.coverage_warnings) ? row.coverage_warnings : []).map((item) => (Number.isInteger(item) ? table[item] : item))),
        // Undefined means the file never recorded evidence locations, which is not the same as none.
        evidence: Array.isArray(row.evidence) ? evidenceList(row.evidence) : undefined,
        contradicting_evidence: Array.isArray(row.contradicting_evidence) ? evidenceList(row.contradicting_evidence) : undefined,
        unmatched_evidence_count: count(row.unmatched_evidence_count) || 0,
        // Undefined for scans made before the second review existed.
        independent_verdict: isText(row.independent_verdict) ? row.independent_verdict : undefined,
      });
    });
    const statuses = countBy(kept, (row) => row.verification_status);
    if (count(scan.module_one_candidates) !== null && scan.module_one_candidates !== kept.length) {
      problems.push(`The file reports ${scan.module_one_candidates} issues but ${kept.length} can be shown.`);
    } else if (isObject(scan.verification_statuses) && [...new Set([...Object.keys(scan.verification_statuses), ...Object.keys(statuses)])]
      .some((status) => (scan.verification_statuses[status] || 0) !== (statuses[status] || 0))) {
      problems.push('The result totals in the file do not match its issues.');
    }
    return { summary: scan, rows: kept, statuses, problems };
  }

  function countBy(items, key) {
    const totals = {};
    for (const item of items) totals[key(item)] = (totals[key(item)] || 0) + 1;
    return totals;
  }

  // Read another saved run as data. The text is parsed as JSON and never executed.
  function parseRun(text) {
    const parse = (json) => { try { return JSON.parse(json); } catch { throw new Error('This file is damaged or is not a saved Sentinel run.'); } };
    const saved = /^\s*const scanSummary = (.*);\r?\nconst moduleOneRows = ([\s\S]*?);\s*$/.exec(text);
    if (saved) return normalizeRun(parse(saved[1]), parse(saved[2]));
    const data = parse(text);
    if (isObject(data) && data.format === EXPORT_FORMAT) {
      if (data.version !== 1) throw new Error('This export was made by a newer version of the page.');
      const run = normalizeRun(data.scan, data.issues);
      run.triage = cleanTriage(Object.fromEntries(data.issues.filter((row) => isObject(row) && isObject(row.triage)).map((row) => [row.id, row.triage])));
      return run;
    }
    if (isObject(data) && isObject(data.graph) && Array.isArray(data.candidates)) {
      throw new Error('This is a raw scan. Run scripts/build_website_data.py on it, then choose the module1-data.js it makes.');
    }
    throw new Error('This file is not a saved Sentinel run.');
  }

  const searchWords = (query) => query.toLowerCase().split(/\s+/).filter(Boolean);

  // Lower-case search text is built once per issue instead of on every key press.
  const buildIndex = (rows, extraText = () => '') => rows.map((row) => ({
    row, text: [row.path, row.cwe, row.name, row.hypothesis, row.verification_status, row.service, extraText(row)].join('\n').toLowerCase(),
  }));

  // Every word has to appear, in any order. `counts` ignores the result filter, so it can label it.
  function filterIndex(index, { query = '', area = '', result = '', accept = () => true } = {}) {
    const words = searchWords(query);
    const scope = index.filter(({ row, text }) => (!area || row.service === area) && words.every((word) => text.includes(word)) && accept(row)).map(({ row }) => row);
    return { rows: result ? scope.filter((row) => row.verification_status === result) : scope, counts: countBy(scope, (row) => row.verification_status), total: scope.length };
  }

  function paginate(total, page, size) {
    const pages = Math.max(1, Math.ceil(total / size)), current = Math.min(Math.max(1, Math.trunc(page) || 1), pages);
    return { page: current, pages, start: (current - 1) * size, end: Math.min(current * size, total) };
  }

  // Issue IDs include the scan's own ID, so they differ between runs. Issues are matched by file and
  // weakness instead; if a file has the same weakness twice, equal descriptions are paired first.
  function compareRuns(current, other) {
    const group = (rows) => {
      const groups = new Map();
      for (const row of rows) { const key = `${row.path}\n${row.cwe}`; if (!groups.has(key)) groups.set(key, []); groups.get(key).push(row); }
      for (const list of groups.values()) list.sort((a, b) => compareText(a.hypothesis, b.hypothesis) || compareText(a.id, b.id));
      return groups;
    };
    const mine = group(current.rows), theirs = group(other.rows);
    const result = { changed: [], onlyCurrent: [], onlyOther: [], unchanged: 0 };
    for (const key of [...new Set([...mine.keys(), ...theirs.keys()])].sort(compareText)) {
      const left = [...(mine.get(key) || [])], right = [...(theirs.get(key) || [])], pairs = [];
      for (let i = left.length - 1; i >= 0; i--) {
        const match = right.findIndex((row) => row.hypothesis === left[i].hypothesis);
        if (match >= 0) pairs.unshift([left.splice(i, 1)[0], right.splice(match, 1)[0]]);
      }
      // Reworded descriptions with the same result are not a change.
      for (let i = left.length - 1; i >= 0; i--) {
        const match = right.findIndex((row) => row.verification_status === left[i].verification_status);
        if (match >= 0) pairs.unshift([left.splice(i, 1)[0], right.splice(match, 1)[0]]);
      }
      while (left.length && right.length) pairs.push([left.shift(), right.shift()]);
      for (const [row, before] of pairs) {
        if (row.verification_status === before.verification_status) result.unchanged++; else result.changed.push({ row, before });
      }
      result.onlyCurrent.push(...left); result.onlyOther.push(...right);
    }
    return result;
  }

  // "40" or "40-52" as line numbers, or null.
  function parseLines(value) {
    const match = /^\s*(\d{1,7})(?:\s*[-–]\s*(\d{1,7}))?\s*$/.exec(value || '');
    if (!match) return null;
    const start = Number(match[1]), end = Number(match[2] || match[1]);
    return start >= 1 && end >= start ? { start, end } : null;
  }

  // Keep only well-formed notes. An unknown status is dropped, never guessed.
  function cleanTriage(value) {
    const notes = {};
    if (!isObject(value)) return notes;
    for (const [id, item] of Object.entries(value)) {
      if (!isObject(item)) continue;
      const status = Object.hasOwn(TRIAGE_STATUSES, item.status) ? item.status : '';
      const note = isText(item.note) ? item.note.slice(0, NOTE_LIMIT) : '', lines = parseLines(item.lines) ? item.lines.trim() : '';
      if (status || note || lines) notes[id] = { status, note, lines };
    }
    return notes;
  }

  // Which notes from another file can be added here. A note already in this browser is never replaced.
  function mergeNotes(run, mine, theirs) {
    const known = new Set(run.rows.map((row) => row.id)), added = {}; let differing = 0;
    for (const [id, note] of Object.entries(cleanTriage(theirs))) {
      if (!known.has(id)) continue;
      if (!mine[id]) added[id] = note; else if (['status', 'note', 'lines'].some((key) => mine[id][key] !== note[key])) differing++;
    }
    return { added, differing };
  }

  const TRIAGE_NOTICE = 'Triage is the reviewer\'s own note. It does not change the scan result or approve a fix.';

  // The same run and notes always give the same file: there is no export time in it.
  function exportJson(run, triage) {
    const table = [...new Set(run.rows.flatMap((row) => row.coverage_warnings))], position = new Map(table.map((item, index) => [item, index]));
    const notes = cleanTriage(triage);
    const issues = run.rows.map((row) => ({
      ...row, coverage_warnings: row.coverage_warnings.map((item) => position.get(item)), ...(notes[row.id] && { triage: notes[row.id] }),
    }));
    return `${JSON.stringify({ format: EXPORT_FORMAT, version: 1, notice: TRIAGE_NOTICE, scan: { ...run.summary, coverage_warnings: table, data_notes: run.problems.length ? run.problems : undefined, partial: undefined, module_one_candidates: run.rows.length, high_evidence_findings: run.statuses[HIGH_CONFIDENCE] || 0, verification_statuses: run.statuses }, issues }, null, 1)}\n`;
  }

  function exportMarkdown(run, triage, { resultLabel = (status) => status, title = (row) => row.name } = {}) {
    const safe = (value) => String(value).replace(/\s+/g, ' ').replace(/[\\`*_[\]<>|~#]/g, '\\$&');
    const notes = cleanTriage(triage), reviewed = run.rows.filter((row) => notes[row.id]);
    const lines = ['# Sentinel review', '', `- Saved scan: ${safe(run.summary.source_artifact || 'unknown')}`, `- Code version: ${safe(run.summary.commit_sha || 'unknown')}`,
      `- Issues: ${run.rows.length}, triaged: ${reviewed.length}`, `- ${TRIAGE_NOTICE}`, ''];
    if (run.problems.length) lines.push('## Problems in the saved data', '', ...run.problems.map((item) => `- ${safe(item)}`), '');
    lines.push('## Triaged issues', '');
    if (!reviewed.length) lines.push('None yet.', '');
    for (const row of reviewed) {
      const item = notes[row.id];
      lines.push(`### ${safe(title(row))} (${safe(row.cwe)})`, '', `- File: ${safe(row.path)}${item.lines ? `, lines ${item.lines}` : ''}`, `- Scan result: ${safe(resultLabel(row.verification_status))}`,
        `- Triage: ${TRIAGE_STATUSES[item.status] || 'No status'}`, `- Issue ID: ${safe(row.id)}`, ...(item.note ? ['', safe(item.note)] : []), '');
    }
    lines.push('## All issues', '', '| Issue | File | Scan result | Triage |', '|---|---|---|---|',
      ...run.rows.map((row) => `| ${safe(title(row))} (${safe(row.cwe)}) | ${safe(row.path)} | ${safe(resultLabel(row.verification_status))} | ${notes[row.id] ? TRIAGE_STATUSES[notes[row.id].status] || 'Note only' : ''} |`), '');
    return lines.join('\n');
  }

  return { TRIAGE_STATUSES, TRIAGE_NOTICE, NOTE_LIMIT, normalizeRun, parseRun, searchWords, mergeNotes, buildIndex, filterIndex, paginate, compareRuns, parseLines, cleanTriage, exportJson, exportMarkdown, serviceOf };
})();

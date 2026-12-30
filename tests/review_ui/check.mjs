// Browser checks for the offline review page, using inert synthetic data unless a group says "saved".
//   node tests/review_ui/check.mjs              run every group, each in its own browser
//   node tests/review_ui/check.mjs queue focus  run only these groups
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { dataFile, summaryFor, syntheticRows, syntheticSite } from './fixtures.mjs';
import { openPage, sleep } from './harness.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const site = path.join(here, '../../website');
const VIEWS = ['findings', 'module1', 'repo', 'vuln', 'compare', 'replay'];
const one = (selector) => `document.querySelector(${JSON.stringify(selector)})`;
const button = (text) => `[...document.querySelectorAll('button')].find(b=>b.textContent.startsWith(${JSON.stringify(text)}))`;
const area = (text) => `[...document.querySelectorAll('#services button')].find(b=>b.textContent===${JSON.stringify(text)})`;

function tools(page) {
  const { evaluate } = page;
  return {
    evaluate,
    rows: () => evaluate("document.querySelectorAll('.candidate-link').length"),
    title: () => evaluate(`${one('#asset-detail')}.hidden?null:${one('#asset-detail h2')}.textContent`),
    text: (selector) => evaluate(`${one(selector)}?.textContent??null`),
    focus: (expression) => evaluate(`(${expression}).focus()`),
    focused: (expression) => evaluate(`document.activeElement===(${expression})`),
    choose: (selector, value) => evaluate(`{const e=${one(selector)};e.value=${JSON.stringify(value)};e.dispatchEvent(new Event('change'))}`),
    fill: (selector, value) => evaluate(`{const e=${one(selector)};e.value=${JSON.stringify(value)};e.dispatchEvent(new Event('input'))}`),
    address: () => evaluate('location.hash'),
    status: () => evaluate(`${one('#run-status')}.textContent`),
    async upload(name, contents, selector = '#other-run') {
      const file = path.join(fs.mkdtempSync(path.join(process.env.TEMP || '/tmp', 'sentinel-file-')), name);
      fs.writeFileSync(file, contents);
      const { root } = await page.send('DOM.getDocument');
      const { nodeId } = await page.send('DOM.querySelector', { nodeId: root.nodeId, selector });
      await page.send('DOM.setFileInputFiles', { nodeId, files: [file] }); await sleep(200);
      fs.rmSync(path.dirname(file), { recursive: true });
    },
    // Exports are captured in the page instead of being saved to disk.
    captureExports: () => evaluate("window.saved=[];window.saveFile=(name,text)=>saved.push([name,text])"),
  };
}

const groups = {
  async queue(page, t) {
    await page.goto('#module1');
    assert.equal(await t.rows(), 30);
    const options = await t.evaluate("[...document.querySelector('#result-filter').options].map(o=>[o.value,Number(/\\((\\d+)\\)$/.exec(o.textContent)[1])])");
    assert.deepEqual(options.map(([value]) => value).sort(), ['', 'confirmed', 'inconclusive', 'not_analyzed', 'refuted', 'strongly_supported']);
    for (const [value, count] of options) { await t.choose('#result-filter', value); assert.equal(await t.rows(), count, `filter ${value}`); }
    await t.choose('#result-filter', 'refuted'); await page.click(area('area 1')); assert.equal(await t.rows(), 2);
    await t.focus(one('#asset-search')); await page.type('SYNTHETIC_2');
    assert.equal(await t.rows(), 1, 'search keeps the area and the result filter');
    assert.ok(await t.focused(one('#asset-search')));
    await page.type('zzz'); assert.match(await t.text('.empty-row'), /No potential issues match/);
    await page.click(button('Clear all filters')); assert.equal(await t.rows(), 30); assert.equal(await t.evaluate(`${one('#clear-filters')}.hidden`), true);
    // Going to another view and back keeps the filters; one button clears them.
    await t.choose('#result-filter', 'refuted'); await t.fill('#asset-search', 'area-1 hypothesis'); const left = await t.rows(); assert.ok(left > 0 && left < 6, 'words match in any order');
    await page.click(one('[data-view=repo]')); await page.click(one('[data-view=module1]')); await sleep(100); assert.equal(await t.rows(), left);
    await page.click(one('#clear-filters')); await sleep(100); assert.equal(await t.rows(), 30);
    // Issues the code supports come first and ruled-out ones last.
    const order = await t.evaluate("[...document.querySelectorAll('.module-table .priority')].map(e=>e.firstChild.textContent)");
    assert.deepEqual([...new Set(order)], ['Review first', 'Review soon', 'Review later', 'Review last']);
    // Step through every issue: each one opens once, in list order, with its row marked.
    await page.click(one('.candidate-link')); const seen = [];
    for (let i = 0; i < 30; i++) {
      seen.push(await t.evaluate("document.querySelector('tr[aria-current] .candidate-link').dataset.item+document.querySelectorAll('tr[aria-current]').length"));
      if (i < 29) await t.evaluate(`${button('Next →')}.click()`);
    }
    assert.deepEqual(seen, await t.evaluate("[...document.querySelectorAll('.candidate-link')].map(b=>b.dataset.item+'1')"));
    assert.equal(await t.evaluate(`${button('Next →')}.disabled`), true);
  },

  async evidence(page, t) {
    const rows = syntheticRows(5), shownOrder = [rows[0], rows[4], rows[1], rows[3], rows[2]];
    rows[0].evidence = [{ id: 'e1', path: rows[0].path, start: 4, end: 6, origin: 'observed' }, { id: 'e2', path: 'other.py', start: 9, end: 9, origin: 'agent_inference' }];
    rows[0].contradicting_evidence = [{ id: 'e3', path: 'guard.py', start: 2, end: 2, origin: 'observed' }];
    rows[0].unmatched_evidence_count = 1; rows[0].assumptions = ['Synthetic assumption.']; rows[0].independent_verdict = 'supported'; rows[1].independent_verdict = 'refuted';
    page.overrides['module1-data.js'] = dataFile(summaryFor(rows), rows);
    await page.goto('#module1'); await page.click(one('.candidate-link'));
    const panel = await t.evaluate(`${one('#asset-detail')}.innerText`);
    for (const expected of ['High confidence', 'not been confirmed in a running app', `${rows[0].path}:4-6 read directly from the code`, 'other.py:9 inferred by the model', 'Code that points the other way', 'guard.py:2',
      '1 reference could not be matched', 'Synthetic assumption.', 'Also found the problem in the code', 'synthetic condition with underscores', 'obtain maintainer approval before applying the change', 'synthetic.json', '0'.repeat(40), rows[0].id, '<b>inert</b> & "markup"']) assert.ok(panel.includes(expected), expected);
    assert.equal(await t.evaluate("document.querySelectorAll('#asset-detail b').length"), 0, 'markup in data stays text');
    assert.match(await t.evaluate("document.querySelector('#asset-detail li a').href"), /\/blob\/0{40}\/services\/area-0\/synthetic_0\.py#L4-L6$/);
    const shown = await t.evaluate("[...document.querySelectorAll('#asset-detail details')].find(d=>d.textContent.startsWith('What the scan')).innerText");
    assert.ok(shown.includes('(2)'), 'only general warnings and those about this area');
    const expectations = { inconclusive: 'Resolve the evidence gap', refuted: 'they may mention a related problem', not_analyzed: 'Finish the detailed review before deciding', confirmed: 'obtain maintainer approval' };
    assert.ok(panel.includes('What the first scan set out to check') && !panel.includes('Not yet confirmed'), 'a decided issue does not call its conditions open');
    for (const row of shownOrder.slice(1)) {
      await t.evaluate(`${button('Next →')}.click()`); const text = await t.evaluate(`${one('#asset-detail')}.innerText`);
      assert.ok(text.includes(expectations[row.verification_status]), row.verification_status);
      assert.ok(text.includes('not the lines they point to'), 'unrecorded lines are stated');
      assert.equal(text.includes('Found code that prevents the problem'), row === rows[1]); assert.equal(text.includes('Second reviewer'), row === rows[1], 'older scans say nothing');
      assert.equal(text.includes('Not yet confirmed: what must be true'), ['inconclusive', 'not_analyzed'].includes(row.verification_status));
      if (row.verification_status === 'not_analyzed') assert.ok(text.includes('Not reviewed') && !text.includes('0 supporting code references'));
      if (row.verification_status === 'not_analyzed') assert.ok(!text.includes('regression test'), 'no fix is suggested before review');
    }
  },

  async pages(page, t) {
    Object.assign(page.overrides, syntheticSite(250));
    await page.goto('#module1'); assert.equal(await t.rows(), 100); assert.match(await t.text('.pages'), /Page 1 of 3 · issues 1–100/);
    const ids = []; const collect = async () => ids.push(...await t.evaluate("[...document.querySelectorAll('.candidate-link')].map(b=>b.dataset.item)"));
    await collect(); await page.click(button('Next page')); await collect(); assert.ok(await t.focused(button('Next page')));
    await page.click(button('Next page')); await collect(); assert.equal(await t.rows(), 50); assert.ok(await t.focused(button('Previous page')), 'focus moves when Next page ends');
    assert.equal(new Set(ids).size, 250);
    await page.reload(); assert.match(await t.text('.pages'), /Page 3 of 3/);
    await t.choose('#result-filter', 'refuted'); assert.equal(await t.rows(), 50); assert.equal(await t.evaluate(`${one('.pages')}.hidden`), true, 'filtering starts at the first page');
    await page.goto('#module1?area=all&page=2'); await page.click(one('.candidate-link')); await t.evaluate(`${button('← Previous')}.click()`);
    assert.match(await t.text('.pages'), /Page 1 of 3/); assert.match(await t.text('.pager'), /100 of 250/);
    await page.goto('#module1?area=all&page=999'); assert.match(await t.text('.pages'), /Page 3 of 3/);
  },

  async focus(page, t) {
    await page.goto('#module1'); await page.key('Tab'); assert.equal(await t.evaluate('document.activeElement.id'), 'skip');
    await page.key('Enter'); assert.equal(await t.evaluate('document.activeElement.id'), 'asset-map');
    const order = await t.evaluate("[...document.querySelectorAll('button:not([hidden]),select,input')].filter(e=>e.checkVisibility()).map(e=>e.closest('.toolbar')?0:e.closest('#asset-map')?1:2).slice(1)");
    assert.deepEqual(order, [...order].sort(), 'tab order follows the page from top to bottom');
    await t.focus(one('.candidate-link')); await page.key('Enter'); assert.ok(await t.focused(one('#asset-detail h2')));
    await t.focus(button('Next →')); await page.key(' '); await page.key(' ');
    assert.match(await t.text('.pager'), /3 of 30/); assert.ok(await t.focused(button('Next →')), 'Next keeps focus'); assert.match(await t.status(), /^Issue 3 of 30/);
    await page.key('Escape'); assert.equal(await t.title(), null); assert.ok(await t.focused("document.querySelectorAll('.candidate-link')[2]"), 'returns to the issue last shown');
    await page.goto('#repo?area=area-0'); await page.click(one('#graph-view g'));
    assert.match(await t.text('#asset-detail'), /This file (imports|calls code in|reads) |(imports|calls code in|reads) this file/, 'links read as plain sentences');
    for (const [address, item, tag] of [['#findings?area=area-0', '.asset-node', 'BUTTON'], ['#repo?area=area-0', '#graph-view g', 'g'], ['#vuln', '#graph-view g', 'g']]) {
      await page.resize(1300); await page.goto(address); await t.focus(one(item)); await t.evaluate(`${one(item)}.dispatchEvent(new PointerEvent('pointerenter'))`);
      assert.equal(await t.title(), null, `${address}: only choosing an item opens it`); assert.ok(await t.focused(one(item)));
      await page.key('Enter'); assert.ok(await t.focused(one('#asset-detail h2'))); await page.key('Escape');
      assert.equal(await t.title(), null); assert.equal(await t.evaluate('document.activeElement.tagName'), tag);
      await page.resize(1200); assert.equal(await t.evaluate('document.activeElement.tagName'), tag, 'resizing keeps focus'); assert.equal(await t.title(), null);
      await page.key('Enter'); await t.focus(one('#asset-search')); await page.resize(1150); assert.ok(await t.focused(one('#asset-search'))); assert.notEqual(await t.title(), null);
    }
  },

  async address(page, t) {
    for (const view of VIEWS) { await page.goto(`#${view}`); await page.reload(); assert.equal(await t.evaluate(`${one('[data-view][aria-pressed=true]')}.dataset.view`), view); }
    await page.goto('#module1'); await page.click(area('area 1')); await t.choose('#result-filter', 'refuted'); await page.click('document.querySelectorAll(".candidate-link")[1]');
    const before = [await t.address(), await t.rows(), await t.title(), await t.status()];
    await page.reload(); assert.deepEqual([await t.address(), await t.rows(), await t.title(), await t.status()], before, 'reload returns to the same issue and filters');
    await page.click(one('[data-view=repo]')); assert.equal(await t.title(), null); await t.evaluate('history.back()'); await sleep(200);
    assert.deepEqual([await t.address(), await t.rows(), await t.title()], before.slice(0, 3), 'so does Back');
    await page.goto('#module1'); await t.fill('#asset-search', 'a&b=c #?%'); await page.reload(); assert.equal(await t.evaluate(`${one('#asset-search')}.value`), 'a&b=c #?%');
    for (const odd of ['#nonsense', '#constructor', '#module1?area=nowhere&result=toString&item=none&page=-4', '#replay?step=99', '#findings?item=%3Cb%3E']) { await page.goto(odd); assert.equal(await t.title(), null, odd); assert.ok(await t.evaluate(`${one('#asset-map')}.childElementCount>0`), odd); }
    await page.goto('#findings?area=area-0'); await page.click(one('.asset-node')); await page.click(button('Triage in review queue')); await sleep(100);
    assert.match(await t.address(), /^#module1/); assert.notEqual(await t.title(), null);
  },

  async replay(page, t) {
    const read = async () => { const steps = []; for (let i = 1; i <= 4; i++) { steps.push(await t.evaluate(`${one('.replay')}.innerText`)); if (i < 4) { await page.click(button('Next step')); assert.ok(await t.focused(one('.replay h2'))); } } return steps; };
    await page.goto(''); await page.click(one('#run-replay')); await sleep(100);
    const first = await read(); await page.goto('#replay?step=1'); assert.deepEqual(await read(), first, 'every replay is identical');
    await page.reload(); assert.match(await t.status(), /Step 4 of 4/); await sleep(1500); assert.match(await t.status(), /Step 4 of 4/, 'nothing advances by itself');
    assert.ok(first[2].includes('High confidence') && first[2].includes('Confirmed'));
    await page.click(button('Review the 6 high-confidence')); await sleep(100); assert.equal(await t.rows(), 6);
  },

  async triage(page, t) {
    await page.goto('#module1'); await t.captureExports(); await page.click(one('.candidate-link'));
    await t.choose('#triage-status', 'investigating'); await t.fill('#triage-note', 'Synthetic note <b>x</b>'); await t.fill('#triage-lines', '40-5');
    assert.equal(await t.evaluate(`${one('#triage-lines')}.getAttribute('aria-invalid')`), 'true');
    await t.fill('#triage-lines', '40-52'); assert.match(await t.evaluate("document.querySelector('.triage a').href"), /#L40-L52$/);
    assert.equal(await t.text('tr[aria-current] .mine'), 'You: Investigating'); assert.equal(await t.evaluate("document.querySelector('tr[aria-current] .status-pill').textContent"), 'High confidence', 'the scan result is unchanged');
    await page.reload(); assert.deepEqual(await t.evaluate("['status','lines','note'].map(k=>document.querySelector('#triage-'+k).value)"), ['investigating', '40-52', 'Synthetic note <b>x</b>']);
    await page.key('Escape'); await t.choose('#triage-filter', 'investigating'); assert.equal(await t.rows(), 1); await t.choose('#triage-filter', 'none'); assert.equal(await t.rows(), 29);
    await page.click(one('.candidate-link')); await t.choose('#triage-status', 'false_alarm'); await page.key('Escape');
    assert.equal(await t.rows(), 28, 'a triaged issue leaves the "Not triaged" list'); assert.equal(await t.evaluate('document.activeElement.className'), 'candidate-link');
    await t.captureExports(); await page.click(button('Export JSON')); await page.click(button('Export JSON')); await page.click(button('Export Markdown'));
    const [[name, json], [, again], [, markdown]] = await t.evaluate('saved');
    assert.equal(json, again); assert.equal(name, 'sentinel-review-0000000.json'); const data = JSON.parse(json);
    assert.equal(data.issues.length, 30, 'a filter never shortens the export'); assert.equal(data.issues.filter((row) => row.triage).length, 2); assert.ok(markdown.includes('lines 40-52') && markdown.includes('\\<b\\>'));
    // Round trip: lose the browser's notes, then restore them from the export.
    await t.evaluate('localStorage.clear()'); await page.goto('#compare'); await t.upload('export.json', json);
    assert.match(await t.text('.compare-result'), /Both files come from the same scan/); await page.click(button('Restore 2 triage notes'));
    await page.goto('#module1?area=all&triage=any'); assert.equal(await t.rows(), 2);
    // A note removed in another tab must not come back when this tab saves something else.
    const left = await t.evaluate("(()=>{const key=Object.keys(localStorage).find(k=>k.startsWith('sentinel-triage:')),notes=JSON.parse(localStorage.getItem(key)),gone=Object.keys(notes)[0];delete notes[gone];localStorage.setItem(key,JSON.stringify(notes));return [key,gone]})()");
    await t.choose('#triage-filter', 'none'); await page.click(one('.candidate-link')); await t.choose('#triage-status', 'needs_info'); await page.key('Escape');
    const kept = Object.keys(JSON.parse(await t.evaluate(`localStorage.getItem(${JSON.stringify(left[0])})`))); assert.equal(kept.length, 2); assert.ok(!kept.includes(left[1]), 'a removed note stays removed');
    await page.goto('#module1?area=all&triage=any');
    // Another tab changes the note while this one has the issue open: both edits are kept, and the new note appears here.
    await page.goto('#module1'); await page.click(one('.candidate-link')); await t.fill('#triage-note', 'first');
    const id = await t.evaluate("queueRows[0].id"), elsewhere = (note) => t.evaluate(`(()=>{const notes=JSON.parse(localStorage.getItem(TRIAGE_KEY));notes[${JSON.stringify(id)}].note=${JSON.stringify(note)};localStorage.setItem(TRIAGE_KEY,JSON.stringify(notes))})()`);
    await elsewhere('from another tab'); await t.choose('#triage-status', 'needs_info');
    assert.deepEqual(await t.evaluate(`(n=>[n.status,n.note])(JSON.parse(localStorage.getItem(TRIAGE_KEY))[${JSON.stringify(id)}])`), ['needs_info', 'from another tab']);
    await elsewhere('newer'); await t.evaluate("dispatchEvent(new StorageEvent('storage',{key:TRIAGE_KEY}))"); assert.equal(await t.evaluate("document.querySelector('#triage-note').value"), 'newer');
    assert.match(await t.text('#triage-progress'), /^You have a status or note on \d+ of 30 issues\.$/);
    // A range being typed is not saved, and does not erase the one saved before.
    const linesOf = () => t.evaluate(`JSON.parse(localStorage.getItem(TRIAGE_KEY))[${JSON.stringify(id)}].lines`);
    await t.fill('#triage-lines', '7-9'); await t.fill('#triage-lines', '7-'); assert.equal(await linesOf(), '7-9'); assert.match(await t.text('.triage'), /not saved yet/); assert.doesNotMatch(await t.text('.triage'), /Saved in this browser/);
    // A background tab updates the field it was left in, so typing there again cannot undo the other tab's note.
    await t.focus(one('#triage-note')); await t.evaluate('document.hasFocus=()=>false'); await elsewhere('written in the front tab'); await t.evaluate("dispatchEvent(new StorageEvent('storage',{key:TRIAGE_KEY}))");
    assert.equal(await t.evaluate("document.querySelector('#triage-note').value"), 'written in the front tab'); await elsewhere('newer'); await t.evaluate("dispatchEvent(new StorageEvent('storage',{key:TRIAGE_KEY}));delete document.hasFocus");
    // Notes can be added from the queue. One that differs from a note already here is reported, not replaced.
    await page.key('Escape'); const before = await t.evaluate('JSON.stringify(triage)'); await t.upload('notes.json', json, '#notes-file');
    assert.match(await t.status(), /differs? from .* not changed/); assert.match(await t.text('#notes-message'), /not changed/, 'the message is beside the button'); assert.ok(await t.focused(button('Import notes'))); assert.equal(await t.evaluate(`triage[${JSON.stringify(id)}].note`), 'newer');
    assert.ok(Object.keys(JSON.parse(before)).length <= await t.evaluate('Object.keys(triage).length'));
    await page.goto('#module1?area=all&triage=any');
    // A browser that refuses storage must say so.
    await t.evaluate("Storage.prototype.setItem=()=>{throw new Error('blocked')}"); await page.click(one('.candidate-link')); await t.fill('#triage-note', 'unsaved'); assert.match(await t.text('.triage [role=status]'), /did not allow saving/);
    // It keeps every change in memory, so the export it asks for is complete.
    await t.choose('#triage-status', 'looks_valid'); await page.click(button('Next →')); await t.fill('#triage-note', 'second unsaved');
    await t.captureExports(); await page.click(button('Export JSON')); const kept2 = JSON.parse((await t.evaluate('saved'))[0][1]).issues.map((row) => row.triage).filter(Boolean);
    assert.ok(kept2.some((item) => item.note === 'unsaved' && item.status === 'looks_valid') && kept2.some((item) => item.note === 'second unsaved'));
  },

  async compare(page, t) {
    const rows = syntheticRows(29).map((row) => ({ ...row, id: `${row.id.slice(0, -4)}ffff` })); rows[1].verification_status = 'refuted'; rows.push({ ...rows[0], id: 'candidate:new', path: 'only/there.py' });
    await page.goto('#compare'); await t.upload('module1-data.js', dataFile({ ...summaryFor(rows), snapshot_id: 'other' }, rows));
    assert.deepEqual(await t.evaluate("[...document.querySelectorAll('.compare-result dt')].map(e=>e.textContent)"), ['1', '1', '1', '28']);
    const text = await t.evaluate(`${one('.compare-result')}.innerText`); for (const expected of ['Needs more evidence here, Ruled out in the other run', 'only/there.py', 'not proof that it was fixed']) assert.ok(text.includes(expected), expected);
    assert.ok(await t.focused(one('.compare h2')));
    for (const [contents, reason] of [['{"graph":{},"candidates":[]}', /raw scan/], ['not json', /damaged/]]) { await t.upload('bad.json', contents); assert.match(await t.text('.compare [role=status]'), reason); assert.equal(await t.text('.compare-result'), null, 'an old comparison does not linger'); }
  },

  async damaged(page, t) {
    const problems = () => t.evaluate(`${one('#data-problems')}.hidden?'':${one('#data-problems')}.innerText`);
    const files = syntheticSite(30); await page.goto('#module1'); assert.equal(await problems(), '');
    const rows = syntheticRows(30); delete rows[3].path; rows[4].verification_status = null;
    page.overrides['module1-data.js'] = dataFile({ ...summaryFor(syntheticRows(30)), partial: true }, rows);
    await page.goto(); for (const view of VIEWS) { await page.show(`#${view}`); for (const expected of ['partial', 'Issue 4 was left out', 'reports 30 issues but 29']) assert.ok((await problems()).includes(expected), `${view}: ${expected}`); }
    await page.goto('#module1'); assert.equal(await t.rows(), 29); assert.deepEqual(page.errors, []);
    page.overrides['module1-data.js'] = 'const scanSummary = {};\nconst moduleOneRows = {};\n'; await page.goto(); assert.match(await problems(), /no list of issues/);
    page.overrides['module1-data.js'] = files['module1-data.js'].slice(0, 5000); await page.goto(); assert.notEqual(await t.text('#count-high'), '24'); assert.match(await problems(), /module1-data\.js/, 'a cut-off file is named');
    for (const file of ['review-core.js', 'assets-data.js', 'module1-data.js', 'graphs-data.js']) {
      Object.assign(page.overrides, files); delete page.overrides['review-core.js']; page.overrides[file] = null;
      for (const view of ['module1', 'repo']) { await page.goto(`#${view}`); assert.ok((await problems()).includes(file), `${view} without ${file}`); }
      await page.goto('#module1'); assert.equal(await t.rows(), ['assets-data.js', 'graphs-data.js'].includes(file) ? 30 : 0, `queue without ${file}`);
    }
    page.errors.length = 0;
  },

  async saved(page, t) {
    // Nothing on the first screen claims that every issue was reviewed, and a search says where it looked.
    await page.goto('#findings'); assert.match(await t.text('.view-guide'), /5 of 58 checks did not finish/);
    await page.click(area('API gateway')); await t.fill('#asset-search', 'sql'); assert.match(await t.text('.empty'), /API gateway/); await page.click(button('Search all areas')); await sleep(100); assert.ok(await t.evaluate("document.querySelectorAll('.asset-node').length") > 0); assert.equal(await t.evaluate(`${one('#asset-search')}.value`), 'sql');
    // Attack paths: names only for issues in this scan, official IDs for the rest, and labels that can be read.
    for (const width of [1366, 1008, 683]) {
      await page.resize(width, 900); await page.goto('#vuln');
      const graph = await t.evaluate(`(()=>{const boxes=[...document.querySelectorAll('#graph-view text')].map(e=>[e.textContent,e.getBoundingClientRect()]),hit=[];boxes.forEach(([a,p],i)=>boxes.slice(i+1).forEach(([b,q])=>{if(p.left<q.right-2&&q.left<p.right-2&&p.top<q.bottom-3&&q.top<p.bottom-3)hit.push(a+' / '+b)}));const texts=[...document.querySelectorAll('#graph-view text')];document.querySelectorAll('#graph-view circle').forEach(c=>{const q=c.getBoundingClientRect();texts.forEach(e=>{const p=e.getBoundingClientRect();if(!/^(CWE|CAPEC|API)/.test(e.textContent)&&e.parentNode!==c.parentNode&&p.left<q.right-2&&q.left<p.right-2&&p.top<q.bottom-3&&q.top<p.bottom-3)hit.push(e.textContent+' covers a dot')})});const svg=document.querySelector('#graph-view').getBoundingClientRect(),frame=document.querySelector('.graph-scroll');
        return {hit,cut:boxes.filter(([,p])=>p.left<svg.left-1||p.right>svg.right+1).map(([a])=>a),wide:frame.scrollWidth-frame.clientWidth,names:boxes.map(([a])=>a)}})()`);
      assert.deepEqual([graph.hit, graph.cut], [[], []], `labels at ${width}`); if (width > 700) assert.ok(graph.wide <= 0, 'the drawing fits its frame');
      assert.ok(graph.names.includes('CWE-441') && new Set(graph.names).size === graph.names.length);
    }
    await page.resize(1366, 900); await page.goto('#module1'); assert.equal(await t.rows(), 58); assert.equal(await t.evaluate(`${one('#data-problems')}.hidden`), true);
    const bad = await t.evaluate(`(()=>{const bad=[];document.querySelector('.candidate-link').click();for(let i=0;i<58;i++){const text=document.querySelector('#asset-detail').textContent,row=moduleOneRows.find(r=>text.includes(r.id)),again=document.querySelector('#asset-detail').textContent;
      if(![row.path,row.cwe,row.id,displayStatus(row.verification_status),'b5fc307f3e5f875809b095b771108ef342a33724'].every(x=>text.includes(x))||/undefined|\\bnull\\b|NaN|Module I|typed review|E#|C0000|\\b[AES]\\d{6}/.test(text))bad.push(row.id);
      const own=row.coverage_warnings.filter(w=>{const m=/^\\[([^\\]]*)\\]/.exec(w);return !m||m[1]==='services/'+row.service||m[1].startsWith('services/'+row.service+'/')}).length;
      if(own&&!text.includes('('+own+')'))bad.push('warnings '+row.id);[...document.querySelectorAll('.pager button')][1].click()}return bad})()`);
    assert.deepEqual(bad, []);
    const totals = await t.evaluate(`(()=>{let files=0,issues=0;location.hash='#findings';return new Promise(r=>setTimeout(()=>{[0].forEach(()=>{document.querySelectorAll('.asset-node').forEach(b=>{b.click();files++;issues+=[...document.querySelectorAll('#asset-detail button')].filter(x=>x.textContent==='Triage in review queue').length})});r([files,issues])},200))})()`);
    assert.deepEqual(totals, [15, 24]);
    await page.goto(`${pathToFileURL(path.join(site, 'index.html')).href}#module1?area=web`); const count = await t.rows(); assert.equal(count, 13);
    await page.click(one('.candidate-link')); await page.reload(); assert.notEqual(await t.title(), null, 'opening the file directly also keeps its place');
  },
};

// Layout on the saved scan: nothing overlaps, nothing is cut off, and the page never scrolls sideways.
for (const widths of [[1920, 1366, 1280], [1008, 768], [601, 390, 320]]) {
  groups[`saved-layout-${widths.join('-')}`] = async (page, t) => {
    for (const width of widths) {
      await page.resize(width, width < 601 ? 844 : 900); await page.goto(); const problems = [];
      for (const view of VIEWS) {
        await page.show(`#${view}`);
        problems.push(...(await t.evaluate(`(()=>{const box=s=>document.querySelector(s).getBoundingClientRect(),out=[],bar=box('.toolbar'),main=box('.content'),foot=box('.legend');
          if(main.top<bar.bottom||foot.top<main.bottom-1)out.push('overlap');if(innerWidth>${width}||document.documentElement.scrollWidth>${width})out.push('sideways scroll');
          if(innerWidth>600&&document.documentElement.scrollHeight>innerHeight)out.push('page scroll');
          const item=document.querySelector('.asset-node,.candidate-link,#graph-view g');if(item){item.dispatchEvent(new MouseEvent('click'));const p=box('#asset-detail');if(p.left<0||p.right>innerWidth||p.top<0||p.bottom>innerHeight+1)out.push('panel off screen');
            const wide=[...document.querySelectorAll('#asset-detail *')].find(e=>e.getBoundingClientRect().right>p.right+1);if(wide)out.push('panel content cut off: '+wide.tagName)}
          const table=document.querySelector('.module-table');if(table&&table.scrollWidth>table.parentElement.clientWidth)out.push('table cut off');
          for(const cell of document.querySelectorAll('.module-table td'))if(cell.scrollWidth>cell.clientWidth+1){out.push('cell cut off');break}
          return out})()`)).map((problem) => `${width} ${view}: ${problem}`));
      }
      if (width === 1280) {
        // Widths between those above, with the longest pill on every row, and a short window (200% zoom).
        await page.show('#module1'); await t.evaluate("run.rows.forEach(row=>{triage[row.id]={status:'needs_info',note:'',lines:''}})");
        for (const [w, h] of [[1400, 900], [1366, 900], [1280, 900], [1100, 900], [1010, 900], [880, 900], [800, 900], [700, 900], [683, 384], [640, 400], [1100, 500]]) for (const open of [false, true]) {
          await page.resize(w, h); await t.evaluate(`drawMap();${open}&&document.querySelector('.candidate-link').click()`);
          problems.push(...(await t.evaluate(`(()=>{const out=[],table=document.querySelector('.module-table'),map=document.querySelector('#asset-map').getBoundingClientRect(),panel=document.querySelector('#asset-detail');
            if(table.scrollWidth>table.parentElement.clientWidth)out.push('table cut off');if(document.documentElement.scrollWidth>innerWidth)out.push('sideways scroll');if(map.height<200)out.push('results are only '+map.height+' px high');
            if(!panel.hidden){const p=panel.getBoundingClientRect();if(p.height<200||p.bottom>innerHeight+1||p.right>innerWidth)out.push('details panel does not fit')}return out})()`)).map((problem) => `${w}x${h} ${open ? 'open' : 'closed'}: ${problem}`));
        }
        await page.resize(width, 900); await page.goto();
      }
      // Switching views after scrolling always starts at the top.
      problems.push(...await t.evaluate(`(async()=>{const V=${JSON.stringify(VIEWS)},m=document.querySelector('#asset-map'),out=[],wait=()=>new Promise(r=>setTimeout(r,25));for(const a of V)for(const b of V){document.querySelector('[data-view='+a+']').click();await wait();m.scrollTop=150;document.querySelector('[data-view='+b+']').click();await wait();if(m.scrollTop)out.push('${width} '+a+' to '+b+' stays scrolled')}return out})()`));
      assert.deepEqual(problems, []);
    }
  };
}

async function runGroup(name) {
  const overrides = name.startsWith('saved') ? {} : syntheticSite(30), page = await openPage(site, overrides);
  try {
    await groups[name](Object.assign(page, { overrides }), tools(page));
    assert.deepEqual(page.errors, [], 'no errors on the page');
    assert.deepEqual(page.requests.filter((url) => !url.startsWith(page.base) && !/^(data|about|file|blob):/.test(url)), [], 'no outside requests');
  } finally { await page.close(); }
}

const asked = process.argv.slice(2);
if (asked.length === 1 && groups[asked[0]]) {
  const started = performance.now();
  setTimeout(() => { console.log(`FAIL  ${asked[0]} took over 60 seconds`); process.exit(1); }, 60000).unref();
  try { await runGroup(asked[0]); console.log(`pass  ${asked[0]} (${((performance.now() - started) / 1000).toFixed(1)} s)`); } catch (error) { console.log(`FAIL  ${asked[0]}\n${error.stack.split('\n').slice(0, 14).join('\n')}`); process.exitCode = 1; }
  process.exit();
} else {
  const names = asked.length ? asked : Object.keys(groups), unknown = names.filter((name) => !groups[name]);
  if (unknown.length) throw new Error(`Unknown group: ${unknown.join(', ')}. Choose from ${Object.keys(groups).join(', ')}.`);
  let failed = 0; const queue = [...names];
  await Promise.all(Array.from({ length: 4 }, async () => {
    for (let name = queue.shift(); name; name = queue.shift()) {
      await new Promise((done) => spawn(process.execPath, [fileURLToPath(import.meta.url), name], { stdio: 'inherit' }).on('exit', (code) => { if (code) failed++; done(); }));
    }
  }));
  console.log(`${names.length - failed} of ${names.length} groups passed`); process.exitCode = failed ? 1 : 0;
}

// Times the review page: node tests/review_ui/bench.mjs [site] [saved|<rows>] [samples] [shared]
// "saved" uses the site's own data; a number generates that many inert synthetic issues.
// "shared" stores each warning once, as the data builder now does. Each sample is the synchronous work plus layout for one action, in milliseconds.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { syntheticSite } from './fixtures.mjs';
import { openPage } from './harness.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const [site = path.join(here, '../../website'), size = 'saved', sampleCount = '20', shared] = process.argv.slice(2);
const samples = Number(sampleCount);
const files = size === 'saved' ? {} : syntheticSite(Number(size), { warnings: 36, shared: Boolean(shared), graphNodes: Number(size) >= 1000 ? 300 : 40 });
const percentile = (values, p) => [...values].sort((a, b) => a - b)[Math.ceil(values.length * p) - 1];
const page = await openPage(path.resolve(site), files);
const report = (name, values) => console.log(`${size.padEnd(6)} ${name.padEnd(22)} p50 ${percentile(values, 0.5).toFixed(1).padStart(8)}  p95 ${percentile(values, 0.95).toFixed(1).padStart(8)}  n=${values.length}`);
const time = (setup, action) => page.evaluate(`(async()=>{const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)],out=[];
 const fire=(e,v,t)=>{e.value=v;e.dispatchEvent(new Event(t,{bubbles:true}))},settle=()=>new Promise(r=>setTimeout(r));
 for(let i=0;i<${samples}+2;i++){${setup};await settle();document.body.offsetHeight;const t=performance.now();${action};document.body.offsetHeight;const d=performance.now()-t;if(i>1)out.push(d)}return out})()`);
const pickAll = "$$('#services button').find(b=>b.textContent==='All areas').click()";
try {
  const loads = [];
  for (let i = 0; i < Math.min(samples, 10); i++) { await page.goto('#module1'); loads.push(await page.evaluate("performance.getEntriesByType('navigation')[0].loadEventEnd")); }
  report('load page', loads);
  await page.evaluate(`{const $$=s=>[...document.querySelectorAll(s)];${pickAll}}`);
  report('search queue', await time(`fire($('#asset-search'),'','input')`, `fire($('#asset-search'),['9','weakness 3','synthetic_1'][i%3],'input')`));
  await page.evaluate(`{const $$=s=>[...document.querySelectorAll(s)];${pickAll}}`);
  report('filter by result', await time(`fire($('#result-filter'),'','change')`, `fire($('#result-filter'),['inconclusive','strongly_supported'][i%2],'change')`));
  report('clear filter', await time(`fire($('#result-filter'),'refuted','change')`, `fire($('#result-filter'),'','change')`));
  report('open issue evidence', await time(`$('#asset-detail .close-panel')?.click()`, `$$('.candidate-link')[i%20].click()`));
  for (const [view, name] of [['repo', 'draw code map'], ['vuln', 'draw attack paths'], ['findings', 'draw issues map']]) {
    await page.goto(`#${view}`);
    if (size !== 'saved') await page.evaluate("[...document.querySelectorAll('#services button')].find(b=>b.textContent==='area 0')?.click()");
    if (view !== 'findings' && await page.evaluate("typeof layouts==='object'")) report(`${name} (first)`, await time('layouts.clear()', 'drawMap()'));
    report(name, await time('', 'drawMap()'));
  }
  if (await page.evaluate("typeof drawReplay==='function'")) { await page.goto('#replay?step=1'); report('replay step', await time('', "$$('.replay-steps button')[i%4].click();await settle()")); }
  if (page.errors.length) throw new Error(page.errors[0]);
} finally { await page.close(); }
process.exit();

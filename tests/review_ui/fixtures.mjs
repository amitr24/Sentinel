// Inert synthetic data for the offline review page. It describes no real code, system or weakness.
export const RESULTS = ['strongly_supported', 'inconclusive', 'refuted', 'not_analyzed', 'confirmed'];

const service = (index, areas) => (index % areas === areas - 1 ? 'Repository' : `area-${index % areas}`);
const hex = (index) => (index + 1).toString(16).padStart(12, '0').repeat(6).slice(0, 64);

export function syntheticRows(count, { areas = 3, warnings = 4 } = {}) {
  return Array.from({ length: count }, (_, index) => {
    const area = service(index, areas);
    const result = RESULTS[index % RESULTS.length];
    const file = `synthetic_${index}.py`;
    return {
      id: `candidate:${hex(index)}`,
      path: area === 'Repository' ? file : `services/${area}/${file}`,
      service: area,
      language: 'python',
      role: 'source_file',
      cwe: `CWE-${990000 + (index % 20)}`,
      name: `Synthetic weakness ${index % 20}`,
      hypothesis: `Synthetic hypothesis ${index} with <b>inert</b> & "markup". ${'Filler text. '.repeat(12)}`,
      // Two decimals, as in real scans, so large runs contain ties.
      priority: Math.round((0.99 - (0.9 * index) / count) * 100) / 100,
      candidate_status: 'potential',
      verification_status: result,
      high_evidence: result === 'strongly_supported',
      observed_evidence_count: 1 + (index % 3),
      source_sink_evidence_count: result === 'not_analyzed' ? 0 : 1 + (index % 4),
      preconditions: [`Synthetic precondition ${index}`, 'synthetic_condition_with_underscores'],
      coverage_warnings: [
        'Synthetic warning about this issue.',
        ...Array.from({ length: warnings - 1 }, (_, w) =>
          `[${w % areas === areas - 1 ? '(supporting)' : `services/area-${w % areas}`}] Synthetic area warning ${w}. ${'Filler text. '.repeat(8)}`),
      ],
      summary: result === 'not_analyzed' ? 'Not reviewed by Module II.' : `Synthetic review ${index}. ${'Filler text. '.repeat(20)}`,
    };
  });
}

export function summaryFor(rows) {
  const verification_statuses = {};
  for (const row of rows) verification_statuses[row.verification_status] = (verification_statuses[row.verification_status] || 0) + 1;
  return {
    source_artifact: 'synthetic.json',
    snapshot_id: 'synthetic-snapshot',
    commit_sha: '0'.repeat(40),
    module_one_candidates: rows.length,
    high_evidence_findings: rows.filter((row) => row.high_evidence).length,
    repository_assets: rows.length,
    repository_edges: 2,
    verification_statuses,
  };
}

function syntheticGraphs(rows, nodeCount) {
  const paths = rows.filter((row) => row.service === 'area-0').map((row) => row.path);
  while (paths.length < nodeCount) paths.push(`services/area-0/connected_${paths.length}.py`);
  const nodes = paths.slice(0, nodeCount).map((id) => ({ id, language: 'python' }));
  const link = (list, types) => list.flatMap((node, i) => [1, 2, 5]
    .filter((step) => i + step < list.length)
    .map((step, t) => ({ source: node.id, target: list[i + step].id, type: types[t % types.length] })));
  const roles = [['finding', 'CWE'], ['parent', 'CWE'], ['owasp', 'OWASP_API_RISK'], ['attack', 'CAPEC']];
  const entries = Array.from({ length: nodeCount }, (_, i) => {
    const [role, kind] = roles[i % 4];
    return { id: `${kind}-${990000 + i}`, label: `${kind}-${990000 + i}`, kind, role, name: `Synthetic entry ${i}`, description: 'Synthetic.' };
  });
  return {
    repo: { 'area-0': { nodes, edges: link(nodes, ['IMPORTS', 'CALLS_IN', 'READS']), total_files: nodeCount } },
    vuln: { nodes: entries, edges: link(entries, ['CHILD_OF', 'REFERENCES_WEAKNESS', 'EXPLOITS_WEAKNESS']) },
  };
}

// Store each warning once, as scripts/build_website_data.py does.
export function shareWarnings(summary, rows) {
  const table = [...new Set(rows.flatMap((row) => row.coverage_warnings))], position = new Map(table.map((item, index) => [item, index]));
  return [{ ...summary, coverage_warnings: table }, rows.map((row) => ({ ...row, coverage_warnings: row.coverage_warnings.map((item) => position.get(item)) }))];
}

export const dataFile = (summary, rows) =>
  `const scanSummary = ${JSON.stringify(summary)};\nconst moduleOneRows = ${JSON.stringify(rows)};\n`;

// Page data files for one synthetic run, as { file name: contents }.
export function syntheticSite(count, { graphNodes = 10, shared = false, ...options } = {}) {
  const rows = syntheticRows(count, options);
  const { repo, vuln } = syntheticGraphs(rows, graphNodes);
  const issues = rows.filter((row) => row.high_evidence).map((row) => ({
    ...row, status: row.verification_status, evidence_count: row.source_sink_evidence_count, finding_id: `finding-${row.id.slice(10, 22)}`, criticality: 'low',
  }));
  return {
    'assets-data.js': `const assetFindings = ${JSON.stringify(issues)};\n`,
    'module1-data.js': dataFile(...(shared ? shareWarnings(summaryFor(rows), rows) : [summaryFor(rows), rows])),
    'graphs-data.js': `const repoGraph = ${JSON.stringify(repo)};\nconst vulnGraph = ${JSON.stringify(vuln)};\n`,
  };
}

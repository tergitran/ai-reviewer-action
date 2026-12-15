#!/usr/bin/env node
// Combines the results of every check into one dated JSON report (security-report.json)
// and a short summary on the GitHub job page. Another tool or agent can read the JSON to build
// reports. Secret values are never included: Gitleaks runs with --redact and only the rule,
// file, line and commit are copied here.
import fs from 'fs';
import path from 'path';
import { pathToFileURL } from 'url';

export const SCHEMA_VERSION = 1;

const readJson = file => {
  try { return file && fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null; } catch { return null; }
};

const severityFromScore = score => {
  const n = Number(score);
  if (!Number.isFinite(n) || n <= 0) return null;
  return n >= 9 ? 'CRITICAL' : n >= 7 ? 'HIGH' : n >= 4 ? 'MEDIUM' : 'LOW';
};

/** Secrets: rule, file, line and commit for each finding. Never the secret itself. */
export function summarizeGitleaks(outcome, sarif) {
  if (outcome === 'skipped' || !outcome) return { status: 'skipped', findings: [] };
  const results = sarif?.runs?.[0]?.results || [];
  const findings = results.map(r => {
    const loc = r.locations?.[0]?.physicalLocation || {};
    const commit = r.partialFingerprints?.commitSha || null;
    const file = loc.artifactLocation?.uri || null;
    const line = loc.region?.startLine ?? null;
    return { rule: r.ruleId, file, line, commit, fingerprint: commit ? `${commit}:${file}:${r.ruleId}:${line}` : null };
  });
  if (outcome === 'success') return { status: 'pass', findings };
  if (findings.length) return { status: 'fail', findings };
  return { status: 'error', findings, note: 'Gitleaks failed without a results file. See the job log.' };
}

/** Dependencies: one entry per vulnerability per package, with CVE aliases, severity and fixed version. */
export function summarizeOsv({ mode, exitCode, osv }) {
  if (mode === 'off') return { status: 'off', mode, vulnerabilities: [] };
  if (exitCode == null || exitCode === '') return { status: 'skipped', mode, vulnerabilities: [] };
  const code = Number(exitCode);
  if (code === 128) return { status: 'no_lockfile', mode, vulnerabilities: [], note: 'No package-lock.json, yarn.lock, pnpm-lock.yaml or composer.lock found.' };
  if (code !== 0 && code !== 1) return { status: 'error', mode, vulnerabilities: [], note: `OSV-Scanner exit code ${code}.` };

  const vulnerabilities = [];
  const lockfiles = new Set();
  for (const result of osv?.results || []) {
    const lockfile = (result.source?.path || '').replace(/^\/src\/?/, '');
    lockfiles.add(lockfile);
    for (const pkg of result.packages || []) {
      const vulns = pkg.vulnerabilities || [];
      const groups = pkg.groups?.length ? pkg.groups : vulns.map(v => ({ ids: [v.id], aliases: [v.id, ...(v.aliases || [])] }));
      for (const group of groups) {
        const vuln = vulns.find(v => group.ids.includes(v.id)) || {};
        const fixedIn = [...new Set((vuln.affected || [])
          .filter(a => !a.package || a.package.name === pkg.package.name)
          .flatMap(a => a.ranges || []).flatMap(r => r.events || []).map(e => e.fixed).filter(Boolean))];
        const aliases = [...new Set([...(group.aliases || []), ...group.ids])];
        vulnerabilities.push({
          package: pkg.package.name,
          version: pkg.package.version,
          ecosystem: pkg.package.ecosystem,
          lockfile,
          id: vuln.id || group.ids[0],
          cve: aliases.filter(a => a.startsWith('CVE-')),
          aliases,
          severity: severityFromScore(group.max_severity) || vuln.database_specific?.severity || 'UNKNOWN',
          cvss: group.max_severity ? Number(group.max_severity) : null,
          summary: vuln.summary || null,
          fixedIn,
          url: `https://osv.dev/vulnerability/${vuln.id || group.ids[0]}`,
        });
      }
    }
  }
  const bySeverity = {};
  for (const v of vulnerabilities) bySeverity[v.severity] = (bySeverity[v.severity] || 0) + 1;
  const status = vulnerabilities.length ? (mode === 'block' ? 'fail' : 'warn') : 'pass';
  return { status, mode, lockfiles: [...lockfiles].filter(Boolean), counts: { total: vulnerabilities.length, bySeverity }, vulnerabilities };
}

export function summarizeAi(outcome, ai, gitleaksStatus) {
  if (!ai || outcome === 'skipped') {
    return {
      status: 'skipped',
      reason: gitleaksStatus === 'fail' ? 'Secrets were found, so the diff was not sent to the AI model.' : 'The AI review step did not run.',
    };
  }
  const passed = ai.status === 'pass' || ai.status === 'no_changes' || (ai.status === 'error' && ai.onError === 'warn');
  const status = ai.status === 'violations' ? 'fail' : ai.status === 'error' ? (passed ? 'warn' : 'error') : 'pass';
  const incomplete = Boolean(ai.diffCut || ai.filesNotReviewed?.length);
  const { status: result, ...details } = ai;
  return { ...details, status: incomplete && status === 'pass' ? 'warn' : status, result, incomplete };
}

export function overallResult(checks) {
  const statuses = Object.values(checks).map(c => c?.status);
  if (statuses.some(s => s === 'fail' || s === 'error')) return 'fail';
  if (statuses.some(s => s === 'warn')) return 'warn';
  return 'pass';
}

function githubContext(env) {
  const event = readJson(env.GITHUB_EVENT_PATH) || {};
  const pr = event.pull_request;
  const server = env.GITHUB_SERVER_URL || 'https://github.com';
  return {
    repository: env.GITHUB_REPOSITORY || null,
    event: env.GITHUB_EVENT_NAME || null,
    pullRequest: pr ? { number: pr.number, title: pr.title, url: pr.html_url, author: pr.user?.login || null } : null,
    baseRef: pr?.base?.ref || env.GITHUB_BASE_REF || null,
    baseSha: pr?.base?.sha || null,
    headRef: pr?.head?.ref || env.GITHUB_HEAD_REF || env.GITHUB_REF_NAME || null,
    headSha: pr?.head?.sha || env.GITHUB_SHA || null,
    runId: env.GITHUB_RUN_ID || null,
    runAttempt: env.GITHUB_RUN_ATTEMPT || null,
    runUrl: env.GITHUB_RUN_ID ? `${server}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}` : null,
    actionRef: env.ACTION_REF || null,
  };
}

export function buildReport(env = process.env, now = new Date()) {
  const dir = env.REPORT_DIR || '.';
  const secrets = summarizeGitleaks(env.GITLEAKS_OUTCOME, readJson(env.GITLEAKS_SARIF));
  const dependencies = summarizeOsv({ mode: env.OSV_MODE, exitCode: env.OSV_EXIT_CODE, osv: readJson(path.join(dir, 'osv.json')) });
  const aiReview = summarizeAi(env.AI_OUTCOME, readJson(path.join(dir, 'ai-review.json')), secrets.status);
  const inventory = readJson(path.join(dir, 'api-inventory.json'));
  const checks = { secrets, dependencies, aiReview };
  return {
    schemaVersion: SCHEMA_VERSION,
    generatedAt: now.toISOString(),
    result: overallResult(checks),
    ...githubContext(env),
    checks: {
      ...checks,
      apiInventory: inventory ? { status: 'info', ...inventory } : { status: env.INVENTORY_ENABLED === 'true' ? 'skipped' : 'off' },
    },
  };
}

export function markdownSummary(report) {
  const icon = { pass: '✅', warn: '⚠️', fail: '❌', error: '❌', skipped: '⏭️', off: '⏭️', no_lockfile: '⏭️', info: 'ℹ️' };
  const c = report.checks;
  const lines = [
    `## Security report: ${icon[report.result] || ''} ${report.result.toUpperCase()}`,
    '',
    `${report.generatedAt} · ${report.repository || ''}${report.pullRequest ? ` · PR #${report.pullRequest.number}` : ''} · \`${(report.headSha || '').slice(0, 7)}\``,
    '',
    '| Check | Result | Details |',
    '|---|---|---|',
    `| Secrets (Gitleaks) | ${icon[c.secrets.status] || ''} ${c.secrets.status} | ${c.secrets.findings.length} finding(s)${c.secrets.findings.length ? ': ' + c.secrets.findings.map(f => `${f.rule} in ${f.file}:${f.line}`).join(', ') : ''} |`,
    `| Dependencies (OSV) | ${icon[c.dependencies.status] || ''} ${c.dependencies.status} | ${c.dependencies.counts ? `${c.dependencies.counts.total} vulnerability(ies) ${JSON.stringify(c.dependencies.counts.bySeverity)}` : c.dependencies.note || ''} |`,
    `| AI review | ${icon[c.aiReview.status] || ''} ${c.aiReview.status} | ${c.aiReview.findings?.length ? c.aiReview.findings.length + ' finding(s)' : c.aiReview.reason || c.aiReview.error || c.aiReview.result || ''}${c.aiReview.incomplete ? ' (diff too large, partly reviewed)' : ''} |`,
    `| API inventory | ${icon[c.apiInventory.status] || ''} ${c.apiInventory.status} | ${c.apiInventory.summary ? `${c.apiInventory.summary.total} route(s), ${c.apiInventory.summary.authNotDetected} without detected auth${c.apiInventory.changes?.added ? `, ${c.apiInventory.changes.added.length} added, ${c.apiInventory.changes.removed.length} removed in this change` : ''}` : ''} |`,
  ];
  const vulns = c.dependencies.vulnerabilities || [];
  if (vulns.length) {
    lines.push('', '<details><summary>Vulnerable libraries</summary>', '', '| Package | Version | Severity | ID | Fixed in |', '|---|---|---|---|---|');
    for (const v of vulns) lines.push(`| ${v.package} | ${v.version} | ${v.severity} | [${v.cve[0] || v.id}](${v.url}) | ${v.fixedIn.join(', ') || '-'} |`);
    lines.push('', '</details>');
  }
  if (c.aiReview.findings?.length) {
    lines.push('', '<details><summary>AI review findings</summary>', '');
    for (const f of c.aiReview.findings) lines.push(`- ${f.file ? `\`${f.file}${f.line ? ':' + f.line : ''}\` ` : ''}${f.category ? `[${f.category}] ` : ''}${f.message}`);
    lines.push('', '</details>');
  }
  const added = c.apiInventory.changes?.added || [];
  if (added.length) {
    lines.push('', '<details><summary>API routes added in this change</summary>', '', '| Method | Path | Auth | File |', '|---|---|---|---|');
    for (const r of added) lines.push(`| ${r.method} | ${r.path} | ${r.auth} | ${r.file}:${r.line} |`);
    lines.push('', '</details>');
  }
  return lines.join('\n') + '\n';
}

function printVulnerabilities(deps) {
  if (!deps.vulnerabilities?.length) return;
  console.log(`\nVulnerable libraries (${deps.vulnerabilities.length}):`);
  for (const v of deps.vulnerabilities) {
    console.log(`  ${v.severity.padEnd(8)} ${`${v.package}@${v.version}`.padEnd(32)} ${(v.cve[0] || v.id).padEnd(20)} fixed in ${v.fixedIn.join(', ') || '-'}  (${v.lockfile})`);
  }
}

function main() {
  // --osv-table <osv.json>: print the vulnerable libraries as a table in the job log, then stop.
  const tableArg = process.argv.indexOf('--osv-table');
  if (tableArg >= 0) {
    printVulnerabilities(summarizeOsv({ mode: 'warn', exitCode: 1, osv: readJson(process.argv[tableArg + 1]) }));
    return;
  }
  const report = buildReport();
  const dir = process.env.REPORT_DIR || '.';
  fs.mkdirSync(dir, { recursive: true });
  const out = path.join(dir, 'security-report.json');
  fs.writeFileSync(out, JSON.stringify(report, null, 2));
  console.log(`📝 Security report written to ${out} (result: ${report.result}).`);
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, markdownSummary(report));
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    main();
  } catch (err) {
    console.warn(`⚠️ Could not build the security report: ${err.message}`);
  }
}

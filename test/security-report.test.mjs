// Run with: node --test test/*.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizeGitleaks, summarizeOsv, summarizeAi, overallResult } from '../security-report.mjs';

test('Gitleaks findings keep rule, file, line and commit, never the secret or author', () => {
  const sarif = { runs: [{ results: [{
    ruleId: 'aws-access-token', message: { text: 'REDACTED' },
    locations: [{ physicalLocation: { artifactLocation: { uri: '.env' }, region: { startLine: 5, snippet: { text: 'REDACTED' } } } }],
    partialFingerprints: { commitSha: 'abc123', email: 'dev@example.com', author: 'Dev' },
  }] }] };
  const s = summarizeGitleaks('failure', sarif);
  assert.equal(s.status, 'fail');
  assert.deepEqual(s.findings, [{ rule: 'aws-access-token', file: '.env', line: 5, commit: 'abc123', fingerprint: 'abc123:.env:aws-access-token:5' }]);
  assert.doesNotMatch(JSON.stringify(s), /example\.com|REDACTED|Dev/);
  assert.equal(summarizeGitleaks('failure', null).status, 'error');
});

test('OSV results become one entry per vulnerability with CVE, severity and fixed version', () => {
  const osv = { results: [{ source: { path: '/src/composer.lock' }, packages: [{
    package: { name: 'guzzlehttp/guzzle', version: '6.5.0', ecosystem: 'Packagist' },
    groups: [{ ids: ['GHSA-1'], aliases: ['CVE-2022-1', 'GHSA-1'], max_severity: '7.5' }],
    vulnerabilities: [{ id: 'GHSA-1', summary: 'Cookie leak', affected: [{ package: { name: 'guzzlehttp/guzzle' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '6.5.8' }] }] }] }],
  }] }] };
  const s = summarizeOsv({ mode: 'block', exitCode: '1', osv });
  assert.equal(s.status, 'fail');
  assert.deepEqual(s.lockfiles, ['composer.lock']);
  assert.equal(s.vulnerabilities[0].severity, 'HIGH');
  assert.deepEqual(s.vulnerabilities[0].cve, ['CVE-2022-1']);
  assert.deepEqual(s.vulnerabilities[0].fixedIn, ['6.5.8']);
  assert.equal(summarizeOsv({ mode: 'warn', exitCode: '128' }).status, 'no_lockfile');
  assert.equal(summarizeOsv({ mode: 'off' }).status, 'off');
});

test('overall result: any failure fails, warnings warn, AI skipped after secrets', () => {
  const ai = summarizeAi('skipped', null, 'fail');
  assert.equal(ai.status, 'skipped');
  assert.match(ai.reason, /not sent/);
  assert.equal(summarizeAi('failure', { status: 'violations', findings: [{}] }).status, 'fail');
  assert.equal(summarizeAi('success', { status: 'error', onError: 'warn' }).status, 'warn');
  assert.equal(summarizeAi('success', { status: 'pass', diffCut: 'big.js', filesNotReviewed: [] }).status, 'warn');
  assert.equal(overallResult({ a: { status: 'pass' }, b: { status: 'warn' } }), 'warn');
  assert.equal(overallResult({ a: { status: 'error' }, b: { status: 'warn' } }), 'fail');
  assert.equal(overallResult({ a: { status: 'pass' }, b: { status: 'no_lockfile' } }), 'pass');
});

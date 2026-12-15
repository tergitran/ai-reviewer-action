// Run with: node --test test/ai-review.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { splitDiffByFile, isExcludedFile, packFiles, parseVerdict, buildUserMessage, requestReview } from '../ai-review.mjs';

const fileDiff = (p, body) => `diff --git a/${p} b/${p}\n--- a/${p}\n+++ b/${p}\n@@ -1 +1 @@\n${body}\n`;

test('lines that mention images, fonts or .svg are still reviewed', () => {
  const diff = fileDiff('src/gallery.js', '+db.query("SELECT * FROM t WHERE tag = \'" + req.query.images + "\'")');
  const files = splitDiffByFile(diff).filter(f => !isExcludedFile(f.path));
  assert.equal(files.length, 1);
  assert.match(files[0].text, /req\.query\.images/);
});

test('whole lockfiles, assets and minified files are excluded; code is kept', () => {
  for (const p of ['package-lock.json', 'web/yarn.lock', 'pnpm-lock.yaml', 'composer.lock', 'public/logo.svg', 'fonts/a.woff2', 'dist/app.min.js', 'app.js.map']) {
    assert.equal(isExcludedFile(p), true, p);
  }
  for (const p of ['src/images.js', 'app/Http/Controllers/FontController.php', 'resources/views/svg-icon.blade.php', 'package.json']) {
    assert.equal(isExcludedFile(p), false, p);
  }
});

test('a large file is cut and later files are listed as not reviewed', () => {
  const files = [
    { path: 'src/a.js', text: 'a'.repeat(1000) },
    { path: 'src/big.js', text: 'b'.repeat(5000) },
    { path: 'src/c.js', text: 'c'.repeat(10) },
  ];
  const pack = packFiles(files, 3000);
  assert.deepEqual(pack.included, ['src/a.js']);
  assert.equal(pack.cutFile, 'src/big.js');
  assert.deepEqual(pack.omitted, ['src/c.js']);
  const message = buildUserMessage(pack);
  assert.match(message, /incomplete/);
  assert.match(message, /src\/c\.js/);
});

test('a small diff is sent whole without an incomplete note', () => {
  const pack = packFiles([{ path: 'src/a.js', text: 'x\n' }], 40000);
  assert.equal(pack.cutFile, null);
  assert.doesNotMatch(buildUserMessage(pack), /incomplete/);
});

test('verdicts tolerate markdown and leading text; unclear answers are unknown', () => {
  assert.equal(parseVerdict('VIOLATIONS_FOUND:\n- x'), 'violations');
  assert.equal(parseVerdict('**VIOLATIONS_FOUND:**\n- x'), 'violations');
  assert.equal(parseVerdict('Here is my review.\nVIOLATIONS_FOUND:\n- x'), 'violations');
  assert.equal(parseVerdict('ALL_CLEAR'), 'clear');
  assert.equal(parseVerdict('`ALL_CLEAR`'), 'clear');
  assert.equal(parseVerdict(''), 'unknown');
  assert.equal(parseVerdict('The code looks mostly fine.'), 'unknown');
});

const reply = (status, body = {}) => ({ ok: status < 400, status, statusText: '', headers: { get: () => null }, json: async () => body });
const ok = text => reply(200, { choices: [{ message: { content: text } }] });
const noSleep = async () => {};
const quiet = () => {};

test('rate limits are retried, then the answer is used', async () => {
  const replies = [reply(429), reply(503), ok('ALL_CLEAR')];
  const text = await requestReview({ apiKey: 'k', model: 'm', userMessage: 'd', retries: 3, fetchImpl: async () => replies.shift(), sleep: noSleep, log: quiet });
  assert.equal(text, 'ALL_CLEAR');
});

test('the request fails after the last retry instead of passing', async () => {
  await assert.rejects(
    requestReview({ apiKey: 'k', model: 'm', userMessage: 'd', retries: 2, fetchImpl: async () => reply(429), sleep: noSleep, log: quiet }),
    /429/,
  );
});

test('a wrong API key (401) fails at once without retrying', async () => {
  let calls = 0;
  await assert.rejects(
    requestReview({ apiKey: 'bad', model: 'm', userMessage: 'd', retries: 3, fetchImpl: async () => { calls++; return reply(401); }, sleep: noSleep, log: quiet }),
    /401/,
  );
  assert.equal(calls, 1);
});

test('an empty answer is retried and then fails', async () => {
  await assert.rejects(
    requestReview({ apiKey: 'k', model: 'm', userMessage: 'd', retries: 2, fetchImpl: async () => ok(''), sleep: noSleep, log: quiet }),
    /empty/,
  );
});

test('findings are parsed into file, line, category and message', async () => {
  const { parseFindings } = await import('../ai-review.mjs');
  const findings = parseFindings([
    '- src/db.js:12 - [SQL injection] user input concatenated into a query',
    '* **app/Http/Controllers/UserController.php** - [Access control] no ownership check',
    '- Missing rate limit on login',
  ].join('\n'));
  assert.deepEqual(findings[0], { file: 'src/db.js', line: 12, category: 'SQL injection', message: 'user input concatenated into a query' });
  assert.equal(findings[1].file, 'app/Http/Controllers/UserController.php');
  assert.equal(findings[1].line, null);
  assert.deepEqual(findings[2], { file: null, line: null, category: null, message: 'Missing rate limit on login' });
});

test('an answer that starts but never finishes is cut off by the deadline and retried', async () => {
  const { requestReview } = await import('../ai-review.mjs');
  let calls = 0;
  const stalled = async () => { calls++; return { ok: true, status: 200, json: () => new Promise(() => {}) }; };
  const started = Date.now();
  await assert.rejects(
    requestReview({ apiKey: 'k', model: 'm', userMessage: 'x', retries: 2, fetchImpl: stalled, sleep: async () => {}, log: () => {}, timeoutMs: 50 }),
    /no complete answer within/,
  );
  assert.equal(calls, 2);
  assert.ok(Date.now() - started < 2000);
});

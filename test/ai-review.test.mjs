// Run with: node --test test/ai-review.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { splitDiffByFile, isExcludedFile, packFiles, parseVerdict, buildUserMessage, requestReview, reviewSettings } from '../ai-review.mjs';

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

test('settings: Claude API key and model, ANTHROPIC_MODEL overrides the default', () => {
  assert.deepEqual(reviewSettings({}), { apiKey: undefined, model: 'claude-sonnet-5-5' });
  assert.equal(reviewSettings({ ANTHROPIC_API_KEY: 'k' }).apiKey, 'k');
  assert.equal(reviewSettings({ ANTHROPIC_MODEL: 'claude-opus-5-5' }).model, 'claude-opus-5-5');
  assert.equal(reviewSettings({ ANTHROPIC_MODEL: '  ' }).model, 'claude-sonnet-5-5');
});

function fakeClaude(response) {
  const calls = [];
  return { calls, beta: { messages: { create: async params => { calls.push(params); return response; } } } };
}

test('Claude API: text blocks are joined, thinking is ignored, usage is reported', async () => {
  const client = fakeClaude({
    model: 'claude-sonnet-5-5', stop_reason: 'end_turn', usage: { input_tokens: 1200, output_tokens: 340 },
    content: [{ type: 'thinking', thinking: '' }, { type: 'text', text: 'VIOLATIONS_FOUND:\n- a.js:3 - [Injection] SQL built from input' }],
  });
  let usage;
  const text = await requestReview({ model: 'claude-sonnet-5-5', userMessage: 'diff', client, onUsage: u => { usage = u; } });
  assert.match(text, /^VIOLATIONS_FOUND:/);
  assert.deepEqual(usage, { servedBy: 'claude-sonnet-5-5', inputTokens: 1200, outputTokens: 340 });
  const params = client.calls[0];
  assert.equal(params.fallbacks, 'default');
  assert.deepEqual(params.betas, ['server-side-fallback-2026-07-01']);
  assert.match(params.system, /senior security engineer/);
  assert.equal(params.temperature, undefined);
});

test('Claude API: a refusal fails the review instead of passing', async () => {
  const client = fakeClaude({
    model: 'claude-sonnet-5-5', stop_reason: 'refusal', stop_details: { type: 'refusal', category: 'cyber' },
    usage: { input_tokens: 10, output_tokens: 0 }, content: [],
  });
  await assert.rejects(requestReview({ model: 'm', userMessage: 'diff', client }), /declined.*cyber/);
});

test('Claude API: an empty answer fails', async () => {
  const client = fakeClaude({ model: 'm', stop_reason: 'max_tokens', usage: {}, content: [{ type: 'thinking', thinking: '' }] });
  await assert.rejects(requestReview({ model: 'm', userMessage: 'diff', client }), /no answer \(stop reason: max_tokens\)/);
});

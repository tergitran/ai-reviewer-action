#!/usr/bin/env node
// API inventory (OWASP API9: Improper Inventory Management).
// Lists the HTTP routes declared in the code by reading source files. The code is never run.
// Supports Express-style routers (Express, Router, Fastify, Hono), Next.js route handlers and
// pages/api, Laravel route files, and OpenAPI/Swagger specs (to flag routes missing from the spec).
//
// Usage: node api-inventory.mjs [--base <git ref>] [--out <file.json>] [dir]
//   --base  also list routes added or removed compared with that git ref (for example origin/main)
//   --out   write the JSON result to this file (default: print it)
import { execFileSync } from 'child_process';
import fs from 'fs';
import path from 'path';
import { pathToFileURL } from 'url';

const SKIP_DIRS = new Set(['node_modules', 'vendor', '.git', 'dist', 'build', '.next', 'out', 'coverage', 'storage', 'public', 'bootstrap/cache']);
const JS_FILE = /\.(c|m)?(j|t)sx?$/i;
const TEST_FILE = /(^|\/)(test|tests|__tests__|spec|e2e|cypress)\/|\.(test|spec)\.(c|m)?(j|t)sx?$/i;
const SPEC_FILE = /(^|\/)(openapi|swagger)[^/]*\.(json|ya?ml)$|\.openapi\.(json|ya?ml)$/i;
const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'all'];
// Middleware names that suggest the route checks who the caller is.
const AUTH_NAME = /auth|jwt|passport|protect|guard|verify|session|require(login|user|admin|role)|is_?admin|is_?logged|admin|role|permission|acl|sanctum|\bcan[:(]|signed|verified/i;

// -------------------------------------------------------------------
// File access: the working tree, or a git revision (for --base)
// -------------------------------------------------------------------
export function workingTreeSource(root) {
  const files = [];
  const walk = dir => {
    for (const entry of fs.readdirSync(path.join(root, dir), { withFileTypes: true })) {
      const rel = dir ? `${dir}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name) && !SKIP_DIRS.has(rel)) walk(rel);
      } else files.push(rel);
    }
  };
  walk('');
  return { files, read: rel => fs.readFileSync(path.join(root, rel), 'utf8') };
}

export function gitSource(root, ref) {
  const files = execFileSync('git', ['ls-tree', '-r', '--name-only', ref], { cwd: root, maxBuffer: 64 * 1024 * 1024 })
    .toString().split('\n').filter(Boolean)
    .filter(f => !f.split('/').some((part, i, all) => SKIP_DIRS.has(part) && i < all.length - 1));
  return { files, read: rel => execFileSync('git', ['show', `${ref}:${rel}`], { cwd: root, maxBuffer: 64 * 1024 * 1024 }).toString() };
}

// -------------------------------------------------------------------
// Helpers
// -------------------------------------------------------------------
const lineAt = (text, index) => text.slice(0, index).split('\n').length;
const joinPath = (...parts) => {
  const joined = parts.filter(p => p && p !== '/').map(p => p.replace(/^\/+|\/+$/g, '')).filter(Boolean).join('/');
  return '/' + joined;
};
const authFrom = names => (names.some(n => AUTH_NAME.test(n)) ? 'middleware' : 'not-detected');
/** Same route whatever the parameter syntax: /users/:id, /users/{id}, /users/[id] all become /users/{}. */
export const normalizePath = p => joinPath(p).replace(/:[\w]+\??|\{[^}]*\}|\[\.{0,3}[^\]]*\]/g, '{}').toLowerCase();

/** Remove comments but keep line numbers, so commented-out routes are not listed. */
function stripComments(text, php = false) {
  const pattern = php
    ? /(['"])(?:\\.|(?!\1)[^\\\n])*\1|\/\*[\s\S]*?\*\/|(?:\/\/|#(?!\[)).*$/gm
    : /(['"`])(?:\\.|(?!\1)[^\\])*?\1|\/\*[\s\S]*?\*\/|\/\/.*$/gm;
  return text.replace(pattern, m => (/^['"`]/.test(m) ? m : m.replace(/[^\n]/g, ' ')));
}

// -------------------------------------------------------------------
// Express-style routers
// -------------------------------------------------------------------
function resolveImport(fromFile, spec, fileSet) {
  const base = path.posix.join(path.posix.dirname(fromFile), spec);
  for (const candidate of [base, ...['.js', '.ts', '.mjs', '.cjs'].map(e => base + e), ...['index.js', 'index.ts'].map(i => `${base}/${i}`)]) {
    if (fileSet.has(candidate)) return candidate;
  }
  return null;
}

/** Names of middleware in a route's argument list, leaving out the final handler. */
function middlewareNames(argsText, lastIsHandler = true) {
  const cut = argsText.search(/\basync\b|\bfunction\b|\(\s*(req|ctx|request|c)\b|\(\s*\)|\b(req|ctx|c)\s*=>/);
  const head = cut >= 0 ? argsText.slice(0, cut) : argsText;
  const names = [...head.matchAll(/[A-Za-z_$][\w$.]*(?=\s*(\(|\)|,|\]|$))/g)].map(m => m[0])
    .filter(n => !['true', 'false', 'null', 'undefined', 'new'].includes(n));
  return cut >= 0 || !lastIsHandler ? names : names.slice(0, -1);
}

export function scanExpress(source) {
  const fileSet = new Set(source.files);
  const jsFiles = source.files.filter(f => JS_FILE.test(f) && !TEST_FILE.test(f) && !/\.d\.ts$/.test(f));
  const perFile = new Map();
  for (const file of jsFiles) {
    let raw;
    try { raw = source.read(file); } catch { continue; }
    if (!/\.(get|post|put|patch|delete|all|use|route)\s*\(/.test(raw)) continue;
    const text = stripComments(raw);
    const imports = new Map();
    for (const m of text.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"](\.[^'"]+)['"]\s*\)/g)) imports.set(m[1], m[2]);
    for (const m of text.matchAll(/import\s+(\w+)(?:\s*,\s*\{[^}]*\})?\s+from\s+['"](\.[^'"]+)['"]/g)) imports.set(m[1], m[2]);

    // Path-less use() calls, e.g. router.use(requireAuth): they apply to routes declared after them.
    const globalUse = [];
    for (const m of text.matchAll(/\b(\w+)\.use\(\s*(?!['"`])([^;\n]*)/g)) {
      globalUse.push({ line: lineAt(text, m.index), names: middlewareNames(m[2], false) });
    }
    const inheritedAt = line => globalUse.filter(u => u.line < line).flatMap(u => u.names);

    const routes = [];
    const methodGroup = HTTP_METHODS.join('|');
    const direct = new RegExp(`\\b(\\w+)\\.(${methodGroup})\\(\\s*(['"\`])(\\/[^'"\`$]*|\\*)\\3\\s*(,[^\\n]*)?`, 'g');
    for (const m of text.matchAll(direct)) {
      const line = lineAt(text, m.index);
      const own = middlewareNames((m[5] || '').replace(/^,/, ''));
      routes.push({ method: m[2].toUpperCase(), localPath: m[4], line, middleware: [...inheritedAt(line), ...own] });
    }
    // router.route('/x').get(...).post(...)
    for (const m of text.matchAll(/\b\w+\.route\(\s*(['"`])(\/[^'"`$]*)\1\s*\)((?:\s*\.\s*\w+\([^]*?\)(?=\s*\.|\s*;|\s*$))+)/gm)) {
      const line = lineAt(text, m.index);
      for (const c of m[3].matchAll(new RegExp(`\\.(${methodGroup})\\(((?:[^()]|\\([^()]*\\))*)\\)`, 'g'))) {
        routes.push({ method: c[1].toUpperCase(), localPath: m[2], line, middleware: [...inheritedAt(line), ...middlewareNames(c[2])] });
      }
    }

    const mounts = [];
    for (const m of text.matchAll(/\b\w+\.(?:use|register)\(\s*(['"`])(\/[^'"`$]*)\1\s*,([^\n]*)/g)) {
      const args = m[3];
      const req = args.match(/require\(\s*['"](\.[^'"]+)['"]\s*\)/);
      const ids = [...args.matchAll(/[A-Za-z_$][\w$]*/g)].map(x => x[0]).filter(n => imports.has(n));
      const spec = req ? req[1] : ids.length ? imports.get(ids[ids.length - 1]) : null;
      const target = spec ? resolveImport(file, spec, fileSet) : null;
      const line = lineAt(text, m.index);
      if (target) mounts.push({ prefix: m[2], target, middleware: [...inheritedAt(line), ...middlewareNames(args.replace(/require\([^)]*\)/, 'x') )] });
    }
    perFile.set(file, { routes, mounts });
  }

  // Work out the URL prefix of each router file from the files that mount it.
  const mountsInto = new Map();
  for (const [file, info] of perFile) {
    for (const mount of info.mounts) {
      if (!mountsInto.has(mount.target)) mountsInto.set(mount.target, []);
      mountsInto.get(mount.target).push({ from: file, ...mount });
    }
  }
  const prefixesFor = (file, depth = 0) => {
    const incoming = mountsInto.get(file);
    if (!incoming || depth > 5) return [{ prefix: '', middleware: [] }];
    return incoming.flatMap(m => prefixesFor(m.from, depth + 1).map(p => ({
      prefix: joinPath(p.prefix, m.prefix), middleware: [...p.middleware, ...m.middleware],
    })));
  };

  const result = [];
  for (const [file, info] of perFile) {
    for (const route of info.routes) {
      for (const p of prefixesFor(file)) {
        const middleware = [...new Set([...p.middleware, ...route.middleware])];
        result.push({
          method: route.method, path: joinPath(p.prefix, route.localPath), file, line: route.line,
          framework: 'express', middleware, auth: authFrom(middleware),
        });
      }
    }
  }
  return result;
}

// Plain Node.js http servers: if (url.pathname === '/x') / if (req.url === '/x' && req.method === 'POST')
export function scanNodeHttp(source) {
  const result = [];
  for (const file of source.files.filter(f => JS_FILE.test(f) && !TEST_FILE.test(f))) {
    let raw;
    try { raw = source.read(file); } catch { continue; }
    if (!/createServer\s*\(/.test(raw)) continue;
    const text = stripComments(raw);
    for (const m of text.matchAll(/\b(?:pathname|req\.url|request\.url)\s*===?\s*(['"`])(\/[^'"`]*)\1([^\n{]*)/g)) {
      const method = (m[3].match(/method\s*===?\s*['"](\w+)['"]/) || [])[1];
      result.push({ method: method ? method.toUpperCase() : 'ANY', path: m[2], file, line: lineAt(text, m.index), framework: 'node-http', middleware: [], auth: 'not-detected' });
    }
  }
  return result;
}

// -------------------------------------------------------------------
// Next.js: app/**/route.(js|ts) and pages/api/**
// -------------------------------------------------------------------
export function scanNext(source) {
  const result = [];
  const toUrl = segments => joinPath(...segments.filter(s => !/^\(.*\)$/.test(s) && !s.startsWith('@')));
  const authInFile = text => (/getServerSession|auth\(\)|getToken|currentUser|clerk|verifyJwt|jwtVerify|requireAuth|withAuth/i.test(text) ? 'in-handler' : 'not-detected');
  for (const file of source.files) {
    const app = file.match(/(?:^|\/)(?:src\/)?app\/(.*?)\/?route\.(?:c|m)?(?:j|t)sx?$/);
    const pages = file.match(/(?:^|\/)(?:src\/)?pages\/(api\/.*)\.(?:c|m)?(?:j|t)sx?$/);
    if (!app && !pages) continue;
    let text;
    try { text = stripComments(source.read(file)); } catch { continue; }
    if (app) {
      const url = toUrl(app[1].split('/'));
      for (const m of text.matchAll(/export\s+(?:async\s+)?(?:function\s+|const\s+)(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b/g)) {
        result.push({ method: m[1], path: url, file, line: lineAt(text, m.index), framework: 'nextjs', middleware: [], auth: authInFile(text) });
      }
    } else {
      const url = toUrl(pages[1].replace(/\/index$/, '').split('/'));
      result.push({ method: 'ANY', path: url, file, line: 1, framework: 'nextjs', middleware: [], auth: authInFile(text) });
    }
  }
  return result;
}

// -------------------------------------------------------------------
// Laravel: routes/*.php
// -------------------------------------------------------------------
const quoted = s => [...(s || '').matchAll(/(['"])(.*?)\1/g)].map(m => m[2]);

function chainAttributes(chain) {
  const prefix = (chain.match(/(?:->|::)prefix\(\s*(['"])(.*?)\1/) || chain.match(/['"]prefix['"]\s*=>\s*(['"])(.*?)\1/) || [])[2] || '';
  const middleware = [];
  for (const m of chain.matchAll(/(?:->|::)middleware\(\s*(\[[^\]]*\]|(['"]).*?\2)/g)) middleware.push(...quoted(m[1]));
  const arr = chain.match(/['"]middleware['"]\s*=>\s*(\[[^\]]*\]|(['"]).*?\2)/);
  if (arr) middleware.push(...quoted(arr[1]));
  const without = [];
  for (const m of chain.matchAll(/->withoutMiddleware\(\s*(\[[^\]]*\]|(['"]).*?\2)/g)) without.push(...quoted(m[1]));
  return { prefix, middleware, without };
}

function laravelRoutesInStatement(chain) {
  const routes = [];
  const verb = chain.match(/(?:Route::|->)(get|post|put|patch|delete|options|any)\(\s*(['"])(.*?)\2/);
  if (verb) routes.push({ method: verb[1] === 'any' ? 'ANY' : verb[1].toUpperCase(), path: verb[3] });
  const match = chain.match(/(?:Route::|->)match\(\s*\[([^\]]*)\]\s*,\s*(['"])(.*?)\2/);
  if (match) routes.push({ method: quoted(match[1]).map(s => s.toUpperCase()).join('|'), path: match[3] });
  const simple = chain.match(/(?:Route::|->)(view|redirect|permanentRedirect)\(\s*(['"])(.*?)\2/);
  if (simple) routes.push({ method: 'GET', path: simple[3] });
  const resource = chain.match(/(?:Route::|->)(apiResource|resource)\(\s*(['"])(.*?)\2/);
  if (resource) {
    const name = resource[3];
    const param = `{${name.split('.').pop().replace(/s$/, '').replace(/[^\w]/g, '_')}}`;
    const nested = name.split('.').map((seg, i, all) => (i < all.length - 1 ? `${seg}/{${seg.replace(/s$/, '')}}` : seg)).join('/');
    let actions = [
      ['index', 'GET', nested], ['create', 'GET', `${nested}/create`], ['store', 'POST', nested],
      ['show', 'GET', `${nested}/${param}`], ['edit', 'GET', `${nested}/${param}/edit`],
      ['update', 'PUT|PATCH', `${nested}/${param}`], ['destroy', 'DELETE', `${nested}/${param}`],
    ];
    if (resource[1] === 'apiResource') actions = actions.filter(a => a[0] !== 'create' && a[0] !== 'edit');
    const only = chain.match(/->only\(\s*(\[[^\]]*\]|(['"]).*?\2)/);
    const except = chain.match(/->except\(\s*(\[[^\]]*\]|(['"]).*?\2)/);
    if (only) actions = actions.filter(a => quoted(only[1]).includes(a[0]));
    if (except) actions = actions.filter(a => !quoted(except[1]).includes(a[0]));
    for (const a of actions) routes.push({ method: a[1], path: a[2] });
  }
  return routes;
}

export function scanLaravelFile(file, raw) {
  const text = stripComments(raw, true);
  const filePrefix = /(^|\/)routes\/api\.php$/.test(file) ? 'api' : '';
  const result = [];
  const stack = []; // open Route groups: { depth, prefix, middleware, without }
  let depth = 0;
  let i = 0;
  const skipString = j => {
    const q = text[j];
    let k = j + 1;
    while (k < text.length && text[k] !== q) k += text[k] === '\\' ? 2 : 1;
    return k + 1;
  };
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"' || ch === "'") { i = skipString(i); continue; }
    if (ch === '{') { depth++; i++; continue; }
    if (ch === '}') {
      depth--;
      while (stack.length && stack[stack.length - 1].depth > depth) stack.pop();
      i++; continue;
    }
    if (!text.startsWith('Route::', i)) { i++; continue; }

    // Read the whole statement: up to ";" at bracket depth 0, or up to the "{" that opens a group body.
    const start = i;
    let parens = 0;
    let j = i;
    let opensGroup = false;
    while (j < text.length) {
      const c = text[j];
      if (c === '"' || c === "'") { j = skipString(j); continue; }
      if (c === '(' || c === '[') parens++;
      else if (c === ')' || c === ']') parens--;
      else if (c === ';' && parens <= 0) break;
      else if (c === '{' && parens > 0) { opensGroup = true; break; }
      j++;
    }
    const chain = text.slice(start, j);
    const line = lineAt(text, start);
    const inherited = stack.reduce((acc, g) => ({
      prefix: joinPath(acc.prefix, g.prefix),
      middleware: [...acc.middleware, ...g.middleware].filter(m => !g.without.includes(m)),
    }), { prefix: filePrefix, middleware: [] });

    if (opensGroup && /(?:->|::)group\(/.test(chain)) {
      const attrs = chainAttributes(chain);
      depth++;
      stack.push({ depth, ...attrs });
      i = j + 1;
      continue;
    }
    const own = chainAttributes(chain);
    for (const r of laravelRoutesInStatement(chain)) {
      const middleware = [...new Set([...inherited.middleware, ...own.middleware])].filter(m => !own.without.includes(m));
      result.push({ method: r.method, path: joinPath(inherited.prefix, own.prefix, r.path), file, line, framework: 'laravel', middleware, auth: authFrom(middleware) });
    }
    if (opensGroup) { depth++; i = j + 1; continue; } // a closure route body, e.g. Route::get('/x', function () { ... })
    i = j + 1;
  }
  return result;
}

export function scanLaravel(source) {
  return source.files
    .filter(f => /(^|\/)routes\/[^/]+\.php$/.test(f) && !/(^|\/)routes\/(console|channels)\.php$/.test(f))
    .flatMap(f => {
      try { return scanLaravelFile(f, source.read(f)); } catch { return []; }
    });
}

// -------------------------------------------------------------------
// OpenAPI / Swagger specs
// -------------------------------------------------------------------
export function scanSpecs(source) {
  const specs = [];
  for (const file of source.files.filter(f => SPEC_FILE.test(f) && !TEST_FILE.test(f))) {
    let text;
    try { text = source.read(file); } catch { continue; }
    const paths = new Set();
    if (/\.json$/i.test(file)) {
      try { Object.keys(JSON.parse(text).paths || {}).forEach(p => paths.add(normalizePath(p))); } catch { /* not valid JSON */ }
    } else {
      const block = text.split(/^paths:\s*$/m)[1] || '';
      for (const m of block.split(/^\S/m)[0].matchAll(/^ {1,4}['"]?(\/[^'":\s]*)['"]?\s*:\s*$/gm)) paths.add(normalizePath(m[1]));
    }
    specs.push({ file, paths });
  }
  return specs;
}

// -------------------------------------------------------------------
// Inventory
// -------------------------------------------------------------------
export function buildInventory(source) {
  const routes = [...scanExpress(source), ...scanNodeHttp(source), ...scanNext(source), ...scanLaravel(source)];
  const specs = scanSpecs(source);
  const documented = new Set(specs.flatMap(s => [...s.paths]));
  const seen = new Set();
  const unique = [];
  for (const r of routes) {
    const key = `${r.method} ${r.path} ${r.file}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(specs.length ? { ...r, inSpec: documented.has(normalizePath(r.path)) } : r);
  }
  unique.sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
  return { routes: unique, specFiles: specs.map(s => s.file) };
}

const routeKey = r => `${r.method} ${normalizePath(r.path)}`;

export function compareInventories(base, head) {
  const baseKeys = new Set(base.routes.map(routeKey));
  const headKeys = new Set(head.routes.map(routeKey));
  return {
    added: head.routes.filter(r => !baseKeys.has(routeKey(r))),
    removed: base.routes.filter(r => !headKeys.has(routeKey(r))).map(({ method, path: p, file }) => ({ method, path: p, file })),
  };
}

function summarize(inventory) {
  const frameworks = [...new Set(inventory.routes.map(r => r.framework))];
  return {
    frameworks,
    total: inventory.routes.length,
    authNotDetected: inventory.routes.filter(r => r.auth === 'not-detected').length,
    notInSpec: inventory.specFiles.length ? inventory.routes.filter(r => r.inSpec === false).length : null,
  };
}

function main() {
  const args = process.argv.slice(2);
  const opt = name => { const i = args.indexOf(name); return i >= 0 ? args.splice(i, 2)[1] : null; };
  const base = opt('--base');
  const out = opt('--out');
  const root = path.resolve(args[0] || '.');

  const head = buildInventory(workingTreeSource(root));
  const report = {
    generatedAt: new Date().toISOString(),
    method: 'static scan of source files (code is not run)',
    summary: summarize(head),
    specFiles: head.specFiles,
    routes: head.routes,
  };
  if (base) {
    try {
      const changes = compareInventories(buildInventory(gitSource(root, base)), head);
      report.changes = { base, added: changes.added, removed: changes.removed };
    } catch (err) {
      report.changes = { base, error: `Could not read ${base}: ${err.message.split('\n')[0]}` };
    }
  }

  const s = report.summary;
  console.log(`📋 API inventory: ${s.total} route(s)${s.frameworks.length ? ` (${s.frameworks.join(', ')})` : ''}; ` +
    `${s.authNotDetected} without detected auth middleware` +
    (s.notInSpec != null ? `; ${s.notInSpec} not in the OpenAPI spec` : '') + '.');
  for (const r of report.routes) {
    console.log(`  ${r.method.padEnd(9)} ${r.path.padEnd(40)} ${r.auth === 'not-detected' ? 'no auth found' : 'auth'.padEnd(13)}  ${r.file}:${r.line}`);
  }
  if (report.changes?.added?.length || report.changes?.removed?.length) {
    console.log(`  Compared with ${base}: ${report.changes.added.length} added, ${report.changes.removed.length} removed.`);
    for (const r of report.changes.added) console.log(`  + ${r.method} ${r.path} (${r.file}:${r.line})`);
    for (const r of report.changes.removed) console.log(`  - ${r.method} ${r.path} (${r.file})`);
  }
  if (out) {
    fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
    fs.writeFileSync(out, JSON.stringify(report, null, 2));
  } else if (!process.env.GITHUB_ACTIONS) {
    console.log(JSON.stringify(report, null, 2));
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    main();
  } catch (err) {
    // The inventory is informational: never fail the job because of it.
    console.warn(`⚠️ API inventory failed: ${err.message}`);
  }
}

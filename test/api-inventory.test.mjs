// Run with: node --test test/
import test from 'node:test';
import assert from 'node:assert/strict';
import { buildInventory, compareInventories, scanLaravelFile, normalizePath } from '../api-inventory.mjs';

const memory = files => ({ files: Object.keys(files), read: f => files[f] });
const find = (routes, method, p) => routes.find(r => r.method === method && r.path === p);

test('Express: mounted routers get their prefix and inherit auth middleware', () => {
  const { routes } = buildInventory(memory({
    'src/app.js': [
      "const users = require('./routes/users');",
      "const app = express();",
      "app.get('/health', (req, res) => res.send('ok'));",
      "// app.get('/commented', x);",
      "app.use('/api/users', requireAuth, users);",
      "app.post('/login', authController.login);",
    ].join('\n'),
    'src/routes/users.js': [
      "const router = express.Router();",
      "router.get('/:id', async (req, res) => {});",
      "const m = new Map(); m.get('/not-a-route');",
    ].join('\n'),
  }));
  assert.equal(find(routes, 'GET', '/api/users/:id').auth, 'middleware');
  assert.equal(find(routes, 'POST', '/login').auth, 'not-detected');
  assert.equal(find(routes, 'GET', '/health').line, 3);
  assert.ok(!routes.some(r => r.path === '/commented'));
});

test('Laravel: groups, prefixes, middleware and resources', () => {
  const routes = scanLaravelFile('routes/api.php', `<?php
Route::post('/login', [AuthController::class, 'login']);
Route::middleware('auth:sanctum')->group(function () {
    Route::get('/users/{id}', fn ($id) => User::find($id));
    Route::prefix('admin')->group(function () {
        Route::apiResource('posts', PostController::class)->only(['index', 'destroy']);
    });
});
Route::get('/after-group', [X::class, 'y']);
`);
  assert.equal(find(routes, 'POST', '/api/login').auth, 'not-detected');
  assert.equal(find(routes, 'GET', '/api/users/{id}').auth, 'middleware');
  assert.ok(find(routes, 'DELETE', '/api/admin/posts/{post}'));
  assert.equal(routes.filter(r => r.path.startsWith('/api/admin/posts')).length, 2);
  assert.equal(find(routes, 'GET', '/api/after-group').auth, 'not-detected');
});

test('Next.js route handlers and pages/api', () => {
  const { routes } = buildInventory(memory({
    'app/api/orders/[id]/route.ts': 'export async function GET() {}\nexport const DELETE = async () => {};',
    'app/(shop)/api/cart/route.ts': 'export async function POST() {}',
    'pages/api/ping.js': 'export default function handler(req, res) {}',
  }));
  assert.ok(find(routes, 'GET', '/api/orders/[id]'));
  assert.ok(find(routes, 'DELETE', '/api/orders/[id]'));
  assert.ok(find(routes, 'POST', '/api/cart'));
  assert.ok(find(routes, 'ANY', '/api/ping'));
});

test('routes missing from the OpenAPI spec are flagged; added and removed routes are listed', () => {
  const base = buildInventory(memory({ 'app.js': "app.get('/a', h);\napp.get('/old', h);" }));
  const head = buildInventory(memory({
    'app.js': "app.get('/a', h);\napp.get('/users/:id', h);\napp.delete('/debug/reset', h);",
    'openapi.json': JSON.stringify({ paths: { '/a': {}, '/users/{userId}': {} } }),
  }));
  assert.equal(normalizePath('/users/:id'), normalizePath('/users/{userId}'));
  assert.equal(find(head.routes, 'GET', '/users/:id').inSpec, true);
  assert.equal(find(head.routes, 'DELETE', '/debug/reset').inSpec, false);
  const changes = compareInventories(base, head);
  assert.deepEqual(changes.added.map(r => r.path).sort(), ['/debug/reset', '/users/:id']);
  assert.deepEqual(changes.removed.map(r => r.path), ['/old']);
});

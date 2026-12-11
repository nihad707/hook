'use strict';
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const { hookMiddleware, HookSec, rules } = require('..');

function cloud(handler) {
  const calls = [];
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => { calls.push({ headers: req.headers, body: body ? JSON.parse(body) : null }); handler(req, res); });
  });
  return new Promise((r) => srv.listen(0, '127.0.0.1', () => r({ srv, calls, url: `http://127.0.0.1:${srv.address().port}/v1/hook/trap` })));
}

// the "protected site": hook middleware in front of a trivial app
function site(options) {
  const mw = hookMiddleware(options);
  const srv = http.createServer((req, res) => mw(req, res, () => { res.end('REAL APP'); }));
  return new Promise((r) => srv.listen(0, '127.0.0.1', () => r({ srv, port: srv.address().port })));
}

function get(port, path, headers = {}, method = 'GET') {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method, headers, agent: false }, (res) => {
      let b = '';
      res.on('data', (c) => (b += c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: b }));
    });
    req.on('error', reject);
    req.end();
  });
}

const fake = (res, o = {}) => {
  res.writeHead(200, { 'content-type': o.type || 'text/plain', 'x-hook-status': String(o.status || 200), 'x-hook-delay-ms': String(o.delay || 0) });
  res.end(o.body || 'DB_PASSWORD=fake');
};
const close = (...s) => Promise.all(s.map((x) => new Promise((r) => x.srv.close(r))));

test('rules: trap paths and evasions, normal URLs untouched', () => {
  const { isTrapPath } = rules;
  for (const p of ['/.env', '//.env', '/./.env', '/a/../.env', '/.ENV', '/.git/config', '/dump.sql', '/actuator/env', '/api/v2/internal/users?page=2',
    '/%2eenv', '/containers/json', '/api/v1/namespaces/production/secrets', '/wp-login.php']) assert.ok(isTrapPath(p), p);
  for (const p of ['/', '/login', '/admin', '/api/users', '/config.json', '/health', '/environment', '/gitlab', '/robots.txt']) assert.ok(!isTrapPath(p), p);
});

test('config validation', () => {
  assert.throws(() => new HookSec({}), /API key/);
  assert.throws(() => hookMiddleware({ apiKey: 'k', cloudEndpoint: 'http://evil.example/v1/hook/trap' }), /https/);
  assert.throws(() => hookMiddleware({ apiKey: 'k', cloudEndpoint: 'nonsense' }), /invalid/);
  assert.ok(new HookSec('k', { cloudEndpoint: 'http://localhost:1/x' }));         // legacy (apiKey, options) signature still works
});

test('normal traffic is never sent to the cloud', async () => {
  const c = await cloud((q, r) => fake(r));
  const s = await site({ apiKey: 'hook_k', cloudEndpoint: c.url });
  for (const [p, ua] of [['/', 'Mozilla/5.0'], ['/login', 'curl/8'], ['/api/users?page=2', 'python-requests/2.31']]) {
    assert.strictEqual((await get(s.port, p, { 'user-agent': ua })).body, 'REAL APP', p);
  }
  assert.strictEqual(c.calls.length, 0);
  await close(s, c);
});

test('trap path and scanner signature get the fake answer, with safe headers; only metadata is sent', async () => {
  const c = await cloud((q, r) => fake(r));
  const s = await site({ apiKey: 'hook_k', cloudEndpoint: c.url });
  const r1 = await get(s.port, '/.env?x=1', { cookie: 'sid=secret', authorization: 'Bearer user-token' });
  assert.strictEqual(r1.body, 'DB_PASSWORD=fake');
  assert.match(r1.headers['content-security-policy'], /sandbox/);
  assert.strictEqual(r1.headers['x-content-type-options'], 'nosniff');
  const r2 = await get(s.port, '/', { 'user-agent': 'nuclei/3.1' });
  assert.strictEqual(r2.body, 'DB_PASSWORD=fake');
  assert.strictEqual(c.calls.length, 2);
  const sent = JSON.stringify(c.calls[0].body);
  assert.ok(!sent.includes('sid=secret') && !sent.includes('user-token'));
  assert.strictEqual(c.calls[0].headers.authorization, 'Bearer hook_k');
  assert.strictEqual(c.calls[0].headers['x-hook-sdk'], '2');
  assert.strictEqual(c.calls[0].body.request_path, '/.env');
  assert.strictEqual(c.calls[0].body.payload_data, 'x=1');
  await close(s, c);
});

test('fail-open on cloud errors / wrong key, and the circuit breaker stops waiting', async () => {
  for (const code of [401, 403, 429, 500]) {
    const c = await cloud((q, r) => { r.writeHead(code); r.end('no'); });
    const s = await site({ apiKey: 'k', cloudEndpoint: c.url });
    assert.strictEqual((await get(s.port, '/.env')).body, 'REAL APP', String(code));
    await close(s, c);
  }
  const c = await cloud((q, r) => r.destroy());           // connection dropped
  const s = await site({ apiKey: 'k', cloudEndpoint: c.url });
  for (let i = 0; i < 6; i++) assert.strictEqual((await get(s.port, '/.env')).body, 'REAL APP');
  assert.strictEqual(c.calls.length, 3);                    // breaker opened after 3 failures
  await close(s, c);
});

test('timeout: a hanging cloud never hangs the site', async () => {
  const c = await cloud(() => { /* never answers */ });
  const s = await site({ apiKey: 'k', cloudEndpoint: c.url, timeout: 150 });
  const t = Date.now();
  assert.strictEqual((await get(s.port, '/.env')).body, 'REAL APP');
  assert.ok(Date.now() - t < 1500);
  c.srv.closeAllConnections && c.srv.closeAllConnections();
  await close(s, c);
});

test('hostile cloud answer is sanitised: content type, status, delay cap', async () => {
  const c = await cloud((q, r) => fake(r, { type: 'application/x-evil', status: 429, delay: 999999, body: '<script>alert(1)</script>' }));
  const s = await site({ apiKey: 'k', cloudEndpoint: c.url, maxDelayMs: 250 });
  const t = Date.now();
  const r = await get(s.port, '/.env');
  assert.ok(Date.now() - t < 2000);
  assert.strictEqual(r.status, 200);
  assert.match(r.headers['content-type'], /^text\/plain/);
  await close(s, c);
});

test('proxy headers are ignored unless trustProxy is set', async () => {
  const c = await cloud((q, r) => fake(r));
  const a = await site({ apiKey: 'k', cloudEndpoint: c.url });
  const b = await site({ apiKey: 'k', cloudEndpoint: c.url, trustProxy: 1 });
  const h = { 'x-forwarded-for': '6.6.6.6, 198.51.100.77' };
  await get(a.port, '/.env', h);
  await get(b.port, '/.env', h);
  assert.match(c.calls[0].body.attacker_ip, /127\.0\.0\.1/);
  assert.strictEqual(c.calls[1].body.attacker_ip, '198.51.100.77');
  await close(a, b, c);
});

test('HEAD has no body', async () => {
  const c = await cloud((q, r) => fake(r));
  const s = await site({ apiKey: 'k', cloudEndpoint: c.url });
  const r = await get(s.port, '/.env', {}, 'HEAD');
  assert.strictEqual(r.body, '');
  await close(s, c);
});

// ---------------------------------------------------------------- quarantine
function qcloud(handler) {
  return cloud((q, r) => {
    const out = handler(q, r);
    if (out !== 'handled') {
      r.writeHead(200, { 'content-type': 'text/plain', 'x-hook-status': '200', 'x-hook-delay-ms': '0', 'x-hook-quarantine': '600' });
      r.end('FAKE');
    }
  });
}
const XFF = (ip) => ({ 'x-forwarded-for': ip });

test('quarantine: a confirmed attacker loses the real app, everybody else keeps it', async () => {
  const c = await qcloud(() => {});
  const s = await site({ apiKey: 'k', cloudEndpoint: c.url, trustProxy: 1 });
  assert.strictEqual((await get(s.port, '/api/users', XFF('198.51.100.50'))).body, 'REAL APP');
  await get(s.port, '/.env', XFF('198.51.100.50'));
  const r = await get(s.port, '/api/users', XFF('198.51.100.50'));
  assert.strictEqual(r.body, 'FAKE');
  assert.strictEqual(c.calls[1].body.quarantined, true);
  assert.strictEqual((await get(s.port, '/api/users', XFF('198.51.100.51'))).body, 'REAL APP');
  await close(s, c);
});

test('quarantine: private and loopback addresses are never quarantined (unless opted in)', async () => {
  const c = await qcloud(() => {});
  const s = await site({ apiKey: 'k', cloudEndpoint: c.url });
  await get(s.port, '/.env');
  assert.strictEqual((await get(s.port, '/api/users')).body, 'REAL APP');
  const t = await site({ apiKey: 'k', cloudEndpoint: c.url, trustProxy: 1 });
  for (const ip of ['10.1.2.3', '192.168.1.1', '172.20.0.5', '100.64.0.1', '127.0.0.1', '::1', '::ffff:10.0.0.1']) {
    await get(t.port, '/.env', XFF(ip));
    assert.strictEqual((await get(t.port, '/api/users', XFF(ip))).body, 'REAL APP', ip);
  }
  const o = await site({ apiKey: 'k', cloudEndpoint: c.url, quarantinePrivateIps: true });
  await get(o.port, '/.env');
  assert.strictEqual((await get(o.port, '/api/users')).body, 'FAKE');
  await close(s, t, o, c);
});

test('quarantine: neverQuarantine, quarantine:false and bad config', async () => {
  const c = await qcloud(() => {});
  const a = await site({ apiKey: 'k', cloudEndpoint: c.url, trustProxy: 1, neverQuarantine: ['203.0.113.0/24'] });
  await get(a.port, '/.env', XFF('203.0.113.7'));
  assert.strictEqual((await get(a.port, '/api/users', XFF('203.0.113.7'))).body, 'REAL APP');
  const b = await site({ apiKey: 'k', cloudEndpoint: c.url, trustProxy: 1, quarantine: false });
  await get(b.port, '/.env', XFF('198.51.100.60'));
  assert.strictEqual((await get(b.port, '/api/users', XFF('198.51.100.60'))).body, 'REAL APP');
  assert.throws(() => new HookSec({ apiKey: 'k', neverQuarantine: ['nope'] }), /neverQuarantine/);
  await close(a, b, c);
});

test('ignorePaths keeps your own tools out of the trap', async () => {
  const c = await qcloud(() => {});
  const s = await site({ apiKey: 'k', cloudEndpoint: c.url, ignorePaths: ['/grafana/'] });
  assert.strictEqual((await get(s.port, '/grafana/d/x')).body, 'REAL APP');
  assert.strictEqual(c.calls.length, 0);
  assert.strictEqual((await get(s.port, '/jenkins/')).body, 'FAKE');
  await close(s, c);
});

test('quarantine: cloud down -> decoy for the attacker, real app for the others', async () => {
  let n = 0;
  const c = await cloud((q, r) => {
    n += 1;
    if (n === 1) { r.writeHead(200, { 'content-type': 'text/plain', 'x-hook-status': '200', 'x-hook-quarantine': '600' }); r.end('FAKE'); } else { r.writeHead(500); r.end(); }
  });
  const s = await site({ apiKey: 'k', cloudEndpoint: c.url, trustProxy: 1 });
  await get(s.port, '/.env', XFF('198.51.100.70'));
  const r = await get(s.port, '/api/users', XFF('198.51.100.70'));
  assert.strictEqual(r.status, 200);
  assert.notStrictEqual(r.body, 'REAL APP');
  assert.match(r.body, /has_more/);
  assert.strictEqual((await get(s.port, '/api/users', XFF('198.51.100.71'))).body, 'REAL APP');
  await close(s, c);
});

test('quarantine: clamped, expiring and bounded; host forwarded; cookies never', async () => {
  const { Quarantine } = require('..');
  const q = new Quarantine({ maxEntries: 100, stormLimit: 1e6 });
  q.add('198.51.100.1', 'ua', 1e9);
  assert.ok(q.active('198.51.100.1', 'ua'));
  q._until.set(q._key('198.51.100.1', 'ua'), Date.now() - 1);
  assert.ok(!q.active('198.51.100.1', 'ua'));
  for (let i = 0; i < 500; i++) q.add(`198.51.${Math.floor(i / 250)}.${(i % 250) + 1}`, 'ua', 600);
  assert.ok(q.size <= 100);
  q.add('garbage', 'ua', 600);
  assert.ok(!q.active('garbage', 'ua'));
  const c = await qcloud(() => {});
  const s = await site({ apiKey: 'k', cloudEndpoint: c.url, trustProxy: 1 });
  await get(s.port, '/.env', Object.assign(XFF('198.51.100.80'), { host: 'shop.example.org', cookie: 'sid=abc' }));
  assert.strictEqual(c.calls[0].body.host, 'shop.example.org');
  assert.ok(!JSON.stringify(c.calls[0].body).includes('sid=abc'));
  await close(s, c);
});

test('quarantine: bound to User-Agent, storm breaker, redaction, signals', () => {
  const { Quarantine } = require('..');
  const { redactQuery, headerSignals } = require('../rules');
  const q = new Quarantine({ stormLimit: 5 });
  assert.ok(q.add('203.0.113.7', 'sqlmap/1.7', 600));
  assert.ok(q.active('203.0.113.7', 'sqlmap/1.7'));
  assert.ok(!q.active('203.0.113.7', 'Mozilla/5.0 Chrome/120'));       // another visitor behind the same IP
  for (let i = 1; i < 5; i++) assert.ok(q.add(`198.51.100.${i}`, 'ua', 600));
  assert.ok(!q.add('198.51.100.99', 'ua', 600));                         // storm -> everybody released
  assert.strictEqual(q.size, 0); assert.ok(q.paused);
  const r = redactQuery('token=s3cr3tvalue&page=2');
  assert.strictEqual(r.query, 'token=[redacted]&page=2');
  assert.strictEqual(r.hashes[0], require('crypto').createHash('sha256').update('s3cr3tvalue').digest('hex'));
  assert.strictEqual(redactQuery('a=b', false).query, '');
  assert.deepStrictEqual(Object.keys(headerSignals({ Accept: '*/*' })).sort(), ['ac', 'al', 'n', 'sf']);
});

test('quarantine: no diversion behind an untrusted proxy; observe mode diverts nobody', async () => {
  const c = await qcloud(() => {});
  const s = await site({ apiKey: 'k', cloudEndpoint: c.url, quarantinePrivateIps: true });   // trustProxy not set
  await get(s.port, '/.env', XFF('198.51.100.80'));
  assert.strictEqual((await get(s.port, '/api/users', XFF('198.51.100.80'))).body, 'REAL APP');
  const o = await site({ apiKey: 'k', cloudEndpoint: c.url, quarantinePrivateIps: true, quarantineMode: 'observe' });
  await get(o.port, '/.env');
  assert.strictEqual((await get(o.port, '/api/users')).body, 'REAL APP');
  await close(s, o, c);
});

import test from 'node:test';
import assert from 'node:assert';
import worker, { isTrapPath, hasSignature } from './cloudflare-worker.mjs';

const ENV = { HOOK_API_KEY: 'hook_k', HOOK_ENDPOINT: 'https://cloud.example/v1/hook/trap' };
const mk = (path, headers = {}) => new Request('https://shop.example.org' + path, { headers: { 'cf-connecting-ip': '198.51.100.9', ...headers } });

function install(cloud) {
  const calls = { cloud: [], origin: 0 };
  globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.url;
    if (url.startsWith('https://cloud.example')) { calls.cloud.push(JSON.parse(init.body)); return cloud(init); }
    calls.origin++; return new Response('REAL APP');
  };
  return calls;
}
const fake = (h = {}) => new Response('DB_PASSWORD=x', { status: 200, headers: { 'content-type': 'text/plain', 'x-hook-status': '200', ...h } });

test('rules agree with the SDKs: evasions and normal URLs', () => {
  for (const p of ['/.env', '//.env', '/a/../.env', '/.git/config', '/dump.sql', '/actuator/env']) assert.ok(isTrapPath(p), p);
  for (const p of ['/', '/login', '/api/users', '/static/app.js']) assert.ok(!isTrapPath(p), p);
  assert.ok(hasSignature('sqlmap/1.7') && !hasSignature('curl/8'));
});

test('normal traffic goes to the origin untouched', async () => {
  const c = install(() => fake());
  const r = await worker.fetch(mk('/api/users'), ENV, {});
  assert.strictEqual(await r.text(), 'REAL APP'); assert.strictEqual(c.cloud.length, 0);
});

test('trap path: fake answer, sandbox headers, redacted query, signals, no cookies', async () => {
  const c = install(() => fake());
  const r = await worker.fetch(mk('/.env?token=s3cr3tvalue&page=2', { cookie: 'sid=abc', 'user-agent': 'x' }), ENV, {});
  assert.strictEqual(await r.text(), 'DB_PASSWORD=x');
  assert.strictEqual(r.headers.get('content-security-policy'), "default-src 'none'; sandbox");
  assert.strictEqual(c.cloud[0].payload_data, 'token=[redacted]&page=2');
  assert.ok(!JSON.stringify(c.cloud[0]).includes('s3cr3tvalue') && !JSON.stringify(c.cloud[0]).includes('sid=abc'));
  assert.strictEqual(c.cloud[0].attacker_ip, '198.51.100.9');
  assert.deepStrictEqual(Object.keys(c.cloud[0].signals).sort(), ['ac', 'al', 'n', 'sf']);
});

test('fail-open, status clamp, bad key', async () => {
  install(() => new Response('boom', { status: 500 }));
  assert.strictEqual(await (await worker.fetch(mk('/.env'), ENV, {})).text(), 'REAL APP');
  install(() => fake({ 'x-hook-status': '403' }));
  assert.strictEqual((await worker.fetch(mk('/.env'), ENV, {})).status, 200);
  install(() => new Response('no', { status: 403 }));
  assert.strictEqual(await (await worker.fetch(mk('/.env'), ENV, {})).text(), 'REAL APP');
  install(() => fake());
  assert.strictEqual(await (await worker.fetch(mk('/.env'), {}, {})).text(), 'REAL APP');            // not configured: pass through
});

test('quarantine is bound to IP+UA and off in observe mode', async () => {
  install(() => fake({ 'x-hook-quarantine': '600' }));
  await worker.fetch(mk('/.env', { 'user-agent': 'sqlmap/1.7' }), ENV, {});
  assert.strictEqual(await (await worker.fetch(mk('/api/users', { 'user-agent': 'sqlmap/1.7' }), ENV, {})).text(), 'DB_PASSWORD=x');
  assert.strictEqual(await (await worker.fetch(mk('/api/users', { 'user-agent': 'Mozilla/5.0 Chrome' }), ENV, {})).text(), 'REAL APP');
  const c = install(() => fake({ 'x-hook-quarantine': '600' }));
  const env2 = { ...ENV, HOOK_QUARANTINE: 'observe' };
  await worker.fetch(mk('/.env', { 'cf-connecting-ip': '198.51.100.55', 'user-agent': 'nuclei' }), env2, {});
  assert.strictEqual(await (await worker.fetch(mk('/api/users', { 'cf-connecting-ip': '198.51.100.55', 'user-agent': 'nuclei' }), env2, {})).text(), 'DB_PASSWORD=x');   // nuclei signature still goes to the cloud...
  assert.strictEqual(c.cloud[c.cloud.length - 1].quarantined, false);                                                                                                       // ...but is never "quarantined"
});

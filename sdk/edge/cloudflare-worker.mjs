// HOOK edge integration for Cloudflare Workers: protects ANY origin without touching its code.
//
// Setup: create a Worker from this file, add variables HOOK_API_KEY (secret) and HOOK_ENDPOINT
// (https://YOUR-CLOUD/v1/hook/trap), then route  your-app.example.com/*  to the Worker.
//
// Guarantees (same as the SDKs): only trap paths / attack-tool signatures go to HOOK Cloud; fail-open (any cloud problem
// sends the request to your origin); bodies and cookies are never sent; secret-looking query values are masked; the cloud
// answer is untrusted (content-type allow-list, status clamp, size cap, sandbox headers).
// Quarantine lives in the memory of one Worker isolate (best effort, bound to IP + User-Agent, storm breaker); optional vars:
//   HOOK_QUARANTINE = "off" | "observe" (default: enforce)     HOOK_NEVER_QUARANTINE = "203.0.113.7,198.51.100.9"
// The client address comes from CF-Connecting-IP (set by Cloudflare itself, not spoofable by the visitor).

const EXACT_PATHS = new Set([
  '/.env', '/backup.sql', '/admin/db_dump.sql', '/api/v1/debug', '/containers/json', '/images/json',
  '/server-status', '/server-info', '/wp-login.php', '/xmlrpc.php', '/phpmyadmin', '/phpinfo.php', '/_debug',
  '/.npmrc', '/actuator', '/wp-admin', '/backup', '/wp-config.php', '/.htpasswd', '/.htaccess', '/docker-compose.yml',
  '/adminer.php', '/storage/logs/laravel.log', '/.bash_history', '/.mysql_history', '/.pgpass', '/.git-credentials',
  '/sftp-config.json', '/terraform.tfstate', '/terraform.tfstate.backup', '/.gitlab-ci.yml', '/deploy.sh', '/jenkinsfile',
  '/application.properties', '/secrets.yml', '/credentials.json', '/id_rsa', '/id_rsa.pub', '/pma', '/jenkins', '/grafana',
  '/_cat', '/_cluster', '/_nodes', '/_all_dbs', '/_search', '/manager/html', '/jmx-console', '/telescope', '/_ignition',
]);
const PREFIXES = [
  '/.env', '/.git/', '/.svn/', '/.aws/', '/.docker/', '/actuator/', '/api/v2/internal/', '/api/v1/namespaces/',
  '/wp-admin/', '/phpmyadmin/', '/backup/', '/.ssh/', '/s3/', '/storage/logs/', '/pma/', '/jenkins/', '/grafana/', '/_cat/',
  '/_cluster/', '/_nodes/', '/_utils/', '/v1/agent/', '/v1/catalog/', '/v1/sys/', '/telescope/', '/_ignition/', '/_profiler/',
  '/.vscode/', '/.github/', '/cgi-bin/', '/manager/', '/jmx-console/', '/.terraform/',
];
const SUFFIXES = ['.sql', '.sql.gz'];
const SIGNATURES = [
  'nuclei', 'sqlmap', 'nikto', 'nmap', 'masscan', 'zgrab', 'gobuster', 'dirbuster', 'feroxbuster', 'ffuf', 'wfuzz',
  'wpscan', 'acunetix', 'nessus', 'openvas', 'hydra', 'medusa', 'langchain', 'autogen', 'gpt-agent', 'auto-gpt',
  'autogpt', 'crewai', 'ai-scanner', 'ai-agent',
];
const ALLOWED_TYPES = new Set(['text/plain', 'text/html', 'application/json', 'application/xml', 'text/xml', 'application/sql', 'text/css', 'text/csv']);
const MAX_BODY = 2 * 1024 * 1024;
const SENSITIVE = /(token|secret|passw|pwd|key|auth|sig|session|cookie|credential|jwt|bearer|code)/i;

export function normalizePath(raw) {
  let p = String(raw || '/').split('?')[0].split('#')[0];
  try { p = decodeURIComponent(p); } catch (_) { /* keep */ }
  p = p.toLowerCase().replace(/\/{2,}/g, '/');
  const out = [];
  for (const seg of p.split('/')) { if (seg === '..') out.pop(); else if (seg && seg !== '.') out.push(seg); }
  const res = '/' + out.join('/');
  return p.endsWith('/') && res !== '/' ? res + '/' : res;
}
export function isTrapPath(path) {
  const p = normalizePath(path); const bare = p.replace(/\/+$/, '') || '/';
  return EXACT_PATHS.has(bare) || EXACT_PATHS.has(p) || PREFIXES.some((x) => p.startsWith(x)) || SUFFIXES.some((x) => bare.endsWith(x));
}
export const hasSignature = (ua) => { const u = String(ua || '').toLowerCase(); return SIGNATURES.some((s) => u.includes(s)); };

async function sha256(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
async function redact(qs) {
  const out = []; const hashes = [];
  for (const part of String(qs || '').split('&').slice(0, 50)) {
    if (!part) continue;
    const i = part.indexOf('='); const k = i >= 0 ? part.slice(0, i) : part; let v = i >= 0 ? part.slice(i + 1) : '';
    let dk = k, dv = v; try { dk = decodeURIComponent(k.replace(/\+/g, ' ')); dv = decodeURIComponent(v.replace(/\+/g, ' ')); } catch (_) { /* keep */ }
    if (SENSITIVE.test(dk) && dv) { if (hashes.length < 4) hashes.push(await sha256(dv)); v = '[redacted]'; }
    out.push(k + '=' + v);
  }
  return { query: out.join('&').slice(0, 2048), hashes };
}

// ---- quarantine (per isolate): bound to IP + User-Agent, 60 s .. 24 h, storm breaker
const quarantine = { until: new Map(), adds: [], pausedUntil: 0 };
const PRIVATE = /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1$|fc|fd|fe80)/i;
const qkey = async (ip, ua) => ip + '|' + (await sha256(String(ua || '').toLowerCase())).slice(0, 12);
async function qActive(ip, ua) {
  if (!quarantine.until.size) return false;
  const k = await qkey(ip, ua); const t = quarantine.until.get(k);
  if (t === undefined) return false;
  if (t <= Date.now()) { quarantine.until.delete(k); return false; }
  return true;
}
async function qAdd(ip, ua, seconds, never) {
  const now = Date.now();
  if (PRIVATE.test(ip) || never.includes(ip) || now < quarantine.pausedUntil) return;
  const k = await qkey(ip, ua);
  if (!quarantine.until.has(k)) {
    quarantine.adds.push(now);
    while (quarantine.adds.length && quarantine.adds[0] < now - 60000) quarantine.adds.shift();
    if (quarantine.adds.length > 50) { quarantine.until.clear(); quarantine.adds = []; quarantine.pausedUntil = now + 600000; return; }
    if (quarantine.until.size >= 10000) quarantine.until.delete(quarantine.until.keys().next().value);
  }
  quarantine.until.set(k, now + Math.max(60, Math.min(Math.floor(seconds), 86400)) * 1000);
}

const breaker = { fails: 0, openUntil: 0 };

async function askCloud(env, payload) {
  if (Date.now() < breaker.openUntil) return null;
  const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), 800);
  try {
    const resp = await fetch(env.HOOK_ENDPOINT, { method: 'POST', signal: ctl.signal, body: JSON.stringify(payload),
      headers: { 'content-type': 'application/json', authorization: 'Bearer ' + env.HOOK_API_KEY, 'x-hook-sdk': '2', 'user-agent': 'hook-edge-cloudflare/1.0' } });
    if (resp.status !== 200) throw new Error('status ' + resp.status);
    const body = new Uint8Array(await resp.arrayBuffer());
    if (body.length > MAX_BODY) throw new Error('too large');
    breaker.fails = 0;
    let ctype = (resp.headers.get('content-type') || 'application/json').split(';')[0].trim().toLowerCase();
    if (!ALLOWED_TYPES.has(ctype)) ctype = 'text/plain';
    let status = parseInt(resp.headers.get('x-hook-status') || '200', 10);
    if (!(status >= 200 && status <= 599) || status === 403 || status === 429) status = 200;
    const delay = Math.max(0, Math.min(parseInt(resp.headers.get('x-hook-delay-ms') || '0', 10) || 0, 2000));
    const quar = Math.max(0, parseInt(resp.headers.get('x-hook-quarantine') || '0', 10) || 0);
    return { status, ctype, body, delay, quar };
  } catch (_) {
    if (++breaker.fails >= 3) { breaker.openUntil = Date.now() + 30000; breaker.fails = 0; }
    return null;
  } finally { clearTimeout(timer); }
}

export default {
  async fetch(request, env, ctx) {
    try {
      if (!env.HOOK_API_KEY || !env.HOOK_ENDPOINT) return fetch(request);
      const url = new URL(request.url);
      const ua = request.headers.get('user-agent') || '';
      const ip = request.headers.get('cf-connecting-ip') || '';
      const mode = String(env.HOOK_QUARANTINE || 'enforce').toLowerCase();
      const never = String(env.HOOK_NEVER_QUARANTINE || '').split(',').map((s) => s.trim()).filter(Boolean);
      const quarantined = mode !== 'off' && ip ? await qActive(ip, ua) : false;
      if (!quarantined && !hasSignature(ua) && !isTrapPath(url.pathname)) return fetch(request);

      const rq = await redact(url.search.slice(1));
      const h = request.headers;
      const creds = []; const auth = (h.get('authorization') || '').slice(0, 512);
      if (auth) creds.push(await sha256(auth), await sha256(auth.split(' ').slice(-1)[0]));
      for (const n of ['x-api-key', 'x-auth-token']) { const v = (h.get(n) || '').slice(0, 512); if (v) creds.push(await sha256(v)); }
      const payload = {
        attacker_ip: ip, user_agent: ua.slice(0, 512), request_path: url.pathname.slice(0, 1024), payload_data: rq.query,
        method: request.method, cred_hashes: creds.concat(rq.hashes).slice(0, 8), host: url.host.slice(0, 255), quarantined,
        signals: { al: h.has('accept-language'), sf: h.has('sec-fetch-site'), ac: h.has('accept'), n: Math.min([...h.keys()].length, 99) },
      };
      const r = await askCloud(env, payload);
      if (!r) {
        if (quarantined) return new Response('{"status":"ok","data":[],"has_more":true}', { status: 200, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
        return fetch(request);                                   // fail-open
      }
      if (r.quar > 0 && mode === 'enforce' && ip) await qAdd(ip, ua, r.quar, never);
      if (r.delay > 0) await new Promise((res) => setTimeout(res, r.delay));
      const ct = r.ctype + (r.ctype.startsWith('text/') || r.ctype.endsWith('json') ? '; charset=utf-8' : '');
      return new Response(request.method === 'HEAD' ? null : r.body, { status: r.status, headers: {
        'content-type': ct, 'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'none'; sandbox", 'cache-control': 'no-store' } });
    } catch (_) {
      return fetch(request);                                     // never break the site
    }
  },
};

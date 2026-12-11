'use strict';
// What counts as suspicious. Deliberately narrow: ordinary URLs and ordinary clients (browsers, curl, health checks)
// are never diverted. Keep in sync with sdk/python/hook_sec/rules.py (tests/test_sdk_coverage.py enforces it).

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

function normalizePath(raw) {
  let p = String(raw || '/').split('?')[0].split('#')[0];
  try { p = decodeURIComponent(p); } catch (_) { /* keep as is */ }
  p = p.toLowerCase().replace(/\/{2,}/g, '/');
  const out = [];
  for (const seg of p.split('/')) {
    if (seg === '..') out.pop();
    else if (seg && seg !== '.') out.push(seg);
  }
  const res = '/' + out.join('/');
  return p.endsWith('/') && res !== '/' ? res + '/' : res;
}

function compileExtraPaths(extra) {
  const exact = new Set();
  const prefixes = [];
  for (const item of extra || []) {
    const s = String(item).trim().toLowerCase();
    if (!s.startsWith('/')) continue;
    if (s.endsWith('*')) prefixes.push(s.slice(0, -1));
    else if (s.endsWith('/')) prefixes.push(s);
    else exact.add(s);
  }
  return { exact, prefixes };
}

function isTrapPath(path, extra = { exact: new Set(), prefixes: [] }) {
  const p = normalizePath(path);
  const bare = p.replace(/\/+$/, '') || '/';
  if (EXACT_PATHS.has(bare) || EXACT_PATHS.has(p) || extra.exact.has(bare) || extra.exact.has(p)) return true;
  if (PREFIXES.some((x) => p.startsWith(x)) || extra.prefixes.some((x) => p.startsWith(x))) return true;
  return SUFFIXES.some((x) => bare.endsWith(x));
}

function matchesExtra(path, extra) {
  const p = normalizePath(path);
  const bare = p.replace(/\/+$/, '') || '/';
  return extra.exact.has(bare) || extra.exact.has(p) || extra.prefixes.some((x) => p.startsWith(x));
}

function hasSignature(ua, extra = []) {
  const u = String(ua || '').toLowerCase();
  return SIGNATURES.some((s) => u.includes(s)) || extra.some((s) => u.includes(s));
}

const crypto = require('crypto');
const SENSITIVE = /(token|secret|passw|pwd|key|auth|sig|session|cookie|credential|jwt|bearer|code)/i;

// Privacy: values of secret-looking query keys are masked before sending; their sha256 goes along so the cloud can still
// recognise a planted (fake) secret being replayed, without seeing the value.
function redactQuery(qs, send = true, maxHashes = 4) {
  if (!send || !qs) return { query: '', hashes: [] };
  const out = []; const hashes = [];
  for (const part of String(qs).split('&').slice(0, 50)) {
    if (!part) continue;
    const i = part.indexOf('=');
    const k = i >= 0 ? part.slice(0, i) : part;
    let v = i >= 0 ? part.slice(i + 1) : '';
    let dk = k; try { dk = decodeURIComponent(k.replace(/\+/g, ' ')); } catch (_) { /* keep */ }
    let dv = v; try { dv = decodeURIComponent(v.replace(/\+/g, ' ')); } catch (_) { /* keep */ }
    if (SENSITIVE.test(dk) && dv) {
      if (hashes.length < maxHashes) hashes.push(crypto.createHash('sha256').update(dv).digest('hex'));
      v = '[redacted]';
    }
    out.push(i >= 0 ? `${k}=${v}` : k);
  }
  return { query: out.join('&').slice(0, 2048), hashes };
}

// Presence flags of headers every real browser sends. Names only, never values.
function headerSignals(headers) {
  const names = new Set(Object.keys(headers || {}).map((s) => s.toLowerCase()));
  return { al: names.has('accept-language'), sf: names.has('sec-fetch-site'), ac: names.has('accept'), n: Math.min(names.size, 99) };
}

module.exports = { redactQuery, headerSignals, isTrapPath, matchesExtra, hasSignature, normalizePath, compileExtraPaths, EXACT_PATHS, PREFIXES, SUFFIXES, SIGNATURES };

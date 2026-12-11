'use strict';
/**
 * HOOK SDK for Node.js (Express / Connect / plain http).
 *
 *   const { hookMiddleware } = require('hooksec');
 *   app.use(hookMiddleware({ apiKey: process.env.HOOK_API_KEY, cloudEndpoint: '.../v1/hook/trap' }));
 *
 * Guarantees: only trap paths / attack-tool signatures are sent to the cloud; fail-open (any cloud problem lets the
 * request through to your app); circuit breaker; untrusted cloud answers (content-type allow-list, status clamp, size
 * cap, sandbox headers); capped + limited tarpit delays; X-Forwarded-For ignored unless trustProxy is set.
 */
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { URL } = require('url');
const { isTrapPath, matchesExtra, hasSignature, compileExtraPaths, redactQuery, headerSignals } = require('./rules');
const { Quarantine } = require('./quarantine');

const DEFAULT_ENDPOINT = 'https://hook-production-502a79b4.up.railway.app/v1/hook/trap';
const ALLOWED_TYPES = new Set(['text/plain', 'text/html', 'application/json', 'application/xml', 'text/xml',
  'application/sql', 'text/css', 'text/csv']);
const MAX_BODY = 2 * 1024 * 1024;
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

class HookSec {
  constructor(apiKey, options = {}) {
    if (typeof apiKey === 'object' && apiKey !== null) { options = apiKey; apiKey = options.apiKey; }
    this.apiKey = String(apiKey || process.env.HOOK_API_KEY || '').trim();
    if (!this.apiKey) throw new Error('HookSec: API key is required (apiKey option or HOOK_API_KEY)');
    this.cloudEndpoint = String(options.cloudEndpoint || process.env.HOOK_ENDPOINT || DEFAULT_ENDPOINT).trim();
    let u;
    try { u = new URL(this.cloudEndpoint); } catch (_) { throw new Error('HookSec: invalid cloudEndpoint'); }
    if (!['http:', 'https:'].includes(u.protocol)) throw new Error('HookSec: invalid cloudEndpoint');
    if (u.protocol === 'http:' && !LOCAL_HOSTS.has(u.hostname) && !options.allowInsecureEndpoint) {
      throw new Error('HookSec: cloudEndpoint must use https (the API key would travel in clear text)');
    }
    this._url = u;
    this.timeout = Number(options.timeout || 800);
    this.trustProxy = Math.max(0, Number(options.trustProxy === true ? 1 : options.trustProxy || 0));
    this.maxDelayMs = Number.isFinite(options.maxDelayMs) ? options.maxDelayMs : 2000;
    this.maxConcurrentDelays = Number.isFinite(options.maxConcurrentDelays) ? options.maxConcurrentDelays : 200;
    this._extra = compileExtraPaths(options.extraTrapPaths);
    this._ignore = compileExtraPaths(options.ignorePaths);
    this._extraSigs = (options.extraSignatures || []).map((s) => String(s).toLowerCase());
    const lib = u.protocol === 'https:' ? https : http;
    this._lib = lib;
    this._agent = new lib.Agent({ keepAlive: true, maxSockets: 50 });
    this._quar = new Quarantine({ enabled: options.quarantine !== false, allowPrivate: !!options.quarantinePrivateIps, never: options.neverQuarantine || [] });
    this._quarFailClosed = options.quarantineFailClosed !== false;
    if (options.quarantineMode !== undefined && !['enforce', 'observe'].includes(options.quarantineMode)) throw new Error("HookSec: quarantineMode must be 'enforce' or 'observe'");
    this._quarObserve = options.quarantineMode === 'observe';   // observe: the cloud still sees everything, nobody is diverted
    this._sendQuery = options.sendQuery !== false;
    this._redact = options.redactQueryValues !== false;
    this._warnedProxy = false;
    this._delays = 0;
    this._fails = 0;
    this._openUntil = 0;
  }

  _clientIp(req) {
    if (this.trustProxy > 0) {
      const parts = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
      if (parts.length >= this.trustProxy) return parts[parts.length - this.trustProxy];
    }
    return (req.socket && req.socket.remoteAddress) || 'unknown';
  }

  // proxy headers present although trustProxy is off: the 'client IP' is the proxy itself, a quarantine would divert everybody
  _behindUntrustedProxy(req) {
    if (this.trustProxy > 0) return false;
    const h = req.headers || {};
    return ['x-forwarded-for', 'cf-connecting-ip', 'x-real-ip', 'forwarded', 'true-client-ip', 'x-client-ip'].some((k) => h[k] !== undefined);
  }

  _fail() { if (++this._fails >= 3) { this._openUntil = Date.now() + 30000; this._fails = 0; } }

  isSuspicious(req) {
    const path = String(req.originalUrl || req.url || '/');
    if (hasSignature(req.headers['user-agent'], this._extraSigs)) return true;
    if (matchesExtra(path, this._ignore)) return false;   // a path of your real app (e.g. your own /grafana/)
    return isTrapPath(path, this._extra);
  }

  middleware() {
    return (req, res, next) => {
      const ip = this._clientIp(req);
      let quarantined = false;
      let suspicious = false;
      const ua0 = String(req.headers['user-agent'] || '');
      try { quarantined = this._quar.active(ip, ua0); suspicious = quarantined || this.isSuspicious(req); } catch (_) { /* never break the app */ }
      if (!suspicious) return next();
      if (Date.now() < this._openUntil) return quarantined && this._quarFailClosed ? this._decoy(req, res) : next();

      const url = String(req.originalUrl || req.url || '/');
      const qi = url.indexOf('?');
      const rawQs = qi >= 0 ? url.slice(qi + 1) : '';
      const rq = this._redact ? redactQuery(rawQs, this._sendQuery) : { query: this._sendQuery ? rawQs.slice(0, 2048) : '', hashes: [] };
      const payload = {
        attacker_ip: ip,
        user_agent: ua0.slice(0, 512),
        request_path: (qi >= 0 ? url.slice(0, qi) : url).slice(0, 1024),
        payload_data: rq.query,
        method: req.method || 'GET',
        cred_hashes: credHashes(req).concat(rq.hashes).slice(0, 8),
        signals: headerSignals(req.headers),
        host: String(req.headers.host || '').slice(0, 255),
        quarantined,
      };
      this._ask(payload).then((r) => {
        if (!r) return quarantined && this._quarFailClosed ? this._decoy(req, res) : next();
        if (r.quarantine > 0 && !this._quarObserve) {
          if (this._behindUntrustedProxy(req)) {
            if (!this._warnedProxy) { this._warnedProxy = true; console.warn('[hooksec] proxy headers seen but trustProxy is not set - quarantine is disabled for safety (the client address would be your proxy)'); }
          } else this._quar.add(ip, ua0, r.quarantine);
        }
        const send = () => {
          if (res.headersSent || res.writableEnded) return;
          res.statusCode = r.status;
          res.setHeader('Content-Type', r.contentType);
          res.setHeader('Content-Length', r.body.length);
          res.setHeader('X-Content-Type-Options', 'nosniff');
          res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
          res.setHeader('Cache-Control', 'no-store');
          res.end(req.method === 'HEAD' ? undefined : r.body);
        };
        if (r.delay > 0 && this._delays < this.maxConcurrentDelays) {
          this._delays++;
          setTimeout(() => { this._delays--; send(); }, r.delay);
        } else send();
      }).catch(() => (quarantined && this._quarFailClosed ? this._decoy(req, res) : next()));
    };
  }

  // a confirmed attacker must never reach the real application, not even while the cloud is unreachable
  _decoy(req, res) {
    const body = Buffer.from('{"status":"ok","data":[],"has_more":true}');
    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Length', body.length);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store');
    res.end(req.method === 'HEAD' ? undefined : body);
  }

  _ask(payload) {
    return new Promise((resolve) => {
      let done = false;
      const finish = (v, failed) => { if (done) return; done = true; if (failed) this._fail(); else if (v) this._fails = 0; resolve(v); };
      const data = Buffer.from(JSON.stringify(payload));
      const u = this._url;
      const req = this._lib.request({
        hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80), path: u.pathname + u.search,
        method: 'POST', agent: this._agent, timeout: this.timeout,
        headers: {
          'Content-Type': 'application/json', 'Content-Length': data.length, Authorization: `Bearer ${this.apiKey}`,
          'X-Hook-Sdk': '2', 'User-Agent': 'hooksec-node/3.3',
        },
      }, (resp) => {
        const chunks = [];
        let size = 0;
        resp.on('data', (c) => {
          size += c.length;
          if (size > MAX_BODY) { resp.destroy(); finish(null, true); } else chunks.push(c);
        });
        resp.on('error', () => finish(null, true));
        resp.on('end', () => {
          if (resp.statusCode === 401 || resp.statusCode === 403) {
            console.warn('[hooksec] HOOK Cloud rejected the API key (HTTP %d) - check HOOK_API_KEY', resp.statusCode);
            return finish(null, true);
          }
          if (resp.statusCode !== 200) return finish(null, true);
          let contentType = String(resp.headers['content-type'] || 'application/json').split(';')[0].trim().toLowerCase();
          if (!ALLOWED_TYPES.has(contentType)) contentType = 'text/plain';
          if (contentType.startsWith('text/') || contentType.endsWith('json')) contentType += '; charset=utf-8';
          let status = parseInt(resp.headers['x-hook-status'] || '200', 10);
          if (!(status >= 200 && status <= 599) || status === 403 || status === 429) status = 200;
          let delay = parseInt(resp.headers['x-hook-delay-ms'] || '0', 10);
          delay = Number.isFinite(delay) ? Math.max(0, Math.min(delay, this.maxDelayMs)) : 0;
          let quarantine = parseInt(resp.headers['x-hook-quarantine'] || '0', 10);
          quarantine = Number.isFinite(quarantine) && quarantine > 0 ? quarantine : 0;
          finish({ status, contentType, body: Buffer.concat(chunks), delay, quarantine }, false);
        });
      });
      req.on('timeout', () => { req.destroy(); finish(null, true); });
      req.on('error', () => finish(null, true));
      req.end(data);
    });
  }
}

function hookMiddleware(options = {}) {
  return new HookSec(options).middleware();
}

module.exports = HookSec;
module.exports.HookSec = HookSec;
module.exports.hookMiddleware = hookMiddleware;
module.exports.DEFAULT_ENDPOINT = DEFAULT_ENDPOINT;
// sha256 of credential headers (never the values): lets the cloud notice a replayed planted secret
function credHashes(req) {
  try {
    const vals = [];
    const auth = String(req.headers.authorization || '').slice(0, 512);
    if (auth) vals.push(auth, auth.split(' ').slice(-1)[0]);
    for (const h of ['x-api-key', 'x-auth-token']) {
      const v = String(req.headers[h] || '').slice(0, 512);
      if (v) vals.push(v);
    }
    return vals.slice(0, 8).map((v) => crypto.createHash('sha256').update(v).digest('hex'));
  } catch (_) { return []; }
}

module.exports.Quarantine = Quarantine;
module.exports.rules = require('./rules');

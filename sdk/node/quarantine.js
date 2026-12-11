'use strict';
// Address quarantine (see sdk/python/hook_sec/quarantine.py for the rationale). After the cloud confirms a client as
// hostile, ALL its requests - also those for your real pages - are answered by HOOK Cloud for a while.
// Rails: bound to (IP, User-Agent) so other visitors behind the same NAT/proxy edge are never affected; private/loopback/
// link-local/CGNAT addresses and everything in neverQuarantine are never quarantined; time-limited (60 s .. 24 h),
// memory-bounded, in-process; storm breaker releases everybody if an unusual number of new quarantines appear.
const net = require('net');
const crypto = require('crypto');

const MIN_SECONDS = 60;
const MAX_SECONDS = 24 * 3600;

function normalize(ip) {
  let s = String(ip || '').trim().split('%')[0];
  if (/^::ffff:\d+\.\d+\.\d+\.\d+$/i.test(s)) s = s.slice(7);
  return s;
}
function family(ip) { const v = net.isIP(ip); return v === 4 ? 'ipv4' : v === 6 ? 'ipv6' : null; }
function uaFingerprint(ua) { return crypto.createHash('sha1').update(String(ua || '').trim().toLowerCase()).digest('hex').slice(0, 12); }

function privateList() {
  const bl = new net.BlockList();
  [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16]]
    .forEach(([a, p]) => bl.addSubnet(a, p, 'ipv4'));
  bl.addAddress('::', 'ipv6'); bl.addAddress('::1', 'ipv6');
  bl.addSubnet('fc00::', 7, 'ipv6'); bl.addSubnet('fe80::', 10, 'ipv6');
  return bl;
}

class Quarantine {
  constructor({ enabled = true, allowPrivate = false, never = [], maxEntries = 10000, stormLimit = 50, stormWindowMs = 60000, stormPauseMs = 600000 } = {}) {
    this.enabled = !!enabled;
    this.allowPrivate = !!allowPrivate;
    this.maxEntries = Math.max(100, Number(maxEntries) || 10000);
    this.stormLimit = Math.max(1, Number(stormLimit) || 50);
    this.stormWindowMs = stormWindowMs; this.stormPauseMs = stormPauseMs;
    this._private = privateList();
    this._never = new net.BlockList();
    for (const item of never || []) {
      const [addr, bits] = String(item).trim().split('/');
      const fam = family(addr);
      if (!fam) throw new Error(`HookSec: invalid neverQuarantine entry "${item}"`);
      if (bits === undefined) this._never.addAddress(addr, fam);
      else this._never.addSubnet(addr, Number(bits), fam);
    }
    this._until = new Map();
    this._adds = [];
    this._pausedUntil = 0;
  }

  _key(ip, ua) { return `${normalize(ip)}|${uaFingerprint(ua)}`; }

  eligible(rawIp) {
    const ip = normalize(rawIp);
    const fam = family(ip);
    if (!this.enabled || !fam) return false;
    if (!this.allowPrivate && this._private.check(ip, fam)) return false;
    return !this._never.check(ip, fam);
  }

  get paused() { return Date.now() < this._pausedUntil; }

  active(rawIp, ua = '') {
    if (!this.enabled || this._until.size === 0) return false;
    const k = this._key(rawIp, ua);
    const until = this._until.get(k);
    if (until === undefined) return false;
    if (until <= Date.now()) { this._until.delete(k); return false; }
    return true;
  }

  add(rawIp, ua, seconds) {
    if (!this.eligible(rawIp) || this.paused) return false;
    const now = Date.now();
    const k = this._key(rawIp, ua);
    const s = Math.max(MIN_SECONDS, Math.min(Math.floor(Number(seconds) || 0), MAX_SECONDS));
    if (!this._until.has(k)) {
      this._adds.push(now);
      while (this._adds.length && this._adds[0] < now - this.stormWindowMs) this._adds.shift();
      if (this._adds.length > this.stormLimit) {            // storm: something is wrong, release everybody
        this._until.clear(); this._adds = []; this._pausedUntil = now + this.stormPauseMs;
        return false;
      }
      if (this._until.size >= this.maxEntries) {
        for (const [kk, v] of this._until) if (v <= now) this._until.delete(kk);
        if (this._until.size >= this.maxEntries) this._until.delete(this._until.keys().next().value);
      }
    }
    this._until.set(k, now + s * 1000);
    return true;
  }

  release(rawIp, ua) {
    if (ua !== undefined) { this._until.delete(this._key(rawIp, ua)); return; }
    const prefix = normalize(rawIp) + '|';
    for (const k of [...this._until.keys()]) if (k.startsWith(prefix)) this._until.delete(k);
  }

  get size() { return this._until.size; }
}

module.exports = { Quarantine, MIN_SECONDS, MAX_SECONDS, uaFingerprint };

'use strict';
/* Property ERP server — zero dependencies (Node >= 18).
 * - serves the single-page app from ./public
 * - staff API: login, shared state with optimistic versioning
 * - tenant portal API: scoped by an unguessable per-unit token; tenants never receive the full data set
 */
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');

const PORT = +process.env.PORT || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const PUB = fs.existsSync(path.join(__dirname, 'public')) ? path.join(__dirname, 'public') : __dirname; // flat layout: index.html next to server.js
const FLAT = PUB === __dirname;
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const MAX_BODY = (+process.env.MAX_BODY_MB || 25) * 1024 * 1024;
const SESSION_HOURS = +process.env.SESSION_HOURS || 12;

fs.mkdirSync(path.join(DATA, 'backups'), { recursive: true });
const F = { state: path.join(DATA, 'state.json'), users: path.join(DATA, 'users.json'), inbox: path.join(DATA, 'inbox.json'), secret: path.join(DATA, 'secret.key') };

/* ---------- storage ---------- */
const readJson = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch (e) { return d; } };
const writeAtomic = (f, obj) => { const t = f + '.tmp'; fs.writeFileSync(t, typeof obj === 'string' ? obj : JSON.stringify(obj)); fs.renameSync(t, f); };
let state = readJson(F.state, { version: 0, data: null });
let inbox = readJson(F.inbox, { stamp: 0, tickets: [], patches: [] });
let lastBackup = '';
function backup() {
  if (!state.data) return;
  const k = new Date().toISOString().slice(0, 13).replace(/[-T]/g, '');
  if (k === lastBackup) return; lastBackup = k;
  try {
    fs.copyFileSync(F.state, path.join(DATA, 'backups', 'state-' + k + '.json'));
    const fl = fs.readdirSync(path.join(DATA, 'backups')).sort();
    fl.slice(0, Math.max(0, fl.length - 200)).forEach(x => fs.unlinkSync(path.join(DATA, 'backups', x)));
  } catch (e) { /* first write has nothing to copy */ }
}
const saveState = () => { backup(); writeAtomic(F.state, state); };
const saveInbox = () => { inbox.stamp++; writeAtomic(F.inbox, inbox); };

/* ---------- users & sessions ---------- */
const hashPw = (pw, salt) => crypto.scryptSync(String(pw), salt, 64).toString('hex');
let users = readJson(F.users, null);
function addUser(name, role, pw) {
  if (!/^[\w.@-]{2,40}$/.test(name)) throw new Error('invalid user name');
  if (!['admin', 'user', 'viewer'].includes(role)) throw new Error('role must be admin | user | viewer');
  if (String(pw).length < 8) throw new Error('password must be at least 8 characters');
  users = users || {}; const salt = crypto.randomBytes(16).toString('hex');
  users[name] = { salt, hash: hashPw(pw, salt), role };
  writeAtomic(F.users, users);
}
if (process.argv[2] === 'adduser') {
  try { addUser(process.argv[3], process.argv[4], process.argv[5]); console.log('user saved:', process.argv[3], process.argv[4]); process.exit(0); }
  catch (e) { console.error('usage: node server.js adduser <name> <admin|user|viewer> <password>\n' + e.message); process.exit(1); }
}
if (!users) {
  const pw = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString('base64url');
  addUser(process.env.ADMIN_USER || 'admin', 'admin', pw);
  console.log('\n=== First start: admin account created ===\n user: ' + (process.env.ADMIN_USER || 'admin') + (process.env.ADMIN_PASSWORD ? '\n password: (from ADMIN_PASSWORD)' : '\n password: ' + pw + '   <- shown once, change it with the adduser command') + '\n');
}
let SECRET = process.env.SESSION_SECRET;
if (!SECRET) { try { SECRET = fs.readFileSync(F.secret, 'utf8'); } catch (e) { SECRET = crypto.randomBytes(32).toString('hex'); fs.writeFileSync(F.secret, SECRET, { mode: 0o600 }); } }
const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const mkToken = (u, r) => { const p = Buffer.from(JSON.stringify({ u, r, exp: Date.now() + SESSION_HOURS * 3600e3 })).toString('base64url'); return p + '.' + sign(p); };
function auth(req) {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || ''); if (!m) return null;
  const [p, s] = m[1].split('.'); if (!p || !s) return null;
  const a = Buffer.from(sign(p)), b = Buffer.from(s); if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { const o = JSON.parse(Buffer.from(p, 'base64url')); return o.exp > Date.now() && users && users[o.u] ? o : null; } catch (e) { return null; }
}

/* ---------- rate limiting ---------- */
const hits = new Map();
function limited(key, max, ms) {
  const n = Date.now(), a = (hits.get(key) || []).filter(t => n - t < ms); a.push(n); hits.set(key, a); return a.length > max;
}
setInterval(() => { const n = Date.now(); for (const [k, v] of hits) if (!v.length || n - v[v.length - 1] > 3600e3) hits.delete(k); }, 600e3).unref();
const ipOf = req => (TRUST_PROXY && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || '?';

/* ---------- tickets (tenant portal) ---------- */
const CAT_H = { elec: 24, plum: 24, ac: 24, carp: 72, paint: 96, lock: 24, clean: 24, pest: 48, lift: 12, sec: 12, park: 48, noise: 48, move: 72, gen: 72 };
const PRIO_M = [2, 1, .5, .25], ACT = [1, 6, 7, 8];
const seqOf = no => +String(no).split('-')[2] || 0;
/* staff view = saved state + tickets/ratings that tenants submitted since staff last saved */
function merged() {
  const d = Object.assign({}, state.data || {}), sr = Object.assign({ list: [], seq: 0, cfg: {}, tok: {} }, d.sr || {});
  const have = new Set((sr.list || []).map(t => t.no)), extra = inbox.tickets.filter(t => !have.has(t.no));
  let list = extra.concat(sr.list || []);
  if (inbox.patches.length) list = list.map(t => { const p = inbox.patches.find(x => x.no === t.no && x.at === t.at); return p ? Object.assign({}, t, { rate: p.rate, rcom: p.rcom }) : t; });
  sr.list = list; sr.seq = Math.max(+sr.seq || 0, ...list.map(t => seqOf(t.no)));
  d.sr = sr; return d;
}
function unitByToken(d, k) {
  const tok = (d.sr && d.sr.tok) || {}; if (typeof k !== 'string' || k.length < 8 || k.length > 40) return null;
  const id = Object.keys(tok).find(x => tok[x] === k); if (!id) return null;
  const unit = (d.units || []).find(u => u.id == id && !u.del); if (!unit) return null;
  const con = (d.con || []).find(c => c.unit == unit.id && !c.del && ACT.includes(c.st)); if (!con) return null;
  const prop = (d.props || []).find(p => p.id == unit.prop && !p.del), ten = (d.ten || []).find(t => t.id == con.ten && !t.del) || {};
  return { unit, con, prop: prop || {}, ten };
}
const pubTicket = t => ({
  id: t.id, no: t.no, at: t.at, bld: t.bld, unit: t.unit, cat: t.cat, desc: t.desc, prio: t.prio, pref: t.pref, prefD: t.prefD, st: t.st, due: t.due, rate: t.rate, resAt: t.resAt, ackAt: t.ackAt, ph: [],
  log: (t.log || []).filter(e => e.pub).map(e => ({ at: e.at, t: e.t, st: e.st, pub: 1, txt: e.t === 'asg' ? '' : (e.txt || '') }))
});
function portalView(k) {
  const d = merged(), x = unitByToken(d, k); if (!x) return null;
  const c = d.co || {}, cfg = (d.sr && d.sr.cfg) || {};
  return {
    unit: { id: x.unit.id, no: x.unit.no, type: x.unit.type }, bld: { id: x.prop.id, nameAr: x.prop.nameAr, nameEn: x.prop.nameEn },
    tenant: { nameAr: x.ten.nameAr, nameEn: x.ten.nameEn }, cfg: { phone: cfg.phone || '', wel: cfg.wel || '' }, co: { name: c.name || '' },
    requests: d.sr.list.filter(t => t.unit === x.unit.id && !t.del).sort((a, b) => b.at - a.at).map(pubTicket)
  };
}
function createTicket(k, b) {
  const d = merged(), x = unitByToken(d, k); if (!x) return { code: 404, error: 'invalid link' };
  const cat = String(b.cat || ''); if (!(cat in CAT_H)) return { code: 400, error: 'invalid service' };
  const desc = String(b.desc || '').trim(); if (desc.length < 3 || desc.length > 2000) return { code: 400, error: 'invalid description' };
  const prio = Number.isInteger(+b.prio) && +b.prio >= 0 && +b.prio <= 3 ? +b.prio : 1;
  const pref = ['', 'am', 'pm', 'ev'].includes(b.pref) ? b.pref : '';
  const prefD = /^\d{4}-\d{2}-\d{2}$/.test(b.prefD || '') ? b.prefD : '';
  const phone = String(b.phone || '').trim(); if (phone && !/^[+\d][\d\s-]{6,18}$/.test(phone)) return { code: 400, error: 'invalid phone' };
  const name = String(b.name || '').trim().slice(0, 80);
  const ph = (Array.isArray(b.ph) ? b.ph : []).slice(0, 3).filter(s => typeof s === 'string' && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(s) && s.length < 400000);
  const dup = d.sr.list.find(t => t.unit === x.unit.id && t.cat === cat && t.desc === desc && Date.now() - t.at < 60e3);
  if (dup) return { request: pubTicket(dup) };
  if (limited('unit:' + x.unit.id, 10, 3600e3)) return { code: 429, error: 'too many requests for this unit, try later' };
  const seq = d.sr.seq + 1, at = Date.now();
  const t = {
    id: seq, no: 'SR-' + new Date().getFullYear() + '-' + String(seq).padStart(4, '0'), at, bld: x.unit.prop, unit: x.unit.id, con: x.con.id, ten: x.con.ten, cat, desc, prio, pref, prefD,
    phone: phone || x.ten.mobile || '', name, ph, st: 0, asg: '', log: [{ at, u: 'tenant', t: 'new', txt: '', st: 0, pub: 1 }], cost: 0, src: 'portal', due: at + Math.max(2, CAT_H[cat] * PRIO_M[prio]) * 36e5
  };
  inbox.tickets.push(t); saveInbox(); return { request: pubTicket(t) };
}
function rateTicket(k, b) {
  const d = merged(), x = unitByToken(d, k); if (!x) return { code: 404, error: 'invalid link' };
  const t = d.sr.list.find(r => r.no === b.no && r.unit === x.unit.id); if (!t) return { code: 404, error: 'request not found' };
  const n = +b.rate; if (!(n >= 1 && n <= 5) || !Number.isInteger(n)) return { code: 400, error: 'invalid rating' };
  if (t.st < 4) return { code: 400, error: 'request not resolved yet' }; if (t.rate) return { code: 409, error: 'already rated' };
  const own = inbox.tickets.find(r => r.no === t.no && r.at === t.at); if (own) own.rate = n;
  inbox.patches = inbox.patches.filter(p => !(p.no === t.no && p.at === t.at)); inbox.patches.push({ no: t.no, at: t.at, rate: n });
  saveInbox(); return { ok: true };
}
/* after staff saves: drop inbox items the saved data already contains; renumber on a ticket-number collision */
function reconcile() {
  const list = (state.data && state.data.sr && state.data.sr.list) || [], by = new Map(list.map(t => [t.no, t]));
  let max = Math.max(+(state.data && state.data.sr && state.data.sr.seq) || 0, ...list.map(t => seqOf(t.no)), ...inbox.tickets.map(t => seqOf(t.no)));
  inbox.tickets = inbox.tickets.filter(t => {
    const s = by.get(t.no); if (!s) return true; if (s.at === t.at && s.unit === t.unit) return false;
    const old = t.no; max++; t.id = max; t.no = 'SR-' + new Date().getFullYear() + '-' + String(max).padStart(4, '0');
    inbox.patches.forEach(p => { if (p.no === old && p.at === t.at) p.no = t.no; }); return true;
  });
  inbox.patches = inbox.patches.filter(p => { const s = by.get(p.no); if (s && s.at === p.at) return s.rate == null; return inbox.tickets.some(t => t.no === p.no && t.at === p.at); });
  saveInbox();
}

/* ---------- http ---------- */
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json', '.txt': 'text/plain; charset=utf-8' };
const SEC = { 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer', 'Cross-Origin-Opener-Policy': 'same-origin', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()' };
if (process.env.HSTS === '1') SEC['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
const send = (res, code, obj, extra) => { const b = JSON.stringify(obj); res.writeHead(code, Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, SEC, extra)); res.end(b); };
function body(req) {
  return new Promise((ok, no) => {
    let n = 0; const ch = [];
    req.on('data', c => { n += c.length; if (n > MAX_BODY) { no(Object.assign(new Error('payload too large'), { code: 413 })); req.destroy(); } else ch.push(c); });
    req.on('end', () => { try { ok(ch.length ? JSON.parse(Buffer.concat(ch)) : {}); } catch (e) { no(Object.assign(new Error('bad json'), { code: 400 })); } });
    req.on('error', no);
  });
}
function serveStatic(req, res, url) {
  let p = decodeURIComponent(url.pathname); if (p === '/') p = '/index.html';
  if (FLAT && p !== '/index.html') { res.writeHead(404, SEC); return res.end('not found'); }
  const f = path.normalize(path.join(PUB, p)); if (!f.startsWith(PUB + path.sep)) { res.writeHead(403, SEC); return res.end('forbidden'); }
  fs.readFile(f, (e, buf) => {
    if (e) { res.writeHead(404, SEC); return res.end('not found'); }
    const ext = path.extname(f).toLowerCase(); let out = buf;
    if (path.basename(f) === 'index.html') out = Buffer.from(buf.toString('utf8').replace('<head>', "<head><script>window.ERP_API='';</script>"));
    res.writeHead(200, Object.assign({ 'Content-Type': TYPES[ext] || 'application/octet-stream', 'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=3600' }, SEC)); res.end(out);
  });
}
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x'), ip = ipOf(req), p = url.pathname;
    if (p === '/healthz') return send(res, 200, { ok: true });
    if (!p.startsWith('/api/')) { if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'method not allowed' }); return serveStatic(req, res, url); }
    if (p === '/api/login' && req.method === 'POST') {
      const b = await body(req); if (limited('login:' + ip, 10, 60e3)) return send(res, 429, { error: 'too many attempts, wait a minute' });
      const u = users && users[String(b.user)]; const ok = u && crypto.timingSafeEqual(Buffer.from(hashPw(b.password || '', u.salt), 'hex'), Buffer.from(u.hash, 'hex'));
      if (!ok) return send(res, 401, { error: 'wrong user or password / بيانات الدخول غير صحيحة' });
      return send(res, 200, { token: mkToken(b.user, u.role), role: u.role, user: b.user });
    }
    if (p === '/api/state') {
      const a = auth(req); if (!a) return send(res, 401, { error: 'login required' });
      if (req.method === 'GET') {
        const rev = state.version + ':' + inbox.stamp;
        if (url.searchParams.get('since') === rev) return send(res, 200, { same: true, version: state.version, rev });
        return send(res, 200, { version: state.version, rev, data: state.data ? merged() : null });
      }
      if (req.method === 'PUT') {
        if (a.r === 'viewer') return send(res, 403, { error: 'read-only account' });
        const b = await body(req);
        if (+b.version !== state.version) return send(res, 409, { error: 'version conflict' });
        if (!b.data || typeof b.data !== 'object' || Array.isArray(b.data)) return send(res, 400, { error: 'invalid data' });
        state = { version: state.version + 1, data: b.data }; saveState(); reconcile();
        return send(res, 200, { version: state.version });
      }
    }
    if (p === '/api/portal' && req.method === 'GET') {
      if (limited('pv:' + ip, 120, 60e3)) return send(res, 429, { error: 'slow down' });
      const v = portalView(url.searchParams.get('k')); return v ? send(res, 200, v) : send(res, 404, { error: 'invalid link' });
    }
    if (p === '/api/portal/request' && req.method === 'POST') {
      if (limited('pr:' + ip, 15, 600e3)) return send(res, 429, { error: 'too many requests, try later' });
      const b = await body(req), r = createTicket(b.k, b); return r.error ? send(res, r.code, { error: r.error }) : send(res, 200, r);
    }
    if (p === '/api/portal/rate' && req.method === 'POST') {
      if (limited('pt:' + ip, 20, 600e3)) return send(res, 429, { error: 'too many requests, try later' });
      const b = await body(req), r = rateTicket(b.k, b); return r.error ? send(res, r.code, { error: r.error }) : send(res, 200, r);
    }
    send(res, 404, { error: 'not found' });
  } catch (e) { send(res, e.code >= 400 && e.code < 600 ? e.code : 500, { error: e.code ? e.message : 'server error' }); if (!e.code) console.error(e); }
});
server.requestTimeout = 30000;
server.listen(PORT, HOST, () => console.log(`Property ERP listening on http://${HOST}:${PORT}  (data: ${DATA})`));

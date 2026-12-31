require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const admin = require('firebase-admin');

admin.initializeApp({
  credential: process.env.FIREBASE_SERVICE_ACCOUNT && process.env.FIREBASE_SERVICE_ACCOUNT !== '{}'
    ? admin.credential.cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT))
    : admin.credential.applicationDefault(),
});
const db = admin.firestore();
const FV = admin.firestore.FieldValue;
process.on('unhandledRejection', (e) => console.error('UNHANDLED', e));
process.on('uncaughtException', (e) => console.error('UNCAUGHT', e));
const app = express();
app.set('trust proxy', 1);
// make async route errors return JSON instead of crashing the server
['get', 'post', 'put'].forEach((m) => {
  const orig = app[m].bind(app);
  app[m] = (p, ...h) => orig(p, ...h.map((f) => (typeof f === 'function' && f.length < 4
    ? (req, res, next) => Promise.resolve(f(req, res, next)).catch(next) : f)));
});
app.use(cors({ maxAge: 86400 }));
app.use(express.json({ limit: '1mb' }));

if (!process.env.JWT_SECRET) console.error('MISSING ENV: JWT_SECRET is not set in Render Environment');
const ADMINS = (process.env.ADMIN_PHONES || '').split(',').filter(Boolean);
const sha = (s) => crypto.createHash('sha256').update(s + process.env.JWT_SECRET).digest('hex');
const ok = (res, data = {}) => res.json({ ok: true, ...data });
const fail = (res, code, msg) => res.status(code).json({ ok: false, error: msg });

/* ---------- Provider engine: admin-configured APIs (recharge + SMS) ---------- */
const dns = require('dns').promises;
const net = require('net');
const privIp = (ip) => {
  if (net.isIPv4(ip)) { const [a, b] = ip.split('.').map(Number); return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127); }
  return net.isIPv6(ip) && (ip === '::1' || /^f[cd]/i.test(ip) || /^fe80/i.test(ip) || ip.startsWith('::ffff:'));
};
async function safeUrl(u) {
  const x = new URL(u);
  if (x.protocol !== 'https:') throw new Error('Sirf https URL allowed hai');
  const h = x.hostname;
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) throw new Error('Private address allowed nahi');
  const addrs = net.isIP(h) ? [{ address: h }] : await dns.lookup(h, { all: true });
  if (addrs.some((a) => privIp(a.address))) throw new Error('Private address allowed nahi');
}
const fill = (t, v, mode) => String(t || '').replace(/\{\{(\w+)\}\}/g, (_, k) => {
  const x = v[k] == null ? '' : String(v[k]);
  return mode === 'url' ? encodeURIComponent(x) : mode === 'json' ? JSON.stringify(x).slice(1, -1) : x.replace(/[\r\n]/g, '');
});
function buildReq(p, vars) {
  const headers = {};
  String(p.headers || '').split('\n').forEach((l) => { const i = l.indexOf(':'); if (i > 0) headers[l.slice(0, i).trim()] = fill(l.slice(i + 1).trim(), vars, 'raw'); });
  const url = fill(p.url, vars, 'url');
  let body;
  if (p.method === 'POST') {
    if (p.bodyType === 'form') { body = fill(p.body, vars, 'url'); headers['Content-Type'] = headers['Content-Type'] || 'application/x-www-form-urlencoded'; }
    else { body = fill(p.body, vars, 'json'); headers['Content-Type'] = headers['Content-Type'] || 'application/json'; }
  }
  return { url, method: p.method === 'POST' ? 'POST' : 'GET', headers, body };
}
async function callProvider(p, vars, max = 2000) {
  const r = buildReq(p, vars);
  await safeUrl(r.url);
  const ac = new AbortController();
  const to = setTimeout(() => ac.abort(), 20000);
  try {
    const res = await fetch(r.url, { method: r.method, headers: r.headers, body: r.body, signal: ac.signal, redirect: 'manual' });
    const text = (await res.text()).slice(0, max);
    let json = null; try { json = JSON.parse(text); } catch {}
    return { httpOk: res.ok, text, json };
  } finally { clearTimeout(to); }
}
const getPath = (o, p) => String(p || '').split('.').filter(Boolean).reduce((a, k) => (a == null ? undefined : a[k]), o);
const list = (x) => String(x || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
// Safe rule: only an explicit success/failed value settles an order. Anything unclear stays "pending" for admin review.
function interpret(p, resp) {
  const raw = resp.json ? getPath(resp.json, p.successPath) : resp.text.trim();
  const v = String(raw == null ? '' : raw).toLowerCase();
  const status = list(p.successValues).includes(v) ? 'success' : list(p.failedValues).includes(v) ? 'failed' : 'pending';
  return { status, ref: String(getPath(resp.json, p.refPath) || '') };
}
const parseCodes = (t) => Object.fromEntries(String(t || '').split('\n').map((l) => l.split('=').map((x) => x.trim())).filter((x) => x[0] && x[1]));
async function activeProvider(kind) {
  const st = (await db.doc('config/settings').get()).data() || {};
  const id = st[{ sms: 'smsProvider', recharge: 'rechargeProvider', lookup: 'lookupProvider', plans: 'plansProvider', billfetch: 'billfetchProvider' }[kind]];
  if (!id) return null;
  const s = await db.doc('providers/' + id).get();
  return s.exists ? { id, ...s.data() } : null;
}
async function sendSms(phone, text) {
  const p = await activeProvider('sms');
  if (!p) { console.log('[DEV SMS]', phone, text); return; }
  const otp = (String(text).match(/\b\d{6}\b/) || [''])[0];
  const resp = await callProvider(p, { phone, phone91: '91' + phone, message: text, otp, apikey: p.apiKey || '' });
  if (p.successValues && interpret(p, resp).status !== 'success') throw new Error('SMS gateway ne reject kiya');
}
async function settleOrder(id, result, ref = '') {
  const oref = db.doc('txns/' + id);
  await db.runTransaction(async (t) => {
    const o = (await t.get(oref)).data();
    if (!o || !['pending', 'processing'].includes(o.status)) throw new Error('Order pehle hi settle ho chuka hai');
    const uref = db.doc('users/' + o.phone);
    if (result === 'success') t.update(uref, { bal: FV.increment(o.profit), sale: FV.increment(o.amt), profit: FV.increment(o.profit) });
    else t.update(uref, { bal: FV.increment(o.amt), lastSigT: 0 });
    if (result === 'success' && o.dist && o.distComm > 0) t.update(db.doc('users/' + o.dist), { bal: FV.increment(o.distComm), commEarned: FV.increment(o.distComm) });
    t.update(oref, { status: result, ref, settledAt: Date.now(), ...(o.provName ? { note: 'Provider: ' + o.provName } : {}) });
  });
}

/* ---------- Provider status check (pending orders) ---------- */
// Status URL: set p.statusUrl (template with {{orderId}} {{apikey}}), or it is derived automatically for A1Topup.
function statusUrlFor(p) {
  if (p.statusUrl) return p.statusUrl;
  const m = String(p.url || '').match(/^(https:\/\/business\.a1topup\.com)\/(recharge|sandbox)\/api/i);
  return m ? m[1] + '/' + m[2].toLowerCase() + '/status?token={{apikey}}&orderid={{orderId}}&format=json' : '';
}
// Never trusts a callback: it re-asks the provider for the real status, then settles only on an explicit success/failed.
async function verifyOrder(id) {
  const snap = await db.doc('txns/' + id).get();
  const o = snap.data();
  if (!o || !o.prov || !['pending', 'processing'].includes(o.status)) return 'skip';
  const ps = await db.doc('providers/' + o.prov).get();
  if (!ps.exists) return 'skip';
  const p = ps.data();
  const url = statusUrlFor(p);
  if (!url) return 'skip';
  const resp = await callProvider({ ...p, method: 'GET', url, headers: p.headers }, { orderId: id, apikey: p.apiKey || '' });
  const r = interpret(p, resp);
  if (r.status === 'success' || r.status === 'failed') { await settleOrder(id, r.status, r.ref); return r.status; }
  return 'pending';
}
async function sweepPending() {
  try {
    const q = await db.collection('txns').where('status', '==', 'pending').get();
    const now = Date.now();
    const ids = q.docs.filter((d) => { const o = d.data(); return o.prov && now - o.t > 45000 && now - o.t < 3 * 864e5; }).slice(0, 20).map((d) => d.id);
    for (const id of ids) { try { await verifyOrder(id); } catch (e) { console.error('verify', id, e.message); } }
  } catch (e) { console.error('sweep', e.message); }
}
setInterval(sweepPending, 90 * 1000);

/* ---------- auth middleware ---------- */
function auth(req, res, next) {
  try {
    const t = (req.headers.authorization || '').replace('Bearer ', '');
    req.user = jwt.verify(t, process.env.JWT_SECRET);
    next();
  } catch { fail(res, 401, 'Login required'); }
}
const adminOnly = (req, res, next) =>
  ADMINS.includes(req.user.phone) ? next() : fail(res, 403, 'Admin only');

/* ---------- OTP login ---------- */
const otpLimit = rateLimit({ windowMs: 10 * 60 * 1000, max: 5 });
app.post('/auth/send-otp', otpLimit, async (req, res) => {
  const { phone } = req.body;
  if (!/^[6-9]\d{9}$/.test(phone || '')) return fail(res, 400, 'Invalid number');
  const isTest = !!(process.env.TEST_PHONE && process.env.TEST_OTP && phone === process.env.TEST_PHONE);
  const code = isTest ? String(process.env.TEST_OTP) : String(crypto.randomInt(100000, 1000000));
  await db.doc('otps/' + phone).set({ hash: sha(code), exp: Date.now() + 5 * 60 * 1000, tries: 0 });
  if (!isTest) await sendSms(phone, `Your RechFast OTP is ${code}. Valid for 5 minutes.`);
  ok(res);
});
app.post('/auth/verify-otp', otpLimit, async (req, res) => {
  const { phone, code, name } = req.body;
  const ref = db.doc('otps/' + phone);
  const s = await ref.get();
  if (!s.exists) return fail(res, 400, 'OTP not requested');
  const o = s.data();
  if (Date.now() > o.exp || o.tries >= 5) return fail(res, 400, 'OTP expired');
  if (o.hash !== sha(String(code))) { await ref.update({ tries: FV.increment(1) }); return fail(res, 400, 'Wrong OTP'); }
  await ref.delete();
  const uref = db.doc('users/' + phone);
  if (!(await uref.get()).exists)
    await uref.set({ phone, name: name || 'User ' + phone.slice(-4), bal: 0, sale: 0, profit: 0, blocked: false, created: Date.now() });
  const token = jwt.sign({ phone }, process.env.JWT_SECRET, { expiresIn: '30d' });
  const dd = await db.doc('distributors/' + phone).get();
  ok(res, { token, isAdmin: ADMINS.includes(phone), isDist: dd.exists && !!dd.data().active });
});

/* ---------- user ---------- */
app.get('/me', auth, async (req, res) => {
  const u = (await db.doc('users/' + req.user.phone).get()).data();
  const dd = await db.doc('distributors/' + req.user.phone).get();
  const pn = await db.doc('pins/' + req.user.phone).get();
  ok(res, { user: { ...u, hasPin: pn.exists }, isAdmin: ADMINS.includes(req.user.phone), isDist: dd.exists && !!dd.data().active });
});
app.get('/margins', auth, async (req, res) => {
  const s = await db.doc('config/margins').get();
  ok(res, { margins: s.exists ? s.data() : {} });
});
app.get('/history', auth, async (req, res) => {
  const q = await db.collection('txns').where('phone', '==', req.user.phone).limit(200).get();
  const items = q.docs.map((d) => ({ id: d.id, ...d.data() })).sort((a, b) => b.t - a.t);
  ok(res, { items });
});
app.post('/deposit-request', auth, async (req, res) => {
  const { amount, utr } = req.body;
  if (!(amount > 0) || !utr || utr.length < 6) return fail(res, 400, 'Amount and UTR required');
  const dup = await db.collection('deposits').where('utr', '==', utr).limit(1).get();
  if (!dup.empty) return fail(res, 400, 'UTR already used');
  await db.collection('deposits').add({ phone: req.user.phone, amount, utr, status: 'pending', t: Date.now() });
  ok(res);
});

/* ---------- Transaction PIN (4 digit): required for every recharge/payment ---------- */
const PIN_RE = /^\d{4}$/;
const pinHash = (phone, pin) => sha('pin:' + phone + ':' + pin);
// Returns null when the PIN is right, otherwise an error object. 5 wrong tries lock the PIN for 15 minutes.
async function checkPin(phone, pin) {
  const ref = db.doc('pins/' + phone);
  const s = await ref.get();
  if (!s.exists) return { code: 403, msg: 'Pehle apna 4 digit PIN banayein', needPin: true };
  const d = s.data(), now = Date.now();
  if (d.lock && d.lock > now) return { code: 429, msg: `Bahut galat PIN. ${Math.ceil((d.lock - now) / 60000)} minute baad try karein ya PIN reset karein`, pinErr: true };
  if (!PIN_RE.test(String(pin || ''))) return { code: 400, msg: '4 digit PIN daalein', pinErr: true };
  if (d.hash !== pinHash(phone, String(pin))) {
    const f = (d.fails || 0) + 1;
    if (f >= 5) { await ref.update({ fails: 0, lock: now + 15 * 60 * 1000 }); return { code: 429, msg: '5 baar galat PIN. 15 minute ke liye lock ho gaya', pinErr: true }; }
    await ref.update({ fails: f });
    return { code: 403, msg: `Galat PIN (${5 - f} try bache)`, pinErr: true };
  }
  if (d.fails) await ref.update({ fails: 0 });
  return null;
}
const pinFail = (res, r) => res.status(r.code).json({ ok: false, error: r.msg, pinErr: !!r.pinErr, needPin: !!r.needPin });
const pinLimit = rateLimit({ windowMs: 10 * 60 * 1000, max: 30 });
const pinOtpLimit = rateLimit({ windowMs: 10 * 60 * 1000, max: 6 });
app.post('/pin/set', auth, pinLimit, async (req, res) => {
  const pin = String((req.body || {}).pin || '');
  if (!PIN_RE.test(pin)) return fail(res, 400, '4 digit PIN daalein');
  const ref = db.doc('pins/' + req.user.phone);
  if ((await ref.get()).exists) return fail(res, 400, 'PIN pehle se set hai. Change PIN use karein');
  await ref.set({ hash: pinHash(req.user.phone, pin), fails: 0, lock: 0, t: Date.now() });
  ok(res);
});
app.post('/pin/change', auth, pinLimit, async (req, res) => {
  const { oldPin, pin } = req.body || {};
  if (!PIN_RE.test(String(pin || ''))) return fail(res, 400, 'Naya 4 digit PIN daalein');
  const r = await checkPin(req.user.phone, oldPin);
  if (r) return pinFail(res, r);
  await db.doc('pins/' + req.user.phone).set({ hash: pinHash(req.user.phone, String(pin)), fails: 0, lock: 0, t: Date.now() });
  ok(res);
});
// Forgot PIN: OTP goes to the account's own mobile number.
app.post('/pin/forgot', auth, pinOtpLimit, async (req, res) => {
  const phone = req.user.phone;
  const isTest = !!(process.env.TEST_PHONE && process.env.TEST_OTP && phone === process.env.TEST_PHONE);
  const code = isTest ? String(process.env.TEST_OTP) : String(crypto.randomInt(100000, 1000000));
  await db.doc('otps/pin_' + phone).set({ hash: sha(code), exp: Date.now() + 5 * 60 * 1000, tries: 0 });
  if (!isTest) { try { await sendSms(phone, `Your RechFast PIN reset OTP is ${code}. Valid for 5 minutes. Do not share it.`); } catch (e) { return fail(res, 502, 'OTP nahi bhej paye, thodi der baad try karein'); } }
  ok(res);
});
app.post('/pin/reset', auth, pinOtpLimit, async (req, res) => {
  const { otp, pin } = req.body || {};
  if (!PIN_RE.test(String(pin || ''))) return fail(res, 400, 'Naya 4 digit PIN daalein');
  const ref = db.doc('otps/pin_' + req.user.phone);
  const s = await ref.get();
  if (!s.exists) return fail(res, 400, 'Pehle OTP mangwayein');
  const o = s.data();
  if (Date.now() > o.exp || o.tries >= 5) return fail(res, 400, 'OTP expire ho gaya, dobara mangwayein');
  if (o.hash !== sha(String(otp || ''))) { await ref.update({ tries: FV.increment(1) }); return fail(res, 400, 'Galat OTP'); }
  await ref.delete();
  await db.doc('pins/' + req.user.phone).set({ hash: pinHash(req.user.phone, String(pin)), fails: 0, lock: 0, t: Date.now() });
  ok(res);
});

/* ---------- recharge: wallet debit is atomic; provider result settles it ---------- */
app.post('/recharge', auth, async (req, res) => {
  const { kind, operator, number, amount } = req.body;
  if (!(amount > 0) || !number || !operator) return fail(res, 400, 'Invalid request');
  const m = (await db.doc('config/margins').get()).data() || {};
  if (String(number).length > 40) return fail(res, 400, 'Number bahut lamba hai');
  let rate;
  if (kind === 'DTH') rate = (m.DTH || {})[operator];
  else if (kind === 'Mobile') rate = ((m.OPS || {})[operator] || [])[0];
  else {
    const svc = (await getServices()).find((x) => x.key === kind && x.on);
    const b = svc && svc.billers.find((x) => x.name === operator);
    rate = b ? +b.margin || 0 : undefined;
  }
  if (rate === undefined) return fail(res, 400, 'Operator not supported');
  const pr = await checkPin(req.user.phone, req.body.pin);
  if (pr) return pinFail(res, pr);
  const profit = +((amount * rate) / 100).toFixed(2);
  const uref = db.doc('users/' + req.user.phone);
  const oref = db.collection('txns').doc();
  try {
    await db.runTransaction(async (t) => {
      const u = (await t.get(uref)).data();
      if (u.blocked) throw new Error('Account blocked');
      if (u.bal < amount) throw new Error('Insufficient balance');
      let dp = null, dc = 0;
      if (u.distributor) { const dd = (await t.get(db.doc('distributors/' + u.distributor))).data(); if (dd && dd.active) { dp = u.distributor; dc = +((amount * (+dd.commission || 0)) / 100).toFixed(2); } }
      const sig = [kind, operator, number, amount].join('|'), nowT = Date.now();
      if (u.lastSig === sig && nowT - (u.lastSigT || 0) < 60000) throw new Error('Ye recharge abhi hua hai. 1 minute baad dobara try karein');
      t.update(uref, { bal: FV.increment(-amount), lastSig: sig, lastSigT: nowT });
      t.set(oref, { phone: req.user.phone, kind: 'Recharge', type: kind, desc: `${operator} · ${number}`, operator, number, amt: amount, profit, status: 'pending', note: 'Manual processing', dist: dp, distComm: dc, t: Date.now() });
    });
  } catch (e) { return fail(res, 400, e.message); }
  // No active recharge API => order stays pending for the admin to complete manually.
  let status = 'pending', ref = '', note = 'Manual processing';
  const p = await activeProvider('recharge');
  if (p) {
    await oref.update({ prov: p.id, provName: p.name || 'Provider' });
    try {
      const codes = parseCodes(p.opCodes);
      const resp = await callProvider(p, { kind, operator, opcode: codes[operator] || operator, number, amount, orderId: oref.id, apikey: p.apiKey || '' });
      ({ status, ref } = interpret(p, resp));
      note = 'Provider: ' + p.name + (status === 'pending' ? ' (check karein)' : '');
    } catch (e) { status = 'pending'; note = 'Provider error: ' + e.message; }
  }
  if (status === 'success' || status === 'failed') await settleOrder(oref.id, status, ref);
  else await oref.update({ note });
  await oref.update({ note });
  if (status === 'failed') return fail(res, 502, 'Recharge failed, amount refunded');
  ok(res, { orderId: oref.id, status });
});

/* Provider callback (A1Topup etc.): GET /provider-callback?txid=<our orderId>&status=Success|Failure&opid=... */
const cbLimit = rateLimit({ windowMs: 60 * 1000, max: 120 });
app.get('/provider-callback', cbLimit, async (req, res) => {
  const id = String(req.query.txid || req.query.orderid || '');
  if (/^[A-Za-z0-9]{10,40}$/.test(id)) verifyOrder(id).catch((e) => console.error('callback verify', id, e.message));
  res.status(200).send('OK');
});

/* ---------- admin ---------- */
app.get('/payment-info', auth, async (req, res) => {
  const s = await db.doc('config/payment').get();
  ok(res, { payment: s.exists ? s.data() : {} });
});
app.put('/admin/payment', auth, adminOnly, async (req, res) => {
  const { upi = '', name = '', qr = '' } = req.body || {};
  if (String(upi).length > 100 || String(name).length > 100) return fail(res, 400, 'Text too long');
  if (qr && (!/^data:image\/(jpeg|png|webp);base64,/.test(qr) || qr.length > 800000)) return fail(res, 400, 'QR image invalid or too large');
  await db.doc('config/payment').set({ upi: String(upi).trim(), name: String(name).trim(), qr });
  ok(res);
});
app.get('/admin/stats', auth, adminOnly, async (req, res) => {
  const [u, t, d] = await Promise.all([db.collection('users').get(), db.collection('txns').get(), db.collection('deposits').where('status', '==', 'pending').get()]);
  const rc = t.docs.map((x) => x.data()).filter((x) => x.kind === 'Recharge' && x.status === 'success');
  ok(res, { users: u.size, sale: rc.reduce((s, x) => s + x.amt, 0), profit: rc.reduce((s, x) => s + x.profit, 0), pendingDeposits: d.size });
});
app.get('/admin/users', auth, adminOnly, async (req, res) => ok(res, { items: (await db.collection('users').limit(500).get()).docs.map((d) => d.data()) }));
app.get('/admin/orders', auth, adminOnly, async (req, res) => ok(res, { items: (await db.collection('txns').orderBy('t', 'desc').limit(300).get()).docs.map((d) => ({ id: d.id, ...d.data() })) }));
app.get('/admin/deposits', auth, adminOnly, async (req, res) => ok(res, { items: (await db.collection('deposits').orderBy('t', 'desc').limit(200).get()).docs.map((d) => ({ id: d.id, ...d.data() })) }));
app.post('/admin/deposits/:id/:action', auth, adminOnly, async (req, res) => {
  const ref = db.doc('deposits/' + req.params.id);
  try {
    await db.runTransaction(async (t) => {
      const d = (await t.get(ref)).data();
      if (!d || d.status !== 'pending') throw new Error('Already processed');
      if (req.params.action === 'approve') {
        t.update(db.doc('users/' + d.phone), { bal: FV.increment(d.amount) });
        t.set(db.collection('txns').doc(), { phone: d.phone, kind: 'Deposit', desc: 'Wallet deposit · ' + d.utr, amt: d.amount, profit: 0, status: 'success', t: Date.now() });
        t.update(ref, { status: 'approved' });
      } else t.update(ref, { status: 'rejected' });
    });
    ok(res);
  } catch (e) { fail(res, 400, e.message); }
});
app.post('/admin/users/:phone/block', auth, adminOnly, async (req, res) => { await db.doc('users/' + req.params.phone).update({ blocked: !!req.body.blocked }); ok(res); });
app.post('/admin/users/:phone/adjust', auth, adminOnly, async (req, res) => { await db.doc('users/' + req.params.phone).update({ bal: FV.increment(+req.body.amount || 0) }); ok(res); });
app.put('/admin/margins', auth, adminOnly, async (req, res) => { await db.doc('config/margins').set(req.body); ok(res); });

/* ---------- notice ---------- */
app.get('/notice', auth, async (req, res) => { const s = await db.doc('config/notice').get(); ok(res, { notice: s.exists ? s.data() : {} }); });
app.put('/admin/notice', auth, adminOnly, async (req, res) => {
  const { text = '', on = false } = req.body || {};
  if (String(text).length > 500) return fail(res, 400, 'Notice bahut lamba hai');
  await db.doc('config/notice').set({ text: String(text), on: !!on, t: Date.now() });
  ok(res);
});
/* ---------- user detail ---------- */
app.get('/admin/users/:phone/history', auth, adminOnly, async (req, res) => {
  const ph = req.params.phone;
  const [u, t, d] = await Promise.all([db.doc('users/' + ph).get(), db.collection('txns').where('phone', '==', ph).limit(200).get(), db.collection('deposits').where('phone', '==', ph).limit(100).get()]);
  const srt = (x) => x.docs.map((q) => ({ id: q.id, ...q.data() })).sort((a, b) => b.t - a.t);
  ok(res, { user: u.data() || {}, txns: srt(t), deposits: srt(d) });
});
/* ---------- manual order settle ---------- */
app.post('/admin/orders/:id/:action', auth, adminOnly, async (req, res) => {
  const r = req.params.action === 'success' ? 'success' : req.params.action === 'fail' ? 'failed' : null;
  if (!r) return fail(res, 400, 'Invalid action');
  try { await settleOrder(req.params.id, r, String((req.body || {}).ref || 'manual')); ok(res); } catch (e) { fail(res, 400, e.message); }
});
/* ---------- API providers: add / replace / remove ---------- */
const FIELDS = ['type', 'name', 'method', 'url', 'statusUrl', 'headers', 'bodyType', 'body', 'opCodes', 'successPath', 'successValues', 'failedValues', 'refPath', 'opMap', 'opPath', 'circlePath', 'listPath', 'amountKey', 'validityKey', 'dataKey', 'descKey', 'catKey', 'amountPath', 'namePath', 'dueDatePath'];
const pub = (id, d, st) => { const { apiKey, ...r } = d; return { id, ...r, hasKey: !!apiKey, keyTail: apiKey ? apiKey.slice(-4) : '', active: [st.rechargeProvider, st.smsProvider, st.lookupProvider, st.plansProvider, st.billfetchProvider].includes(id) }; };
app.get('/admin/providers', auth, adminOnly, async (req, res) => {
  const st = (await db.doc('config/settings').get()).data() || {};
  const q = await db.collection('providers').get();
  ok(res, { items: q.docs.map((d) => pub(d.id, d.data(), st)) });
});
app.post('/admin/providers', auth, adminOnly, async (req, res) => {
  const b = req.body || {};
  const d = {};
  FIELDS.forEach((k) => { d[k] = String(b[k] == null ? '' : b[k]).slice(0, 3000); });
  if (!['recharge', 'sms', 'lookup', 'plans', 'billfetch'].includes(d.type)) return fail(res, 400, 'Type recharge, sms, lookup, plans ya billfetch hona chahiye');
  if (!d.name) return fail(res, 400, 'Naam daalein');
  try { await safeUrl(d.url.replace(/\{\{\w+\}\}/g, 'x')); } catch (e) { return fail(res, 400, e.message); }
  const ref = b.id ? db.doc('providers/' + b.id) : db.collection('providers').doc();
  const old = b.id ? (await ref.get()).data() || {} : {};
  d.apiKey = b.apiKey ? String(b.apiKey).slice(0, 500) : old.apiKey || '';
  d.t = Date.now();
  await ref.set(d);
  ok(res, { id: ref.id });
});
app.delete('/admin/providers/:id', auth, adminOnly, async (req, res) => {
  await db.doc('providers/' + req.params.id).delete();
  const st = (await db.doc('config/settings').get()).data() || {};
  const up = {};
  if (st.rechargeProvider === req.params.id) up.rechargeProvider = null;
  if (st.smsProvider === req.params.id) up.smsProvider = null;
  if (st.lookupProvider === req.params.id) up.lookupProvider = null;
  if (st.plansProvider === req.params.id) up.plansProvider = null;
  if (st.billfetchProvider === req.params.id) up.billfetchProvider = null;
  if (Object.keys(up).length) await db.doc('config/settings').set(up, { merge: true });
  ok(res);
});
app.post('/admin/providers/:id/activate', auth, adminOnly, async (req, res) => {
  const s = await db.doc('providers/' + req.params.id).get();
  if (!s.exists) return fail(res, 404, 'Provider nahi mila');
  const key = s.data().type + 'Provider';
  await db.doc('config/settings').set({ [key]: req.body && req.body.active === false ? null : req.params.id }, { merge: true });
  ok(res);
});
app.post('/admin/providers/:id/preview', auth, adminOnly, async (req, res) => {
  const s = await db.doc('providers/' + req.params.id).get();
  if (!s.exists) return fail(res, 404, 'Provider nahi mila');
  const p = s.data();
  const codes = parseCodes(p.opCodes);
  const vars = { kind: 'Mobile', operator: 'Jio', opcode: codes.Jio || 'Jio', number: '9999999999', amount: '10', orderId: 'TEST123', phone: '9999999999', message: 'Test message', circle: 'Delhi', apikey: p.apiKey || '' };
  const r = buildReq(p, vars);
  const mask = (x) => (p.apiKey ? String(x == null ? '' : x).split(p.apiKey).join('****') : String(x == null ? '' : x));
  ok(res, { method: r.method, url: mask(r.url), headers: Object.fromEntries(Object.entries(r.headers).map(([k, v]) => [k, mask(v)])), body: mask(r.body) });
});
app.post('/admin/providers/:id/test-sms', auth, adminOnly, async (req, res) => {
  const s = await db.doc('providers/' + req.params.id).get();
  if (!s.exists || s.data().type !== 'sms') return fail(res, 400, 'SMS provider chunein');
  const p = s.data();
  const phone = String((req.body || {}).phone || '');
  if (!/^[6-9]\d{9}$/.test(phone)) return fail(res, 400, 'Sahi number daalein');
  const resp = await callProvider(p, { phone, phone91: '91' + phone, message: 'RechFast test message 123456', otp: '123456', apikey: p.apiKey || '' });
  ok(res, { status: interpret(p, resp).status, httpOk: resp.httpOk, response: resp.text.slice(0, 300) });
});

/* ---------- distributors ---------- */
const distOnly = async (req, res, next) => {
  const s = await db.doc('distributors/' + req.user.phone).get();
  if (!s.exists || !s.data().active) return fail(res, 403, 'Sirf distributor');
  req.dist = s.data();
  next();
};
const byT = (q) => q.docs.map((d) => ({ id: d.id, ...d.data() })).sort((a, b) => b.t - a.t);
app.get('/dist/overview', auth, distOnly, async (req, res) => {
  const me = req.user.phone;
  const [r, o, u] = await Promise.all([db.collection('users').where('distributor', '==', me).get(), db.collection('txns').where('dist', '==', me).get(), db.doc('users/' + me).get()]);
  const ords = o.docs.map((d) => d.data());
  const me2 = u.data() || {};
  ok(res, { name: req.dist.name, commission: req.dist.commission || 0, retailers: r.size, orders: ords.length, pending: ords.filter((x) => ['pending', 'processing'].includes(x.status)).length, sale: ords.filter((x) => x.status === 'success').reduce((a, x) => a + x.amt, 0), comm: me2.commEarned || 0, bal: me2.bal || 0 });
});
app.get('/dist/retailers', auth, distOnly, async (req, res) => {
  const q = await db.collection('users').where('distributor', '==', req.user.phone).limit(500).get();
  ok(res, { items: q.docs.map((d) => d.data()) });
});
app.post('/dist/retailers', auth, distOnly, async (req, res) => {
  const { phone, name } = req.body || {};
  if (!/^[6-9]\d{9}$/.test(phone || '')) return fail(res, 400, 'Sahi 10 digit number daalein');
  if (phone === req.user.phone) return fail(res, 400, 'Apna number nahi jod sakte');
  const ref = db.doc('users/' + phone);
  const s = await ref.get();
  if (s.exists) return s.data().distributor === req.user.phone ? ok(res) : fail(res, 400, 'Ye number pehle se registered hai');
  await ref.set({ phone, name: String(name || '').slice(0, 60) || 'User ' + phone.slice(-4), bal: 0, sale: 0, profit: 0, blocked: false, distributor: req.user.phone, created: Date.now() });
  ok(res);
});
async function ownRetailer(me, phone) { const s = await db.doc('users/' + phone).get(); return s.exists && s.data().distributor === me ? s.data() : null; }
app.post('/dist/retailers/:phone/transfer', auth, distOnly, async (req, res) => {
  const amt = +((req.body || {}).amount);
  if (!(amt > 0) || amt > 1000000) return fail(res, 400, 'Sahi amount daalein');
  const me = req.user.phone, rp = req.params.phone;
  try {
    await db.runTransaction(async (t) => {
      const [d, r] = await Promise.all([t.get(db.doc('users/' + me)), t.get(db.doc('users/' + rp))]);
      if (!r.exists || r.data().distributor !== me) throw new Error('Ye aapka retailer nahi hai');
      if (r.data().blocked || d.data().blocked) throw new Error('Account blocked hai');
      if ((d.data().bal || 0) < amt) throw new Error('Aapke wallet mein balance kam hai');
      const now = Date.now();
      t.update(db.doc('users/' + me), { bal: FV.increment(-amt) });
      t.update(db.doc('users/' + rp), { bal: FV.increment(amt) });
      t.set(db.collection('txns').doc(), { phone: rp, kind: 'Deposit', desc: 'Distributor transfer · ' + me, amt, profit: 0, status: 'success', t: now });
      t.set(db.collection('txns').doc(), { phone: me, kind: 'Transfer', desc: 'Transfer to ' + rp, amt, profit: 0, status: 'success', t: now });
    });
    ok(res);
  } catch (e) { fail(res, 400, e.message); }
});
app.post('/dist/retailers/:phone/block', auth, distOnly, async (req, res) => {
  if (!(await ownRetailer(req.user.phone, req.params.phone))) return fail(res, 403, 'Ye aapka retailer nahi hai');
  await db.doc('users/' + req.params.phone).update({ blocked: !!(req.body || {}).blocked });
  ok(res);
});
app.get('/dist/orders', auth, distOnly, async (req, res) => {
  const q = await db.collection('txns').where('dist', '==', req.user.phone).limit(300).get();
  ok(res, { items: byT(q) });
});
app.get('/dist/retailers/:phone/history', auth, distOnly, async (req, res) => {
  const u = await ownRetailer(req.user.phone, req.params.phone);
  if (!u) return fail(res, 403, 'Ye aapka retailer nahi hai');
  const q = await db.collection('txns').where('phone', '==', req.params.phone).limit(200).get();
  ok(res, { user: u, txns: byT(q) });
});
/* admin: manage distributors */
app.get('/admin/distributors', auth, adminOnly, async (req, res) => {
  const [d, u] = await Promise.all([db.collection('distributors').get(), db.collection('users').limit(3000).get()]);
  const cnt = {}, bal = {};
  u.docs.forEach((x) => { const v = x.data(); bal[x.id] = v.bal || 0; if (v.distributor) cnt[v.distributor] = (cnt[v.distributor] || 0) + 1; });
  ok(res, { items: d.docs.map((x) => ({ ...x.data(), retailers: cnt[x.id] || 0, bal: bal[x.id] || 0 })) });
});
app.post('/admin/distributors', auth, adminOnly, async (req, res) => {
  const { phone, name, commission = 0, active = true } = req.body || {};
  if (!/^[6-9]\d{9}$/.test(phone || '')) return fail(res, 400, 'Sahi 10 digit number daalein');
  const c = +commission;
  if (!(c >= 0 && c <= 20)) return fail(res, 400, 'Commission 0 se 20 % ke beech rakhein');
  const uref = db.doc('users/' + phone);
  const us = await uref.get();
  if (us.exists && us.data().distributor) return fail(res, 400, 'Ye number kisi distributor ka retailer hai');
  if (!us.exists) await uref.set({ phone, name: String(name || '').slice(0, 60) || 'Distributor ' + phone.slice(-4), bal: 0, sale: 0, profit: 0, blocked: false, created: Date.now() });
  await db.doc('distributors/' + phone).set({ phone, name: String(name || '').slice(0, 60), commission: c, active: !!active, t: Date.now() });
  ok(res);
});
app.delete('/admin/distributors/:phone', auth, adminOnly, async (req, res) => { await db.doc('distributors/' + req.params.phone).delete(); ok(res); });

/* ---------- plans ---------- */
app.get('/plans', auth, async (req, res) => { const s = await db.doc('config/plans').get(); ok(res, { items: s.exists ? s.data().items || {} : {}, lookup: !!(await activeProvider('lookup')) }); });
app.put('/admin/plans', auth, adminOnly, async (req, res) => {
  const items = (req.body || {}).items;
  if (!items || typeof items !== 'object') return fail(res, 400, 'Invalid plans');
  const out = {};
  for (const [op, arr] of Object.entries(items)) {
    if (!Array.isArray(arr)) continue;
    out[String(op).slice(0, 40)] = arr.slice(0, 300).map((p) => ({ amount: +p.amount, validity: String(p.validity || '').slice(0, 40), data: String(p.data || '').slice(0, 40), cat: String(p.cat || 'Plans').slice(0, 30), desc: String(p.desc || '').slice(0, 200) })).filter((p) => p.amount > 0 && p.amount <= 100000);
  }
  await db.doc('config/plans').set({ items: out, t: Date.now() });
  ok(res);
});

/* ---------- number -> operator -> plans (admin-controlled APIs) ---------- */
const str200 = (x) => (x == null ? '' : String(x).slice(0, 200));
async function runLookup(p, number, ops) {
  const resp = await callProvider(p, { number, apikey: p.apiKey || '' });
  if (!resp.json) throw new Error('Lookup API ka jawab JSON nahi tha: ' + resp.text.slice(0, 150));
  const raw = String(getPath(resp.json, p.opPath) || '').trim();
  if (!raw) throw new Error('Lookup ke jawab mein operator nahi mila. Jawab: ' + resp.text.slice(0, 200));
  const circle = String(getPath(resp.json, p.circlePath) || '').trim();
  const map = Object.fromEntries(Object.entries(parseCodes(p.opMap)).map(([k, v]) => [k.toLowerCase(), v]));
  const cand = map[raw.toLowerCase()] || raw;
  const operator = ops.find((o) => o.toLowerCase() === String(cand).toLowerCase());
  if (!operator) throw new Error('Operator match nahi hua: "' + raw + '" (opMap mein add karein)');
  return { operator, circle };
}
function normPlans(p, json) {
  const src = getPath(json, p.listPath);
  const out = [];
  const push = (it, cat) => {
    if (!it || typeof it !== 'object') return;
    const amount = +String(getPath(it, p.amountKey || 'amount')).replace(/[^\d.]/g, '');
    if (!(amount > 0 && amount <= 100000)) return;
    out.push({ amount, validity: str200(getPath(it, p.validityKey || 'validity')), data: str200(getPath(it, p.dataKey || 'data')), desc: str200(getPath(it, p.descKey || 'desc')), cat: cat || str200(getPath(it, p.catKey || 'cat')) || 'Plans' });
  };
  if (Array.isArray(src)) src.forEach((it) => push(it));
  else if (src && typeof src === 'object') Object.entries(src).forEach(([k, arr]) => { if (Array.isArray(arr)) arr.forEach((it) => push(it, k)); });
  return out.slice(0, 400);
}
async function runPlans(p, operator, circle, number) {
  const codes = parseCodes(p.opCodes);
  const resp = await callProvider(p, { operator, opcode: codes[operator] || operator, circle, number, apikey: p.apiKey || '' }, 400000);
  if (!resp.json) throw new Error('Plans API ka jawab JSON nahi tha: ' + resp.text.slice(0, 150));
  const plans = normPlans(p, resp.json);
  if (!plans.length) throw new Error('Plans nahi mile, list path aur keys check karein. Jawab: ' + resp.text.slice(0, 200));
  return plans;
}
const planCache = new Map();
const planLimit = rateLimit({ windowMs: 60 * 1000, max: 30 });
const lookupCache = new Map(), inflight = new Map();
const once = (k, fn) => { if (inflight.has(k)) return inflight.get(k); const pr = fn().finally(() => inflight.delete(k)); inflight.set(k, pr); return pr; };
// Plans: fresh for 30 min, stale copy is served instantly (up to 7 days) while a background refresh runs.
async function getPlans(pp, operator, circle, number) {
  const key = pp.id + '|' + operator + '|' + circle, c = planCache.get(key), age = c ? Date.now() - c.t : Infinity;
  const fetchNew = () => once(key, async () => { const plans = await runPlans(pp, operator, circle, number); if (planCache.size > 500) planCache.clear(); planCache.set(key, { t: Date.now(), plans }); return plans; });
  if (c && age < 30 * 60 * 1000) return c.plans;
  if (c && age < 7 * 24 * 3600 * 1000) { fetchNew().catch((e) => console.error('plans refresh failed:', e.message)); return c.plans; }
  return fetchNew();
}
app.post('/plan-lookup', auth, planLimit, async (req, res) => {
  const number = String((req.body || {}).number || '');
  if (!/^[6-9]\d{9}$/.test(number)) return fail(res, 400, 'Sahi 10 digit number daalein');
  const ops = Object.keys(((await db.doc('config/margins').get()).data() || {}).OPS || {});
  let operator = String((req.body || {}).operator || '');
  let circle = '', lookedUp = false;
  const lp = await activeProvider('lookup');
  if (lp && !operator) {
    const lc = lookupCache.get(number);
    if (lc && Date.now() - lc.t < 30 * 24 * 3600 * 1000) { ({ operator, circle } = lc); lookedUp = true; }
    else {
      try { const r = await once('lk' + number, () => runLookup(lp, number, ops)); ({ operator, circle } = r); lookedUp = true; if (lookupCache.size > 5000) lookupCache.clear(); lookupCache.set(number, { t: Date.now(), operator, circle }); } catch (e) { console.error('lookup failed:', e.message); operator = ''; }
    }
  }
  if (!operator || !ops.includes(operator)) return fail(res, 400, 'Operator pata nahi chala, operator chunein');
  let plans = null, source = 'manual';
  const pp = await activeProvider('plans');
  if (pp) {
    try { plans = await getPlans(pp, operator, circle, number); } catch (e) { console.error('plans failed:', e.message); }
    if (plans && plans.length) source = 'api'; else plans = null;
  }
  if (!plans) { const s = await db.doc('config/plans').get(); plans = ((s.exists ? s.data().items : {}) || {})[operator] || []; }
  ok(res, { operator, circle, plans, source, lookedUp });
});
app.post('/admin/providers/:id/test', auth, adminOnly, async (req, res) => {
  const s = await db.doc('providers/' + req.params.id).get();
  if (!s.exists) return fail(res, 404, 'Provider nahi mila');
  const p = s.data();
  const number = String((req.body || {}).number || '');
  if (p.type === 'billfetch' ? number.length < 3 || number.length > 40 : !/^[6-9]\d{9}$/.test(number)) return fail(res, 400, 'Sahi number daalein');
  const ops = Object.keys(((await db.doc('config/margins').get()).data() || {}).OPS || {});
  if (p.type === 'lookup') return ok(res, { type: 'lookup', ...(await runLookup(p, number, ops)) });
  if (p.type === 'plans') {
    const plans = await runPlans(p, String((req.body || {}).operator || ops[0] || ''), String((req.body || {}).circle || ''), number);
    return ok(res, { type: 'plans', count: plans.length, sample: plans.slice(0, 5) });
  }
  if (p.type === 'billfetch') {
    const b = req.body || {};
    const codes = parseCodes(p.opCodes);
    const resp = await callProvider(p, { service: String(b.service || ''), biller: String(b.biller || ''), opcode: codes[b.biller] || String(b.biller || ''), number, apikey: p.apiKey || '' }, 50000);
    if (!resp.json) throw new Error('Jawab JSON nahi tha: ' + resp.text.slice(0, 150));
    return ok(res, { type: 'billfetch', amount: getPath(resp.json, p.amountPath), name: getPath(resp.json, p.namePath), dueDate: getPath(resp.json, p.dueDatePath), raw: resp.text.slice(0, 300) });
  }
  fail(res, 400, 'Sirf lookup, plans ya billfetch API test hoti hai');
});

/* ---------- legal pages (public) + account deletion ---------- */
const BIZ = () => ({
  name: process.env.BIZ_NAME || 'RechFast',
  email: process.env.SUPPORT_EMAIL || 'support@example.com',
  phone: process.env.SUPPORT_PHONE || '',
  addr: process.env.BIZ_ADDRESS || '',
  date: process.env.LEGAL_DATE || 'December 2026',
  hours: process.env.REFUND_HOURS || '24',
});
const eh = (x) => String(x).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function legalDoc(k) {
  const b = BIZ(), n = eh(b.name), mail = eh(b.email);
  const contact = `<p>Email: ${mail}${b.phone ? '<br>Phone: ' + eh(b.phone) : ''}${b.addr ? '<br>Address: ' + eh(b.addr) : ''}</p>`;
  const docs = {
    about: ['About Us', `<p>${n} is a mobile app for prepaid mobile recharge and DTH recharge. Retailers and customers can check available plans, recharge from their wallet and track every recharge in the app.</p><h4>Contact</h4>${contact}`],
    support: ['Help & Support', `<p>For any recharge, wallet or account issue, contact us with your registered mobile number and the transaction details.</p>${contact}`],
    privacy: ['Privacy Policy', `<p>Last updated: ${eh(b.date)}</p><p>This policy explains what information ${n} ("we", "us") collects, why, and your choices.</p>
<h4>Information we collect</h4><ul><li>Mobile number and name you give when you register or log in.</li><li>Wallet and transaction records: deposit requests (amount and UTR/reference), recharges (number, operator, plan, amount, status).</li><li>Technical data such as IP address and app logs, used for security and troubleshooting.</li></ul>
<h4>How we use it</h4><ul><li>To create your account, verify you with a one-time password (OTP) and provide recharge services.</li><li>To process, track and refund transactions and to answer support requests.</li><li>To prevent fraud and misuse, and to follow the law.</li></ul>
<h4>Who we share it with</h4><p>We do not sell your data. We share only what is needed with service providers that help us run the app: SMS or WhatsApp messaging provider (to send your login OTP), recharge/bill-payment service providers and telecom or DTH operators (the number being recharged, operator and amount), cloud database and hosting providers, and authorities when the law requires.</p>
<h4>Retention and deletion</h4><p>We keep your account data while your account is active. You can delete your account inside the app (Settings > Delete Account) or on our delete-account page. After deletion we remove your profile and login, but may keep transaction records for the period required by accounting, tax and other laws.</p>
<h4>Security</h4><p>Data is sent over HTTPS and stored with access controls. No system is perfectly secure, so please protect your phone and never share your OTP.</p>
<h4>Children</h4><p>The app is not meant for anyone under 18.</p>
<h4>Your rights and contact</h4><p>You can ask us to access, correct or delete your data.</p>${contact}`],
    terms: ['Terms & Conditions', `<p>Last updated: ${eh(b.date)}</p><p>By using ${n} you agree to these terms.</p>
<h4>Account</h4><p>You must be 18 or older and give correct information. You log in with an OTP sent to your mobile number and are responsible for activity on your account.</p>
<h4>Wallet</h4><p>You add money to your wallet by paying to the payment details shown in the app and submitting the amount and transaction reference. Balance is credited after we verify the payment. Wallet balance earns no interest.</p>
<h4>Recharges</h4><p>Check the mobile number, operator and plan before you confirm. A recharge done to a wrong number cannot be reversed. Recharge completion depends on the operator and our service providers and may take time.</p>
<h4>Failed or pending recharges</h4><p>If a recharge fails, the amount is returned to your wallet. See the Refund Policy.</p>
<h4>Not allowed</h4><p>Fraud, false payment details, abuse of the service, or any unlawful use. We may block accounts that do this.</p>
<h4>Liability</h4><p>The service is provided as available. To the extent allowed by law we are not liable for delays or failures caused by telecom operators, service providers or network problems, or for indirect losses.</p>
<h4>Changes and law</h4><p>We may update these terms and the app. These terms are governed by the laws of India.</p><h4>Contact</h4>${contact}`],
    refund: ['Refund Policy', `<p>Last updated: ${eh(b.date)}</p>
<h4>Failed recharges</h4><p>If a recharge fails, the full amount is credited back to your wallet.</p>
<h4>Pending recharges</h4><p>If a recharge stays pending, we check it with the operator or provider and either complete it or refund the amount to your wallet, usually within ${eh(b.hours)} hours.</p>
<h4>Not refundable</h4><ul><li>A successful recharge done to a wrong number or operator chosen by the user.</li><li>Plan benefits that differ from what the operator provides.</li></ul>
<h4>Wallet deposits</h4><p>If your payment was made but not credited, send the amount, date and transaction reference (UTR) to support.</p>
<h4>Contact</h4>${contact}`],
    delete: ['Delete your account', `<p>You can delete your ${n} account and data in two ways.</p><h4>In the app</h4><p>Open Settings, tap <b>Delete Account</b> and confirm. Your wallet balance must be zero and no recharge should be pending.</p><h4>By request</h4><p>Email ${mail} from your registered mobile number details (number and name) and ask for deletion. We will respond within a reasonable time.</p><h4>What is deleted</h4><p>Your profile (name, mobile number) and login. Transaction records may be kept for the period required by accounting, tax and other laws.</p>`],
  };
  return docs[k];
}
app.get('/legal/:page', (req, res) => { const d = legalDoc(req.params.page); if (!d) return fail(res, 404, 'Not found'); ok(res, { title: d[0], html: d[1] }); });
const pageHtml = (title, body) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${eh(title)}</title><style>body{font-family:system-ui,sans-serif;max-width:720px;margin:0 auto;padding:20px;line-height:1.6;color:#1d1b2e}h1{color:#5e259e}h4{margin:20px 0 4px}</style></head><body><h1>${eh(title)}</h1>${body}</body></html>`;
[['privacy', 'privacy'], ['terms', 'terms'], ['refund', 'refund'], ['about', 'about'], ['delete-account', 'delete']].forEach(([path, key]) => {
  app.get('/' + path, (req, res) => { const d = legalDoc(key); res.type('html').send(pageHtml(d[0], d[1])); });
});
app.post('/me/delete', auth, async (req, res) => {
  const phone = req.user.phone;
  if (ADMINS.includes(phone)) return fail(res, 403, 'Admin account yahan se delete nahi hota');
  const [u, t, r, d] = await Promise.all([db.doc('users/' + phone).get(), db.collection('txns').where('phone', '==', phone).limit(500).get(), db.collection('users').where('distributor', '==', phone).limit(1).get(), db.doc('distributors/' + phone).get()]);
  if (!u.exists) return ok(res);
  if ((u.data().bal || 0) > 0.009) return fail(res, 400, 'Delete se pehle wallet balance ₹0 hona chahiye. Support se sampark karein.');
  if (t.docs.some((x) => ['pending', 'processing'].includes(x.data().status))) return fail(res, 400, 'Recharge pending hai, uske baad delete karein');
  if (!r.empty || d.exists) return fail(res, 400, 'Distributor account delete karne ke liye support se sampark karein');
  await db.doc('users/' + phone).delete();
  await db.doc('otps/' + phone).delete().catch(() => {});
  await db.doc('pins/' + phone).delete().catch(() => {});
  await db.doc('otps/pin_' + phone).delete().catch(() => {});
  ok(res);
});

/* ---------- services: FASTag, bills, gift vouchers (admin controlled) ---------- */
const mk = (key, label, icon, group, idLabel, names) => ({ key, label, icon, group, idLabel, names });
const GIFTS = ['Flipkart', 'Amazon', 'Myntra', 'Swiggy', 'Zomato', 'Uber', 'Blinkit'];
const SVC_DEFAULTS = [
  mk('FASTag', 'FASTag Recharge', '🚗', 'recharge', 'Vehicle number / Tag ID', ['ICICI Bank FASTag', 'HDFC Bank FASTag', 'Axis Bank FASTag', 'SBI FASTag', 'IDFC FIRST Bank FASTag', 'Airtel Payments Bank FASTag']),
  mk('GooglePlay', 'Google Play Voucher', '▶️', 'recharge', 'Mobile number / Email', ['Google Play Gift Code']),
  mk('Postpaid', 'Postpaid', '📲', 'bills', 'Mobile number', ['Jio Postpaid', 'Airtel Postpaid', 'Vi Postpaid', 'BSNL Postpaid']),
  mk('Electricity', 'Electricity', '💡', 'bills', 'Consumer number', ['BSES Rajdhani', 'BSES Yamuna', 'Tata Power', 'MSEDCL', 'UPPCL', 'BESCOM', 'TNEB', 'WBSEDCL']),
  mk('EMI', 'EMI', '🗓️', 'bills', 'Loan account number', ['Bajaj Finance', 'HDFC Bank', 'TVS Credit', 'Hero FinCorp']),
  mk('Insurance', 'Insurance', '🛡️', 'bills', 'Policy number', ['LIC', 'HDFC Life', 'SBI Life', 'ICICI Prudential']),
  mk('Broadband', 'Broadband', '🛜', 'bills', 'Account / phone number', ['Airtel Broadband', 'Jio Fiber', 'ACT Fibernet', 'BSNL Broadband']),
  mk('LPG', 'LPG Booking', '🛢️', 'bills', 'Registered mobile / LPG ID', ['Indane', 'HP Gas', 'Bharat Gas']),
  mk('Water', 'Water', '💧', 'bills', 'Consumer number', ['Delhi Jal Board', 'BWSSB', 'MCGM Water']),
  ...GIFTS.map((g) => mk(g, g, '🎁', 'gift', 'Mobile number / Email', [g + ' Voucher'])),
];
async function getServices() {
  const s = await db.doc('config/services').get();
  const o = (s.exists ? s.data().over : null) || {};
  return SVC_DEFAULTS.map((d) => {
    const v = o[d.key] || {};
    return { key: d.key, label: d.label, icon: d.icon, group: d.group, idLabel: v.idLabel || d.idLabel, on: v.on === undefined ? true : !!v.on, billers: Array.isArray(v.billers) ? v.billers : d.names.map((n) => ({ name: n, margin: 0 })) };
  });
}
app.get('/services', auth, async (req, res) => ok(res, { items: await getServices() }));
app.put('/admin/services', auth, adminOnly, async (req, res) => {
  const items = (req.body || {}).items || {};
  const cur = ((await db.doc('config/services').get()).data() || {}).over || {};
  for (const d of SVC_DEFAULTS) {
    const v = items[d.key];
    if (!v || typeof v !== 'object') continue;
    const o = cur[d.key] || {};
    if (v.on !== undefined) o.on = !!v.on;
    if (v.idLabel !== undefined) o.idLabel = String(v.idLabel).slice(0, 60);
    if (Array.isArray(v.billers)) o.billers = v.billers.slice(0, 100).map((b) => ({ name: String(b.name || '').slice(0, 60), margin: Math.min(50, Math.max(0, +b.margin || 0)) })).filter((b) => b.name);
    cur[d.key] = o;
  }
  await db.doc('config/services').set({ over: cur, t: Date.now() });
  ok(res);
});
app.post('/bill-fetch', auth, async (req, res) => {
  const { service, biller, number } = req.body || {};
  const svc = (await getServices()).find((x) => x.key === service && x.on);
  if (!svc || !svc.billers.some((b) => b.name === biller)) return fail(res, 400, 'Service ya provider sahi nahi hai');
  const id = String(number || '');
  if (id.length < 3 || id.length > 40) return fail(res, 400, 'Sahi number daalein');
  const p = await activeProvider('billfetch');
  if (!p) return ok(res, { manual: true });
  const codes = parseCodes(p.opCodes);
  const resp = await callProvider(p, { service, biller, opcode: codes[biller] || biller, number: id, apikey: p.apiKey || '' }, 50000);
  if (!resp.json) return fail(res, 502, 'Bill API ka jawab samajh nahi aaya');
  const amount = +String(getPath(resp.json, p.amountPath)).replace(/[^\d.]/g, '');
  if (!(amount > 0 && amount <= 1000000)) return fail(res, 404, 'Bill nahi mila ya koi due nahi hai');
  ok(res, { amount, name: str200(getPath(resp.json, p.namePath)), dueDate: str200(getPath(resp.json, p.dueDatePath)) });
});

/* ---------- realtime: Server-Sent Events (pushes "change" when data changes) ---------- */
app.get('/stream', async (req, res) => {
  let user;
  try { user = jwt.verify(req.query.token || '', process.env.JWT_SECRET); } catch { return res.status(401).end(); }
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
  res.flushHeaders();
  const subs = [];
  const watch = (q) => { let init = true; subs.push(q.onSnapshot(() => { if (init) { init = false; return; } res.write('data: change\n\n'); }, () => {})); };
  watch(db.doc('users/' + user.phone));
  watch(db.collection('txns').where('phone', '==', user.phone));
  watch(db.doc('config/margins'));
  if (ADMINS.includes(user.phone)) { watch(db.collection('users')); watch(db.collection('deposits')); watch(db.collection('txns')); }
  const sd = await db.doc('distributors/' + user.phone).get();
  if (sd.exists && sd.data().active) { watch(db.collection('users').where('distributor', '==', user.phone)); watch(db.collection('txns').where('dist', '==', user.phone)); }
  res.write('data: hello\n\n');
  const hb = setInterval(() => res.write(':hb\n\n'), 25000);
  req.on('close', () => { clearInterval(hb); subs.forEach((u) => u()); });
});

app.use((err, req, res, next) => {
  console.error('ROUTE ERROR', req.path, err);
  if (res.headersSent) return;
  res.status(500).json({ ok: false, error: (err && (err.details || err.message)) || 'Server error' });
});

app.listen(process.env.PORT || 3000, () => console.log('Pay2Go API running'));

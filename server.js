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
app.use(cors());
app.use(express.json({ limit: '1mb' }));

if (!process.env.JWT_SECRET) console.error('MISSING ENV: JWT_SECRET is not set in Render Environment');
const ADMINS = (process.env.ADMIN_PHONES || '').split(',').filter(Boolean);
const sha = (s) => crypto.createHash('sha256').update(s + process.env.JWT_SECRET).digest('hex');
const ok = (res, data = {}) => res.json({ ok: true, ...data });
const fail = (res, code, msg) => res.status(code).json({ ok: false, error: msg });

/* ---------- SMS + Recharge provider adapters (edit per provider docs) ---------- */
async function sendSms(phone, text) {
  if (!process.env.SMS_API_URL) { console.log('[DEV SMS]', phone, text); return; }
  // TODO: call your SMS gateway here (URL/body differ per provider)
  await fetch(process.env.SMS_API_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: process.env.SMS_API_KEY },
    body: JSON.stringify({ to: phone, message: text }),
  });
}
async function providerRecharge({ operator, number, amount, orderId }) {
  if (!process.env.RECHARGE_API_URL) return { status: 'success', ref: 'DEV-' + orderId }; // dev mode
  // TODO: map to your recharge provider's request/response format
  const r = await fetch(process.env.RECHARGE_API_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: process.env.RECHARGE_API_KEY },
    body: JSON.stringify({ operator, number, amount, orderId }),
  });
  const j = await r.json();
  return { status: j.status === 'success' ? 'success' : j.status === 'pending' ? 'pending' : 'failed', ref: j.ref || '' };
}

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
  const code = String(crypto.randomInt(100000, 1000000));
  await db.doc('otps/' + phone).set({ hash: sha(code), exp: Date.now() + 5 * 60 * 1000, tries: 0 });
  await sendSms(phone, `Your Pay2Go OTP is ${code}. Valid for 5 minutes.`);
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
  ok(res, { token, isAdmin: ADMINS.includes(phone) });
});

/* ---------- user ---------- */
app.get('/me', auth, async (req, res) => {
  const u = (await db.doc('users/' + req.user.phone).get()).data();
  ok(res, { user: u });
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

/* ---------- recharge: wallet debit is atomic, refunded if provider fails ---------- */
app.post('/recharge', auth, async (req, res) => {
  const { kind, operator, number, amount } = req.body;
  if (!(amount > 0) || !number || !operator) return fail(res, 400, 'Invalid request');
  const m = (await db.doc('config/margins').get()).data() || {};
  const rate = kind === 'DTH' ? (m.DTH || {})[operator] : ((m.OPS || {})[operator] || [])[0];
  if (rate === undefined) return fail(res, 400, 'Operator not supported');
  const profit = +((amount * rate) / 100).toFixed(2);
  const uref = db.doc('users/' + req.user.phone);
  const oref = db.collection('txns').doc();
  try {
    await db.runTransaction(async (t) => {
      const u = (await t.get(uref)).data();
      if (u.blocked) throw new Error('Account blocked');
      if (u.bal < amount) throw new Error('Insufficient balance');
      t.update(uref, { bal: FV.increment(-amount) });
      t.set(oref, { phone: req.user.phone, kind: 'Recharge', desc: `${operator} · ${number}`, amt: amount, profit, status: 'processing', t: Date.now() });
    });
  } catch (e) { return fail(res, 400, e.message); }
  let r;
  try { r = await providerRecharge({ operator, number, amount, orderId: oref.id }); } catch { r = { status: 'pending', ref: '' }; }
  if (r.status === 'failed') {
    await uref.update({ bal: FV.increment(amount) }); // refund
    await oref.update({ status: 'failed' });
    return fail(res, 502, 'Recharge failed, amount refunded');
  }
  if (r.status === 'success') await uref.update({ bal: FV.increment(profit), sale: FV.increment(amount), profit: FV.increment(profit) });
  await oref.update({ status: r.status, ref: r.ref });
  ok(res, { orderId: oref.id, status: r.status });
});
// Provider callback for pending orders (secure with a secret/IP allow-list)
app.post('/provider/callback', async (req, res) => {
  // TODO: verify signature, then settle: success -> credit profit; failed -> refund amount
  ok(res);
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
app.get('/admin/orders', auth, adminOnly, async (req, res) => ok(res, { items: (await db.collection('txns').orderBy('t', 'desc').limit(200).get()).docs.map((d) => d.data()) }));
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

/* ---------- realtime: Server-Sent Events (pushes "change" when data changes) ---------- */
app.get('/stream', (req, res) => {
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

// Payment module: (A) clickable GPay/PhonePe/Paytm pay page, (B) optional Razorpay Payment Link + webhook auto-confirm
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const UPI_RE = /^[\w.\-]{2,256}@[\w.\-]{2,64}$/;
const BILL_ID_RE = /^[A-Za-z0-9._:/-]{1,80}$/;
const PKG = {
  gpay: 'com.google.android.apps.nbu.paisa.user',
  phonepe: 'com.phonepe.app',
  paytm: 'net.one97.paytm',
};

const EVENT_RETENTION_MS = 30 * 24 * 3600 * 1000;
const PAYMENT_RETENTION_MS = 365 * 24 * 3600 * 1000;
const LINK_REUSE_WINDOW_MS = 24 * 3600 * 1000;
const RAZORPAY_TIMEOUT_MS = 15000;

function loadStore(file) {
  const empty = () => ({ payments: {}, refs: {}, events: {} });
  for (const candidate of [file, file + '.bak']) {
    try {
      if (!fs.existsSync(candidate)) continue;
      const parsed = JSON.parse(fs.readFileSync(candidate, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        return {
          payments: (parsed.payments && typeof parsed.payments === 'object') ? parsed.payments : {},
          refs: (parsed.refs && typeof parsed.refs === 'object') ? parsed.refs : {},
          events: (parsed.events && typeof parsed.events === 'object') ? parsed.events : {},
        };
      }
    } catch {}
  }
  return empty();
}

function pruneStore(db) {
  const now = Date.now();
  if (db.events && typeof db.events === 'object') {
    for (const [evId, ts] of Object.entries(db.events)) {
      if (!ts || (now - Number(ts)) > EVENT_RETENTION_MS) delete db.events[evId];
    }
  }
  if (db.payments && typeof db.payments === 'object') {
    for (const [k, p] of Object.entries(db.payments)) {
      const ts = Number(p?.paidAt || p?.createdAt || 0);
      if (ts && (now - ts) > PAYMENT_RETENTION_MS) {
        if (p?.ref && db.refs?.[p.ref] === k) delete db.refs[p.ref];
        delete db.payments[k];
      }
    }
  }
  if (db.refs && typeof db.refs === 'object') {
    for (const [ref, key] of Object.entries(db.refs)) {
      if (!db.payments?.[key]) delete db.refs[ref];
    }
  }
}

let saveTmpSeq = 0;

function saveStoreAtomic(file, db) {
  pruneStore(db);
  const tmp = `${file}.tmp.${process.pid}.${Date.now()}.${++saveTmpSeq}`;
  const data = JSON.stringify(db);
  try {
    fs.writeFileSync(tmp, data, 'utf8');
    try {
      if (fs.existsSync(file)) fs.copyFileSync(file, file + '.bak');
    } catch {}
    fs.renameSync(tmp, file);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch {}
    throw err;
  }
}

async function fetchJsonWithTimeout(fetchImpl, url, opts, timeoutMs = RAZORPAY_TIMEOUT_MS) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetchImpl(url, { ...opts, signal: ctrl.signal });
    const j = await r.json().catch(() => ({}));
    return { ok: r.ok, status: r.status, body: j };
  } finally {
    clearTimeout(timer);
  }
}

export function registerPay(app, { sendText, dataDir, env, fetchImpl, limiters } = {}) {
  const DATA_DIR = path.resolve(dataDir || process.env.DATA_DIR || './data');
  const FILE = path.join(DATA_DIR, 'payments.json');
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const db = loadStore(FILE);
  const save = () => saveStoreAtomic(FILE, db);
  const getEnv = (k) => (env && env[k] !== undefined ? env[k] : process.env[k]) || '';
  const doFetch = fetchImpl || fetch;
  const noopLimit = (_req, _res, next) => next();
  const payPageLimit = limiters?.payPage || noopLimit;
  const payLinkLimit = limiters?.payLink || noopLimit;
  const webhookLimit = limiters?.webhook || noopLimit;

  // ---------- (A) Pay page – public, WhatsApp-la clickable https link ----------
  app.get('/p', payPageLimit, (req, res) => {
    const { pa, pn = '', am = '', tn = '', tr = '' } = req.query;
    const paStr = String(pa || '').trim();
    if (!UPI_RE.test(paStr)) return res.status(400).send('Invalid UPI id');
    const allowed = String(getEnv('ALLOWED_UPI')).toLowerCase().split(',').map(s => s.trim()).filter(Boolean);
    if (!allowed.includes(paStr.toLowerCase())) return res.status(400).send('UPI id not allowed');
    const amount = Number(am);
    if (!Number.isFinite(amount) || !(amount > 0 && amount < 1e7)) return res.status(400).send('Invalid amount');

    const pnClean = String(pn || 'Shop').slice(0, 60).trim() || 'Shop';
    const tnClean = String(tn || 'Bill Payment').slice(0, 60).trim();
    const trClean = String(tr || '').replace(/[^A-Za-z0-9._-]/g, '').slice(0, 35);

    const qs = new URLSearchParams({
      pa: paStr, pn: pnClean, am: amount.toFixed(2),
      cu: 'INR', tn: tnClean, ...(trClean ? { tr: trClean } : {}),
    }).toString();
    const generic = 'upi://pay?' + qs;
    const intent = pkg => `intent://pay?${qs}#Intent;scheme=upi;package=${pkg};S.browser_fallback_url=${encodeURIComponent(generic)};end`;

    res
      .set('Cache-Control', 'no-store')
      .set('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'")
      .type('html')
      .send(`<!doctype html><html lang="ta"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pay ${esc(pnClean)}</title>
<style>body{font-family:system-ui,sans-serif;background:#0b1f14;color:#fff;margin:0;padding:24px;text-align:center}
.card{max-width:380px;margin:0 auto;background:#12301f;border-radius:16px;padding:22px}
.amt{font-size:36px;font-weight:800;margin:8px 0 2px}
a.b,button.b{display:block;width:100%;box-sizing:border-box;margin:10px 0;padding:14px;border-radius:12px;color:#fff;text-decoration:none;font-weight:700;font-size:15px;border:0;cursor:pointer}
.g{background:#1a73e8}.p{background:#5f259f}.t{background:#00baf2}.o{background:#2d6a4f}
small{opacity:.75;line-height:1.5;display:block;margin-top:8px}</style></head><body><div class="card">
<div>${esc(pnClean)}</div><div class="amt">₹${amount.toFixed(2)}</div><small>${esc(tnClean)}</small>
<p><b style="word-break:break-all">${esc(paStr)}</b></p>
<a class="b p" href="${esc(intent(PKG.phonepe))}">Pay with PhonePe</a>
<a class="b t" href="${esc(intent(PKG.paytm))}">Pay with Paytm</a>
<a class="b o" href="${esc(generic)}">Other UPI App</a>
<button type="button" class="b o" id="copy-upi" data-upi="${esc(paStr)}">Copy UPI ID</button>
<small>Pay pannina apram shop-ku WhatsApp-la screenshot anuppunga.<br>UPI ID: ${esc(paStr)}</small>
</div><script>
(function(){
  var btn=document.getElementById('copy-upi');
  if(!btn)return;
  btn.addEventListener('click',function(){
    var upi=btn.getAttribute('data-upi')||'';
    function done(){btn.textContent='Copied';}
    function fallback(){
      try{var ta=document.createElement('textarea');ta.value=upi;ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.select();document.execCommand('copy');ta.remove();done();}catch(_){}
    }
    if(navigator.clipboard&&navigator.clipboard.writeText){
      navigator.clipboard.writeText(upi).then(done).catch(fallback);
    }else{fallback();}
  });
})();
</script></body></html>`);
  });

  // ---------- (B) Razorpay Payment Link (auto-confirm) – x-api-key protected ----------
  app.post('/pay/:shopId/link', payLinkLimit, async (req, res) => {
    try {
      const rzpKey = getEnv('RAZORPAY_KEY_ID');
      const rzpSecret = getEnv('RAZORPAY_KEY_SECRET');
      if (!rzpKey || !rzpSecret) return res.status(501).json({ error: 'Gateway not configured' });

      const { billId, amount, name = '', phone = '', invoiceNo = '', shopName = '', forceNew = false } = req.body || {};
      const cleanBillId = String(billId || '').trim();
      const amt = Math.round(Number(amount) * 100) / 100;
      if (!BILL_ID_RE.test(cleanBillId) || !Number.isFinite(amt) || !(amt >= 1 && amt <= 1e7)) {
        return res.status(400).json({ error: 'Valid billId and amount (1..10000000) required' });
      }

      const key = `${req.params.shopId}:${cleanBillId}`;
      const existing = db.payments[key];
      if (existing && existing.status === 'paid') {
        return res.json({
          ok: true,
          alreadyPaid: true,
          status: 'paid',
          url: existing.url,
          linkId: existing.linkId,
          amount: existing.amount,
          paidAt: existing.paidAt || null,
        });
      }
      if (
        !forceNew &&
        existing &&
        existing.status === 'created' &&
        existing.url &&
        Math.abs(Number(existing.amount) - amt) < 0.01 &&
        (Date.now() - Number(existing.createdAt || 0)) < LINK_REUSE_WINDOW_MS
      ) {
        return res.json({ ok: true, reused: true, url: existing.url, linkId: existing.linkId });
      }

      const ref = crypto.randomBytes(8).toString('hex'); // razorpay reference_id max 40 chars
      const cleanName = String(name || '').trim().slice(0, 80);
      const cleanPhone = String(phone || '').replace(/\D/g, '').slice(-10);
      const cleanInv = String(invoiceNo || cleanBillId).trim().slice(0, 50);
      const cleanShop = String(shopName || '').trim().slice(0, 80);

      const r = await fetchJsonWithTimeout(doFetch, 'https://api.razorpay.com/v1/payment_links', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: 'Basic ' + Buffer.from(`${rzpKey}:${rzpSecret}`).toString('base64'),
        },
        body: JSON.stringify({
          amount: Math.round(amt * 100),
          currency: 'INR',
          reference_id: ref,
          description: `${cleanShop} Bill #${cleanInv}`.trim().slice(0, 250),
          customer: cleanName ? { name: cleanName, ...(cleanPhone.length === 10 ? { contact: '+91' + cleanPhone } : {}) } : undefined,
          notify: { sms: false, email: false },
          reminder_enable: false,
        }),
      });
      if (!r.ok || !r.body?.short_url) {
        return res.status(502).json({ error: r.body?.error?.description || 'Razorpay error' });
      }

      db.refs[ref] = key;
      db.payments[key] = {
        status: 'created',
        amount: amt,
        linkId: r.body.id,
        url: r.body.short_url,
        ref,
        phone: cleanPhone,
        invoiceNo: cleanInv,
        shopName: cleanShop,
        createdAt: Date.now(),
      };
      save();
      res.json({ ok: true, url: r.body.short_url, linkId: r.body.id });
    } catch (e) {
      const isTimeout = e && e.name === 'AbortError';
      res.status(isTimeout ? 504 : 500).json({ error: isTimeout ? 'Razorpay request timed out' : e.message });
    }
  });

  // app poll panna
  app.get('/pay/:shopId/status/:billId', (req, res) => {
    const cleanBillId = String(req.params.billId || '').trim();
    if (!BILL_ID_RE.test(cleanBillId)) return res.status(400).json({ error: 'Invalid billId' });
    const p = db.payments[`${req.params.shopId}:${cleanBillId}`];
    if (!p) return res.json({ status: 'none' });
    res.json({
      status: p.status,
      amount: p.amount,
      method: p.method || null,
      paidAt: p.paidAt || null,
      paymentId: p.paymentId || null,
      utr: p.utr || null,
      linkId: p.linkId || null,
      url: p.url,
    });
  });

  // Recent payments for shop reconciliation (authenticated)
  app.get('/pay/:shopId/recent', (req, res) => {
    const prefix = `${req.params.shopId}:`;
    const items = Object.entries(db.payments)
      .filter(([k]) => k.startsWith(prefix))
      .map(([k, p]) => ({
        billId: k.slice(prefix.length),
        status: p.status,
        amount: p.amount,
        method: p.method || null,
        paymentId: p.paymentId || null,
        utr: p.utr || null,
        invoiceNo: p.invoiceNo || '',
        createdAt: p.createdAt || null,
        paidAt: p.paidAt || null,
      }))
      .sort((a, b) => Number(b.paidAt || b.createdAt || 0) - Number(a.paidAt || a.createdAt || 0))
      .slice(0, 50);
    res.json({ ok: true, items });
  });

  // Razorpay webhook – public, signature verified, replay-deduplicated
  app.post('/pay/webhook', webhookLimit, async (req, res) => {
    try {
      const secret = getEnv('RAZORPAY_WEBHOOK_SECRET');
      if (!secret || !Buffer.isBuffer(req.rawBody)) return res.status(400).send('bad signature');
      const sig = String(req.get('x-razorpay-signature') || '');
      const expected = crypto.createHmac('sha256', secret).update(req.rawBody).digest('hex');
      const ok = sig.length === expected.length &&
        crypto.timingSafeEqual(Buffer.from(sig, 'utf8'), Buffer.from(expected, 'utf8'));
      if (!ok) return res.status(400).send('bad signature');

      const eventId = String(req.get('x-razorpay-event-id') || '').trim().slice(0, 128);
      if (eventId && db.events[eventId]) {
        return res.status(200).send('duplicate');
      }

      const ev = req.body?.event;
      const ent = req.body?.payload?.payment_link?.entity;
      const payEnt = req.body?.payload?.payment?.entity;
      const key = ent?.reference_id ? db.refs[ent.reference_id] : null;
      const p = key ? db.payments[key] : null;

      if (ev === 'payment_link.paid' && p && p.status !== 'paid') {
        const method = payEnt?.method || 'upi';
        const paymentId = payEnt?.id || '';
        const utr = payEnt?.acquirer_data?.rrn || payEnt?.acquirer_data?.upi_transaction_id || paymentId || '';
        p.status = 'paid';
        p.paidAt = Date.now();
        p.method = method;
        p.paymentId = paymentId;
        p.utr = utr;
        const paidPaise = Number(ent.amount_paid || ent.amount);
        if (Number.isFinite(paidPaise) && paidPaise > 0) {
          p.amount = Math.round(paidPaise) / 100;
        }
        if (eventId) db.events[eventId] = Date.now();
        save();
        const shopId = key.split(':')[0];
        const msg = `🧾 *${p.shopName || 'Shop'}*\n✅ Payment Received\nBill: #${p.invoiceNo}\nPaid: ₹${p.amount.toFixed(2)} (${String(method).toUpperCase()})${utr ? `\nRef: ${utr}` : ''}\nNandri 🙏`;
        if (p.phone && typeof sendText === 'function') {
          sendText(shopId, p.phone, msg, { idempotencyKey: `rcpt_${key}_${paymentId || p.ref}` })
            .catch(e => console.error('receipt send failed', e.message));
        }
      } else if ((ev === 'payment_link.expired' || ev === 'payment_link.cancelled') && p && p.status === 'created') {
        p.status = ev === 'payment_link.expired' ? 'expired' : 'cancelled';
        p.updatedAt = Date.now();
        if (eventId) db.events[eventId] = Date.now();
        save();
      } else if (eventId) {
        db.events[eventId] = Date.now();
        save();
      }
      res.send('ok');
    } catch (e) { console.error(e); res.status(500).send('err'); }
  });

  return {
    getStats() {
      const vals = Object.values(db.payments);
      return {
        total: vals.length,
        paid: vals.filter(p => p && p.status === 'paid').length,
        pending: vals.filter(p => p && p.status === 'created').length,
      };
    },
  };
}

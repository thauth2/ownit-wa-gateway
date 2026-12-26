// Own It – WhatsApp Link Gateway (QR scan -> linked device -> send bill/receipt)
// Uses unofficial WhatsApp Web protocol (Baileys). Ban risk irukku: spam pannaadheenga.
import express from 'express';
import cors from 'cors';
import QRCode from 'qrcode';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import zlib from 'zlib';
import { fileURLToPath } from 'url';
import pino from 'pino';
import { registerPay } from './pay.js';
import makeWASocket, {
  useMultiFileAuthState,
  DisconnectReason,
  fetchLatestBaileysVersion,
} from 'baileys';

// Load .env if present (so `node index.js` / `npm start` works without --env-file)
try {
  const envPath = path.resolve('.env');
  if (fs.existsSync(envPath)) {
    for (const raw of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const eq = line.indexOf('=');
      if (eq > 0) {
        const k = line.slice(0, eq).trim();
        const v = line.slice(eq + 1).trim();
        if (k && process.env[k] === undefined) process.env[k] = v;
      }
    }
  }
} catch {}

const GATEWAY_VERSION = '2.3.0';
const MAX_TEXT_LEN = 16384;
const MAX_CAPTION_LEN = 4096;
const MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MB decoded
const MAX_IMPORT_UNCOMPRESSED_BYTES = 20 * 1024 * 1024; // 20 MB anti-gzip-bomb limit
const MAX_IMPORT_FILES = 12000;
const MAX_VAULT_FILES = 12000;
const MAX_VAULT_RAW_BYTES = 15 * 1024 * 1024;
const MESSAGE_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const PERIODIC_MAINTENANCE_MS = 6 * 60 * 60 * 1000;
const VAULT_SYNC_EVERY_N_SENDS = 15;
const VERSION_FETCH_TIMEOUT_MS = 8000;
const MAX_QUEUE_DEPTH = 40;
const SEND_TIMEOUT_MS = 45000;
const IDEMPOTENCY_TTL_MS = 15 * 60 * 1000;
const IDEMPOTENCY_MAX_ENTRIES = 500;
const SCAN_COOKIE_NAME = 'nt_scan_sid';
const SCAN_SESSION_TTL_MS = 10 * 60 * 1000;
const SCAN_SESSION_MAX = 200;
const ALLOWED_MIME_TYPES = new Set([
  'application/pdf',
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/webp',
]);

const escHtml = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function parseCookies(header) {
  const out = {};
  if (typeof header !== 'string' || !header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (!k) continue;
    try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
  }
  return out;
}

const sleep = ms => new Promise(r => setTimeout(r, ms));
const rand = (a, b) => a + Math.floor(Math.random() * Math.max(1, b - a));
export const validShop = id => /^[A-Za-z0-9_-]{3,64}$/.test(id || '');

export function safeCompare(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const da = crypto.createHash('sha256').update(a, 'utf8').digest();
  const db = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(da, db);
}

export function toJid(phone) {
  let d = String(phone || '').replace(/\D/g, '');
  if (d.length === 10) d = '91' + d;           // India default
  if (d.startsWith('0') && d.length === 11) d = '91' + d.slice(1);
  if (d.length < 11 || d.length > 15) {
    const e = new Error('Invalid phone number');
    e.status = 400;
    throw e;
  }
  return d + '@s.whatsapp.net';
}

export function sanitizeFileName(raw) {
  const base = path.basename(String(raw || 'invoice.pdf')).replace(/[\x00-\x1f\x7f<>:"/\\|?*]+/g, '_').trim();
  const clean = base.replace(/^\.+/, '') || 'invoice.pdf';
  return clean.slice(0, 120);
}

const VALID_SESSION_FILE_RE = /^[A-Za-z0-9._-]{1,120}$/;

export function isVaultEligibleSessionFile(name) {
  if (typeof name !== 'string' || !VALID_SESSION_FILE_RE.test(name)) return false;
  if (name === '.' || name === '..') return false;
  if (name.endsWith('.bak') || name.includes('.tmp.')) return false;
  if (name.startsWith('message-')) return false; // ephemeral Baileys retry cache
  return true;
}

export function getIstNow(nowMs = Date.now()) {
  const ist = new Date(nowMs + 330 * 60 * 1000); // UTC+05:30 (IST, no DST)
  const date = ist.toISOString().slice(0, 10);
  return {
    date,
    hour: ist.getUTCHours(),
    minute: ist.getUTCMinutes(),
  };
}

export function buildBotAutoReply(rawText, senderPhone, cfg = {}, data = {}) {
  const txt = String(rawText || '').trim().toLowerCase();
  if (!txt) return null;
  const shopName = String(cfg.shopName || 'Shop').trim().slice(0, 80);
  const ph10 = String(senderPhone || '').replace(/\D/g, '').slice(-10);

  const isStatus = /\b(status|order|ready|delivery|pending|bill)\b|நிலை|ஆர்டர்|ரெடி|டெலிவரி/i.test(txt);
  const isRate = /\b(rate|price|cost|charges|list|fees)\b|விலை|ரேட்|கட்டணம்/i.test(txt);
  const isOpen = /\b(open|close|timing|timings|hours|time|shop)\b|நேரம்|திறந்த|கடை/i.test(txt);
  const isGreet = /^(hi|hii+|hello|hey|vanakkam|namaste|help|menu)\b|வணக்கம்/i.test(txt);

  if (isStatus) {
    const orders = Array.isArray(data.orders) ? data.orders : [];
    const mine = ph10.length === 10
      ? orders.filter(o => String(o?.phone10 || '').replace(/\D/g, '').slice(-10) === ph10)
      : [];
    if (mine.length > 0) {
      const lines = mine.slice(0, 5).map((o, i) => {
        const g = o.garment ? String(o.garment).slice(0, 40) : 'Order';
        const st = o.status ? String(o.status).slice(0, 30) : 'Pending';
        const dt = o.deliveryDate ? ` (Delivery: ${String(o.deliveryDate).slice(0, 20)})` : '';
        const bal = Number(o.balance) > 0 ? ` • Due: ₹${Number(o.balance).toFixed(0)}` : '';
        return `${i + 1}. *${g}* — ${st}${dt}${bal}`;
      });
      return `🙏 *${shopName} — Order Status*\n\n${lines.join('\n')}\n\nThank you for choosing ${shopName}!`;
    }
    return `🙏 *${shopName}*\n\nNo active orders found for your number right now. Please reply with your *Bill / Order #* or call us for assistance.`;
  }

  if (isRate) {
    const rateText = String(cfg.rateCardText || '').trim();
    if (rateText) return `💰 *${shopName} — Rate Card*\n\n${rateText.slice(0, 1500)}`;
    return `💰 *${shopName}*\nPlease share your design/requirement and our team will reply with the exact quote shortly.`;
  }

  if (isOpen) {
    const openState = data.shopOpen === false ? '🔴 Currently CLOSED' : '🟢 Currently OPEN';
    const hrs = String(cfg.openHours || '9:30 AM – 8:30 PM').trim().slice(0, 120);
    return `🏪 *${shopName}*\n${openState}\n🕒 Timings: ${hrs}`;
  }

  if (isGreet) {
    return `🙏 Vanakkam! Welcome to *${shopName}*.\n\nReply with:\n• *status* — Check your order status\n• *rate* — View our price list\n• *open* — Shop timings & status`;
  }

  return null;
}

function vaultFilePriority(name) {
  if (name === 'creds.json') return 0;
  if (name.startsWith('app-')) return 1;
  if (name.startsWith('session-')) return 2;
  if (name.startsWith('sender-')) return 3;
  if (name.startsWith('device-') || name.startsWith('identity-') || name.startsWith('tctoken-')) return 4;
  if (name.startsWith('pre-')) return 5;
  return 6;
}

export function deriveVaultKey(secret) {
  return crypto.createHash('sha256').update(`${String(secret || '')}:ownit-wa-vault-v1`, 'utf8').digest();
}

export function encryptSessionPayload(filesObj, shopId, secret) {
  if (!validShop(shopId)) throw new Error('bad shopId');
  if (!secret || typeof secret !== 'string') throw new Error('vault secret required');
  const key = deriveVaultKey(secret);
  const gz = zlib.gzipSync(Buffer.from(JSON.stringify(filesObj), 'utf8'));
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(`ownit-wa-vault-v1:${shopId}`, 'utf8'));
  const enc = Buffer.concat([cipher.update(gz), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    v: 1,
    alg: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    data: enc.toString('base64'),
    fileCount: Object.keys(filesObj).length,
    updatedAt: Date.now(),
  };
}

export function decryptSessionPayload(envelope, shopId, secret) {
  if (!validShop(shopId)) throw new Error('bad shopId');
  if (!secret || typeof secret !== 'string') throw new Error('vault secret required');
  if (!envelope || typeof envelope !== 'object' || envelope.v !== 1 || envelope.alg !== 'aes-256-gcm') {
    throw new Error('invalid vault envelope');
  }
  if (typeof envelope.iv !== 'string' || typeof envelope.tag !== 'string' || typeof envelope.data !== 'string') {
    throw new Error('incomplete vault envelope');
  }
  const iv = Buffer.from(envelope.iv, 'base64');
  const tag = Buffer.from(envelope.tag, 'base64');
  const enc = Buffer.from(envelope.data, 'base64');
  if (iv.length !== 12 || tag.length !== 16 || !enc.length) {
    throw new Error('malformed vault ciphertext');
  }
  const key = deriveVaultKey(secret);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(`ownit-wa-vault-v1:${shopId}`, 'utf8'));
  decipher.setAuthTag(tag);
  const gz = Buffer.concat([decipher.update(enc), decipher.final()]);
  const raw = zlib.gunzipSync(gz, { maxOutputLength: MAX_IMPORT_UNCOMPRESSED_BYTES });
  const parsed = JSON.parse(raw.toString('utf8'));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('invalid vault file map');
  }
  return parsed;
}

export function createRateLimiter({ windowMs = 60000, max = 60, keyFn } = {}) {
  const buckets = new Map();
  let lastPrune = Date.now();
  return function rateLimitMiddleware(req, res, next) {
    const now = Date.now();
    if (now - lastPrune > windowMs) {
      for (const [k, b] of buckets.entries()) {
        if (now >= b.resetAt) buckets.delete(k);
      }
      lastPrune = now;
    }
    const key = keyFn ? keyFn(req) : (req.ip || req.socket?.remoteAddress || 'anon');
    let bucket = buckets.get(key);
    if (!bucket || now >= bucket.resetAt) {
      bucket = { count: 0, resetAt: now + windowMs };
      buckets.set(key, bucket);
    }
    bucket.count += 1;
    res.setHeader('X-RateLimit-Limit', String(max));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, max - bucket.count)));
    if (bucket.count > max) {
      const retrySec = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retrySec));
      return res.status(429).json({ error: 'Too many requests. Please retry shortly.', retryAfterSec: retrySec });
    }
    next();
  };
}

function withTimeout(promise, ms, label = 'Operation timed out') {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => {
        const e = new Error(label);
        e.status = 504;
        reject(e);
      }, ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

export function createGatewayApp(opts = {}) {
  const env = opts.env || process.env;
  const API_KEY = env.API_KEY || '';
  const ORIGINS = String(env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  const SESSIONS_DIR = path.resolve(opts.sessionsDir || env.SESSIONS_DIR || './sessions');
  const DATA_DIR = path.resolve(opts.dataDir || env.DATA_DIR || './data');
  const queueDelayRange = Array.isArray(opts.queueDelayRange) ? opts.queueDelayRange : [1500, 4000];
  const sendTimeoutMs = Number(opts.sendTimeoutMs) > 0 ? Number(opts.sendTimeoutMs) : SEND_TIMEOUT_MS;
  const maxQueueDepth = Number(opts.maxQueueDepth) > 0 ? Number(opts.maxQueueDepth) : MAX_QUEUE_DEPTH;
  const socketFactory = opts.makeWASocket || makeWASocket;
  const authStateFactory = opts.useMultiFileAuthState || useMultiFileAuthState;
  const versionFetcher = opts.fetchLatestBaileysVersion || fetchLatestBaileysVersion;
  const vaultFetch = opts.vaultFetch || globalThis.fetch;
  const BACKUP_URL = String(env.SESSION_BACKUP_URL || '').trim().replace(/\.json$/i, '').replace(/\/+$/, '');
  const BACKUP_KEY = String(env.SESSION_BACKUP_KEY || API_KEY || '').trim();
  const backupDebounceMs = Number.isFinite(Number(opts.backupDebounceMs)) ? Math.max(0, Number(opts.backupDebounceMs)) : 45000;
  const startedAt = Date.now();

  fs.mkdirSync(SESSIONS_DIR, { recursive: true });
  fs.mkdirSync(DATA_DIR, { recursive: true });

  // Cloud vault state (AES-256-GCM encrypted session persistence for ephemeral cloud containers)
  const cloudVault = {
    enabled: Boolean(BACKUP_URL && BACKUP_KEY && typeof vaultFetch === 'function'),
    lastBackupAt: null,
    lastRestoreAt: null,
    lastError: null,
    dirtyShops: new Set(),
    timers: new Map(),
    inFlight: new Map(),
  };

  // Persistent Bot Config & Night Report state (generic, zero hardcoded shop secrets)
  const BOT_STORE_FILE = path.join(DATA_DIR, 'bot-store.json');
  const botStore = { configs: {}, data: {} };
  const botCooldowns = new Map();
  let botSaveSeq = 0;

  try {
    if (fs.existsSync(BOT_STORE_FILE)) {
      const loaded = JSON.parse(fs.readFileSync(BOT_STORE_FILE, 'utf8'));
      if (loaded && typeof loaded === 'object') {
        if (loaded.configs && typeof loaded.configs === 'object') botStore.configs = loaded.configs;
        if (loaded.data && typeof loaded.data === 'object') botStore.data = loaded.data;
      }
    }
  } catch {}

  function saveBotStoreAtomic() {
    const tmp = `${BOT_STORE_FILE}.tmp.${process.pid}.${++botSaveSeq}`;
    try {
      fs.writeFileSync(tmp, JSON.stringify(botStore), 'utf8');
      fs.renameSync(tmp, BOT_STORE_FILE);
    } catch {
      try { fs.rmSync(tmp, { force: true }); } catch {}
    }
  }

  function getBotConfig(shopId) {
    const cur = botStore.configs[shopId] || {};
    return {
      enabled: Boolean(cur.enabled),
      shopName: String(cur.shopName || '').slice(0, 80),
      openHours: String(cur.openHours || '9:30 AM – 8:30 PM').slice(0, 120),
      rateCardText: String(cur.rateCardText || '').slice(0, 2000),
      ownerPhone: String(cur.ownerPhone || '').replace(/\D/g, '').slice(-12),
      nightReportEnabled: Boolean(cur.nightReportEnabled),
      nightReportHourIST: Number.isInteger(cur.nightReportHourIST) ? Math.min(23, Math.max(0, cur.nightReportHourIST)) : 21,
      nightReportMinuteIST: Number.isInteger(cur.nightReportMinuteIST) ? Math.min(59, Math.max(0, cur.nightReportMinuteIST)) : 0,
      autoReplyCooldownSec: Number.isFinite(Number(cur.autoReplyCooldownSec)) ? Math.min(3600, Math.max(5, Math.round(Number(cur.autoReplyCooldownSec)))) : 60,
      lastNightReportDate: String(cur.lastNightReportDate || '').slice(0, 10),
      lastNightReportAt: cur.lastNightReportAt || null,
      repliesSent: Number(cur.repliesSent) || 0,
    };
  }

  async function syncBotStoreToCloudVault() {
    if (!cloudVault.enabled) return false;
    try {
      const payload = { 'bot-store.json': Buffer.from(JSON.stringify(botStore), 'utf8').toString('base64') };
      const envelope = encryptSessionPayload(payload, 'botcfg', BACKUP_KEY);
      const url = `${BACKUP_URL}/botcfg.json`;
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 15000);
      try {
        const resp = await vaultFetch(url, {
          method: 'PUT',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(envelope),
          signal: ctrl.signal,
        });
        return Boolean(resp && resp.ok);
      } finally {
        clearTimeout(timer);
      }
    } catch {
      return false;
    }
  }

  // shopId -> { sock, status, statusAt, qr, qrAt, number, retries, queue, queueDepth, sentCount, failedCount, lastSentAt, lastError, credsQueue, connecting, reconnectTimer, _lastWaVersion }
  const sessions = new Map();
  // `${shopId}:${idemKey}` -> { expiresAt, promise?, value? }
  const idempotencyCache = new Map();
  // token -> { shopId, expiresAt }
  const scanSessions = new Map();

  function pruneScanSessions() {
    const now = Date.now();
    for (const [tok, entry] of scanSessions.entries()) {
      if (!entry || now >= entry.expiresAt) scanSessions.delete(tok);
    }
    while (scanSessions.size > SCAN_SESSION_MAX) {
      const oldest = scanSessions.keys().next().value;
      if (oldest === undefined) break;
      scanSessions.delete(oldest);
    }
  }

  function isScanAuthenticated(req, shopId) {
    if (API_KEY && safeCompare(String(req.get('x-api-key') || ''), API_KEY)) return true;
    const cookies = parseCookies(req.headers?.cookie || '');
    const tok = cookies[SCAN_COOKIE_NAME];
    if (!tok || typeof tok !== 'string') return false;
    const entry = scanSessions.get(tok);
    if (!entry) return false;
    if (Date.now() >= entry.expiresAt) {
      scanSessions.delete(tok);
      return false;
    }
    return entry.shopId === shopId;
  }

  function issueScanCookie(req, res, shopId) {
    pruneScanSessions();
    const token = crypto.randomBytes(32).toString('base64url');
    scanSessions.set(token, { shopId, expiresAt: Date.now() + SCAN_SESSION_TTL_MS });
    const parts = [
      `${SCAN_COOKIE_NAME}=${token}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Strict',
      `Max-Age=${Math.floor(SCAN_SESSION_TTL_MS / 1000)}`,
    ];
    if (req.secure) parts.push('Secure');
    res.setHeader('Set-Cookie', parts.join('; '));
  }

  function renderScanLoginPage(shopId, errorMsg = '') {
    const safeShop = escHtml(shopId);
    const actionUrl = `/scan/${encodeURIComponent(shopId)}/auth`;
    const errHtml = errorMsg ? `<div style="background:#7f1d1d;color:#fecaca;border-radius:10px;padding:10px 12px;margin:0 0 12px;font-size:13px">${escHtml(errorMsg)}</div>` : '';
    return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WhatsApp Scan Auth — Own It</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b1f14;color:#fff;font-family:system-ui,sans-serif;padding:16px;box-sizing:border-box}.card{background:#12301f;border-radius:18px;padding:22px;max-width:360px;width:100%;text-align:center}input{width:100%;box-sizing:border-box;padding:12px;border-radius:10px;border:1px solid #2d6a4f;background:#0b1f14;color:#fff;font-size:15px;margin:8px 0 12px}.btn{display:block;width:100%;padding:12px 16px;border-radius:10px;background:#22c55e;color:#04210f;font-weight:700;font-size:15px;border:0;cursor:pointer}</style></head><body><div class="card"><h2 style="margin:0 0 8px">WhatsApp Link (${safeShop})</h2><p style="font-size:13px;opacity:.85;margin:0 0 14px">Enter gateway API key to continue</p>${errHtml}<form method="POST" action="${escHtml(actionUrl)}"><input type="password" name="key" placeholder="Gateway API Key" autocomplete="current-password" required autofocus><button type="submit" class="btn">Unlock QR Scanner</button></form></div></body></html>`;
  }

  function pruneIdempotency() {
    const now = Date.now();
    for (const [k, entry] of idempotencyCache.entries()) {
      if (now >= entry.expiresAt) idempotencyCache.delete(k);
    }
    while (idempotencyCache.size > IDEMPOTENCY_MAX_ENTRIES) {
      const oldest = idempotencyCache.keys().next().value;
      if (oldest === undefined) break;
      idempotencyCache.delete(oldest);
    }
  }

  let importTmpSeq = 0;

  async function packShopSessionFiles(shopId) {
    const dir = path.join(SESSIONS_DIR, shopId);
    const credsPath = path.join(dir, 'creds.json');
    if (!fs.existsSync(credsPath)) return null;
    const names = (await fs.promises.readdir(dir)).filter(isVaultEligibleSessionFile);
    names.sort((a, b) => {
      const pa = vaultFilePriority(a);
      const pb = vaultFilePriority(b);
      if (pa !== pb) return pa - pb;
      return a.localeCompare(b);
    });
    const out = {};
    let totalBytes = 0;
    let count = 0;
    for (const name of names) {
      if (count >= MAX_VAULT_FILES) break;
      const full = path.resolve(dir, name);
      if (path.dirname(full) !== path.resolve(dir)) continue;
      let buf;
      try {
        const st = await fs.promises.stat(full);
        if (!st.isFile()) continue;
        if (name !== 'creds.json' && totalBytes + st.size > MAX_VAULT_RAW_BYTES) continue;
        buf = await fs.promises.readFile(full);
      } catch {
        continue;
      }
      totalBytes += buf.length;
      out[name] = buf.toString('base64');
      count++;
    }
    return out['creds.json'] ? out : null;
  }

  function writeSessionFilesAtomic(dir, filesObj) {
    fs.mkdirSync(dir, { recursive: true });
    let count = 0;
    const entries = Object.entries(filesObj);
    if (entries.length > MAX_IMPORT_FILES) {
      throw new Error(`Bundle exceeds max ${MAX_IMPORT_FILES} files`);
    }
    for (const [name, b64] of entries) {
      if (typeof b64 !== 'string') continue;
      if (!VALID_SESSION_FILE_RE.test(name) || name === '.' || name === '..') continue;
      const target = path.resolve(dir, name);
      if (path.dirname(target) !== path.resolve(dir)) continue;
      const tmp = `${target}.tmp.${process.pid}.${++importTmpSeq}`;
      try {
        fs.writeFileSync(tmp, Buffer.from(b64, 'base64'));
        fs.renameSync(tmp, target);
      } catch (wErr) {
        try { fs.rmSync(tmp, { force: true }); } catch {}
        throw wErr;
      }
      count++;
    }
    return count;
  }

  function clearVaultTimer(shopId) {
    const t = cloudVault.timers.get(shopId);
    if (t) {
      clearTimeout(t);
      cloudVault.timers.delete(shopId);
    }
  }

  async function backupShopToCloud(shopId, attempt = 0) {
    if (!cloudVault.enabled || !validShop(shopId)) return false;
    clearVaultTimer(shopId);
    const existing = cloudVault.inFlight.get(shopId);
    if (existing) return existing;
    let shouldRetry = false;
    const run = (async () => {
      try {
        const filesObj = await packShopSessionFiles(shopId);
        if (!filesObj) {
          cloudVault.dirtyShops.delete(shopId);
          return false;
        }
        const envelope = encryptSessionPayload(filesObj, shopId, BACKUP_KEY);
        const url = `${BACKUP_URL}/${encodeURIComponent(shopId)}.json`;
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 20000);
        let resp;
        try {
          resp = await vaultFetch(url, {
            method: 'PUT',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(envelope),
            signal: controller.signal,
          });
        } finally {
          clearTimeout(timer);
        }
        if (!resp || !resp.ok) {
          throw new Error(`vault PUT HTTP ${resp ? resp.status : 'no-response'}`);
        }
        cloudVault.dirtyShops.delete(shopId);
        cloudVault.lastBackupAt = Date.now();
        cloudVault.lastError = null;
        console.log(`[cloud-vault] backed up ${shopId} (${envelope.fileCount} files)`);
        return true;
      } catch (err) {
        cloudVault.lastError = err?.message || String(err);
        console.error(`[cloud-vault] backup failed for ${shopId}:`, cloudVault.lastError);
        if (attempt < 1) shouldRetry = true;
        return false;
      } finally {
        cloudVault.inFlight.delete(shopId);
      }
    })();
    cloudVault.inFlight.set(shopId, run);
    const ok = await run;
    if (!ok && shouldRetry) {
      const retryDelay = Math.min(15000, Math.max(50, backupDebounceMs));
      const t = setTimeout(() => {
        cloudVault.timers.delete(shopId);
        backupShopToCloud(shopId, attempt + 1).catch(() => {});
      }, retryDelay);
      t.unref?.();
      cloudVault.timers.set(shopId, t);
    }
    return ok;
  }

  async function pruneStaleMessageCache(maxAgeMs = MESSAGE_CACHE_TTL_MS) {
    let removed = 0;
    const cutoff = Date.now() - Math.max(0, Number(maxAgeMs) || 0);
    let shopDirs;
    try {
      shopDirs = await fs.promises.readdir(SESSIONS_DIR);
    } catch {
      return 0;
    }
    for (const id of shopDirs) {
      if (!validShop(id)) continue;
      const dir = path.join(SESSIONS_DIR, id);
      let entries;
      try {
        entries = await fs.promises.readdir(dir);
      } catch {
        continue;
      }
      for (const name of entries) {
        if (!name.startsWith('message-') || !VALID_SESSION_FILE_RE.test(name)) continue;
        const full = path.resolve(dir, name);
        if (path.dirname(full) !== path.resolve(dir)) continue;
        try {
          const st = await fs.promises.stat(full);
          if (st.isFile() && st.mtimeMs <= cutoff) {
            await fs.promises.unlink(full);
            removed++;
          }
        } catch {}
      }
    }
    if (removed > 0) console.log(`[maintenance] pruned ${removed} stale message-* cache files`);
    return removed;
  }

  async function backupAllConnectedShops() {
    if (!cloudVault.enabled) return 0;
    let count = 0;
    for (const [id, s] of sessions.entries()) {
      if (s && s.status === 'connected') {
        const ok = await backupShopToCloud(id).catch(() => false);
        if (ok) count++;
      }
    }
    return count;
  }

  function scheduleCloudBackup(shopId) {
    if (!cloudVault.enabled || !validShop(shopId)) return;
    cloudVault.dirtyShops.add(shopId);
    if (cloudVault.timers.has(shopId)) return;
    const t = setTimeout(() => {
      cloudVault.timers.delete(shopId);
      backupShopToCloud(shopId).catch(() => {});
    }, backupDebounceMs);
    t.unref?.();
    cloudVault.timers.set(shopId, t);
  }

  async function deleteCloudBackup(shopId) {
    if (!cloudVault.enabled || !validShop(shopId)) return false;
    clearVaultTimer(shopId);
    cloudVault.dirtyShops.delete(shopId);
    try {
      const url = `${BACKUP_URL}/${encodeURIComponent(shopId)}.json`;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 15000);
      try {
        const resp = await vaultFetch(url, { method: 'DELETE', signal: controller.signal });
        if (!resp || !resp.ok) throw new Error(`vault DELETE HTTP ${resp ? resp.status : 'no-response'}`);
      } finally {
        clearTimeout(timer);
      }
      console.log(`[cloud-vault] cleared ${shopId}`);
      return true;
    } catch (err) {
      cloudVault.lastError = err?.message || String(err);
      console.error(`[cloud-vault] delete failed for ${shopId}:`, cloudVault.lastError);
      return false;
    }
  }

  async function restoreCloudSessions() {
    if (!cloudVault.enabled) return { enabled: false, restored: [] };
    const restored = [];
    try {
      const url = `${BACKUP_URL}.json`;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 20000);
      let resp;
      try {
        resp = await vaultFetch(url, { method: 'GET', signal: controller.signal });
      } finally {
        clearTimeout(timer);
      }
      if (!resp || !resp.ok) {
        throw new Error(`vault GET HTTP ${resp ? resp.status : 'no-response'}`);
      }
      const data = await resp.json();
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        return { enabled: true, restored };
      }
      for (const [shopId, envelope] of Object.entries(data)) {
        if (!validShop(shopId) || !envelope || typeof envelope !== 'object') continue;
        if (shopId === 'botcfg') {
          try {
            const dec = decryptSessionPayload(envelope, 'botcfg', BACKUP_KEY);
            if (typeof dec['bot-store.json'] === 'string') {
              const parsed = JSON.parse(Buffer.from(dec['bot-store.json'], 'base64').toString('utf8'));
              if (parsed && typeof parsed === 'object') {
                if (parsed.configs && typeof parsed.configs === 'object') botStore.configs = parsed.configs;
                if (parsed.data && typeof parsed.data === 'object') botStore.data = parsed.data;
                saveBotStoreAtomic();
                console.log('[cloud-vault] restored botcfg');
              }
            }
          } catch (bErr) {
            console.error('[cloud-vault] botcfg restore error:', bErr?.message || bErr);
          }
          continue;
        }
        const dir = path.join(SESSIONS_DIR, shopId);
        if (fs.existsSync(path.join(dir, 'creds.json'))) continue;
        try {
          const filesObj = decryptSessionPayload(envelope, shopId, BACKUP_KEY);
          if (!filesObj['creds.json']) continue;
          const count = writeSessionFilesAtomic(dir, filesObj);
          restored.push({ shopId, files: count });
          console.log(`[cloud-vault] restored ${shopId} (${count} files)`);
        } catch (decErr) {
          cloudVault.lastError = `restore ${shopId}: ${decErr?.message || decErr}`;
          console.error(`[cloud-vault] ${cloudVault.lastError}`);
        }
      }
      if (restored.length > 0) {
        cloudVault.lastRestoreAt = Date.now();
        cloudVault.lastError = null;
      }
    } catch (err) {
      cloudVault.lastError = err?.message || String(err);
      console.error('[cloud-vault] restore failed:', cloudVault.lastError);
    }
    return { enabled: true, restored };
  }

  async function runIdempotent(shopId, scope, rawKey, fn) {
    const cleanKey = String(rawKey || '').trim().slice(0, 128);
    if (!cleanKey) return fn();
    pruneIdempotency();
    const cacheKey = `${shopId}:${scope}:${cleanKey}`;
    const hit = idempotencyCache.get(cacheKey);
    if (hit && Date.now() < hit.expiresAt) {
      if (hit.value) return { ...hit.value, deduped: true };
      if (hit.promise) return hit.promise.then(v => ({ ...v, deduped: true }));
    }
    const p = Promise.resolve().then(fn);
    const record = { expiresAt: Date.now() + IDEMPOTENCY_TTL_MS, promise: p, value: null };
    idempotencyCache.set(cacheKey, record);
    try {
      const val = await p;
      record.value = val;
      record.promise = null;
      return val;
    } catch (err) {
      idempotencyCache.delete(cacheKey);
      throw err;
    }
  }

  function makeSessionState() {
    return {
      sock: null,
      status: 'starting',
      statusAt: Date.now(),
      qr: null,
      qrAt: 0,
      number: null,
      retries: 0,
      queue: Promise.resolve(),
      queueDepth: 0,
      sentCount: 0,
      failedCount: 0,
      lastSentAt: null,
      lastError: null,
      credsQueue: Promise.resolve(),
      connecting: null,
      reconnectTimer: null,
      _lastWaVersion: null,
    };
  }

  async function startSession(shopId) {
    let s = sessions.get(shopId);
    if (s && s.connecting) return s.connecting;
    if (s && s.sock) {
      const wsState = s.sock?.ws?.socket?.readyState ?? s.sock?.ws?.readyState;
      const wsClosed = s.sock?.ws?.isClosed === true || (wsState !== undefined && wsState !== 0 && wsState !== 1);
      if (!wsClosed) return s;
      try { s.sock.end?.(); } catch {}
      s.sock = null;
    }
    s = s || makeSessionState();
    if (s.reconnectTimer) {
      clearTimeout(s.reconnectTimer);
      s.reconnectTimer = null;
    }
    if (!s.credsQueue) s.credsQueue = Promise.resolve();
    sessions.set(shopId, s);

    const scheduleReconnect = (delayMs) => {
      if (sessions.get(shopId) !== s || s.status === 'loggedout') return;
      if (s.reconnectTimer) clearTimeout(s.reconnectTimer);
      s.reconnectTimer = setTimeout(() => {
        s.reconnectTimer = null;
        startSession(shopId).catch(err => {
          console.error(`[${shopId}] reconnect error:`, err?.message || err);
          if (s) s.sock = null;
          if (sessions.get(shopId) === s && s.status !== 'loggedout') {
            s.retries = (s.retries || 0) + 1;
            scheduleReconnect(Math.min(30000, 3000 * Math.pow(2, Math.min(4, s.retries - 1))));
          }
        });
      }, delayMs);
    };

    s.connecting = (async () => {
      try {
        const dir = path.join(SESSIONS_DIR, shopId);
        const { state, saveCreds } = await authStateFactory(dir);
        let version = s._lastWaVersion || undefined;
        try {
          const res = await withTimeout(Promise.resolve().then(() => versionFetcher()), VERSION_FETCH_TIMEOUT_MS, 'WA version lookup timeout');
          if (res && res.version) {
            version = res.version;
            s._lastWaVersion = version;
          }
        } catch {}

        if (sessions.get(shopId) !== s) return s;

        const sock = socketFactory({
          ...(version ? { version } : {}),
          auth: state,
          logger: pino({ level: 'silent' }),
          printQRInTerminal: false,
          browser: [`Own It (${shopId})`, 'Chrome', '126.0.0'],
          markOnlineOnConnect: false,
          keepAliveIntervalMs: 25000,
          connectTimeoutMs: 60000,
          defaultQueryTimeoutMs: 60000,
          syncFullHistory: false,
          generateHighQualityLinkPreview: false,
        });
        s.sock = sock;
        s.status = 'starting';
        s.statusAt = Date.now();
        s.qr = null;
        s.qrAt = 0;
        sock.ev.on('creds.update', () => {
          s.credsQueue = (s.credsQueue || Promise.resolve())
            .then(() => saveCreds())
            .then(() => scheduleCloudBackup(shopId))
            .catch(err => console.error(`[${shopId}] saveCreds error:`, err?.message || err));
        });

        sock.ev.on('messages.upsert', async ev => {
          try {
            if (sessions.get(shopId) !== s || s.sock !== sock) return;
            if (!ev || ev.type !== 'notify' || !Array.isArray(ev.messages)) return;
            const cfg = getBotConfig(shopId);
            if (!cfg.enabled) return;
            const nowSec = Math.floor(Date.now() / 1000);
            for (const msg of ev.messages) {
              if (!msg || !msg.key || msg.key.fromMe) continue;
              const jid = String(msg.key.remoteJid || '');
              if (!jid || jid.endsWith('@g.us') || jid === 'status@broadcast' || jid.endsWith('@newsletter')) continue;
              const tsSec = Number(msg.messageTimestamp || 0);
              if (tsSec > 0 && nowSec - tsSec > 120) continue;
              const text = String(
                msg.message?.conversation ||
                msg.message?.extendedTextMessage?.text ||
                msg.message?.buttonsResponseMessage?.selectedDisplayText ||
                ''
              ).trim();
              if (!text) continue;
              const reply = buildBotAutoReply(text, jid.split('@')[0], cfg, botStore.data[shopId] || {});
              if (!reply) continue;
              const cdKey = `${shopId}:${jid}`;
              const nowMs = Date.now();
              if (botCooldowns.get(cdKey) && nowMs - botCooldowns.get(cdKey) < cfg.autoReplyCooldownSec * 1000) continue;
              botCooldowns.set(cdKey, nowMs);
              if (botCooldowns.size > 1000) {
                const oldest = botCooldowns.keys().next().value;
                if (oldest !== undefined) botCooldowns.delete(oldest);
              }
              await enqueue(s, () => s.sock.sendMessage(jid, { text: reply }), shopId).catch(() => {});
              botStore.configs[shopId] = { ...(botStore.configs[shopId] || {}), repliesSent: (Number(botStore.configs[shopId]?.repliesSent) || 0) + 1 };
              saveBotStoreAtomic();
            }
          } catch (botErr) {
            console.error(`[${shopId}] bot upsert error:`, botErr?.message || botErr);
          }
        });

        sock.ev.on('connection.update', async u => {
          if (sessions.get(shopId) !== s || s.sock !== sock) return;
          const { connection, lastDisconnect, qr } = u;
          if (qr) {
            s.qr = await QRCode.toDataURL(qr, { margin: 1, width: 320 });
            s.qrAt = Date.now();
            s.status = 'qr';
            s.statusAt = Date.now();
          }
          if (connection === 'open') {
            s.status = 'connected';
            s.statusAt = Date.now();
            s.qr = null;
            s.qrAt = 0;
            s.retries = 0;
            s.lastError = null;
            s.number = (sock.user?.id || '').split(':')[0].split('@')[0];
            console.log(`[${shopId}] connected ${s.number}`);
            scheduleCloudBackup(shopId);
          }
          if (connection === 'close') {
            const code = lastDisconnect?.error?.output?.statusCode;
            const msg = lastDisconnect?.error?.message || '';
            console.log(`[${shopId}] closed code=${code ?? 'unknown'}${msg ? ' reason=' + msg : ''}`);
            s.sock = null;
            s.qr = null;
            s.qrAt = 0;
            s.lastError = msg || (code !== undefined ? `code_${code}` : 'closed');
            if (code === DisconnectReason.loggedOut) {
              s.status = 'loggedout';
              s.statusAt = Date.now();
              fs.rmSync(dir, { recursive: true, force: true });
              sessions.delete(shopId);
              deleteCloudBackup(shopId).catch(() => {});
            } else if (code === DisconnectReason.restartRequired) {
              s.status = 'reconnecting';
              s.statusAt = Date.now();
              s.retries = 0;
              scheduleReconnect(500);
            } else if (code === DisconnectReason.connectionReplaced) {
              s.status = 'reconnecting';
              s.statusAt = Date.now();
              s.retries = (s.retries || 0) + 1;
              scheduleReconnect(8000);
            } else {
              s.status = 'reconnecting';
              s.statusAt = Date.now();
              s.retries = (s.retries || 0) + 1;
              const delay = Math.min(30000, 3000 * Math.pow(2, Math.min(4, s.retries - 1)));
              scheduleReconnect(delay);
            }
          }
        });
        return s;
      } finally {
        if (s) s.connecting = null;
      }
    })();
    return s.connecting;
  }

  // messages ah queue-la podrom: 1.5–4s gap (ban risk kammi), bounded depth & timeout protected
  function enqueue(s, job, shopId = '') {
    if ((s.queueDepth || 0) >= maxQueueDepth) {
      const e = new Error('WhatsApp send queue is busy. Please retry shortly.');
      e.status = 429;
      return Promise.reject(e);
    }
    s.queueDepth = (s.queueDepth || 0) + 1;
    const p = s.queue.then(async () => {
      const delayMs = queueDelayRange[1] > 0 ? rand(queueDelayRange[0], queueDelayRange[1]) : 0;
      if (delayMs > 0) await sleep(delayMs);
      if (!s.sock || s.status !== 'connected') {
        const e = new Error('WhatsApp disconnected before send completed');
        e.status = 409;
        throw e;
      }
      return withTimeout(Promise.resolve().then(job), sendTimeoutMs, 'WhatsApp send timed out');
    });
    const tracked = p.then(
      val => {
        s.queueDepth = Math.max(0, (s.queueDepth || 1) - 1);
        s.sentCount = (s.sentCount || 0) + 1;
        s.lastSentAt = Date.now();
        s.lastError = null;
        if (shopId && s.sentCount % VAULT_SYNC_EVERY_N_SENDS === 0) {
          scheduleCloudBackup(shopId);
        }
        return val;
      },
      err => {
        s.queueDepth = Math.max(0, (s.queueDepth || 1) - 1);
        s.failedCount = (s.failedCount || 0) + 1;
        s.lastError = err?.message || String(err);
        throw err;
      }
    );
    s.queue = tracked.catch(() => {});
    return tracked;
  }

  async function ensureConnected(shopId) {
    const s = sessions.get(shopId);
    if (!s || s.status !== 'connected' || !s.sock) {
      const e = new Error('WhatsApp not linked. Scan QR first.');
      e.status = 409;
      throw e;
    }
    return s;
  }

  async function resolveTargetJid(s, phone) {
    const jid = toJid(phone);
    let targetJid = jid;
    try {
      const check = await withTimeout(s.sock.onWhatsApp(jid.split('@')[0]), 10000, 'onWhatsApp timeout');
      if (Array.isArray(check) && check[0] && check[0].jid) targetJid = check[0].jid;
    } catch (_) {}
    return targetJid;
  }

  // ---------- HTTP ----------
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Baseline security headers
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    if (req.path.startsWith('/wa/') || req.path.startsWith('/pay/') || req.path.startsWith('/scan/') || req.path.startsWith('/scan-status/')) {
      res.setHeader('Cache-Control', 'no-store');
    }
    next();
  });

  const smallJson = express.json({ limit: '256kb', verify: (req, _res, buf) => { req.rawBody = buf; } });
  const largeJson = express.json({ limit: '15mb' });
  const urlencodedSmall = express.urlencoded({ extended: false, limit: '16kb' });

  app.use((req, res, next) => {
    if (
      req.method === 'POST' &&
      (/^\/wa\/[^/]+\/send-file$/.test(req.path) || req.path === '/wa/_admin/import-sessions')
    ) {
      return next();
    }
    return smallJson(req, res, next);
  });
  app.use(cors({ origin: (o, cb) => cb(null, !o || ORIGINS.includes('*') || ORIGINS.includes(o)) }));

  const rateCfg = opts.rateLimits || {};
  const sendLimiter = createRateLimiter({
    windowMs: rateCfg.sendWindowMs || 60000,
    max: rateCfg.sendMax || 30,
    keyFn: req => `send:${req.params.shopId || req.ip}`,
  });
  const sessionLimiter = createRateLimiter({
    windowMs: rateCfg.sessionWindowMs || 60000,
    max: rateCfg.sessionMax || 20,
    keyFn: req => `sess:${req.ip}`,
  });
  const payLimiters = {
    payPage: createRateLimiter({ windowMs: rateCfg.payPageWindowMs || 60000, max: rateCfg.payPageMax || 60 }),
    payLink: createRateLimiter({ windowMs: rateCfg.payLinkWindowMs || 60000, max: rateCfg.payLinkMax || 20, keyFn: req => `paylink:${req.params.shopId || req.ip}` }),
    webhook: createRateLimiter({ windowMs: rateCfg.webhookWindowMs || 60000, max: rateCfg.webhookMax || 120 }),
  };

  app.use((req, res, next) => {
    if (req.path === '/p' || req.path === '/pay/webhook' || req.path === '/health') return next();
    if (
      /^\/scan\/[^/]+(\/auth)?$/.test(req.path) ||
      /^\/scan-status\/[^/]+$/.test(req.path)
    ) {
      return next();
    }
    if (!API_KEY || !safeCompare(String(req.get('x-api-key') || ''), API_KEY)) {
      return res.status(401).json({ error: 'unauthorized' });
    }
    next();
  });

  app.param('shopId', (req, res, next, id) =>
    validShop(id) ? next() : res.status(400).json({ error: 'bad shopId' }));

  app.post('/scan/:shopId/auth', sessionLimiter, urlencodedSmall, (req, res) => {
    const shopId = req.params.shopId;
    const provided = String(req.body?.key ?? req.body?.apiKey ?? '');
    if (!API_KEY || !safeCompare(provided, API_KEY)) {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Security-Policy', "default-src 'none'; connect-src 'self'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'self'");
      return res.status(401).send(renderScanLoginPage(shopId, 'Invalid API key. Please try again.'));
    }
    issueScanCookie(req, res, shopId);
    return res.redirect(303, `/scan/${encodeURIComponent(shopId)}`);
  });

  app.get('/scan/:shopId', sessionLimiter, async (req, res) => {
    const shopId = req.params.shopId;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', "default-src 'none'; connect-src 'self'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'self'");
    if (!isScanAuthenticated(req, shopId)) {
      return res.status(401).send(renderScanLoginPage(shopId));
    }
    if (req.query.new === '1') {
      const old = sessions.get(shopId);
      if (old?.reconnectTimer) { clearTimeout(old.reconnectTimer); old.reconnectTimer = null; }
      try { await old?.sock?.logout(); } catch {}
      try { old?.sock?.end?.(); } catch {}
      fs.rmSync(path.join(SESSIONS_DIR, shopId), { recursive: true, force: true });
      sessions.delete(shopId);
      await deleteCloudBackup(shopId);
    }
    try { await startSession(shopId); } catch {}
    const safeShopJson = JSON.stringify(shopId);
    const safeShopHtml = escHtml(shopId);
    const scanNewHref = `/scan/${encodeURIComponent(shopId)}?new=1`;
    res.send(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WhatsApp Scan — Own It</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b1f14;color:#fff;font-family:system-ui,sans-serif;padding:16px;box-sizing:border-box}.card{background:#12301f;border-radius:18px;padding:22px;max-width:360px;width:100%;text-align:center}img{background:#fff;border-radius:12px;padding:8px;width:280px;height:280px}.btn{display:inline-block;margin-top:12px;padding:10px 16px;border-radius:10px;background:#22c55e;color:#04210f;font-weight:700;text-decoration:none;border:0;cursor:pointer}</style></head><body><div class="card"><h2 style="margin:0 0 8px">WhatsApp Link (${safeShopHtml})</h2><div id="st">Generating QR code…</div><p style="font-size:12.5px;opacity:.8;margin-top:12px">WhatsApp → Settings → Linked Devices → Link a Device → Scan this QR</p></div><script>(function(){var shop=${safeShopJson};setInterval(async function(){try{var r=await fetch('/scan-status/'+encodeURIComponent(shop),{credentials:'same-origin'});if(r.status===401){location.reload();return;}var d=await r.json();var el=document.getElementById('st');if(d.status==='qr'&&typeof d.qr==='string'&&/^data:image\/png;base64,[A-Za-z0-9+/=]+$/i.test(d.qr)){el.textContent='';var img=document.createElement('img');img.src=d.qr;el.appendChild(img);}else if(d.status==='connected'){el.textContent='';var ic=document.createElement('div');ic.style.fontSize='48px';ic.textContent='✅';var h3=document.createElement('h3');h3.textContent='Connected: +'+(d.number||'');var a=document.createElement('a');a.className='btn';a.href=${JSON.stringify(scanNewHref)};a.textContent='🔄 Link Another Number';el.appendChild(ic);el.appendChild(h3);el.appendChild(a);}else{el.textContent='Status: '+String(d.status||'');}}catch(e){}},2000);})();</script></body></html>`);
  });

  app.get('/scan-status/:shopId', (req, res) => {
    const shopId = req.params.shopId;
    if (!isScanAuthenticated(req, shopId)) {
      return res.status(401).json({ error: 'unauthorized' });
    }
    const s = sessions.get(shopId);
    if (!s) return res.json({ status: 'starting', qr: null, number: null });
    res.json({ status: s.status, qr: s.qr, number: s.number });
  });

  // QR start (auto-refreshes stale un-scanned QR older than 45s without wiping active saved sessions)
  app.post('/wa/:shopId/connect', sessionLimiter, async (req, res) => {
    try {
      const id = req.params.shopId;
      const credsFile = path.join(SESSIONS_DIR, id, 'creds.json');
      const hasCreds = fs.existsSync(credsFile);
      const cur = sessions.get(id);
      if (cur && cur.status === 'connected') {
        return res.json({ status: cur.status, qr: cur.qr, number: cur.number });
      }
      const staleAge = cur ? Date.now() - (cur.qr ? (cur.qrAt || 0) : (cur.statusAt || 0)) : 0;
      if (cur && !hasCreds && cur.status !== 'connected' && !cur.connecting && staleAge > 45000) {
        if (cur.reconnectTimer) {
          clearTimeout(cur.reconnectTimer);
          cur.reconnectTimer = null;
        }
        try { cur.sock?.end?.(); } catch {}
        sessions.delete(id);
      }
      const s = await startSession(id);
      res.json({ status: s.status, qr: s.qr, number: s.number });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // poll panna (every 2s)
  app.get('/wa/:shopId/status', (req, res) => {
    const s = sessions.get(req.params.shopId);
    if (!s) return res.json({ status: 'none', qr: null, number: null, queueDepth: 0 });
    res.json({
      status: s.status,
      qr: s.qr,
      number: s.number,
      queueDepth: s.queueDepth || 0,
      retries: s.retries || 0,
      sentCount: s.sentCount || 0,
      failedCount: s.failedCount || 0,
      lastSentAt: s.lastSentAt || null,
    });
  });

  // text message
  app.post('/wa/:shopId/send', sendLimiter, async (req, res) => {
    try {
      const { phone, text, idempotencyKey } = req.body || {};
      toJid(phone);
      if (typeof text !== 'string' || !text.trim()) return res.status(400).json({ error: 'text required' });
      if (text.length > MAX_TEXT_LEN) return res.status(400).json({ error: `text exceeds ${MAX_TEXT_LEN} chars` });
      const s = await ensureConnected(req.params.shopId);
      const idemKey = req.get('x-idempotency-key') || idempotencyKey || '';
      const result = await runIdempotent(req.params.shopId, 'send', idemKey, async () => {
        const targetJid = await resolveTargetJid(s, phone);
        const r = await enqueue(s, () => s.sock.sendMessage(targetJid, { text: String(text) }), req.params.shopId);
        return { ok: true, id: r?.key?.id || null, to: targetJid };
      });
      res.json(result);
    } catch (e) {
      if ((e?.status || 500) >= 500) console.error('[WA send error]', e);
      res.status(e.status || 500).json({ error: e.message });
    }
  });

  // PDF / image bill (base64, no data: prefix)
  app.post('/wa/:shopId/send-file', sendLimiter, largeJson, async (req, res) => {
    try {
      const { phone, caption = '', fileName = 'invoice.pdf', mimeType = 'application/pdf', base64, idempotencyKey } = req.body || {};
      toJid(phone);
      if (typeof base64 !== 'string' || !base64.trim()) return res.status(400).json({ error: 'base64 required' });
      const cleanMime = String(mimeType || 'application/pdf').trim().toLowerCase().split(';')[0];
      if (!ALLOWED_MIME_TYPES.has(cleanMime)) {
        return res.status(400).json({ error: 'Unsupported mimeType' });
      }
      const cleanCap = String(caption || '').slice(0, MAX_CAPTION_LEN);
      const cleanName = sanitizeFileName(fileName);
      const compactB64 = base64.replace(/\s+/g, '');
      if (!/^[A-Za-z0-9+/]+={0,2}$/.test(compactB64) || compactB64.length % 4 === 1) {
        return res.status(400).json({ error: 'Invalid base64 encoding' });
      }
      const buf = Buffer.from(compactB64, 'base64');
      if (!buf.length || buf.length > MAX_FILE_BYTES) {
        return res.status(buf.length > MAX_FILE_BYTES ? 413 : 400).json({ error: 'File size must be between 1 byte and 10 MB' });
      }

      const s = await ensureConnected(req.params.shopId);
      const idemKey = req.get('x-idempotency-key') || idempotencyKey || '';
      const result = await runIdempotent(req.params.shopId, 'send-file', idemKey, async () => {
        const targetJid = await resolveTargetJid(s, phone);
        const content = cleanMime.startsWith('image/')
          ? { image: buf, caption: cleanCap }
          : { document: buf, mimetype: cleanMime, fileName: cleanName, caption: cleanCap };
        const r = await enqueue(s, () => s.sock.sendMessage(targetJid, content), req.params.shopId);
        return { ok: true, id: r?.key?.id || null, to: targetJid };
      });
      res.json(result);
    } catch (e) {
      res.status(e.status || 500).json({ error: e.message });
    }
  });

  // unlink
  app.post('/wa/:shopId/logout', sessionLimiter, async (req, res) => {
    const id = req.params.shopId;
    const s = sessions.get(id);
    if (s?.reconnectTimer) { clearTimeout(s.reconnectTimer); s.reconnectTimer = null; }
    try { await s?.sock?.logout(); } catch {}
    try { s?.sock?.end?.(); } catch {}
    fs.rmSync(path.join(SESSIONS_DIR, id), { recursive: true, force: true });
    sessions.delete(id);
    await deleteCloudBackup(id);
    res.json({ ok: true });
  });

  // relink (switch / add another WhatsApp number -> immediately generates new QR)
  app.post('/wa/:shopId/relink', sessionLimiter, async (req, res) => {
    const id = req.params.shopId;
    const s = sessions.get(id);
    if (s?.reconnectTimer) { clearTimeout(s.reconnectTimer); s.reconnectTimer = null; }
    try { await s?.sock?.logout(); } catch {}
    try { s?.sock?.end?.(); } catch {}
    fs.rmSync(path.join(SESSIONS_DIR, id), { recursive: true, force: true });
    sessions.delete(id);
    await deleteCloudBackup(id);
    try {
      const next = await startSession(id);
      res.json({ ok: true, status: next.status, qr: next.qr });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  async function sendTextTo(shopId, phone, text, sendOpts = {}) {
    const s = await ensureConnected(shopId);
    return runIdempotent(shopId, 'send', sendOpts.idempotencyKey || '', async () => {
      const targetJid = await resolveTargetJid(s, phone);
      const r = await enqueue(s, () => s.sock.sendMessage(targetJid, { text }), shopId);
      return { ok: true, id: r?.key?.id || null, to: targetJid };
    });
  }

  const payStats = registerPay(app, {
    sendText: sendTextTo,
    dataDir: DATA_DIR,
    env,
    fetchImpl: opts.fetchImpl,
    limiters: payLimiters,
  });

  // 24x7 Auto-Reply Bot & Night Report config APIs (authenticated)
  app.get('/wa/:shopId/bot-config', (req, res) => {
    const id = req.params.shopId;
    const cfg = getBotConfig(id);
    const data = botStore.data[id] || {};
    res.json({
      ok: true,
      config: cfg,
      dataSummary: {
        ordersCount: Array.isArray(data.orders) ? data.orders.length : 0,
        hasNightReport: Boolean(data.nightReportText),
        updatedAt: data.updatedAt || null,
      },
    });
  });

  app.post('/wa/:shopId/bot-config', sessionLimiter, (req, res) => {
    const id = req.params.shopId;
    const b = req.body || {};
    const prev = getBotConfig(id);
    const next = {
      ...prev,
      enabled: b.enabled !== undefined ? Boolean(b.enabled) : prev.enabled,
      shopName: b.shopName !== undefined ? String(b.shopName).trim().slice(0, 80) : prev.shopName,
      openHours: b.openHours !== undefined ? String(b.openHours).trim().slice(0, 120) : prev.openHours,
      rateCardText: b.rateCardText !== undefined ? String(b.rateCardText).trim().slice(0, 2000) : prev.rateCardText,
      ownerPhone: b.ownerPhone !== undefined ? String(b.ownerPhone).replace(/\D/g, '').slice(-12) : prev.ownerPhone,
      nightReportEnabled: b.nightReportEnabled !== undefined ? Boolean(b.nightReportEnabled) : prev.nightReportEnabled,
      nightReportHourIST: b.nightReportHourIST !== undefined ? Math.min(23, Math.max(0, Math.round(Number(b.nightReportHourIST) || 21))) : prev.nightReportHourIST,
      nightReportMinuteIST: b.nightReportMinuteIST !== undefined ? Math.min(59, Math.max(0, Math.round(Number(b.nightReportMinuteIST) || 0))) : prev.nightReportMinuteIST,
      autoReplyCooldownSec: b.autoReplyCooldownSec !== undefined ? Math.min(3600, Math.max(5, Math.round(Number(b.autoReplyCooldownSec) || 60))) : prev.autoReplyCooldownSec,
    };
    botStore.configs[id] = next;
    saveBotStoreAtomic();
    syncBotStoreToCloudVault().catch(() => {});
    res.json({ ok: true, config: next });
  });

  app.post('/wa/:shopId/bot-data', sessionLimiter, (req, res) => {
    const id = req.params.shopId;
    const b = req.body || {};
    const rawOrders = Array.isArray(b.orders) ? b.orders.slice(0, 300) : [];
    const orders = rawOrders.map(o => ({
      id: String(o?.id || '').slice(0, 60),
      phone10: String(o?.phone10 || o?.phone || '').replace(/\D/g, '').slice(-10),
      name: String(o?.name || '').slice(0, 60),
      garment: String(o?.garment || '').slice(0, 50),
      status: String(o?.status || 'Pending').slice(0, 30),
      deliveryDate: String(o?.deliveryDate || '').slice(0, 20),
      balance: Number.isFinite(Number(o?.balance)) ? Number(o.balance) : 0,
    })).filter(o => o.phone10.length === 10);
    const prevData = botStore.data[id] || {};
    botStore.data[id] = {
      orders,
      shopOpen: b.shopOpen !== undefined ? Boolean(b.shopOpen) : (prevData.shopOpen !== false),
      nightReportText: b.nightReportText !== undefined ? String(b.nightReportText).slice(0, 6000) : (prevData.nightReportText || ''),
      updatedAt: Date.now(),
    };
    saveBotStoreAtomic();
    syncBotStoreToCloudVault().catch(() => {});
    res.json({ ok: true, ordersCount: orders.length, hasNightReport: Boolean(botStore.data[id].nightReportText) });
  });

  app.post('/wa/:shopId/night-report/send', sendLimiter, async (req, res) => {
    try {
      const id = req.params.shopId;
      const cfg = getBotConfig(id);
      const data = botStore.data[id] || {};
      const phone = String((req.body && req.body.phone) || cfg.ownerPhone || '').replace(/\D/g, '');
      const text = String((req.body && req.body.text) || data.nightReportText || '').trim();
      if (!phone) return res.status(400).json({ error: 'ownerPhone required' });
      if (!text) return res.status(400).json({ error: 'nightReportText required' });
      const ist = getIstNow();
      const out = await sendTextTo(id, phone, text, { idempotencyKey: `night_manual_${id}_${ist.date}_${Date.now()}` });
      botStore.configs[id] = { ...(botStore.configs[id] || {}), lastNightReportDate: ist.date, lastNightReportAt: Date.now() };
      saveBotStoreAtomic();
      syncBotStoreToCloudVault().catch(() => {});
      res.json({ ok: true, sent: out, date: ist.date });
    } catch (e) {
      res.status(e.status || 500).json({ error: e.message });
    }
  });

  async function runNightReportTick(nowMs = Date.now()) {
    const ist = getIstNow(nowMs);
    let sentCount = 0;
    for (const [id, s] of sessions.entries()) {
      if (!s || s.status !== 'connected' || !s.sock) continue;
      const cfg = getBotConfig(id);
      if (!cfg.nightReportEnabled || !cfg.ownerPhone) continue;
      if (cfg.lastNightReportDate === ist.date) continue;
      const targetMin = cfg.nightReportHourIST * 60 + cfg.nightReportMinuteIST;
      const curMin = ist.hour * 60 + ist.minute;
      if (curMin < targetMin || curMin > targetMin + 30) continue;
      const text = String((botStore.data[id] && botStore.data[id].nightReportText) || '').trim();
      if (!text) continue;
      try {
        await sendTextTo(id, cfg.ownerPhone, text, { idempotencyKey: `night_auto_${id}_${ist.date}` });
        botStore.configs[id] = { ...(botStore.configs[id] || {}), lastNightReportDate: ist.date, lastNightReportAt: nowMs };
        saveBotStoreAtomic();
        syncBotStoreToCloudVault().catch(() => {});
        sentCount++;
        console.log(`[night-report] sent ${id} for ${ist.date}`);
      } catch (nrErr) {
        console.error(`[night-report] failed ${id}:`, nrErr?.message || nrErr);
      }
    }
    return sentCount;
  }

  // Protected admin diagnostics for operational visibility
  app.get('/wa/_admin/diagnostics', (_req, res) => {
    const shopStats = {};
    for (const [id, s] of sessions.entries()) {
      shopStats[id] = {
        status: s.status,
        number: s.number,
        queueDepth: s.queueDepth || 0,
        retries: s.retries || 0,
        sentCount: s.sentCount || 0,
        failedCount: s.failedCount || 0,
        lastSentAt: s.lastSentAt || null,
        lastError: s.lastError || null,
      };
    }
    const mem = process.memoryUsage();
    res.json({
      ok: true,
      version: GATEWAY_VERSION,
      uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
      memoryMb: {
        rss: Math.round(mem.rss / 1048576),
        heapUsed: Math.round(mem.heapUsed / 1048576),
      },
      shops: shopStats,
      payments: payStats.getStats(),
      idempotencyCacheSize: idempotencyCache.size,
      cloudBackup: {
        enabled: cloudVault.enabled,
        lastBackupAt: cloudVault.lastBackupAt,
        lastRestoreAt: cloudVault.lastRestoreAt,
        lastError: cloudVault.lastError,
        pendingShops: cloudVault.dirtyShops.size,
      },
    });
  });

  // Protected admin restore for migrating paired session credentials to persistent volume / cloud vault
  app.post('/wa/_admin/import-sessions', sessionLimiter, largeJson, async (req, res) => {
    try {
      const { shopId, gzipBase64 } = req.body || {};
      if (!validShop(shopId)) return res.status(400).json({ error: 'bad shopId' });
      if (typeof gzipBase64 !== 'string' || !gzipBase64.trim()) return res.status(400).json({ error: 'gzipBase64 required' });
      let gunzipped;
      try {
        gunzipped = zlib.gunzipSync(Buffer.from(gzipBase64, 'base64'), {
          maxOutputLength: MAX_IMPORT_UNCOMPRESSED_BYTES,
        });
      } catch (zErr) {
        const tooBig = zErr && (zErr.code === 'ERR_BUFFER_TOO_LARGE' || /maxOutputLength/i.test(String(zErr.message)));
        return res.status(tooBig ? 413 : 400).json({ error: tooBig ? 'Session bundle exceeds 20 MB uncompressed limit' : 'Invalid gzip bundle' });
      }
      let files;
      try {
        files = JSON.parse(gunzipped.toString('utf8'));
      } catch {
        return res.status(400).json({ error: 'Invalid JSON inside bundle' });
      }
      if (!files || typeof files !== 'object' || Array.isArray(files)) return res.status(400).json({ error: 'invalid bundle' });
      const entries = Object.entries(files);
      if (entries.length > MAX_IMPORT_FILES) {
        return res.status(400).json({ error: `Bundle exceeds max ${MAX_IMPORT_FILES} files` });
      }
      const cur = sessions.get(shopId);
      if (cur) {
        if (cur.reconnectTimer) { clearTimeout(cur.reconnectTimer); cur.reconnectTimer = null; }
        try { cur.sock?.end?.(); } catch {}
        sessions.delete(shopId);
      }
      const dir = path.join(SESSIONS_DIR, shopId);
      const count = writeSessionFilesAtomic(dir, files);
      const cloudBackedUp = cloudVault.enabled ? await backupShopToCloud(shopId) : false;
      const s = await startSession(shopId);
      res.json({ ok: true, count, status: s.status, cloudBackedUp });
    } catch (e) { res.status(500).json({ error: e.message }); }
  });

  // Public health check (intentionally reveals no phone numbers or internal secrets)
  app.get('/health', (_req, res) => {
    res.json({
      ok: true,
      status: 'healthy',
      version: GATEWAY_VERSION,
      uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
      timestamp: Date.now(),
    });
  });

  // JSON parse / payload-too-large error handler
  app.use((err, _req, res, _next) => {
    if (err && (err.type === 'entity.too.large' || err.status === 413)) {
      return res.status(413).json({ error: 'Payload too large' });
    }
    if (err && (err.type === 'entity.parse.failed' || err.status === 400)) {
      return res.status(400).json({ error: 'Malformed JSON body' });
    }
    console.error('[gateway error]', err);
    res.status(500).json({ error: 'Internal server error' });
  });

  function runWatchdogTick() {
    try {
      for (const id of fs.readdirSync(SESSIONS_DIR)) {
        if (!validShop(id)) continue;
        const credsFile = path.join(SESSIONS_DIR, id, 'creds.json');
        if (!fs.existsSync(credsFile)) continue;
        const s = sessions.get(id);
        if (!s) {
          startSession(id).catch(err => console.error(`[${id}] watchdog error:`, err?.message || err));
          continue;
        }
        if (s.status === 'loggedout' || s.connecting) continue;
        const wsState = s.sock?.ws?.socket?.readyState ?? s.sock?.ws?.readyState;
        const stuckAge = Date.now() - (s.statusAt || 0);
        const staleHalfOpen = (s.status === 'starting' || s.status === 'reconnecting') && stuckAge > 90000;
        const deadWs = Boolean(s.sock && stuckAge > 30000 && (s.sock?.ws?.isClosed === true || (wsState !== undefined && wsState !== 0 && wsState !== 1)));
        if (!s.sock || staleHalfOpen || deadWs) {
          if (staleHalfOpen || deadWs) {
            console.log(`[${id}] watchdog recovering stale socket (status=${s.status}, age=${Math.round(stuckAge / 1000)}s, ws=${wsState})`);
            if (s.reconnectTimer) {
              clearTimeout(s.reconnectTimer);
              s.reconnectTimer = null;
            }
            try { s.sock?.end?.(); } catch {}
            s.sock = null;
          }
          if (!s.reconnectTimer) {
            startSession(id).catch(err => console.error(`[${id}] watchdog error:`, err?.message || err));
          }
        }
      }
    } catch (e) { console.error('[watchdog]', e?.message || e); }
  }

  function restoreSavedSessions() {
    for (const id of fs.readdirSync(SESSIONS_DIR)) {
      if (!validShop(id)) continue;
      if (!fs.existsSync(path.join(SESSIONS_DIR, id, 'creds.json'))) continue;
      startSession(id).catch(console.error);
    }
  }

  async function shutdownSessions() {
    for (const t of cloudVault.timers.values()) clearTimeout(t);
    cloudVault.timers.clear();
    const waits = [];
    for (const s of sessions.values()) {
      if (s.reconnectTimer) { clearTimeout(s.reconnectTimer); s.reconnectTimer = null; }
      try { s.sock?.end?.(); } catch {}
      if (s.credsQueue) waits.push(s.credsQueue.catch(() => {}));
    }
    await Promise.race([Promise.all(waits), sleep(3000)]);
    if (cloudVault.enabled && cloudVault.dirtyShops.size > 0) {
      const flushJobs = [...cloudVault.dirtyShops].map(id => backupShopToCloud(id).catch(() => {}));
      await Promise.race([Promise.all(flushJobs), sleep(5000)]);
    }
  }

  return {
    app,
    sessions,
    startSession,
    enqueue,
    runWatchdogTick,
    runNightReportTick,
    restoreSavedSessions,
    restoreCloudSessions,
    backupShopToCloud,
    backupAllConnectedShops,
    pruneStaleMessageCache,
    deleteCloudBackup,
    shutdownSessions,
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const PORT = process.env.PORT || 3000;
  const gw = createGatewayApp();
  let watchdogTimer = null;
  let maintenanceTimer = null;
  let nightReportTimer = null;
  const server = gw.app.listen(PORT, '0.0.0.0', () => {
    console.log('WA gateway on :' + PORT);
    (async () => {
      try {
        await gw.restoreCloudSessions();
      } catch (e) {
        console.error('[cloud-vault] startup restore error:', e?.message || e);
      }
      gw.pruneStaleMessageCache().catch(() => {});
      gw.restoreSavedSessions();
      watchdogTimer = setInterval(() => gw.runWatchdogTick(), 30000);
      nightReportTimer = setInterval(() => {
        gw.runNightReportTick().catch(() => {});
      }, 60000);
      nightReportTimer.unref?.();
      maintenanceTimer = setInterval(() => {
        gw.pruneStaleMessageCache().catch(() => {});
        gw.backupAllConnectedShops().catch(() => {});
      }, PERIODIC_MAINTENANCE_MS);
      maintenanceTimer.unref?.();
    })();
  });

  async function shutdown(signal) {
    console.log(`Shutting down on ${signal}...`);
    if (watchdogTimer) { clearInterval(watchdogTimer); watchdogTimer = null; }
    if (nightReportTimer) { clearInterval(nightReportTimer); nightReportTimer = null; }
    if (maintenanceTimer) { clearInterval(maintenanceTimer); maintenanceTimer = null; }
    await gw.shutdownSessions();
    server.close(() => process.exit(0));
    server.closeIdleConnections?.();
    setTimeout(() => process.exit(0), 2000).unref();
  }
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

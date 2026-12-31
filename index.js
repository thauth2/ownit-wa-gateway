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

const GATEWAY_VERSION = '2.12.0';
const MAX_ASSISTANT_QUERY_LEN = 300;
const MAX_ASSISTANT_ORDERS = 5;
const MAX_BOT_CUSTOMERS = 500;
const DEFAULT_GEMINI_MODELS = ['gemini-2.5-flash-lite', 'gemini-2.5-flash', 'gemini-2.0-flash', 'gemini-flash-latest'];
const DEFAULT_GEMINI_TIMEOUT_MS = 8500;
const MAX_AI_CONTEXT_ORDERS = 50;
const MAX_AI_CONTEXT_BALANCES = 40;
const MAX_AI_CONTEXT_STAGES = 16;
const MAX_AI_HISTORY_TURNS = 6;
const MAX_INLINE_AUDIO_CHARS = 380;
const MAX_INLINE_AUDIO_BYTES = 900000;
const MAX_VISION_IMAGE_BYTES = 2 * 1024 * 1024;
const ALLOWED_ACTION_TYPES = new Set([
  'none', 'prefill_bill', 'prefill_order', 'prefill_quote', 'create_order', 'update_stage',
  'edit_order', 'delete_order', 'rename_customer', 'update_customer', 'create_customer',
  'edit_invoice', 'update_product_rate', 'save_measurement',
  'add_expense', 'record_payment', 'resend_bill', 'switch_business',
  'send_whatsapp', 'send_payment_reminder', 'send_tracking_link', 'toggle_shop_status',
  'save_memory', 'open_customer', 'open_page', 'show_summary',
]);
const ALLOWED_NAV_PAGES = new Set([
  'dashboard', 'sales', 'walkin', 'quotation', 'quotations', 'customers', 'orders', 'todaywork',
  'expenses', 'reports', 'products', 'settings', 'sizeguide',
]);
const OWNER_ONLY_ACTIONS = new Set([
  'send_whatsapp', 'send_payment_reminder', 'add_expense', 'record_payment', 'resend_bill',
  'rename_customer', 'update_customer', 'create_customer', 'delete_order',
  'edit_invoice', 'update_product_rate',
  'send_tracking_link', 'toggle_shop_status', 'save_memory',
]);
const MAX_AGENT_ACTIONS = 5;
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

// ---------- Voice / Google Assistant Helpers (pure, zero PII) ----------
const ASSISTANT_STOP_WORDS = new Set([
  'order', 'orders', 'status', 'ready', 'delivery', 'deliveries', 'pending', 'bill', 'billing',
  'balance', 'due', 'amount', 'total', 'paid', 'payment', 'paakki', 'paaki', 'baaki', 'baki',
  'evvalavu', 'evalavu', 'enna', 'ellam', 'irukku', 'iruka', 'irukka', 'tharanum', 'podu', 'pods',
  'new', 'create', 'make', 'add', 'walkin', 'walk', 'in', 'today', 'innikki', 'inaikku', 'tomorrow',
  'naalaikku', 'naalai', 'nale', 'sales', 'sale', 'revenue', 'income', 'expense', 'expenses', 'selavu',
  'overdue', 'late', 'summary', 'report', 'cash', 'upi', 'shop', 'open', 'close', 'timing', 'timings',
  'hours', 'time', 'rate', 'rates', 'price', 'cost', 'charges', 'fees', 'list', 'for', 'the', 'what',
  'is', 'are', 'show', 'me', 'my', 'check', 'get', 'tell', 'give', 'of', 'to', 'has', 'have', 'all',
  'kku', 'ukku', 'ku', 'oda', 'la', 'kitta', 'ya', 'ah', 'va', 'nu', 'pls', 'please', 'hey', 'google',
  'da', 'bro', 'machan', 'boss', 'tailor', 'tailors', 'digital', 'kadai', 'stage', 'stages', 'entha',
  'enatha', 'vanthuruku', 'vanthiruku', 'vandhiruku', 'vandhuruku', 'vanthuchu', 'puthu', 'latest',
  'recent', 'ethana', 'ethanai', 'evlo', 'eppo', 'eppa', 'mudinchutha', 'mudinjutha', 'mudinjiducha',
  'aaguthu', 'aagiducha', 'nilamai', 'intha', 'indha', 'antha', 'andha', 'cutting', 'stitching',
  'ironing', 'trial', 'aari', 'maggam', 'printing', 'designing', 'lamination', 'binding', 'draft',
  'own', 'it', 'app', 'customer', 'help', 'hi', 'hello', 'vanakkam', 'sir', 'mam', 'madam', 'anna', 'akka',
  'nisha', 'nisa', 'lisha', 'meesha', 'neesha', 'நிஷா', 'நீஷா', 'நிசா', 'நிஷ', 'निशा', 'നിഷ', 'നിഷാ', 'నిషా', 'నిష',
  'ஹே', 'ஹலோ', 'வணக்கம்', 'நமஸ்தே', 'namaste', 'namaskaram', 'नमस्ते', 'नमस्कार', 'हे', 'हेलो',
  'ഹേ', 'ഹലോ', 'നമസ്കാരം', 'നമസ്തേ', 'హే', 'హలో', 'నమస్తే', 'నమస్కారం',
]);

const TAMIL_VOWELS = {
  'அ': 'a', 'ஆ': 'aa', 'இ': 'i', 'ஈ': 'ee', 'உ': 'u', 'ஊ': 'oo',
  'எ': 'e', 'ஏ': 'ee', 'ஐ': 'ai', 'ஒ': 'o', 'ஓ': 'oo', 'ஔ': 'au',
};
const TAMIL_MATRAS = {
  'ா': 'aa', 'ி': 'i', 'ீ': 'ee', 'ு': 'u', 'ூ': 'oo',
  'ெ': 'e', 'ே': 'ee', 'ை': 'ai', 'ொ': 'o', 'ோ': 'oo', 'ௌ': 'au', '்': '',
};
const TAMIL_CONS = {
  'க': 'k', 'ங': 'ng', 'ச': 's', 'ஞ': 'nj', 'ட': 't', 'ண': 'n',
  'த': 'th', 'ந': 'n', 'ப': 'p', 'ம': 'm', 'ய': 'y', 'ர': 'r',
  'ல': 'l', 'வ': 'v', 'ழ': 'zh', 'ள': 'l', 'ற': 'r', 'ன': 'n',
  'ஜ': 'j', 'ஷ': 'sh', 'ஸ': 's', 'ஹ': 'h',
};

function transliterateTamil(input) {
  const s = String(input || '');
  if (!/[\u0B80-\u0BFF]/.test(s)) return s;
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    const next = s[i + 1];
    if (ch === 'க' && next === '்' && s[i + 2] === 'ஷ') {
      out += 'ksh';
      i += 2;
      if (s[i + 1] && TAMIL_MATRAS[s[i + 1]] !== undefined) {
        out += TAMIL_MATRAS[s[i + 1]];
        i++;
      } else {
        out += 'a';
      }
      continue;
    }
    if (TAMIL_VOWELS[ch] !== undefined) {
      out += TAMIL_VOWELS[ch];
    } else if (TAMIL_CONS[ch] !== undefined) {
      out += TAMIL_CONS[ch];
      if (next && TAMIL_MATRAS[next] !== undefined) {
        out += TAMIL_MATRAS[next];
        i++;
      } else {
        out += 'a';
      }
    } else if (TAMIL_MATRAS[ch] !== undefined) {
      out += TAMIL_MATRAS[ch];
    } else {
      out += ch;
    }
  }
  return out;
}

function normName(s) {
  return transliterateTamil(String(s || '').toLowerCase())
    .replace(/['’]s\b/g, '')
    .replace(/[^a-z0-9\s]/g, ' ')
    .replace(/th/g, 't')
    .replace(/sh/g, 's')
    .replace(/ph/g, 'f')
    .replace(/ee/g, 'i')
    .replace(/oo/g, 'u')
    .replace(/aa/g, 'a')
    .replace(/([a-z])\1+/g, '$1')
    .replace(/\s+/g, ' ')
    .trim();
}

function stripTanglishSuffix(tok) {
  let w = String(tok || '').trim().toLowerCase();
  if (!w) return '';
  // Remove Tamil case suffixes first
  w = w.replace(/(உக்கு|க்கு|உடைய|ஓட|இல்)$/u, '');
  // Remove English possessive
  w = w.replace(/['’]s$/i, '');
  // Remove hyphenated Tanglish suffixes
  w = w.replace(/-(kku|ukku|ku|oda|kitta|la)$/i, '');
  // Remove attached Tanglish suffixes carefully (preserve short stems >= 3 chars)
  const suffixes = ['ukku', 'kitta', 'kku', 'oda', 'ku', 'la'];
  for (const suf of suffixes) {
    if (w.endsWith(suf) && w.length - suf.length >= 3) {
      // Avoid stripping trailing 'la' from very common 4-letter names unless hyphenated
      if (suf === 'la' && w.length <= 4) continue;
      w = w.slice(0, -suf.length);
      break;
    }
  }
  return w.trim();
}

function consonantSkeleton(s) {
  return normName(s).replace(/[aeiou\s]/g, '');
}

function levenshtein(a, b) {
  const s = String(a || '');
  const t = String(b || '');
  if (s === t) return 0;
  if (!s.length) return t.length;
  if (!t.length) return s.length;
  const prev = new Array(t.length + 1);
  const curr = new Array(t.length + 1);
  for (let j = 0; j <= t.length; j++) prev[j] = j;
  for (let i = 1; i <= s.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= t.length; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      curr[j] = Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
    }
    for (let j = 0; j <= t.length; j++) prev[j] = curr[j];
  }
  return prev[t.length];
}

function detectAssistantLang(text, requestedLang) {
  const req = String(requestedLang || '').trim().toLowerCase();
  if (req === 'ta' || req === 'en' || req === 'tanglish' || req === 'hi' || req === 'ml' || req === 'te') return req;
  const s = String(text || '');
  if (/[\u0B80-\u0BFF]/.test(s)) return 'ta';
  if (/[\u0900-\u097F]/.test(s)) return 'hi';
  if (/[\u0D00-\u0D7F]/.test(s)) return 'ml';
  if (/[\u0C00-\u0C7F]/.test(s)) return 'te';
  if (/\b(kku|ukku|enna|ellam|irukku|iruka|evvalavu|evalavu|innikki|inaikku|paakki|paaki|baaki|baki|podu|selavu|naalaikku|naalai|vanakkam|tharanum|vilai|kadai|entha|stage|vanthuruku|puthu)\b/i.test(s)) {
    return 'tanglish';
  }
  if (/[a-zA-Z]{3,}/.test(s)) return 'en';
  return 'ta';
}

function resolveGeminiApiKey(env = {}) {
  const candidates = [
    'GEMINI_API_KEY',
    'GOOGLE_API_KEY',
    'GOOGLE_AI_API_KEY',
    'GEMINI_KEY',
    'GOOGLE_GEMINI_API_KEY',
  ];
  for (const name of candidates) {
    const val = String(env[name] || '').trim();
    if (val) return { key: val, envName: name };
  }
  for (const [rawName, rawVal] of Object.entries(env || {})) {
    const trimmedName = String(rawName || '').trim();
    if (/^(GEMINI|GOOGLE|GOOGLE_AI|GOOGLE_GEMINI)_?API_?KEY$/i.test(trimmedName) || /^GEMINI_?KEY$/i.test(trimmedName)) {
      const val = String(rawVal || '').trim();
      if (val) return { key: val, envName: trimmedName };
    }
  }
  return { key: '', envName: '' };
}

export function pcmToWavBuffer(pcmBuf, sampleRate = 24000, numChannels = 1, bitsPerSample = 16) {
  const safeRate = Number.isFinite(Number(sampleRate)) && Number(sampleRate) >= 8000 && Number(sampleRate) <= 96000
    ? Math.round(Number(sampleRate))
    : 24000;
  const safeCh = Number.isFinite(Number(numChannels)) && Number(numChannels) >= 1 && Number(numChannels) <= 2
    ? Math.round(Number(numChannels))
    : 1;
  const safeBits = (Number(bitsPerSample) === 8 || Number(bitsPerSample) === 24 || Number(bitsPerSample) === 32)
    ? Number(bitsPerSample)
    : 16;
  const raw = Buffer.isBuffer(pcmBuf) ? pcmBuf : Buffer.from(pcmBuf || []);
  // Guard against double-wrapping an already valid RIFF/WAVE buffer
  if (raw.length >= 12 && raw.toString('ascii', 0, 4) === 'RIFF' && raw.toString('ascii', 8, 12) === 'WAVE') {
    return raw;
  }
  const blockAlign = safeCh * (safeBits / 8);
  const alignedLen = raw.length - (raw.length % blockAlign);
  const pcmData = alignedLen === raw.length ? raw : raw.subarray(0, alignedLen);
  const byteRate = safeRate * blockAlign;
  const dataSize = pcmData.length;
  const header = Buffer.alloc(44);
  header.write('RIFF', 0);
  header.writeUInt32LE(36 + dataSize, 4);
  header.write('WAVE', 8);
  header.write('fmt ', 12);
  header.writeUInt32LE(16, 16);
  header.writeUInt16LE(1, 20);
  header.writeUInt16LE(safeCh, 22);
  header.writeUInt32LE(safeRate, 24);
  header.writeUInt32LE(byteRate, 28);
  header.writeUInt16LE(blockAlign, 32);
  header.writeUInt16LE(safeBits, 34);
  header.write('data', 36);
  header.writeUInt32LE(dataSize, 40);
  return Buffer.concat([header, pcmData]);
}

function chunkTtsText(text, maxLen = 170) {
  const clean = stripForTts(text).slice(0, 520);
  if (!clean) return [];
  if (clean.length <= maxLen) return [clean];
  const parts = clean.split(/(?<=[.!?।])\s+|,\s+/);
  const chunks = [];
  let cur = '';
  for (const p of parts) {
    const seg = p.trim();
    if (!seg) continue;
    if ((cur + ' ' + seg).trim().length <= maxLen) {
      cur = (cur + ' ' + seg).trim();
    } else {
      if (cur) chunks.push(cur);
      if (seg.length <= maxLen) {
        cur = seg;
      } else {
        for (let i = 0; i < seg.length; i += maxLen) {
          chunks.push(seg.slice(i, i + maxLen).trim());
        }
        cur = '';
      }
    }
  }
  if (cur) chunks.push(cur);
  return chunks.slice(0, 4);
}

const _ttsAudioCache = new Map();
const MAX_TTS_CACHE_ENTRIES = 64;

const GEMINI_TTS_MODELS = [
  'gemini-3.8-flash-lite-tts',
  'gemini-2.5-flash-preview-tts',
];

const ALLOWED_TTS_VOICES = new Set(['Aoede', 'Kore', 'Leda']);
export function normalizeTtsVoice(v) {
  const s = String(v || '').trim().toLowerCase();
  if (s === 'kore') return 'Kore';
  if (s === 'leda') return 'Leda';
  return 'Aoede';
}

const _ttsRateLimitUntil = new Map();
const TTS_RATE_LIMIT_COOLDOWN_MS = 45000;

export function clearTtsCooldowns() {
  _ttsRateLimitUntil.clear();
}

// Multi-word phrases first so longer boutique/print terms convert cleanly before single words
const SHOP_PHONETIC_TAMIL_MAP = [
  [/\bpattu\s+pavadai\b/gi, 'பட்டுப் பாவாடை'],
  [/\blining\s+blouse\b/gi, 'லைனிங் பிளவுஸ்'],
  [/\baari\s+blouse\b/gi, 'ஆரி பிளவுஸ்'],
  [/\bboat\s*[-]?\s*neck\b/gi, 'போட் நெக்'],
  [/\bpuff\s+sleeve\b/gi, 'பஃப் ஸ்லீவ்'],
  [/\belbow\s+sleeve\b/gi, 'எல்போ ஸ்லீவ்'],
  [/\bfall\s+(?:and\s+)?pico\b/gi, 'ஃபால் பிக்கோ'],
  [/\bglow\s+sign\b/gi, 'க்ளோ சைன்'],
  [/\bvisiting\s+cards?\b/gi, 'விசிட்டிங் கார்டு'],
  [/\bbill\s+books?\b/gi, 'பில் புக்'],
  [/\bspiral\s+binding\b/gi, 'ஸ்பைரல் பைன்டிங்'],
  [/\bprint\s*[-]?\s*outs?\b/gi, 'பிரிண்ட் அவுட்'],
  [/\bsublimation\b/gi, 'சப்ளிமேஷன்'],
  [/\blamination\b/gi, 'லேமினேஷன்'],
  [/\balterations?\b/gi, 'ஆல்டரேஷன்'],
  [/\bmuhurtham\b/gi, 'முகூர்த்தம்'],
  [/\bchudidars?\b/gi, 'சுடிதார்'],
  [/\banarkalis?\b/gi, 'அனார்கலி'],
  [/\bzardosi\b/gi, 'ஜர்தோஸி'],
  [/\bbrochures?\b/gi, 'ப்ரோஷர்'],
  [/\bpamphlets?\b/gi, 'பாம்ப்லெட்'],
  [/\bstitching\b/gi, 'ஸ்டிச்சிங்'],
  [/\bdelivery\b/gi, 'டெலிவரி'],
  [/\blehengas?\b/gi, 'லெஹங்கா'],
  [/\bpavadai\b/gi, 'பாவாடை'],
  [/\bblouses?\b/gi, 'பிளவுஸ்'],
  [/\blining\b/gi, 'லைனிங்'],
  [/\bmaggam\b/gi, 'மக்கம்'],
  [/\bsalwar\b/gi, 'சல்வார்'],
  [/\bkameez\b/gi, 'கமீஸ்'],
  [/\bsattai\b/gi, 'சட்டை'],
  [/\bkurtis?\b/gi, 'குர்த்தி'],
  [/\blangas?\b/gi, 'லங்கா'],
  [/\bbridal\b/gi, 'பிரைடல்'],
  [/\bcutting\b/gi, 'கட்டிங்'],
  [/\bironing\b/gi, 'அயர்னிங்'],
  [/\btrial\b/gi, 'ட்ரையல்'],
  [/\boverdue\b/gi, 'ஓவர்டியூ'],
  [/\bpending\b/gi, 'பென்டிங்'],
  [/\burgent\b/gi, 'அர்ஜென்ட்'],
  [/\badvance\b/gi, 'அட்வான்ஸ்'],
  [/\bbalance\b/gi, 'பேலன்ஸ்'],
  [/\bready\b/gi, 'ரெடி'],
  [/\baari\b/gi, 'ஆரி'],
  [/\bzari\b/gi, 'ஜரி'],
  [/\bchudi\b/gi, 'சுடி'],
  [/\bpattu\b/gi, 'பட்டு'],
  [/\bpiping\b/gi, 'பைப்பிங்'],
  [/\bbrocade\b/gi, 'ப்ரோகேட்'],
  [/\btassels?\b/gi, 'டேசல்'],
  [/\bkutchu\b/gi, 'குச்சு'],
  [/\bflex\b/gi, 'ஃப்ளெக்ஸ்'],
  [/\bbanners?\b/gi, 'பேனர்'],
  [/\bvinyl\b/gi, 'வினைல்'],
  [/\bstickers?\b/gi, 'ஸ்டிக்கர்'],
  [/\bstandees?\b/gi, 'ஸ்டாண்டி'],
  [/\bxerox\b/gi, 'ஜெராக்ஸ்'],
];

export function applyShopPhoneticDict(text, lang = 'tanglish') {
  let s = String(text || '');
  const l = String(lang || 'tanglish').trim().toLowerCase();
  if (!s || (l !== 'ta' && l !== 'tanglish')) return s;
  for (let i = 0; i < SHOP_PHONETIC_TAMIL_MAP.length; i++) {
    const [re, taWord] = SHOP_PHONETIC_TAMIL_MAP[i];
    s = s.replace(re, taWord);
  }
  return s;
}

export function normalizeTextForNaturalTts(text, lang = 'tanglish') {
  let s = stripForTts(text);
  if (!s) return '';
  const l = String(lang || 'tanglish').trim().toLowerCase();
  const currencyWord = (l === 'ta' || l === 'tanglish')
    ? 'ரூபாய்'
    : l === 'hi'
      ? 'रुपये'
      : l === 'ml'
        ? 'രൂപ'
        : l === 'te'
          ? 'రూపాయలు'
          : 'rupees';
  // Expand currency symbols/prefixes so neural TTS pronounces amounts naturally instead of reading "symbol"
  s = s.replace(/(?:₹|rs\.?|inr)\s*(\d[\d,]*(?:\.\d+)?)/gi, (_, numStr) => {
    const cleanNum = String(numStr).replace(/,/g, '');
    return `${cleanNum} ${currencyWord}`;
  });
  // Expand common shop abbreviations for smooth natural speech
  const ampWord = (l === 'ta' || l === 'tanglish') ? 'மற்றும்' : 'and';
  s = s
    .replace(/\s*&\s*/g, ` ${ampWord} `)
    .replace(/\bqty\b\.?/gi, 'quantity')
    .replace(/\bbal\b\.?/gi, 'balance')
    .replace(/\binv\b\.?/gi, 'invoice')
    .replace(/\bph\b\.?/gi, 'phone')
    .replace(/\bUPI\b/g, 'U P I')
    .replace(/\bGST\b/g, 'G S T')
    .replace(/\bEB\b/g, 'E B');
  // Apply boutique & print-shop Tamil phonetic dictionary for natural Tamil Nadu pronunciation
  if (l === 'ta' || l === 'tanglish') {
    s = applyShopPhoneticDict(s, l);
  }
  // Replace dense visual separators with natural breathing pauses
  s = s
    .replace(/\s*[•|—–]\s*/g, ', ')
    .replace(/(\d)\s*\/\s*(\d)/g, '$1 slash $2')
    .replace(/\s{2,}/g, ' ')
    .replace(/,\s*,+/g, ',')
    .replace(/\s+,/g, ',')
    .replace(/^[,\s]+|[,\s]+$/g, '')
    .trim();
  return s.slice(0, 500);
}

export function buildVoiceStyleDescription(voice = 'Aoede', lang = 'tanglish', text = '') {
  const safeVoice = normalizeTtsVoice(voice);
  const l = String(lang || 'tanglish').trim().toLowerCase();
  const s = String(text || '');
  const voiceTone = safeVoice === 'Kore'
    ? 'crisp, calm, confident, crystal-clear diction'
    : safeVoice === 'Leda'
      ? 'gentle, soft-spoken, reassuring, unhurried tone'
      : 'warm, melodic, cheerful, naturally conversational';
  const langDelivery = l === 'tanglish'
    ? 'young Tamil woman speaking everyday spoken Tamil mixed smoothly with English shop words in a natural Tamil Nadu accent'
    : l === 'ta'
      ? 'young Tamil woman speaking clear, everyday conversational Tamil in a natural Tamil Nadu accent'
      : l === 'hi'
        ? 'young Indian woman speaking warm, clear everyday conversational Hindi'
        : l === 'ml'
          ? 'young Malayali woman speaking warm, clear everyday conversational Malayalam'
          : l === 'te'
            ? 'young Telugu woman speaking warm, clear everyday conversational Telugu'
            : 'young Indian woman speaking warm, clear, natural Indian English';
  let moodCue = '';
  if (/^(vanakkam|வணக்கம்|hello|hi|namaste|नमस्ते|നമസ്കാരം|నమస్కారం)/i.test(s.trim())) {
    moodCue = ', welcoming greeting smile';
  } else if (/overdue|urgent|ஓவர்டியூ|அவசரம்|ओवरड्यू|അതിവേഗം/i.test(s)) {
    moodCue = ', attentive and gently reassuring';
  } else if (/\d{2,}|ரூபாய்|rupees|रुपये|രൂപ|రూపాయలు|balance|பாக்கி/i.test(s)) {
    moodCue = ', steady clear pace on numbers and amounts';
  }
  return `${voiceTone}; ${langDelivery}${moodCue}`;
}

export async function synthesizeNaturalVoice({
  text,
  lang = 'tanglish',
  voice = 'Aoede',
  apiKey = '',
  preferGemini = true,
  fetchImpl = globalThis.fetch,
  timeoutMs = 15000,
} = {}) {
  const rawClean = stripForTts(text).slice(0, 500);
  if (!rawClean) throw new Error('text required');
  if (typeof fetchImpl !== 'function') throw new Error('Fetch unavailable');

  const safeVoice = normalizeTtsVoice(voice);
  const detected = detectAssistantLang(rawClean, lang);
  const cleanText = normalizeTextForNaturalTts(rawClean, detected) || rawClean;
  const gttsLangMap = { ta: 'ta', tanglish: 'ta', en: 'en', hi: 'hi', ml: 'ml', te: 'te' };
  const tl = gttsLangMap[detected] || 'ta';
  const key = String(apiKey || '').trim();
  const useGemFirst = Boolean(preferGemini && key);
  const cacheKey = `${useGemFirst ? `gem:${safeVoice}` : 'mp3'}:${detected}:${cleanText}`;
  const cached = _ttsAudioCache.get(cacheKey);
  if (cached) {
    _ttsAudioCache.delete(cacheKey);
    _ttsAudioCache.set(cacheKey, cached);
    return cached;
  }

  const saveCache = (out) => {
    _ttsAudioCache.set(cacheKey, out);
    if (_ttsAudioCache.size > MAX_TTS_CACHE_ENTRIES) {
      const firstKey = _ttsAudioCache.keys().next().value;
      if (firstKey !== undefined) _ttsAudioCache.delete(firstKey);
    }
    return out;
  };

  // 1. Primary (when GEMINI_API_KEY is set): Gemini Neural Voice
  //    - gemini-3.8-* models expect strictly a verbatim transcript in parts[0].text;
  //      style instructions go in parts[0].speechMetadata.style (otherwise the prompt is read aloud!).
  //    - legacy gemini-2.5-* preview TTS accepts inline style direction prefix.
  if (useGemFirst) {
    const styleDesc = buildVoiceStyleDescription(safeVoice, detected, cleanText);
    const hasTamilScript = /[\u0B80-\u0BFF]/.test(cleanText);
    const ttsDeadline = Date.now() + Math.max(1500, Number(timeoutMs) || 15000);
    for (let mi = 0; mi < GEMINI_TTS_MODELS.length; mi++) {
      const remainingMs = ttsDeadline - Date.now();
      if (remainingMs <= 300) break;
      const ttsModel = GEMINI_TTS_MODELS[mi];
      if ((_ttsRateLimitUntil.get(ttsModel) || 0) > Date.now()) {
        console.warn(`[tts] skipping ${ttsModel} (429 cooldown)`);
        continue;
      }
      const isGemini38 = /^gemini-3\.8/i.test(ttsModel);
      const gemLimitMs = mi === 0
        ? Math.min(7500, remainingMs)
        : Math.min(9000, remainingMs);
      const buildPart = (includeMetadata) => {
        if (isGemini38) {
          return includeMetadata
            ? { text: cleanText, speechMetadata: { style: styleDesc } }
            : { text: cleanText };
        }
        const legacyPrefix = detected === 'ta'
          ? 'Say warmly and naturally in Tamil: '
          : detected === 'tanglish'
            ? (hasTamilScript
              ? 'Say warmly and naturally in everyday Tamil with English words: '
              : 'Say warmly and naturally in a friendly Tamil woman accent: ')
            : 'Say warmly and clearly in a friendly voice: ';
        return { text: `${legacyPrefix}${cleanText}` };
      };
      const attemptTts = async (includeMetadata) => {
        const controller = typeof AbortController === 'function' ? new AbortController() : null;
        const attemptMs = Math.max(300, Math.min(gemLimitMs, ttsDeadline - Date.now()));
        const timer = controller ? setTimeout(() => controller.abort(), attemptMs) : null;
        const t0 = Date.now();
        try {
          const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(ttsModel)}:generateContent`;
          const resp = await fetchImpl(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
            body: JSON.stringify({
              contents: [{ parts: [buildPart(includeMetadata)] }],
              generationConfig: {
                responseModalities: ['AUDIO'],
                speechConfig: {
                  voiceConfig: { prebuiltVoiceConfig: { voiceName: safeVoice } },
                },
              },
            }),
            ...(controller ? { signal: controller.signal } : {}),
          });
          if (resp.ok) {
            const j = await resp.json();
            const parts = j?.candidates?.[0]?.content?.parts || [];
            const inline = parts.find(p => p?.inlineData?.data)?.inlineData;
            if (inline?.data) {
              const rawBuf = Buffer.from(inline.data, 'base64');
              const mime = String(inline.mimeType || '').toLowerCase();
              const isRiffWav = rawBuf.length >= 12 && rawBuf.toString('ascii', 0, 4) === 'RIFF' && rawBuf.toString('ascii', 8, 12) === 'WAVE';
              const isEncodedAudio = isRiffWav || mime.includes('wav') || mime.includes('mpeg') || mime.includes('mp3') || mime.includes('ogg');
              const parsedRate = Number((mime.match(/rate\s*=\s*(\d+)/i) || [])[1]) || 24000;
              const parsedCh = Number((mime.match(/channels\s*=\s*(\d+)/i) || [])[1]) || 1;
              const out = isEncodedAudio
                ? { buffer: rawBuf, contentType: isRiffWav ? 'audio/wav' : mime.split(';')[0].trim(), provider: `gemini-neural:${ttsModel}` }
                : { buffer: pcmToWavBuffer(rawBuf, parsedRate, parsedCh, 16), contentType: 'audio/wav', provider: `gemini-neural:${ttsModel}` };
              console.log(`[tts] ok ${ttsModel} voice=${safeVoice} lang=${detected} mime=${mime || 'unknown'} bytes=${out.buffer.length} ms=${Date.now() - t0}`);
              return { ok: true, out };
            }
            console.warn(`[tts] ${ttsModel} empty audio (lang=${detected}, len=${cleanText.length})`);
            return { ok: false, status: 200, errSnippet: 'empty audio' };
          }
          let errSnippet = '';
          try {
            const ej = await resp.json();
            errSnippet = sanitizeAiError(ej?.error?.message || `HTTP ${resp.status}`, key);
          } catch {
            errSnippet = `HTTP ${resp.status}`;
          }
          console.warn(`[tts] ${ttsModel} failed (HTTP ${resp.status}, lang=${detected}, ms=${Date.now() - t0}): ${errSnippet}`);
          return { ok: false, status: resp.status, errSnippet };
        } catch (err) {
          const msg = sanitizeAiError(err?.name === 'AbortError' ? `timeout after ${attemptMs}ms` : (err?.message || String(err)), key);
          console.warn(`[tts] ${ttsModel} error (lang=${detected}, ms=${Date.now() - t0}): ${msg}`);
          return { ok: false, status: 0, errSnippet: msg };
        } finally {
          if (timer) clearTimeout(timer);
        }
      };

      let res = await attemptTts(isGemini38);
      if (res.ok) {
        _ttsRateLimitUntil.delete(ttsModel);
        return saveCache(res.out);
      }
      if (res.status === 429) {
        _ttsRateLimitUntil.set(ttsModel, Date.now() + TTS_RATE_LIMIT_COOLDOWN_MS);
        continue;
      }
      if (res.status === 401 || res.status === 403) break;
      // If Gemini 3.8 rejects speechMetadata on an older/regional endpoint, retry once with clean verbatim text only
      if (isGemini38 && res.status === 400 && /speechMetadata|speech_metadata|unknown name|invalid json/i.test(res.errSnippet || '')) {
        res = await attemptTts(false);
        if (res.ok) return saveCache(res.out);
      }
    }
  }

  // 2. Fast Natural Voice MP3 fallback (parallel chunks, zero key, supports ta / en / hi / ml / te)
  const chunks = chunkTtsText(cleanText, 170);
  try {
    const buffers = await Promise.all(chunks.map(async (ch) => {
      const controller = typeof AbortController === 'function' ? new AbortController() : null;
      const timer = controller ? setTimeout(() => controller.abort(), Math.min(4500, timeoutMs)) : null;
      try {
        const u = `https://translate.googleapis.com/translate_tts?ie=UTF-8&client=gtx&tl=${encodeURIComponent(tl)}&q=${encodeURIComponent(ch)}`;
        const r = await fetchImpl(u, {
          headers: { 'User-Agent': 'Mozilla/5.0' },
          ...(controller ? { signal: controller.signal } : {}),
        });
        if (!r.ok) throw new Error(`TTS HTTP ${r.status}`);
        const ab = await r.arrayBuffer();
        return Buffer.from(ab);
      } finally {
        if (timer) clearTimeout(timer);
      }
    }));
    const valid = buffers.filter(b => b && b.length > 0);
    if (valid.length) {
      return saveCache({ buffer: Buffer.concat(valid), contentType: 'audio/mpeg', provider: 'natural-tts' });
    }
  } catch {}

  throw new Error('TTS unavailable');
}

function stripForTts(s) {
  return String(s || '')
    .replace(/[*_`~#]/g, '')
    .replace(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\uFE0F]/gu, '')
    .replace(/[•·]+/g, ', ')
    .replace(/\s*\n+\s*/g, '. ')
    .replace(/\.\s*\./g, '.')
    .replace(/\s{2,}/g, ' ')
    .trim();
}

function fmtAmt(val, lang) {
  const n = Math.round(Number(val) || 0);
  if (lang === 'ta') return `${n} ரூபாய்`;
  if (lang === 'hi') return `${n} रुपये`;
  if (lang === 'ml') return `${n} രൂപ`;
  if (lang === 'te') return `${n} రూపాయలు`;
  return `${n} rupees`;
}

function safeMoney(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.round(n * 100) / 100);
}

function safeCount(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.round(n));
}

function extractCustomerQueryCandidates(rawQuery) {
  const cleaned = String(rawQuery || '')
    .replace(/[?!.,;:()"]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const rawTokens = cleaned.split(' ').filter(Boolean);
  const candidates = [];
  const seen = new Set();
  const push = (val) => {
    const k = String(val || '').trim();
    if (!k || k.length < 2) return;
    if (!seen.has(k.toLowerCase())) {
      seen.add(k.toLowerCase());
      candidates.push(k);
    }
  };

  const keptTokens = [];
  for (const tok of rawTokens) {
    const low = tok.toLowerCase();
    const stripped = stripTanglishSuffix(tok);
    const lowTrans = normName(stripped);
    if (ASSISTANT_STOP_WORDS.has(low) || ASSISTANT_STOP_WORDS.has(stripped) || ASSISTANT_STOP_WORDS.has(lowTrans)) continue;
    // Skip Tamil intent & wake words
    if (/^(ஆர்டர்|ஆர்டர்கள்|நிலை|நிலைய|ஸ்டேஜ்|ஸ்டேஜில்|ஸ்டேஜில|ஸ்டேஜின்|கட்டிங்|தையல்|தைக்க|முடிஞ்சுதா|எப்ப|எந்த|ரெடி|டெலிவரி|பாக்கி|நிலுவை|பேலன்ஸ்|விற்பனை|இன்றைய|இன்னைக்கு|நாளைக்கு|நாளை|செலவு|பில்|பில்லிங்|போடு|புதிய|புது|வந்திருக்கு|வந்துருக்கு|வந்துச்சா|என்ன|எவ்வளவு|எல்லாம்|இருக்கு|இருக்கா|கடை|நேரம்|விலை|ரேட்|தரணும்|கொடுக்கணும்|ஓவர்டியூ|ரிப்போர்ட்|வணக்கம்|நிஷா|ஹே|ஹலோ)$/u.test(stripped || tok)) {
      continue;
    }
    if (/^\d{1,5}$/.test(tok)) continue; // likely an amount like 350, not a customer name
    keptTokens.push(stripped || tok);
    push(tok);
    push(stripped);
  }
  if (keptTokens.length >= 2) {
    push(keptTokens.join(' '));
    push(keptTokens.slice(0, 2).join(' '));
  }
  return { candidates, keptTokens };
}

function buildCustomerDirectory(shopData = {}) {
  const byKey = new Map();
  const customers = Array.isArray(shopData.customers) ? shopData.customers : [];
  const orders = Array.isArray(shopData.orders) ? shopData.orders : [];

  for (const c of customers) {
    const name = String(c?.name || '').trim().slice(0, 60);
    const phone = String(c?.phone || c?.phone10 || '').replace(/\D/g, '').slice(-10);
    if (!name && !phone) continue;
    const key = phone || `n:${normName(name)}`;
    byKey.set(key, {
      name: name || phone,
      phone,
      balance: safeMoney(c?.balance),
      activeOrders: safeCount(c?.activeOrders),
    });
  }

  for (const o of orders) {
    const name = String(o?.name || '').trim().slice(0, 60);
    const phone = String(o?.phone10 || o?.phone || '').replace(/\D/g, '').slice(-10);
    if (!name && !phone) continue;
    const key = phone || `n:${normName(name)}`;
    const existing = byKey.get(key);
    const oBal = safeMoney(o?.balance);
    if (existing) {
      if (!existing.name || existing.name === existing.phone) {
        if (name) existing.name = name;
      }
      if (oBal > existing.balance && existing.activeOrders === 0) {
        existing.balance = Math.max(existing.balance, oBal);
      }
    } else {
      byKey.set(key, {
        name: name || phone,
        phone,
        balance: oBal,
        activeOrders: 0,
      });
    }
  }
  return [...byKey.values()];
}

function matchCustomer(rawQuery, directory) {
  if (!directory.length) return null;
  const phoneDigits = String(rawQuery || '').replace(/\D/g, '');
  if (phoneDigits.length >= 10) {
    const ph10 = phoneDigits.slice(-10);
    const phHit = directory.find(c => c.phone && c.phone === ph10);
    if (phHit) return phHit;
  }

  const { candidates } = extractCustomerQueryCandidates(rawQuery);
  if (!candidates.length) return null;

  let best = null;
  let bestScore = 0;

  for (const cust of directory) {
    const cn = normName(cust.name);
    if (!cn) continue;
    const cFirst = cn.split(' ')[0];
    const cSkel = consonantSkeleton(cn);

    for (const cand of candidates) {
      const qn = normName(cand);
      if (!qn || qn.length < 2) continue;
      let score = 0;

      if (qn === cn) score = 100;
      else if (qn === cFirst && qn.length >= 3) score = 95;
      else if (cn.startsWith(qn) && qn.length >= 3) score = 88;
      else if (cFirst.startsWith(qn) && qn.length >= 3) score = 85;
      else if (qn.startsWith(cFirst) && cFirst.length >= 3) score = 84;
      else if (cn.includes(qn) && qn.length >= 4) score = 78;
      else if (qn.includes(cFirst) && cFirst.length >= 4) score = 76;
      else {
        const dist = levenshtein(qn, cFirst);
        const maxLen = Math.max(qn.length, cFirst.length);
        if (maxLen >= 4 && dist <= 1) score = 74;
        else if (maxLen >= 6 && dist <= 2) score = 68;
        else {
          const qSkel = consonantSkeleton(qn);
          if (qSkel.length >= 3 && cSkel.length >= 3) {
            if (qSkel === cSkel) score = 80;
            else if (Math.abs(qSkel.length - cSkel.length) <= 1 && levenshtein(qSkel, cSkel) <= 1) score = 70;
          }
        }
      }

      if (score > bestScore) {
        bestScore = score;
        best = cust;
      }
    }
  }
  return bestScore >= 68 ? best : null;
}

function getSummarySnapshot(shopData = {}) {
  const s = shopData.summary && typeof shopData.summary === 'object' ? shopData.summary : null;
  if (s) {
    return {
      todaySales: safeMoney(s.todaySales),
      todayExp: safeMoney(s.todayExp),
      todayCash: safeMoney(s.todayCash),
      todayUpi: safeMoney(s.todayUpi),
      pendingTotal: safeMoney(s.pendingTotal),
      pendingCount: safeCount(s.pendingCount),
      tomorrowCount: safeCount(s.tomorrowCount),
      overdueCount: safeCount(s.overdueCount),
      shopName: String(s.shopName || '').trim().slice(0, 80),
      updatedAt: safeCount(s.updatedAt) || null,
    };
  }
  // Fallback live computation from synced orders if summary wasn't sent yet
  const orders = Array.isArray(shopData.orders) ? shopData.orders : [];
  const today = getIstNow().date;
  const tomorrow = getIstNow(Date.now() + 86400000).date;
  let pendingTotal = 0;
  let pendingCount = 0;
  let tomorrowCount = 0;
  let overdueCount = 0;
  for (const o of orders) {
    const st = String(o?.status || '').toLowerCase();
    const isDone = st.includes('deliver') || st.includes('cancel') || st.includes('complete');
    if (!isDone) {
      pendingCount++;
      pendingTotal += safeMoney(o?.balance);
      const dd = String(o?.deliveryDate || '').slice(0, 10);
      if (dd === tomorrow) tomorrowCount++;
      else if (dd && /^\d{4}-\d{2}-\d{2}$/.test(dd) && dd < today) overdueCount++;
    }
  }
  return {
    todaySales: 0,
    todayExp: 0,
    todayCash: 0,
    todayUpi: 0,
    pendingTotal: safeMoney(pendingTotal),
    pendingCount,
    tomorrowCount,
    overdueCount,
    shopName: '',
    updatedAt: shopData.updatedAt || null,
  };
}

export function buildAssistantReply(rawQuery, shopData = {}, requestedLang = '', cfg = {}) {
  const query = String(rawQuery || '').trim().slice(0, MAX_ASSISTANT_QUERY_LEN);
  const lang = detectAssistantLang(query, requestedLang);
  const data = shopData && typeof shopData === 'object' ? shopData : {};
  const shopCfg = {
    ...(data.cfg && typeof data.cfg === 'object' ? data.cfg : {}),
    ...(cfg && typeof cfg === 'object' ? cfg : {}),
  };
  if (!shopCfg.shopName && data.summary?.shopName) shopCfg.shopName = String(data.summary.shopName).slice(0, 80);

  const low = query.toLowerCase();
  const directory = buildCustomerDirectory(data);
  const orders = Array.isArray(data.orders) ? data.orders : [];
  const matchedCust = matchCustomer(query, directory);
  const summary = getSummarySnapshot(data);

  const baseResp = (overrides) => ({
    intent: 'help',
    lang,
    customer: null,
    orders: [],
    summary: null,
    deepLink: `ownit://voice?q=${encodeURIComponent(query)}`,
    spokenText: '',
    ...overrides,
  });

  // 0. Explicit Wake Call ("Nisha", "Hey Nisha", "நிஷா", "ஹே நிஷா", "வணக்கம் நிஷா", etc.)
  const wakeNorm = query
    .replace(/[?!.,;:()"'“”‘’।]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
  const wakeTokens = wakeNorm ? wakeNorm.split(' ').filter(Boolean) : [];
  const WAKE_NAMES = new Set(['nisha', 'nisa', 'lisha', 'meesha', 'neesha', 'நிஷா', 'நீஷா', 'நிசா', 'நிஷ', 'निशा', 'നിഷ', 'നിഷാ', 'నిషా', 'నిష']);
  const WAKE_PREFIXES = new Set([
    'hey', 'hi', 'hii', 'hello', 'ok', 'okay', 'vanakkam', 'namaste', 'namaskaram',
    'ஹே', 'ஹாய்', 'ஹலோ', 'வணக்கம்', 'நமஸ்தே',
    'हे', 'हाय', 'हेलो', 'नमस्ते', 'नमस्कार',
    'ഹേ', 'ഹായ്', 'ഹലോ', 'നമസ്കാരം', 'നമസ്തേ',
    'హే', 'హాయ్', 'హలో', 'నమస్తే', 'నమస్కారం',
  ]);
  const WAKE_SUFFIXES = new Set(['ji', 'ma', 'amma', 'akka', 'da', 'जी', 'அம்மா', 'அக்கா', 'ഗാരു', 'గారు', 'అక్క']);
  const hasWakeName = wakeTokens.some(t => WAKE_NAMES.has(t));
  const isWakeOnly = hasWakeName && wakeTokens.every(t => WAKE_NAMES.has(t) || WAKE_PREFIXES.has(t) || WAKE_SUFFIXES.has(t));
  if (isWakeOnly) {
    let wakeText = '';
    if (lang === 'ta') {
      wakeText = 'வணக்கம்! நான் நிஷா. இன்றைய விற்பனை, புதிய ஆர்டர்கள், ஸ்டேஜ் விவரம், பாக்கி அல்லது புதிய பில் பற்றி கேளுங்கள்.';
    } else if (lang === 'tanglish') {
      wakeText = 'Vanakkam! Naan Nisha. Today sales, pudhu orders, stage details, balance illa new bill pathi kelunga.';
    } else if (lang === 'hi') {
      wakeText = 'नमस्ते! मैं निशा हूँ। आप आज की बिक्री, नए ऑर्डर, ऑर्डर स्टेज, बकाया या नए बिल के बारे में पूछ सकते हैं।';
    } else if (lang === 'ml') {
      wakeText = 'നമസ്കാരം! ഞാൻ നിഷയാണ്. ഇന്നത്തെ വിൽപ്പന, പുതിയ ഓർഡറുകൾ, ഓർഡർ സ്റ്റേജ്, ബാലൻസ്, അല്ലെങ്കിൽ പുതിയ ബിൽ എന്നിവയെക്കുറിച്ച് ചോദിക്കാം.';
    } else if (lang === 'te') {
      wakeText = 'నమస్తే! నేను నిషాను. ఈ రోజు సేల్స్, కొత్త ఆర్డర్లు, ఆర్డర్ స్టేజ్, బ్యాలెన్స్ లేదా కొత్త బిల్లు గురించి అడగండి.';
    } else {
      wakeText = 'Hello! I am Nisha. Ask me about today sales, new orders, order stages, pending balances, or a new bill.';
    }
    return baseResp({
      intent: 'wake',
      deepLink: `ownit://voice?q=${encodeURIComponent(query)}`,
      spokenText: stripForTts(wakeText),
    });
  }

  // 1. New Billing Hint
  const isNewBill = /\b(new\s+bill(ing)?|bill(ing)?\s+podu|walk\s*-?\s*in\s+bill|create\s+bill|make\s+bill|add\s+bill)\b|பில்\s*போடு|புதிய\s*பில்|புது\s*பில்|பில்லிங்\s*போடு|नया\s*बिल|बिल\s*बनाओ|बिल\s*बनाएं|बिल\s*डालो|പുതിയ\s*ബിൽ|പുതിയ\s*ബില്ലു|ബിൽ\s*ഇടൂ|ബിൽ\s*ഉണ്ടാക്കൂ|ബിൽ\s*ചെയ്യൂ|కొత్త\s*బిల్|బిల్\s*వెయ్యి|బిల్\s*వేయండి|బిల్\s*చేయండి/i.test(low);
  if (isNewBill) {
    const amtMatch = query.match(/\b(\d{2,6}(?:\.\d{1,2})?)\b/);
    const amt = amtMatch ? Number(amtMatch[1]) : 0;
    const custName = matchedCust ? matchedCust.name : '';
    let spoken = '';
    if (lang === 'ta') {
      spoken = custName
        ? `${custName} க்கு புதிய பில் தயாராக உள்ளது${amt > 0 ? `, தொகை ${fmtAmt(amt, lang)}` : ''}. ஆப்பில் திறந்து சேமிக்கவும்.`
        : `புதிய பில் தயாராக உள்ளது${amt > 0 ? `, தொகை ${fmtAmt(amt, lang)}` : ''}. ஆப்பில் திறந்து சேமிக்கவும்.`;
    } else if (lang === 'tanglish') {
      spoken = custName
        ? `${custName} kku new bill ready ah irukku${amt > 0 ? `, amount ${fmtAmt(amt, lang)}` : ''}. App la open panni save pannunga.`
        : `New bill ready ah irukku${amt > 0 ? `, amount ${fmtAmt(amt, lang)}` : ''}. App la open panni save pannunga.`;
    } else if (lang === 'hi') {
      spoken = custName
        ? `${custName} के लिए नया बिल तैयार है${amt > 0 ? `, राशि ${fmtAmt(amt, lang)}` : ''}। ऐप में खोलकर सेव करें।`
        : `नया बिल तैयार है${amt > 0 ? `, राशि ${fmtAmt(amt, lang)}` : ''}। ऐप में खोलकर सेव करें।`;
    } else if (lang === 'ml') {
      spoken = custName
        ? `${custName}-ന് പുതിയ ബിൽ തയ്യാറാണ്${amt > 0 ? `, തുക ${fmtAmt(amt, lang)}` : ''}. ആപ്പിൽ തുറന്ന് സേവ് ചെയ്യുക.`
        : `പുതിയ ബിൽ തയ്യാറാണ്${amt > 0 ? `, തുക ${fmtAmt(amt, lang)}` : ''}. ആപ്പിൽ തുറന്ന് സേവ് ചെയ്യുക.`;
    } else if (lang === 'te') {
      spoken = custName
        ? `${custName} కోసం కొత్త బిల్లు సిద్ధంగా ఉంది${amt > 0 ? `, మొత్తం ${fmtAmt(amt, lang)}` : ''}. యాప్‌లో ఓపెన్ చేసి సేవ్ చేయండి.`
        : `కొత్త బిల్లు సిద్ధంగా ఉంది${amt > 0 ? `, మొత్తం ${fmtAmt(amt, lang)}` : ''}. యాప్‌లో ఓపెన్ చేసి సేవ్ చేయండి.`;
    } else {
      spoken = custName
        ? `Ready to create a new bill for ${custName}${amt > 0 ? ` of ${fmtAmt(amt, lang)}` : ''}. Open Own It to confirm and save.`
        : `Ready to create a new bill${amt > 0 ? ` of ${fmtAmt(amt, lang)}` : ''}. Open Own It to confirm and save.`;
    }
    return baseResp({
      intent: 'new_bill_hint',
      customer: matchedCust ? { name: matchedCust.name, phone: matchedCust.phone, balance: matchedCust.balance } : null,
      deepLink: `ownit://voice?q=${encodeURIComponent(query)}`,
      spokenText: stripForTts(spoken),
    });
  }

  // Intent keyword detectors
  const hasBalanceWord = /\b(balance|due|paakki|paaki|baaki|baki|pending\s+amount|tharanum|amount\s+due|payment\s+due)\b|பாக்கி|நிலுவை|பேலன்ஸ்|தரணும்|கொடுக்கணும்|बकाया|बाकी|बैलेंस|देना\s*है|लेना\s*है|उधार|ബാലൻസ്|ബാക്കി|കുടിശ്ശിക|തരാനുള്ള|బ్యాలెన్స్|బాకీ|బకాయి|ఇవ్వాల్సిన/i.test(low);
  const hasStageWord = /\b(stage|stages|entha\s+stage|enna\s+stage|nilamai|cutting|stitching|aari|maggam|trial|ironing|printing|designing|lamination|mudinchutha|mudinjutha|mudinjiducha|eppo\s+ready)\b|ஸ்டேஜ|நிலைய|கட்டிங்|தையல்|தைக்க|முடிஞ்சுதா|எப்ப\s*ரெடி|स्टेज|स्थिति|कटिंग|सिलाई|आरी|मग्गम|ट्रायल|आयरनिंग|प्रेसिंग|प्रिंटिंग|कब\s*तैयार|कहां\s*तक|സ്റ്റേജ|നില|അവസ്ഥ|കട്ടിംഗ്|തയ്യൽ|ആരി|ട്രയൽ|അയേണിംഗ്|പ്രിന്റിംഗ്|എപ്പോൾ\s*റെഡി|స్టేజ|స్థితి|కటింగ్|కుట్టు|టైలరింగ్|ఆరి|మగ్గం|ట్రయల్|ఐరనింగ్|ప్రింటింగ్|ఎప్పుడు\s*రెడీ/i.test(low);
  const hasNewOrdersWord = /\b(new\s+orders?|puthu\s+orders?|latest\s+orders?|recent\s+orders?|vanthuruku|vanthiruku|vandhiruku|vandhuruku|vanthuchu|intha\s+order|indha\s+order)\b|புதிய\s*ஆர்டர்|புது\s*ஆர்டர்|வந்திருக்கு|வந்துருக்கு|नए\s*ऑर्डर|नया\s*ऑर्डर|ताज़ा\s*ऑर्डर|हाल\s*के\s*ऑर्डर|ऑर्डर\s*आए|ऑर्डर\s*आया|പുതിയ\s*ഓർഡ(?:ർ|റുകൾ)|വന്നിട്ടുള്ള\s*ഓർഡ(?:ർ|റുകൾ)|വന്ന\s*ഓർഡ(?:ർ|റുകൾ)|కొత్త\s*ఆర్డర్|కొత్త\s*ఆర్డర్లు|వచ్చిన\s*ఆర్డర్|తాజా\s*ఆర్డర్/i.test(low);
  const hasOrderWord = /\b(orders?|status|ready|deliver(?:y|ies)|stitching|cutting|trial|ironing|printing|designing|enna\s+order|irukku|iruka|irukka)\b|ஆர்டர்|நிலை|ரெடி|டெலிவரி|ऑर्डर|स्टेटस|रेडी|तैयार|डिलीवरी|ഓർഡ(?:ർ|റുകൾ)|സ്റ്റാറ്റസ്|റെഡി|തയ്യാർ|ഡെലിവറി|ఆర్డర్|స్టేటస్|రెడీ|సిద్ధం|డెలివరీ/i.test(low) || hasStageWord || hasNewOrdersWord;
  const hasTodayWord = /\b(today|innikki|inaikku)\b|இன்றைய|இன்னைக்கு|आज|ഇന്ന്|ഇന്നത്തെ|ఈ\s*రోజు|ఈరోజు/i.test(low);
  const hasSummaryMetric = /\b(sales?|revenue|income|expenses?|selavu|tomorrow|naalaikku|naalai|nale|overdue|late|summary|report|cash|upi|total|overall|all)\b|விற்பனை|செலவு|நாளைக்கு|நாளை|ஓவர்டியூ|ரிப்போர்ட்|மொத்தம்|बिक्री|सेल|कमाई|खर्च|खर्चा|कल|ओवरड्यू|देरी|सारांश|रिपोर्ट|कैश|यूपीआई|कुल|വിൽപ്പന|ചെലവ്|നാളെ|നാളത്തെ|ഓവർഡ്യൂ|വൈകിയ|റിപ്പോർട്ട്|ആകെ|సేల్స్|అమ్మకాలు|ఖర్చు|రేపు|రేపటి|ఓవర్‌డ్యూ|ఓవర్డ్యూ|ఆలస్యం|రిపోర్ట్|మొత్తం/i.test(low);
  const hasSummaryScope = hasTodayWord || hasSummaryMetric;
  const hasPendingOrdersWord = /\bpending\s+orders?\b|நிலுவை\s*ஆர்டர்|पेंडिंग\s*ऑर्डर|बाकी\s*ऑर्डर|बकाया\s*ऑर्डर|പെൻഡിംഗ്\s*ഓർഡ(?:ർ|റുകൾ)|ബാക്കിയുള്ള\s*ഓർഡ(?:ർ|റുകൾ)|పెండింగ్\s*ఆర్డర్|బకాయి\s*ఆర్డర్/i.test(low);
  const hasShopInfoWord = /\b(open|close|timing|timings|hours|rates?|price|cost|charges?|fees?)\b|நேரம்|திறந்த|கடை|விலை|ரேட்|கட்டணம்|दुकान|खुली|समय|रेट|कीमत|കട|തുറന്ന|സമയം|വില|റേറ്റ്|షాప్|తెరిచి|సమయం|రేటు|ధర/i.test(low);

  // 2. Customer Balance
  if (hasBalanceWord && (matchedCust || !hasSummaryScope)) {
    if (matchedCust) {
      const custOrders = orders.filter(o =>
        (matchedCust.phone && String(o?.phone10 || '').replace(/\D/g, '').slice(-10) === matchedCust.phone) ||
        (o?.name && normName(o.name) === normName(matchedCust.name))
      );
      const orderBalSum = custOrders.reduce((acc, o) => acc + safeMoney(o?.balance), 0);
      const due = Math.max(matchedCust.balance, safeMoney(orderBalSum));
      let spoken = '';
      if (due > 0) {
        if (lang === 'ta') spoken = `${matchedCust.name} க்கு ${fmtAmt(due, lang)} பாக்கி உள்ளது.`;
        else if (lang === 'tanglish') spoken = `${matchedCust.name} kku ${fmtAmt(due, lang)} balance irukku.`;
        else if (lang === 'hi') spoken = `${matchedCust.name} का ${fmtAmt(due, lang)} बकाया है।`;
        else if (lang === 'ml') spoken = `${matchedCust.name}-ന് ${fmtAmt(due, lang)} ബാലൻസ് ഉണ്ട്.`;
        else if (lang === 'te') spoken = `${matchedCust.name} కి ${fmtAmt(due, lang)} బ్యాలెన్స్ ఉంది.`;
        else spoken = `${matchedCust.name} has a pending balance of ${fmtAmt(due, lang)}.`;
      } else {
        if (lang === 'ta') spoken = `${matchedCust.name} க்கு பாக்கி எதுவும் இல்லை.`;
        else if (lang === 'tanglish') spoken = `${matchedCust.name} kku balance ethuvum illai.`;
        else if (lang === 'hi') spoken = `${matchedCust.name} का कोई बकाया नहीं है।`;
        else if (lang === 'ml') spoken = `${matchedCust.name}-ന് ബാലൻസ് ഒന്നുമില്ല.`;
        else if (lang === 'te') spoken = `${matchedCust.name} కి బ్యాలెన్స్ ఏమీ లేదు.`;
        else spoken = `${matchedCust.name} has no pending balance.`;
      }
      return baseResp({
        intent: 'customer_balance',
        customer: { name: matchedCust.name, phone: matchedCust.phone, balance: due },
        orders: custOrders.slice(0, MAX_ASSISTANT_ORDERS),
        deepLink: `ownit://voice?q=${encodeURIComponent(query)}`,
        spokenText: stripForTts(spoken),
      });
    }
    const { keptTokens } = extractCustomerQueryCandidates(query);
    if (!keptTokens.length && summary.pendingTotal >= 0 && data.summary) {
      const spoken = lang === 'ta'
        ? `மொத்த நிலுவை தொகை ${fmtAmt(summary.pendingTotal, lang)}, ${summary.pendingCount} ஆர்டர்கள் நிலுவையில் உள்ளன.`
        : lang === 'tanglish'
          ? `Total pending balance ${fmtAmt(summary.pendingTotal, lang)}, ${summary.pendingCount} orders pending la irukku.`
          : lang === 'hi'
            ? `कुल बकाया राशि ${fmtAmt(summary.pendingTotal, lang)} है, ${summary.pendingCount} ऑर्डर पेंडिंग हैं।`
            : lang === 'ml'
              ? `ആകെ ബാക്കി തുക ${fmtAmt(summary.pendingTotal, lang)} ആണ്, ${summary.pendingCount} ഓർഡറുകൾ പെൻഡിംഗിലാണ്.`
              : lang === 'te'
                ? `మొత్తం బకాయి ${fmtAmt(summary.pendingTotal, lang)}, ${summary.pendingCount} ఆర్డర్లు పెండింగ్‌లో ఉన్నాయి.`
                : `Total pending balance is ${fmtAmt(summary.pendingTotal, lang)} across ${summary.pendingCount} pending orders.`;
      return baseResp({
        intent: 'today_summary',
        summary,
        deepLink: 'ownit://action/sales',
        spokenText: stripForTts(spoken),
      });
    }
    const notFound = lang === 'ta'
      ? 'அந்த வாடிக்கையாளர் விவரம் கிடைக்கவில்லை. முழு பெயர் அல்லது போன் எண்ணை சொல்லவும்.'
      : lang === 'tanglish'
        ? 'Antha customer detail kidaikkalai. Full name illa phone number sollunga.'
        : lang === 'hi'
          ? 'वह ग्राहक विवरण नहीं मिला। कृपया पूरा नाम या फोन नंबर बताएं।'
          : lang === 'ml'
            ? 'ആ കസ്റ്റമർ വിവരം കണ്ടെത്താനായില്ല. മുഴുവൻ പേരോ ഫോൺ നമ്പറോ പറയുക.'
            : lang === 'te'
              ? 'ఆ కస్టమర్ వివరాలు దొరకలేదు. దయచేసి పూర్తి పేరు లేదా ఫోన్ నంబర్ చెప్పండి.'
              : 'I could not find that customer. Please try the full name or phone number.';
    return baseResp({ intent: 'customer_balance', spokenText: stripForTts(notFound) });
  }

  // 3. Today Summary (sales / pending orders / tomorrow delivery / overdue / expense)
  const isOrderListQuery = (hasNewOrdersWord || hasStageWord) && !hasSummaryMetric && !hasPendingOrdersWord;
  if ((hasSummaryScope || hasPendingOrdersWord) && !(matchedCust && hasOrderWord) && !isOrderListQuery) {
    const wantsTomorrow = /\b(tomorrow|naalaikku|naalai|nale)\b|நாளைக்கு|நாளை|कल|നാളെ|നാളത്തെ|రేపు|రేపటి/i.test(low);
    const wantsOverdue = /\b(overdue|late)\b|ஓவர்டியூ|ओवरड्यू|देरी|ഓവർഡ്യൂ|വൈകിയ|ఓవర్‌డ్యూ|ఓవర్డ్యూ|ఆలస్యం/i.test(low);
    const wantsPending = /\bpending\b|நிலுவை|पेंडिंग|बकाया|बाकी|പെൻഡിംഗ്|കുടിശ്ശിക|ബാക്കി|పెండింగ్|బకాయి|బాకీ/i.test(low);
    const wantsExp = /\b(expenses?|selavu)\b|செலவு|खर्च|खर्चा|ചെലവ്|ചെലവുകൾ|ఖర్చు|ఖర్చులు/i.test(low);
    const hasSalesWord = /\bsales?\b|விற்பனை|बिक्री|सेल|വിൽപ്പന|సేల్స్|అమ్మకాలు/i.test(low);
    const parts = [];

    if (wantsTomorrow && !hasSalesWord) {
      if (lang === 'ta') parts.push(`நாளை டெலிவரிக்கு ${summary.tomorrowCount} ஆர்டர்கள் உள்ளன`);
      else if (lang === 'tanglish') parts.push(`Naalaikku delivery kku ${summary.tomorrowCount} orders irukku`);
      else if (lang === 'hi') parts.push(`कल डिलीवरी के लिए ${summary.tomorrowCount} ऑर्डर हैं`);
      else if (lang === 'ml') parts.push(`നാളെ ഡെലിവറിക്ക് ${summary.tomorrowCount} ഓർഡറുകൾ ഉണ്ട്`);
      else if (lang === 'te') parts.push(`రేపు డెలివరీకి ${summary.tomorrowCount} ఆర్డర్లు ఉన్నాయి`);
      else parts.push(`You have ${summary.tomorrowCount} deliveries due tomorrow`);
    } else if (wantsOverdue && !hasSalesWord) {
      if (lang === 'ta') parts.push(`தாமதமான ஆர்டர்கள் ${summary.overdueCount} உள்ளன`);
      else if (lang === 'tanglish') parts.push(`${summary.overdueCount} overdue orders irukku`);
      else if (lang === 'hi') parts.push(`${summary.overdueCount} ओवरड्यू ऑर्डर हैं`);
      else if (lang === 'ml') parts.push(`${summary.overdueCount} ഓവർഡ്യൂ ഓർഡറുകൾ ഉണ്ട്`);
      else if (lang === 'te') parts.push(`${summary.overdueCount} ఓవర్‌డ్యూ ఆర్డర్లు ఉన్నాయి`);
      else parts.push(`You have ${summary.overdueCount} overdue orders`);
    } else if (wantsPending && !hasSalesWord) {
      if (lang === 'ta') parts.push(`${summary.pendingCount} ஆர்டர்கள் நிலுவையில் உள்ளன, மொத்த பாக்கி ${fmtAmt(summary.pendingTotal, lang)}`);
      else if (lang === 'tanglish') parts.push(`${summary.pendingCount} orders pending la irukku, total due ${fmtAmt(summary.pendingTotal, lang)}`);
      else if (lang === 'hi') parts.push(`${summary.pendingCount} ऑर्डर पेंडिंग हैं, कुल बकाया ${fmtAmt(summary.pendingTotal, lang)}`);
      else if (lang === 'ml') parts.push(`${summary.pendingCount} ഓർഡറുകൾ പെൻഡിംഗിലാണ്, ആകെ ബാക്കി ${fmtAmt(summary.pendingTotal, lang)}`);
      else if (lang === 'te') parts.push(`${summary.pendingCount} ఆర్డర్లు పెండింగ్‌లో ఉన్నాయి, మొత్తం బకాయి ${fmtAmt(summary.pendingTotal, lang)}`);
      else parts.push(`You have ${summary.pendingCount} pending orders with ${fmtAmt(summary.pendingTotal, lang)} due`);
    } else if (wantsExp && !hasSalesWord) {
      if (lang === 'ta') parts.push(`இன்றைய செலவு ${fmtAmt(summary.todayExp, lang)}`);
      else if (lang === 'tanglish') parts.push(`Innikki selavu ${fmtAmt(summary.todayExp, lang)}`);
      else if (lang === 'hi') parts.push(`आज का खर्च ${fmtAmt(summary.todayExp, lang)} है`);
      else if (lang === 'ml') parts.push(`ഇന്നത്തെ ചെലവ് ${fmtAmt(summary.todayExp, lang)} ആണ്`);
      else if (lang === 'te') parts.push(`ఈ రోజు ఖర్చు ${fmtAmt(summary.todayExp, lang)}`);
      else parts.push(`Today's expenses are ${fmtAmt(summary.todayExp, lang)}`);
    } else {
      if (lang === 'ta') {
        parts.push(`இன்றைய விற்பனை ${fmtAmt(summary.todaySales, lang)}`);
        if (summary.todayExp > 0) parts.push(`செலவு ${fmtAmt(summary.todayExp, lang)}`);
        if (summary.pendingCount > 0) parts.push(`நிலுவை ஆர்டர்கள் ${summary.pendingCount}`);
        if (summary.tomorrowCount > 0) parts.push(`நாளை டெலிவரி ${summary.tomorrowCount}`);
        if (summary.overdueCount > 0) parts.push(`தாமத ஆர்டர்கள் ${summary.overdueCount}`);
      } else if (lang === 'tanglish') {
        parts.push(`Innikki sales ${fmtAmt(summary.todaySales, lang)}`);
        if (summary.todayExp > 0) parts.push(`selavu ${fmtAmt(summary.todayExp, lang)}`);
        if (summary.pendingCount > 0) parts.push(`${summary.pendingCount} pending orders`);
        if (summary.tomorrowCount > 0) parts.push(`naalaikku ${summary.tomorrowCount} delivery`);
        if (summary.overdueCount > 0) parts.push(`${summary.overdueCount} overdue`);
      } else if (lang === 'hi') {
        parts.push(`आज की बिक्री ${fmtAmt(summary.todaySales, lang)} है`);
        if (summary.todayExp > 0) parts.push(`खर्च ${fmtAmt(summary.todayExp, lang)}`);
        if (summary.pendingCount > 0) parts.push(`पेंडिंग ऑर्डर ${summary.pendingCount}`);
        if (summary.tomorrowCount > 0) parts.push(`कल डिलीवरी ${summary.tomorrowCount}`);
        if (summary.overdueCount > 0) parts.push(`ओवरड्यू ${summary.overdueCount}`);
      } else if (lang === 'ml') {
        parts.push(`ഇന്നത്തെ വിൽപ്പന ${fmtAmt(summary.todaySales, lang)} ആണ്`);
        if (summary.todayExp > 0) parts.push(`ചെലവ് ${fmtAmt(summary.todayExp, lang)}`);
        if (summary.pendingCount > 0) parts.push(`പെൻഡിംഗ് ഓർഡറുകൾ ${summary.pendingCount}`);
        if (summary.tomorrowCount > 0) parts.push(`നാളെ ഡെലിവറി ${summary.tomorrowCount}`);
        if (summary.overdueCount > 0) parts.push(`ഓവർഡ്യൂ ${summary.overdueCount}`);
      } else if (lang === 'te') {
        parts.push(`ఈ రోజు సేల్స్ ${fmtAmt(summary.todaySales, lang)}`);
        if (summary.todayExp > 0) parts.push(`ఖర్చు ${fmtAmt(summary.todayExp, lang)}`);
        if (summary.pendingCount > 0) parts.push(`పెండింగ్ ఆర్డర్లు ${summary.pendingCount}`);
        if (summary.tomorrowCount > 0) parts.push(`రేపు డెలివరీ ${summary.tomorrowCount}`);
        if (summary.overdueCount > 0) parts.push(`ఓవర్‌డ్యూ ${summary.overdueCount}`);
      } else {
        parts.push(`Today's sales are ${fmtAmt(summary.todaySales, lang)}`);
        if (summary.todayExp > 0) parts.push(`expenses ${fmtAmt(summary.todayExp, lang)}`);
        if (summary.pendingCount > 0) parts.push(`${summary.pendingCount} pending orders`);
        if (summary.tomorrowCount > 0) parts.push(`${summary.tomorrowCount} deliveries tomorrow`);
        if (summary.overdueCount > 0) parts.push(`${summary.overdueCount} overdue`);
      }
    }
    return baseResp({
      intent: 'today_summary',
      summary,
      deepLink: 'ownit://action/sales',
      spokenText: stripForTts(parts.join(', ') + '.'),
    });
  }

  // 4. Shop Info (reuse buildBotAutoReply)
  if (hasShopInfoWord && !matchedCust) {
    const botReply = buildBotAutoReply(query, '', shopCfg, data);
    if (botReply) {
      return baseResp({
        intent: 'shop_info',
        deepLink: 'ownit://voice?q=' + encodeURIComponent(query),
        spokenText: stripForTts(botReply),
      });
    }
  }

  // 5. Customer Orders, New/Recent Orders & Stage Summary
  if (hasOrderWord || matchedCust) {
    if (matchedCust) {
      const custOrders = orders.filter(o =>
        (matchedCust.phone && String(o?.phone10 || '').replace(/\D/g, '').slice(-10) === matchedCust.phone) ||
        (o?.name && normName(o.name) === normName(matchedCust.name))
      ).slice(0, MAX_ASSISTANT_ORDERS);
      const totalOrderBal = custOrders.reduce((acc, o) => acc + safeMoney(o?.balance), 0);
      const bal = Math.max(matchedCust.balance, safeMoney(totalOrderBal));
      let spoken = '';
      if (custOrders.length > 0) {
        const items = custOrders.map(o => {
          const g = String(o?.garment || 'Order').trim().slice(0, 40);
          const st = String(o?.status || 'Pending').trim().slice(0, 25);
          const dt = o?.deliveryDate
            ? (lang === 'ta' ? `, டெலிவரி ${o.deliveryDate}`
              : lang === 'hi' ? `, डिलीवरी ${o.deliveryDate}`
              : lang === 'ml' ? `, ഡെലിവറി ${o.deliveryDate}`
              : lang === 'te' ? `, డెలివరీ ${o.deliveryDate}`
              : `, delivery ${o.deliveryDate}`)
            : '';
          return `${g} ${st}${dt}`;
        });
        if (lang === 'ta') {
          spoken = `${matchedCust.name} க்கு ${custOrders.length} ஆர்டர் உள்ளது: ${items.join('. ')}.`;
          if (bal > 0) spoken += ` பாக்கி ${fmtAmt(bal, lang)}.`;
        } else if (lang === 'tanglish') {
          spoken = `${matchedCust.name} kku ${custOrders.length} order irukku: ${items.join('. ')}.`;
          if (bal > 0) spoken += ` Balance ${fmtAmt(bal, lang)}.`;
        } else if (lang === 'hi') {
          spoken = `${matchedCust.name} के ${custOrders.length} ऑर्डर हैं: ${items.join('. ')}.`;
          if (bal > 0) spoken += ` बकाया ${fmtAmt(bal, lang)}.`;
        } else if (lang === 'ml') {
          spoken = `${matchedCust.name}-ന് ${custOrders.length} ഓർഡറുകൾ ഉണ്ട്: ${items.join('. ')}.`;
          if (bal > 0) spoken += ` ബാലൻസ് ${fmtAmt(bal, lang)}.`;
        } else if (lang === 'te') {
          spoken = `${matchedCust.name} కి ${custOrders.length} ఆర్డర్లు ఉన్నాయి: ${items.join('. ')}.`;
          if (bal > 0) spoken += ` బ్యాలెన్స్ ${fmtAmt(bal, lang)}.`;
        } else {
          spoken = `${matchedCust.name} has ${custOrders.length} ${custOrders.length === 1 ? 'order' : 'orders'}: ${items.join('. ')}.`;
          if (bal > 0) spoken += ` Balance due ${fmtAmt(bal, lang)}.`;
        }
      } else {
        if (lang === 'ta') {
          spoken = `${matchedCust.name} க்கு தற்போது ஆர்டர் எதுவும் இல்லை.${bal > 0 ? ` பாக்கி ${fmtAmt(bal, lang)}.` : ''}`;
        } else if (lang === 'tanglish') {
          spoken = `${matchedCust.name} kku active order ethuvum illai.${bal > 0 ? ` Balance ${fmtAmt(bal, lang)}.` : ''}`;
        } else if (lang === 'hi') {
          spoken = `${matchedCust.name} का अभी कोई एक्टिव ऑर्डर नहीं है।${bal > 0 ? ` बकाया ${fmtAmt(bal, lang)} है।` : ''}`;
        } else if (lang === 'ml') {
          spoken = `${matchedCust.name}-ന് ഇപ്പോൾ ആക്ടീവ് ഓർഡറുകൾ ഒന്നുമില്ല.${bal > 0 ? ` ബാലൻസ് ${fmtAmt(bal, lang)} ഉണ്ട്.` : ''}`;
        } else if (lang === 'te') {
          spoken = `${matchedCust.name} కి ప్రస్తుతం యాక్టివ్ ఆర్డర్లు లేవు.${bal > 0 ? ` బ్యాలెన్స్ ${fmtAmt(bal, lang)} ఉంది.` : ''}`;
        } else {
          spoken = `${matchedCust.name} has no active orders right now.${bal > 0 ? ` Pending balance is ${fmtAmt(bal, lang)}.` : ''}`;
        }
      }
      return baseResp({
        intent: 'customer_orders',
        customer: { name: matchedCust.name, phone: matchedCust.phone, balance: bal },
        orders: custOrders,
        deepLink: `ownit://voice?q=${encodeURIComponent(query)}`,
        spokenText: stripForTts(spoken),
      });
    }

    // No specific customer matched: check stage filter, new/recent orders, or general stage summary
    const activeOrders = orders.filter(o => {
      const st = String(o?.status || '').toLowerCase();
      return !st.includes('deliver') && !st.includes('cancel') && !st.includes('complete');
    });
    const stageMatch = low.match(/\b(cutting|stitching|aari|maggam|trial|ironing|ready|pending|printing|designing|lamination|binding)\b|கட்டிங்|தையல்|தைக்க|ரெடி|பெண்டிங்|कटिंग|सिलाई|तैयार|रेडी|पेंडिंग|കട്ടിംഗ്|തയ്യൽ|റെഡി|തയ്യാർ|പെൻഡിംഗ്|కటింగ్|కుట్టు|రెడీ|సిద్ధం|పెండింగ్/i);
    const stageNormMap = {
      'கட்டிங்': 'cutting', 'தையல்': 'stitching', 'தைக்க': 'stitching',
      'ரெடி': 'ready', 'பெண்டிங்': 'pending',
      'कटिंग': 'cutting', 'सिलाई': 'stitching', 'तैयार': 'ready', 'रेडी': 'ready', 'पेंडिंग': 'pending',
      'കട്ടിംഗ്': 'cutting', 'തയ്യൽ': 'stitching', 'റെഡി': 'ready', 'തയ്യാർ': 'ready', 'പെൻഡിംഗ്': 'pending',
      'కటింగ్': 'cutting', 'కుట్టు': 'stitching', 'రెడీ': 'ready', 'సిద్ధం': 'ready', 'పెండింగ్': 'pending',
    };
    const requestedStage = stageMatch ? (stageNormMap[stageMatch[0]] || stageMatch[0].toLowerCase()) : '';

    if (requestedStage) {
      const stageOrders = activeOrders.filter(o => String(o?.status || '').toLowerCase().includes(requestedStage));
      const sample = stageOrders.slice(0, MAX_ASSISTANT_ORDERS).map(o => `${String(o?.name || 'Customer').slice(0, 24)} ${String(o?.garment || 'Order').slice(0, 28)}`).join(', ');
      let spoken = '';
      if (!stageOrders.length) {
        spoken = lang === 'ta'
          ? `${requestedStage} நிலையில் தற்போது ஆர்டர் இல்லை.`
          : lang === 'tanglish'
            ? `${requestedStage} stage la ippa order ethuvum illai.`
            : lang === 'hi'
              ? `${requestedStage} स्टेज में अभी कोई ऑर्डर नहीं है।`
              : lang === 'ml'
                ? `${requestedStage} സ്റ്റേജിൽ ഇപ്പോൾ ഓർഡറുകൾ ഒന്നുമില്ല.`
                : lang === 'te'
                  ? `${requestedStage} స్టేజ్‌లో ప్రస్తుతం ఆర్డర్లు లేవు.`
                  : `There are no orders in ${requestedStage} stage right now.`;
      } else if (lang === 'ta') {
        spoken = `${requestedStage} நிலையில் ${stageOrders.length} ஆர்டர் உள்ளது: ${sample}.`;
      } else if (lang === 'tanglish') {
        spoken = `${requestedStage} stage la ${stageOrders.length} orders irukku: ${sample}.`;
      } else if (lang === 'hi') {
        spoken = `${requestedStage} स्टेज में ${stageOrders.length} ऑर्डर हैं: ${sample}.`;
      } else if (lang === 'ml') {
        spoken = `${requestedStage} സ്റ്റേജിൽ ${stageOrders.length} ഓർഡറുകൾ ഉണ്ട്: ${sample}.`;
      } else if (lang === 'te') {
        spoken = `${requestedStage} స్టేజ్‌లో ${stageOrders.length} ఆర్డర్లు ఉన్నాయి: ${sample}.`;
      } else {
        spoken = `There are ${stageOrders.length} orders in ${requestedStage} stage: ${sample}.`;
      }
      return baseResp({
        intent: 'stage_orders',
        summary,
        orders: stageOrders.slice(0, MAX_ASSISTANT_ORDERS),
        deepLink: 'ownit://action/calendar',
        spokenText: stripForTts(spoken),
      });
    }

    if (hasNewOrdersWord || hasStageWord) {
      if (!activeOrders.length) {
        const emptyMsg = lang === 'ta'
          ? 'தற்போது புதிய அல்லது நிலுவை ஆர்டர்கள் இல்லை.'
          : lang === 'tanglish'
            ? 'Ippa pudhu illa pending orders ethuvum illai.'
            : lang === 'hi'
              ? 'अभी कोई नया या पेंडिंग ऑर्डर नहीं है।'
              : lang === 'ml'
                ? 'ഇപ്പോൾ പുതിയതോ പെൻഡിംഗിലോ ഉള്ള ഓർഡറുകൾ ഒന്നുമില്ല.'
                : lang === 'te'
                  ? 'ప్రస్తుతం కొత్త లేదా పెండింగ్ ఆర్డర్లు లేవు.'
                  : 'There are no new or active orders right now.';
        return baseResp({
          intent: hasNewOrdersWord ? 'new_orders' : 'stage_orders',
          summary,
          orders: [],
          deepLink: 'ownit://action/calendar',
          spokenText: stripForTts(emptyMsg),
        });
      }
      if (hasStageWord) {
        const byStage = {};
        for (const o of activeOrders) {
          const st = String(o?.status || 'Pending').trim().slice(0, 24) || 'Pending';
          byStage[st] = (byStage[st] || 0) + 1;
        }
        const stageSummary = Object.entries(byStage).map(([k, v]) => `${k} ${v}`).join(', ');
        const spoken = lang === 'ta'
          ? `மொத்தம் ${activeOrders.length} ஆர்டர்கள் உள்ளன: ${stageSummary}.`
          : lang === 'tanglish'
            ? `Total ${activeOrders.length} active orders irukku: ${stageSummary}.`
            : lang === 'hi'
              ? `कुल ${activeOrders.length} एक्टिव ऑर्डर हैं: ${stageSummary}.`
              : lang === 'ml'
                ? `ആകെ ${activeOrders.length} ആക്ടീവ് ഓർഡറുകൾ ഉണ്ട്: ${stageSummary}.`
                : lang === 'te'
                  ? `మొత్తం ${activeOrders.length} యాక్టివ్ ఆర్డర్లు ఉన్నాయి: ${stageSummary}.`
                  : `You have ${activeOrders.length} active orders: ${stageSummary}.`;
        return baseResp({
          intent: 'stage_orders',
          summary,
          orders: activeOrders.slice(0, MAX_ASSISTANT_ORDERS),
          deepLink: 'ownit://action/calendar',
          spokenText: stripForTts(spoken),
        });
      }
      const listText = activeOrders.slice(0, MAX_ASSISTANT_ORDERS).map(o => {
        const cn = String(o?.name || 'Customer').trim().slice(0, 24);
        const g = String(o?.garment || 'Order').trim().slice(0, 28);
        const st = String(o?.status || 'Pending').trim().slice(0, 20);
        return `${cn} ${g} (${st})`;
      }).join('. ');
      const spoken = lang === 'ta'
        ? `${activeOrders.length} புதிய அல்லது நிலுவை ஆர்டர்கள் உள்ளன: ${listText}.`
        : lang === 'tanglish'
          ? `${activeOrders.length} pudhu illa active orders irukku: ${listText}.`
          : lang === 'hi'
            ? `${activeOrders.length} नए या एक्टिव ऑर्डर हैं: ${listText}.`
            : lang === 'ml'
              ? `${activeOrders.length} പുതിയ അല്ലെങ്കിൽ ആക്ടീവ് ഓർഡറുകൾ ഉണ്ട്: ${listText}.`
              : lang === 'te'
                ? `${activeOrders.length} కొత్త లేదా యాక్టివ్ ఆర్డర్లు ఉన్నాయి: ${listText}.`
                : `You have ${activeOrders.length} active orders: ${listText}.`;
      return baseResp({
        intent: 'new_orders',
        summary,
        orders: activeOrders.slice(0, MAX_ASSISTANT_ORDERS),
        deepLink: 'ownit://action/calendar',
        spokenText: stripForTts(spoken),
      });
    }

    const notFound = lang === 'ta'
      ? 'அந்த வாடிக்கையாளர் ஆர்டர் கிடைக்கவில்லை. முழு பெயர் அல்லது போன் எண்ணை சொல்லவும்.'
      : lang === 'tanglish'
        ? 'Antha customer order kidaikkalai. Full name illa phone number sollunga.'
        : lang === 'hi'
          ? 'उस ग्राहक के ऑर्डर नहीं मिले। कृपया पूरा नाम या फोन नंबर बताएं।'
          : lang === 'ml'
            ? 'ആ കസ്റ്റമറുടെ ഓർഡറുകൾ കണ്ടെത്താനായില്ല. മുഴുവൻ പേരോ ഫോൺ നമ്പറോ പറയുക.'
            : lang === 'te'
              ? 'ఆ కస్టమర్ ఆర్డర్లు దొరకలేదు. దయచేసి పూర్తి పేరు లేదా ఫోన్ నంబర్ చెప్పండి.'
              : 'I could not find orders for that customer. Please try the full name or phone number.';
    return baseResp({ intent: 'customer_orders', spokenText: stripForTts(notFound) });
  }

  // 6. Help fallback
  const helpText = lang === 'ta'
    ? 'இன்றைய விற்பனை, நிலுவை ஆர்டர்கள், நாளை டெலிவரி, வாடிக்கையாளர் ஆர்டர் அல்லது புதிய பில் என்று கேட்கலாம்.'
    : lang === 'tanglish'
      ? 'Neenga today sales, pending orders, tomorrow delivery, customer order status, balance, illa new bill podu nu kekkalam.'
      : lang === 'hi'
        ? 'आप आज की बिक्री, पेंडिंग ऑर्डर, कल की डिलीवरी, ग्राहक के ऑर्डर, बकाया या नया बिल बनाने के बारे में पूछ सकते हैं।'
        : lang === 'ml'
          ? 'നിങ്ങൾക്ക് ഇന്നത്തെ വിൽപ്പന, പെൻഡിംഗ് ഓർഡറുകൾ, നാളത്തെ ഡെലിവറി, കസ്റ്റമർ ഓർഡർ, ബാലൻസ് അല്ലെങ്കിൽ പുതിയ ബിൽ എന്നിവയെക്കുറിച്ച് ചോദിക്കാം.'
          : lang === 'te'
            ? 'మీరు ఈ రోజు సేల్స్, పెండింగ్ ఆర్డర్లు, రేపటి డెలివరీ, కస్టమర్ ఆర్డర్లు, బ్యాలెన్స్ లేదా కొత్త బిల్లు గురించి అడగవచ్చు.'
            : 'You can ask for today sales, pending orders, tomorrow delivery, customer orders, customer balance, or say new bill to start billing.';
  return baseResp({
    intent: 'help',
    deepLink: `ownit://voice?q=${encodeURIComponent(query)}`,
    spokenText: stripForTts(helpText),
  });
}

// ---------- Backend Gemini AI Helpers (pure, zero PII / zero hardcoded keys) ----------
export function parseGeminiModels(raw) {
  const list = String(raw || '')
    .split(',')
    .map(s => s.trim())
    .filter(s => /^[a-z0-9][a-z0-9._-]{1,63}$/i.test(s));
  if (!list.length) return [...DEFAULT_GEMINI_MODELS];
  const seen = new Set();
  const out = [];
  for (const m of list.concat(DEFAULT_GEMINI_MODELS)) {
    const k = m.toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(m);
  }
  return out;
}

export function extractGeminiText(json) {
  const parts = json?.candidates?.[0]?.content?.parts;
  if (!Array.isArray(parts)) return '';
  const out = [];
  for (const pt of parts) {
    if (!pt || pt.thought) continue;
    if (typeof pt.text === 'string' && pt.text.trim()) out.push(pt.text);
  }
  return out.join(' ').replace(/[*_`#]+/g, '').replace(/\s+/g, ' ').trim();
}

export function sanitizeAiError(rawMsg, apiKey = '') {
  let msg = String(rawMsg || 'AI error').trim();
  if (apiKey && msg.includes(apiKey)) {
    msg = msg.split(apiKey).join('[redacted]');
  }
  msg = msg.replace(/AIza[A-Za-z0-9_-]{10,}/g, '[redacted]');
  msg = msg.replace(/\s+/g, ' ').trim();
  return msg.slice(0, 180) || 'AI error';
}

export function sanitizeAssistantHistory(rawHistory) {
  if (!Array.isArray(rawHistory)) return [];
  const out = [];
  for (const item of rawHistory.slice(-MAX_AI_HISTORY_TURNS)) {
    if (!item || typeof item !== 'object') continue;
    const role = item.role === 'model' || item.role === 'assistant' ? 'model' : 'user';
    const text = stripForTts(String(item.text || '')).slice(0, 240);
    if (!text) continue;
    out.push({ role, text });
  }
  return out;
}

export function sanitizeAssistantAction(rawAction, context = {}, role = 'owner') {
  const none = { type: 'none' };
  if (!rawAction || typeof rawAction !== 'object' || Array.isArray(rawAction)) return none;
  const type = String(rawAction.type || 'none').trim().toLowerCase();
  if (!ALLOWED_ACTION_TYPES.has(type) || type === 'none') return none;
  if (role !== 'owner' && OWNER_ONLY_ACTIONS.has(type)) return none;

  const cleanStr = (v, max = 80) => String(v ?? '').replace(/[\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
  const amount = safeMoney(rawAction.amount);
  const customer = cleanStr(rawAction.customer, 60);
  const item = cleanStr(rawAction.item, 60);
  const newStage = cleanStr(rawAction.newStage || rawAction.stage, 28);
  const deliveryDate = /^\d{4}-\d{2}-\d{2}$/.test(String(rawAction.deliveryDate || '').trim())
    ? String(rawAction.deliveryDate).trim()
    : '';
  const message = cleanStr(rawAction.message, 320);
  const pageRaw = cleanStr(rawAction.page, 24).toLowerCase();
  const page = ALLOWED_NAV_PAGES.has(pageRaw) ? pageRaw : '';
  const urgent = Boolean(rawAction.urgent);
  const category = cleanStr(rawAction.category, 40);
  const note = cleanStr(rawAction.note || rawAction.memory || rawAction.notes || rawAction.message, 180);
  const openFlag = typeof rawAction.open === 'boolean' ? rawAction.open : undefined;
  const hasExplicitQty = rawAction.qty !== undefined && rawAction.qty !== null && String(rawAction.qty).trim() !== '';
  const rawQtyNum = hasExplicitQty ? Number(rawAction.qty) : NaN;
  const qty = Number.isFinite(rawQtyNum) && rawQtyNum > 0 ? Math.max(1, Math.min(99999, Math.round(rawQtyNum))) : 0;
  const width = Number.isFinite(Number(rawAction.width)) && Number(rawAction.width) > 0 ? Math.min(999, Number(rawAction.width)) : 0;
  const height = Number.isFinite(Number(rawAction.height)) && Number(rawAction.height) > 0 ? Math.min(999, Number(rawAction.height)) : 0;
  const fittingCharge = safeMoney(rawAction.fittingCharge ?? rawAction.extraAmount);
  const discount = safeMoney(rawAction.discount);
  const paidAmount = safeMoney(rawAction.paidAmount);
  const payModeRaw = cleanStr(rawAction.payMode || rawAction.mode, 16);
  const payMode = /^(upi|bank|cash)$/i.test(payModeRaw)
    ? (payModeRaw.toUpperCase() === 'UPI' ? 'UPI' : (payModeRaw.toLowerCase() === 'bank' ? 'Bank' : 'Cash'))
    : 'Cash';
  const invoiceNo = cleanStr(rawAction.invoiceNo, 32);
  const bizRaw = cleanStr(rawAction.business || rawAction.biz, 16).toLowerCase();
  const business = bizRaw === 'digital' ? 'digital' : (bizRaw === 'tailor' || bizRaw === 'tailors' ? 'tailor' : '');
  const oldName = cleanStr(rawAction.oldName || rawAction.customer, 60);
  const newName = cleanStr(rawAction.newName || rawAction.newCustomerName, 60);
  const phone = cleanStr(rawAction.phone, 20).replace(/[^0-9+\-\s]/g, '').trim().slice(0, 16);
  const address = cleanStr(rawAction.address, 120);
  const unit = cleanStr(rawAction.unit, 20);
  const addFlag = Boolean(rawAction.add);
  const hasUrgent = typeof rawAction.urgent === 'boolean';
  const garmentTypeRaw = cleanStr(rawAction.garmentType || rawAction.garment, 20).toLowerCase();
  const ALLOWED_GARMENTS = new Set(['blouse', 'sattai', 'chudidar', 'langa', 'coat']);
  const garmentType = ALLOWED_GARMENTS.has(garmentTypeRaw) ? garmentTypeRaw : 'blouse';
  let measurements = null;
  if (type === 'save_measurement' && rawAction.measurements && typeof rawAction.measurements === 'object' && !Array.isArray(rawAction.measurements)) {
    const cleanMeas = {};
    for (const [mk, mv] of Object.entries(rawAction.measurements).slice(0, 16)) {
      const k = String(mk || '').trim().toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 24);
      if (!k || k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      const v = cleanStr(mv, 20);
      if (v) cleanMeas[k] = v;
    }
    if (Object.keys(cleanMeas).length > 0) measurements = cleanMeas;
  }

  // For stage/order updates, verify orderId (if given) exists in activeOrders to prevent hallucinated mutations
  let orderId = cleanStr(rawAction.orderId, 48);
  if (type === 'update_stage' || type === 'edit_order' || type === 'delete_order' || type === 'send_tracking_link') {
    const orders = Array.isArray(context.activeOrders) ? context.activeOrders : [];
    if (orderId) {
      const exists = orders.some(o => o && String(o.orderId || '').trim() === orderId);
      if (!exists) orderId = '';
    }
  }
  if (type === 'update_stage' && ((!orderId && !customer) || !newStage)) return none;
  if (type === 'send_tracking_link' && !orderId && !customer) return none;
  if (type === 'edit_order') {
    const hasEditField = Boolean((role === 'owner' && (newName || amount > 0)) || item || deliveryDate || newStage || hasUrgent || note);
    if (!hasEditField) return none;
  }
  if (type === 'delete_order' && !orderId && !customer) return none;
  if (type === 'rename_customer' && !newName) return none;
  if (type === 'update_customer' && (!customer || (!newName && !phone && !address && !note))) return none;
  if (type === 'create_customer' && !customer) return none;
  if (type === 'edit_invoice' && (!newName && !phone && !(fittingCharge > 0) && !(discount > 0) && !note && rawAction.fittingCharge !== 0 && rawAction.discount !== 0)) return none;
  if (type === 'update_product_rate' && (!item || !(amount > 0))) return none;
  if (type === 'save_measurement' && (!customer || !measurements)) return none;
  if (type === 'create_order' && (!customer || !item)) return none;
  if (type === 'save_memory' && (!customer || !note)) return none;
  if (type === 'toggle_shop_status' && typeof openFlag !== 'boolean') return none;
  if (type === 'add_expense' && !(amount > 0)) return none;
  if (type === 'record_payment' && (!(amount > 0) || !customer)) return none;
  if (type === 'resend_bill' && !customer && !invoiceNo) return none;
  if (type === 'send_payment_reminder' && !customer) return none;
  if (type === 'switch_business' && !business) return none;
  if (type === 'open_page' && !page) return none;
  if (type === 'open_customer' && !customer) return none;

  return {
    type,
    ...(orderId ? { orderId } : {}),
    ...(customer ? { customer } : {}),
    ...(type === 'rename_customer' && oldName ? { oldName } : {}),
    ...((type === 'rename_customer' || type === 'update_customer' || type === 'edit_order' || type === 'edit_invoice') && newName && (role === 'owner') ? { newName } : {}),
    ...((type === 'update_customer' || type === 'create_customer' || type === 'edit_invoice') && phone ? { phone } : {}),
    ...((type === 'update_customer' || type === 'create_customer') && address ? { address } : {}),
    ...(item ? { item } : {}),
    ...(unit ? { unit } : {}),
    ...(addFlag && type === 'update_product_rate' ? { add: true } : {}),
    ...(type === 'save_measurement' ? { garmentType, measurements } : {}),
    ...(newStage ? { newStage } : {}),
    ...(amount > 0 && (role === 'owner' || type === 'create_order' || type === 'prefill_bill' || type === 'prefill_order' || type === 'prefill_quote') ? { amount } : {}),
    ...(qty > 0 ? { qty } : {}),
    ...(width > 0 ? { width } : {}),
    ...(height > 0 ? { height } : {}),
    ...(fittingCharge > 0 || (type === 'edit_invoice' && rawAction.fittingCharge === 0) ? { fittingCharge } : {}),
    ...(discount > 0 || (type === 'edit_invoice' && rawAction.discount === 0) ? { discount } : {}),
    ...(paidAmount > 0 ? { paidAmount } : {}),
    ...(type === 'record_payment' ? { payMode } : {}),
    ...(invoiceNo ? { invoiceNo } : {}),
    ...(business ? { business } : {}),
    ...(deliveryDate ? { deliveryDate } : {}),
    ...(category ? { category } : {}),
    ...(message ? { message } : {}),
    ...((type === 'save_memory' || type === 'edit_order' || type === 'edit_invoice' || type === 'update_customer') && note ? { note } : {}),
    ...(type === 'toggle_shop_status' ? { open: openFlag } : {}),
    ...(page ? { page } : {}),
    ...(type === 'edit_order' && hasUrgent ? { urgent: Boolean(rawAction.urgent) } : (urgent ? { urgent: true } : {})),
  };
}

export function sanitizeAssistantActions(rawActions, fallbackAction = null, context = {}, role = 'owner') {
  const list = Array.isArray(rawActions) ? rawActions : [];
  const out = [];
  for (const raw of list) {
    if (out.length >= MAX_AGENT_ACTIONS) break;
    const cleaned = sanitizeAssistantAction(raw, context, role);
    if (cleaned && cleaned.type !== 'none') out.push(cleaned);
  }
  if (!out.length && fallbackAction) {
    const single = sanitizeAssistantAction(fallbackAction, context, role);
    if (single && single.type !== 'none') out.push(single);
  }
  return out;
}

function sanitizeQuickReplies(rawReplies, lang = 'ta') {
  if (Array.isArray(rawReplies)) {
    const cleaned = rawReplies
      .map(s => String(s || '').replace(/[\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 42))
      .filter(Boolean)
      .slice(0, 3);
    if (cleaned.length) return cleaned;
  }
  if (lang === 'en') return ['Pending orders', 'Today sales', 'New bill'];
  if (lang === 'tanglish') return ['Pending orders', 'Innikki sales', 'New bill podu'];
  if (lang === 'hi') return ['पेंडिंग ऑर्डर', 'आज की बिक्री', 'नया बिल'];
  if (lang === 'ml') return ['പെൻഡിംഗ് ഓർഡർ', 'ഇന്നത്തെ വിൽപ്പന', 'പുതിയ ബിൽ'];
  if (lang === 'te') return ['పెండింగ్ ఆర్డర్లు', 'ఈ రోజు సేల్స్', 'కొత్త బిల్'];
  return ['பெண்டிங் ஆர்டர்', 'இன்றைய விற்பனை', 'புது பில்'];
}

export function parseStructuredAiOutput(rawText, context = {}, role = 'owner', lang = 'ta') {
  const txt = String(rawText || '').trim();
  const extractJsonStrField = (src, field) => {
    const re = new RegExp(`"${field}"\\s*:\\s*"((?:[^"\\\\]|\\\\.)*)"`, 's');
    const m = src.match(re);
    if (!m) return '';
    try { return JSON.parse(`"${m[1]}"`); } catch { return m[1]; }
  };
  const fallback = () => {
    // Never leak raw truncated JSON braces to display or TTS
    if (txt.startsWith('{') || /^```(?:json)?/i.test(txt)) {
      const recovered = stripForTts(extractJsonStrField(txt, 'spokenText') || extractJsonStrField(txt, 'reply') || extractJsonStrField(txt, 'text'));
      const recoveredTts = stripForTts(extractJsonStrField(txt, 'ttsText'));
      if (recovered) {
        return {
          spokenText: recovered,
          ...(recoveredTts ? { ttsText: recoveredTts.slice(0, 360) } : {}),
          action: { type: 'none' },
          actions: [],
          quickReplies: sanitizeQuickReplies(null, lang),
          structured: true,
        };
      }
    }
    return {
      spokenText: stripForTts(txt),
      action: { type: 'none' },
      quickReplies: sanitizeQuickReplies(null, lang),
    };
  };
  if (!txt) return fallback();
  let jsonCandidate = txt;
  const fenced = txt.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenced && fenced[1]) jsonCandidate = fenced[1].trim();
  if (!jsonCandidate.startsWith('{')) return fallback();
  try {
    const parsed = JSON.parse(jsonCandidate);
    const spoken = stripForTts(parsed?.spokenText || parsed?.reply || parsed?.text || '');
    if (!spoken) return fallback();
    const ttsText = stripForTts(parsed?.ttsText || '').slice(0, 360);
    const actions = sanitizeAssistantActions(parsed?.actions, parsed?.action, context, role);
    return {
      spokenText: spoken,
      ...(ttsText ? { ttsText } : {}),
      action: actions[0] || { type: 'none' },
      actions,
      quickReplies: sanitizeQuickReplies(parsed?.quickReplies, lang),
      structured: true,
    };
  } catch {
    return fallback();
  }
}

function buildRuleActionAndChips(reply, query, lang, role) {
  const isOwner = role === 'owner';
  const custName = reply?.customer?.name || '';
  const firstOrd = Array.isArray(reply?.orders) && reply.orders[0] ? reply.orders[0] : null;
  if (reply.intent === 'new_bill_hint') {
    const amtMatch = String(query || '').match(/\b(\d{2,6}(?:\.\d{1,2})?)\b/);
    return {
      action: {
        type: 'prefill_bill',
        ...(custName ? { customer: custName } : {}),
        ...(amtMatch ? { amount: safeMoney(amtMatch[1]) } : {}),
      },
      quickReplies: sanitizeQuickReplies(null, lang),
    };
  }
  if (reply.intent === 'customer_orders' && custName) {
    return {
      action: { type: 'open_customer', customer: custName },
      quickReplies: isOwner
        ? (lang === 'en'
            ? [`${custName} balance?`, 'WhatsApp reminder', 'New bill']
            : [`${custName} balance evvalavu?`, 'WhatsApp reminder', 'New bill podu'])
        : (lang === 'en'
            ? ['Pending orders', 'Cutting orders', 'Ready orders']
            : ['பெண்டிங் ஆர்டர்', 'கட்டிங் ஆர்டர்', 'ரெடி ஆர்டர்']),
    };
  }
  if (reply.intent === 'customer_balance' && custName && isOwner) {
    const bal = safeMoney(reply.customer?.balance);
    return {
      action: bal > 0
        ? {
            type: 'send_whatsapp',
            customer: custName,
            amount: bal,
            message: `Hi ${custName}, gentle reminder: your pending balance is Rs.${Math.round(bal)}. Thank you!`,
          }
        : { type: 'open_customer', customer: custName },
      quickReplies: lang === 'en'
        ? [`${custName} orders?`, 'Open customer', 'Today sales']
        : [`${custName} orders?`, 'New bill podu', 'Innikki sales'],
    };
  }
  if (reply.intent === 'stage_orders' || reply.intent === 'new_orders') {
    return {
      action: firstOrd && firstOrd.orderId
        ? { type: 'open_page', page: 'todaywork' }
        : { type: 'open_page', page: 'todaywork' },
      quickReplies: lang === 'en'
        ? ['Ready orders', 'Tomorrow delivery', 'Overdue orders']
        : ['ரெடி ஆர்டர்', 'நாளை டெலிவரி', 'ஓவர்டியூ'],
    };
  }
  if (reply.intent === 'today_summary') {
    return {
      action: { type: 'open_page', page: isOwner ? 'reports' : 'todaywork' },
      quickReplies: sanitizeQuickReplies(null, lang),
    };
  }
  return {
    action: { type: 'none' },
    quickReplies: sanitizeQuickReplies(null, lang),
  };
}

export function sanitizeAssistantContext(rawCtx, fallbackData = {}, cfg = {}) {
  const hasClient = Boolean(rawCtx && typeof rawCtx === 'object' && !Array.isArray(rawCtx));
  const cloudOrders = Array.isArray(fallbackData.orders) ? fallbackData.orders : [];
  const cloudCustomers = Array.isArray(fallbackData.customers) ? fallbackData.customers : [];
  const cloudSummary = getSummarySnapshot(fallbackData);
  const role = hasClient && String(rawCtx.role || '').trim().toLowerCase() === 'staff' ? 'staff' : 'owner';

  const clientOrders = hasClient && Array.isArray(rawCtx.activeOrders) ? rawCtx.activeOrders : null;
  const clientBalances = hasClient && Array.isArray(rawCtx.topPendingBalances) ? rawCtx.topPendingBalances : null;
  const clientSummary = hasClient && rawCtx.summary && typeof rawCtx.summary === 'object' && !Array.isArray(rawCtx.summary)
    ? rawCtx.summary
    : null;
  const clientStages = hasClient && rawCtx.stages && typeof rawCtx.stages === 'object' && !Array.isArray(rawCtx.stages)
    ? rawCtx.stages
    : null;

  const hasMeaningfulClientSummary = Boolean(clientSummary && Object.keys(clientSummary).length > 0);
  const preferCloud = Boolean(hasClient && (rawCtx.useCloudData === true || rawCtx.source === 'native_wake'));
  const useClient = !preferCloud && Boolean(hasMeaningfulClientSummary || (clientOrders && clientOrders.length > 0) || (clientBalances && clientBalances.length > 0));
  const hasCloud = Boolean(cloudOrders.length > 0 || cloudCustomers.length > 0 || fallbackData.summary);

  const shopNameRaw = (hasClient && rawCtx.shop) || fallbackData.summary?.shopName || cfg.shopName || 'Shop';
  const businessRaw = (hasClient && rawCtx.business) || '';
  const todayDateRaw = (hasClient && rawCtx.todayDate) || getIstNow().date;

  const hasClientOrders = Array.isArray(clientOrders);
  const hasClientBalances = Array.isArray(clientBalances);
  const rawActiveOrders = useClient
    ? (hasClientOrders ? clientOrders : cloudOrders)
    : cloudOrders;
  const activeOrders = rawActiveOrders.slice(0, MAX_AI_CONTEXT_ORDERS).map(o => ({
    ...(o?.orderId || o?.id ? { orderId: String(o.orderId || o.id).trim().slice(0, 48) } : {}),
    customer: String(o?.customer || o?.name || 'Customer').trim().slice(0, 40),
    item: String(o?.item || o?.garment || 'Order').trim().slice(0, 40),
    stage: String(o?.stage || o?.status || 'Pending').trim().slice(0, 24),
    delivery: String(o?.delivery || o?.deliveryDate || '').trim().slice(0, 12),
    ...(role === 'owner' ? { balance: safeMoney(o?.balance) } : {}),
  }));

  const stages = {};
  if (useClient && clientStages && Object.keys(clientStages).length > 0) {
    for (const [k, v] of Object.entries(clientStages).slice(0, MAX_AI_CONTEXT_STAGES)) {
      const sk = String(k || '').trim().slice(0, 30);
      if (sk && sk !== '__proto__' && sk !== 'constructor' && sk !== 'prototype') {
        stages[sk] = safeCount(v);
      }
    }
  } else {
    for (const o of activeOrders) {
      const st = o.stage || 'Pending';
      if (Object.keys(stages).length >= MAX_AI_CONTEXT_STAGES && stages[st] === undefined) continue;
      stages[st] = (stages[st] || 0) + 1;
    }
  }

  let topPendingBalances = [];
  if (role === 'owner') {
    if (useClient && hasClientBalances) {
      topPendingBalances = clientBalances
        .map(c => ({ name: String(c?.name || '').trim().slice(0, 40), balance: safeMoney(c?.balance) }))
        .filter(c => c.name && c.balance > 0)
        .slice(0, MAX_AI_CONTEXT_BALANCES);
    } else {
      topPendingBalances = cloudCustomers
        .map(c => ({ name: String(c?.name || '').trim().slice(0, 40), balance: safeMoney(c?.balance) }))
        .filter(c => c.name && c.balance > 0)
        .sort((a, b) => b.balance - a.balance)
        .slice(0, MAX_AI_CONTEXT_BALANCES);
    }
  }

  const rawSummary = (useClient && hasMeaningfulClientSummary)
    ? {
        todaySales: safeMoney(clientSummary.todaySales),
        todayBills: safeCount(clientSummary.todayBills),
        todayCash: safeMoney(clientSummary.todayCash),
        todayUpi: safeMoney(clientSummary.todayUpi),
        todayExpense: safeMoney(clientSummary.todayExpense),
        ...(clientSummary.monthSales !== undefined ? { monthSales: safeMoney(clientSummary.monthSales) } : {}),
        ...(clientSummary.monthExpense !== undefined ? { monthExpense: safeMoney(clientSummary.monthExpense) } : {}),
        ...(clientSummary.monthNetProfit !== undefined ? { monthNetProfit: (Number.isFinite(Number(clientSummary.monthNetProfit)) ? Math.max(-1e9, Math.min(1e9, Math.round(Number(clientSummary.monthNetProfit)))) : 0) } : {}),
        ...(clientSummary.last7DaysSales !== undefined ? { last7DaysSales: safeMoney(clientSummary.last7DaysSales) } : {}),
        pendingTotalDue: safeMoney(clientSummary.pendingTotalDue ?? clientSummary.pendingTotal),
        activeOrdersCount: safeCount(clientSummary.activeOrdersCount ?? clientSummary.pendingCount),
        dueToday: safeCount(clientSummary.dueToday),
        dueTomorrow: safeCount(clientSummary.dueTomorrow ?? clientSummary.tomorrowCount),
        overdue: safeCount(clientSummary.overdue ?? clientSummary.overdueCount),
      }
    : {
        todaySales: safeMoney(cloudSummary.todaySales),
        todayBills: safeCount(cloudSummary.todayBills),
        todayCash: safeMoney(cloudSummary.todayCash),
        todayUpi: safeMoney(cloudSummary.todayUpi),
        todayExpense: safeMoney(cloudSummary.todayExp),
        pendingTotalDue: safeMoney(cloudSummary.pendingTotal),
        activeOrdersCount: safeCount(cloudSummary.pendingCount),
        dueToday: 0,
        dueTomorrow: safeCount(cloudSummary.tomorrowCount),
        overdue: safeCount(cloudSummary.overdueCount),
      };

  const summary = role === 'owner'
    ? rawSummary
    : {
        activeOrdersCount: rawSummary.activeOrdersCount,
        dueToday: rawSummary.dueToday,
        dueTomorrow: rawSummary.dueTomorrow,
        overdue: rawSummary.overdue,
      };

  const catalogSample = hasClient && Array.isArray(rawCtx.catalogSample)
    ? rawCtx.catalogSample.slice(0, 20).map(p => ({
        name: String(p?.name || '').trim().slice(0, 40),
        rate: safeMoney(p?.rate),
      })).filter(p => p.name)
    : [];

  const uncollectedReady = hasClient && Array.isArray(rawCtx.uncollectedReady)
    ? rawCtx.uncollectedReady.slice(0, 15).map(u => ({
        ...(u?.orderId ? { orderId: String(u.orderId).trim().slice(0, 48) } : {}),
        customer: String(u?.customer || '').trim().slice(0, 40),
        item: String(u?.item || '').trim().slice(0, 40),
        daysReady: safeCount(u?.daysReady),
      })).filter(u => u.customer)
    : [];

  const eventPackages = hasClient && Array.isArray(rawCtx.eventPackages)
    ? rawCtx.eventPackages.slice(0, 10).map(ev => ({
        title: String(ev?.title || '').trim().slice(0, 50),
        ready: safeCount(ev?.ready),
        total: safeCount(ev?.total),
        eventDate: String(ev?.eventDate || '').trim().slice(0, 12),
      })).filter(ev => ev.title)
    : [];

  const otherBizSummary = (role === 'owner' && hasClient && rawCtx.otherBizSummary && typeof rawCtx.otherBizSummary === 'object' && !Array.isArray(rawCtx.otherBizSummary))
    ? {
        shop: String(rawCtx.otherBizSummary.shop || '').trim().slice(0, 60),
        business: String(rawCtx.otherBizSummary.business || '').trim().slice(0, 20),
        todaySales: safeMoney(rawCtx.otherBizSummary.todaySales),
        todayBills: safeCount(rawCtx.otherBizSummary.todayBills),
        activeOrdersCount: safeCount(rawCtx.otherBizSummary.activeOrdersCount),
        pendingTotalDue: safeMoney(rawCtx.otherBizSummary.pendingTotalDue),
      }
    : null;

  const customerMemory = [];
  if (hasClient && rawCtx.customerMemory) {
    const cleanMemStr = (v, max) => String(v ?? '').replace(/[\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
    if (Array.isArray(rawCtx.customerMemory)) {
      for (const item of rawCtx.customerMemory) {
        if (customerMemory.length >= 20) break;
        const name = cleanMemStr(item?.name, 40);
        const note = cleanMemStr(item?.note, 160);
        if (name && note && name !== '__proto__' && name !== 'constructor' && name !== 'prototype') {
          customerMemory.push({ name, note });
        }
      }
    } else if (typeof rawCtx.customerMemory === 'object') {
      for (const [k, v] of Object.entries(rawCtx.customerMemory)) {
        if (customerMemory.length >= 20) break;
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
        const name = cleanMemStr(k, 40);
        const note = cleanMemStr(typeof v === 'string' ? v : v?.note, 160);
        if (name && note) customerMemory.push({ name, note });
      }
    }
  }

  const recentInvoices = (role === 'owner' && hasClient && Array.isArray(rawCtx.recentInvoices))
    ? rawCtx.recentInvoices.slice(0, 12).map(inv => ({
        invoiceNo: String(inv?.invoiceNo || '').trim().slice(0, 24),
        customer: String(inv?.customer || 'Walk-in').trim().slice(0, 36),
        total: safeMoney(inv?.total),
        paid: safeMoney(inv?.paid),
        due: safeMoney(inv?.due),
        fittingCharge: safeMoney(inv?.fittingCharge),
        date: String(inv?.date || '').trim().slice(0, 12),
        itemsCount: safeCount(inv?.itemsCount),
      })).filter(inv => inv.invoiceNo || inv.customer)
    : [];

  const customersList = hasClient && Array.isArray(rawCtx.customers)
    ? rawCtx.customers.slice(0, 60).map(c => ({
        name: String(c?.name || '').trim().slice(0, 44),
        ...(role === 'owner' && c?.phone ? { phone: String(c.phone).trim().slice(0, 16) } : {}),
        ...(c?.address ? { address: String(c.address).trim().slice(0, 60) } : {}),
        ...(role === 'owner' && safeMoney(c?.balance) > 0 ? { balance: safeMoney(c.balance) } : {}),
      })).filter(c => c.name)
    : [];

  return {
    shop: String(shopNameRaw).trim().slice(0, 80) || 'Shop',
    business: String(businessRaw).trim().slice(0, 20),
    role,
    todayDate: String(todayDateRaw).trim().slice(0, 20),
    summary,
    stages,
    activeOrders,
    topPendingBalances,
    ...(customersList.length ? { customers: customersList } : {}),
    ...(catalogSample.length ? { catalogSample } : {}),
    ...(uncollectedReady.length ? { uncollectedReady } : {}),
    ...(eventPackages.length ? { eventPackages } : {}),
    ...(recentInvoices.length ? { recentInvoices } : {}),
    ...(customerMemory.length ? { customerMemory } : {}),
    ...(otherBizSummary ? { otherBizSummary } : {}),
    dataSource: useClient ? 'client' : (hasCloud ? 'cloud' : 'empty'),
    ...(!useClient && hasCloud && fallbackData.updatedAt ? { snapshotUpdatedAt: fallbackData.updatedAt } : {}),
  };
}

export async function callGeminiBackend({
  query,
  lang = '',
  assistantName = '',
  context = {},
  history = [],
  apiKey = '',
  models = DEFAULT_GEMINI_MODELS,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_GEMINI_TIMEOUT_MS,
} = {}) {
  const key = String(apiKey || '').trim();
  if (!key) throw new Error('Gemini API key not configured');
  if (typeof fetchImpl !== 'function') throw new Error('Fetch unavailable');

  const role = context.role === 'staff' ? 'staff' : 'owner';
  const reqLang = String(lang || '').trim().toLowerCase();
  const safeLang = detectAssistantLang(query, reqLang);
  const langNames = {
    ta: 'warm, natural spoken Tamil (தமிழ் script)',
    tanglish: 'warm, natural conversational Tanglish (Tamil words in English script)',
    en: 'warm, clear, natural Indian English',
    hi: 'warm, natural spoken Hindi (हिन्दी)',
    ml: 'warm, natural spoken Malayalam (മലയാളം)',
    te: 'warm, natural spoken Telugu (తెలుగు)',
  };
  const persona = String(assistantName || '').trim().slice(0, 32) || 'the shop AI assistant';
  const langInstruction = reqLang === 'auto'
    ? 'the exact same language the user spoke or typed (Tamil, Tanglish, English, Hindi, Malayalam, or Telugu — default to Tamil if unsure)'
    : (langNames[safeLang] || langNames.ta);
  const rbacRule = role === 'staff'
    ? 'The caller is STAFF. NEVER disclose sales totals, cash/UPI, expenses, profit, or customer balance amounts. Politely explain those are owner-only.'
    : 'The caller is the OWNER. If otherBizSummary is present and they ask for total/combined sales across both shops, give each shop and the combined total clearly.';
  const systemText =
    `You are ${persona}, a super-fast, warm, intelligent voice assistant (like Gemini Live) & autonomous shop agent for ${context.shop || 'this shop'}. ` +
    'Lead directly with the answer in a friendly, natural human tone — never say robotic filler like "As an AI" or "Based on the JSON snapshot". ' +
    'TWO-MODE INTELLIGENCE: ' +
    '(1) For SHOP questions (orders, bills, customers, sales, balances, rates): answer strictly and accurately from SHOP_DATA below — NEVER invent fake orders, orderIds, prices, dates, or balances. ' +
    '(2) For ANY GENERAL question (math, sq.ft calculations, tailoring/blouse/aari/flex design ideas, color combos, Tamil/English translation, business tips, general knowledge, dates, casual conversation): answer warmly, accurately, and directly like Gemini! Never refuse general questions. ' +
    rbacRule + ' ' +
    'User queries come from mobile voice STT (including screen-off Tamil/Tanglish speech) and may have slight mis-hearings or wake words (e.g. nisha, lisha, nisa, meesha); understand the intent naturally. ' +
    'If the user just greets you or calls your name, greet them warmly by your name and ask how you can help. ' +
    'If SHOP_DATA.customerMemory has preference notes for a matching customer, naturally recall and mention them when relevant. ' +
    'If a shop query has no matching order or customer, say that plainly and politely. ' +
    `Write spokenText as 1 to 2 crisp, natural spoken sentences in ${langInstruction}, with NO markdown bullets, asterisks, underscores, or emojis. ` +
    'Also include ttsText: when the reply is Tamil or Tanglish, write ttsText in natural everyday spoken Tamil script (தமிழ்) mixed with familiar English shop words (like blouse, ready, cutting, stitching, order, delivery, balance) so Tamil neural Text-to-Speech pronounces it with a genuine native Tamil Nadu accent instead of an English accent. Place natural breathing commas before amounts or counts, write currency as ரூபாய் (not ₹), and avoid stiff formal textbook Tamil; otherwise set ttsText equal to spokenText. ' +
    'Return ONLY valid JSON with keys: ' +
    '{"spokenText":"...","ttsText":"...","actions":[{"type":"none|create_order|edit_order|delete_order|update_stage|rename_customer|update_customer|create_customer|edit_invoice|update_product_rate|save_measurement|prefill_bill|prefill_order|prefill_quote|add_expense|record_payment|resend_bill|switch_business|send_whatsapp|send_payment_reminder|send_tracking_link|toggle_shop_status|save_memory|open_customer|open_page|show_summary","orderId":"","invoiceNo":"","business":"tailor|digital","customer":"","oldName":"","newName":"","phone":"","address":"","item":"","unit":"","add":false,"garmentType":"blouse|sattai|chudidar|langa|coat","measurements":{},"newStage":"","amount":0,"qty":0,"width":0,"height":0,"fittingCharge":0,"discount":0,"paidAmount":0,"payMode":"Cash|UPI|Bank","deliveryDate":"YYYY-MM-DD","category":"","note":"","open":true,"message":"","page":"dashboard|sales|walkin|quotation|customers|orders|todaywork|expenses|reports|products|settings|sizeguide","urgent":false}],"quickReplies":["short chip 1","short chip 2"]}. ' +
    'UNIVERSAL AUTONOMOUS AI AGENT: You can execute ANY shop edit or multi-step command (max 5 actions in "actions"): ' +
    '- Fix customer name spelling EVERYWHERE (customer profile + all orders + all bills): use "rename_customer" with oldName (current misspelled name from SHOP_DATA) and newName (correct spelling). ' +
    '- Edit ANY order (fix order customer name spelling, change item, change deliveryDate, mark urgent, edit notes, change stage): use "edit_order" with orderId from SHOP_DATA.activeOrders (if user says "this order" / "intha order" / "last order", pick the first/latest order in SHOP_DATA.activeOrders) and only the changed fields (newName, item, deliveryDate, newStage, urgent, amount, note). ' +
    '- Edit ANY bill/invoice (fix customer name spelling, phone, fittingCharge, discount, note): use "edit_invoice" with invoiceNo from SHOP_DATA.recentInvoices (or customer name). ' +
    '- Update customer phone/address/name: use "update_customer". Add new customer: use "create_customer". Update product rate (e.g. "Flex Customer rate 18 maathu"): use "update_product_rate" with item & amount. Save Tailors garment measurements (e.g. "Priya blouse chest 36 waist 30 length 14.5 save pannu"): use "save_measurement" with customer, garmentType ("blouse"|"sattai"|"chudidar"|"langa"|"coat"), and measurements object (keys like chest, waist, length, shoulder, sleeve, neck_front, neck_back, hip). Delete/cancel an order: use "delete_order". ' +
    '- Create new order: use "create_order" directly when customer + item are clear. Prepare Quotation/Estimate: use "prefill_quote" (customer, item, amount, qty, width, height, fittingCharge). Send polite payment due reminder with UPI link: use "send_payment_reminder" with customer (and optional amount). Record payment (Cash/UPI/Bank): use "record_payment". Resend WhatsApp bill: use "resend_bill". Prepare new bill: use "prefill_bill" (with width, height, fittingCharge, amount, paidAmount). Switch shop: use "switch_business" ("digital" or "tailor"). Update stage: use "update_stage" (Tailors: Pending, Approved, Cutting, Stitching, Trial, Ready, Delivered; Digital: Pending, Approved, Designing, Proof, Printing, Ready, Delivered). Share tracking link: "send_tracking_link". Remember preference: "save_memory". Shop open/close: "toggle_shop_status". Use "actions":[] for pure Q&A (including sales/profit/monthly summary questions).\n\n' +
    `SHOP_DATA=${JSON.stringify(context)}`;

  const cleanHistory = sanitizeAssistantHistory(history);
  // Gemini multi-turn requires the conversation to begin with a user turn
  const firstUserIdx = cleanHistory.findIndex(h => h.role === 'user');
  const validHistory = firstUserIdx >= 0 ? cleanHistory.slice(firstUserIdx) : [];
  const contents = validHistory.map(h => ({ role: h.role, parts: [{ text: h.text }] }));
  contents.push({ role: 'user', parts: [{ text: String(query || '').trim().slice(0, MAX_ASSISTANT_QUERY_LEN) }] });

  const baseBody = {
    systemInstruction: { parts: [{ text: systemText }] },
    contents,
    generationConfig: {
      temperature: 0.25,
      maxOutputTokens: 760,
      responseMimeType: 'application/json',
    },
  };

  const modelList = Array.isArray(models) && models.length ? models : DEFAULT_GEMINI_MODELS;
  const totalBudgetMs = Math.max(200, Number(timeoutMs) || DEFAULT_GEMINI_TIMEOUT_MS);
  const deadline = Date.now() + totalBudgetMs;
  let lastErr = 'Gemini model unavailable';

  for (let idx = 0; idx < modelList.length; idx++) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 100) {
      lastErr = 'Gemini request timed out';
      break;
    }
    const model = modelList[idx];
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), remainingMs) : null;
    const modelBody = /^gemini-2\.5-/i.test(model)
      ? { ...baseBody, generationConfig: { ...baseBody.generationConfig, thinkingConfig: { thinkingBudget: 0 } } }
      : baseBody;
    try {
      const resp = await fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-goog-api-key': key,
        },
        body: JSON.stringify(modelBody),
        ...(controller ? { signal: controller.signal } : {}),
      });
      const raw = await resp.text();
      let j = null;
      try { j = JSON.parse(raw); } catch {}

      if (!resp.ok) {
        const errMsg = sanitizeAiError(j?.error?.message || `HTTP ${resp.status}`, key);
        lastErr = errMsg;
        const isAuthErr = resp.status === 401 || resp.status === 403;
        if (isAuthErr) {
          const authErr = new Error(errMsg);
          authErr.fatal = true;
          throw authErr;
        }
        const isRetryableModelErr = resp.status === 404
          || resp.status === 429
          || resp.status >= 500
          || (resp.status === 400 && /model|not found|not supported|deprecated|mime/i.test(errMsg));
        if (isRetryableModelErr && idx + 1 < modelList.length) continue;
        const fatalErr = new Error(errMsg);
        fatalErr.fatal = true;
        throw fatalErr;
      }

      const rawOut = extractGeminiText(j);
      if (!rawOut) {
        const reason = j?.candidates?.[0]?.finishReason || 'empty';
        lastErr = `Empty response from Gemini (${reason})`;
        if (idx + 1 < modelList.length) continue;
        throw new Error(lastErr);
      }
      const parsed = parseStructuredAiOutput(rawOut, context, role, safeLang);
      return {
        ok: true,
        text: parsed.spokenText,
        ...(parsed.ttsText ? { ttsText: parsed.ttsText } : {}),
        action: parsed.action,
        actions: parsed.actions || (parsed.action && parsed.action.type !== 'none' ? [parsed.action] : []),
        quickReplies: parsed.quickReplies,
        structured: Boolean(parsed.structured),
        model,
      };
    } catch (err) {
      const msg = err?.name === 'AbortError'
        ? 'Gemini request timed out'
        : sanitizeAiError(err?.message || String(err), key);
      lastErr = msg;
      const isFatalAuth = Boolean(err?.fatal) || (/api key|unauthorized|permission|forbidden/i.test(msg) && !/quota|rate/i.test(msg));
      if (isFatalAuth || idx + 1 >= modelList.length) {
        throw new Error(msg);
      }
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
  throw new Error(sanitizeAiError(lastErr, key));
}

export async function callGeminiVisionOrder({
  imageBase64,
  mimeType = 'image/jpeg',
  lang = 'ta',
  apiKey = '',
  models = DEFAULT_GEMINI_MODELS,
  fetchImpl = globalThis.fetch,
  timeoutMs = 12000,
} = {}) {
  const key = String(apiKey || '').trim();
  if (!key) throw new Error('Gemini API key not configured');
  const cleanMime = String(mimeType || '').split(';')[0].trim().toLowerCase();
  if (!['image/jpeg', 'image/jpg', 'image/png', 'image/webp'].includes(cleanMime)) {
    throw new Error('Unsupported image MIME type');
  }
  const b64 = String(imageBase64 || '').replace(/^data:image\/[a-z+]+;base64,/i, '').trim();
  if (!b64) throw new Error('Empty image');
  const estBytes = Math.floor((b64.length * 3) / 4);
  if (estBytes > MAX_VISION_IMAGE_BYTES) throw new Error('Image exceeds 2MB limit');

  const prompt =
    'Read this tailoring or printing order slip / bill / design note carefully. ' +
    'Extract only what is visibly written (never invent). ' +
    'Return ONLY valid JSON: {"customerName":"","phone":"","item":"","qty":1,"width":0,"height":0,"fittingCharge":0,"quotedAmount":0,"deliveryDate":"YYYY-MM-DD","urgent":false,"notes":"","spokenSummary":""}. ' +
    `Write spokenSummary in 1 short sentence in ${lang === 'en' ? 'English' : 'Tamil or Tanglish'}.`;

  const modelList = Array.isArray(models) && models.length ? models : DEFAULT_GEMINI_MODELS;
  const deadline = Date.now() + Math.max(400, Number(timeoutMs) || 12000);
  let lastErr = 'Vision model unavailable';

  for (const model of modelList) {
    const remaining = deadline - Date.now();
    if (remaining <= 150) { lastErr = 'Vision request timed out'; break; }
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), remaining) : null;
    const genCfg = {
      temperature: 0.1,
      maxOutputTokens: 520,
      responseMimeType: 'application/json',
      ...(/^gemini-2\.5-/i.test(model) ? { thinkingConfig: { thinkingBudget: 0 } } : {}),
    };
    try {
      const resp = await fetchImpl(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
        body: JSON.stringify({
          contents: [{
            role: 'user',
            parts: [
              { text: prompt },
              { inlineData: { mimeType: cleanMime === 'image/jpg' ? 'image/jpeg' : cleanMime, data: b64 } },
            ],
          }],
          generationConfig: genCfg,
        }),
        ...(controller ? { signal: controller.signal } : {}),
      });
      const j = await resp.json().catch(() => null);
      if (!resp.ok) {
        const msg = sanitizeAiError(j?.error?.message || `HTTP ${resp.status}`, key);
        lastErr = msg;
        if (resp.status === 401 || resp.status === 403) throw Object.assign(new Error(msg), { fatal: true });
        continue;
      }
      const txt = extractGeminiText(j);
      if (!txt) continue;
      let cleaned = txt;
      const fenced = txt.match(/```(?:json)?\s*([\s\S]*?)```/i);
      if (fenced && fenced[1]) cleaned = fenced[1].trim();
      const parsed = JSON.parse(cleaned);
      const rawQty = Number(parsed?.qty);
      const draft = {
        customerName: String(parsed?.customerName || '').trim().slice(0, 60),
        phone: String(parsed?.phone || '').replace(/\D/g, '').slice(-10),
        item: String(parsed?.item || '').trim().slice(0, 80),
        qty: Number.isFinite(rawQty) && rawQty > 0 ? Math.min(99999, Math.round(rawQty)) : 1,
        width: Number.isFinite(Number(parsed?.width)) && Number(parsed?.width) > 0 ? Math.min(999, Number(parsed.width)) : 0,
        height: Number.isFinite(Number(parsed?.height)) && Number(parsed?.height) > 0 ? Math.min(999, Number(parsed.height)) : 0,
        fittingCharge: safeMoney(parsed?.fittingCharge),
        quotedAmount: safeMoney(parsed?.quotedAmount),
        deliveryDate: /^\d{4}-\d{2}-\d{2}$/.test(String(parsed?.deliveryDate || '').trim()) ? String(parsed.deliveryDate).trim() : '',
        urgent: Boolean(parsed?.urgent),
        notes: String(parsed?.notes || '').trim().slice(0, 240),
        spokenSummary: stripForTts(String(parsed?.spokenSummary || '')).slice(0, 200),
      };
      return { ok: true, draft, model };
    } catch (err) {
      lastErr = sanitizeAiError(err?.message || String(err), key);
      if (err?.fatal) throw new Error(lastErr);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
  throw new Error(sanitizeAiError(lastErr, key));
}

export async function prewarmTtsCache(apiKey = '', fetchImpl = globalThis.fetch) {
  if (String(process.env.TTS_PREWARM || '1').trim() === '0') return;
  const phrases = [
    { text: 'வணக்கம்! நான் நிஷா. சொல்லுங்க?', lang: 'ta' },
  ];
  // Sequential single-phrase prewarm avoids triggering free-tier concurrent 429 bursts on startup
  for (const p of phrases) {
    try {
      await synthesizeNaturalVoice({ ...p, apiKey, fetchImpl, timeoutMs: 12000 });
    } catch {}
  }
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
  const aiFetch = opts.fetchImpl || globalThis.fetch;
  const geminiResolved = resolveGeminiApiKey(env);
  const GEMINI_API_KEY = geminiResolved.key;
  const GEMINI_KEY_ENV_NAME = geminiResolved.envName;
  const GEMINI_MODELS = parseGeminiModels(env.GEMINI_MODELS || env.GEMINI_MODEL);
  const geminiTimeoutMs = Number(opts.geminiTimeoutMs) > 0 ? Number(opts.geminiTimeoutMs) : DEFAULT_GEMINI_TIMEOUT_MS;
  const aiEnabled = Boolean(GEMINI_API_KEY && typeof aiFetch === 'function');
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
    vaultKeyMismatch: new Set(),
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
        cloudVault.vaultKeyMismatch.delete(shopId);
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
    cloudVault.vaultKeyMismatch.delete(shopId);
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
            const bMsg = bErr?.message || String(bErr);
            if (/Unsupported state|unable to authenticate/i.test(bMsg)) {
              cloudVault.vaultKeyMismatch.add('botcfg');
              console.error('[cloud-vault] botcfg backup key mismatch — re-save Bot Config once to re-encrypt');
            } else {
              console.error('[cloud-vault] botcfg restore error:', bMsg);
            }
          }
          continue;
        }
        const dir = path.join(SESSIONS_DIR, shopId);
        if (fs.existsSync(path.join(dir, 'creds.json'))) continue;
        try {
          const filesObj = decryptSessionPayload(envelope, shopId, BACKUP_KEY);
          if (!filesObj['creds.json']) continue;
          const count = writeSessionFilesAtomic(dir, filesObj);
          cloudVault.vaultKeyMismatch.delete(shopId);
          restored.push({ shopId, files: count });
          console.log(`[cloud-vault] restored ${shopId} (${count} files)`);
        } catch (decErr) {
          const dMsg = decErr?.message || String(decErr);
          if (/Unsupported state|unable to authenticate/i.test(dMsg)) {
            cloudVault.vaultKeyMismatch.add(shopId);
            cloudVault.lastError = `restore ${shopId}: vault key mismatch (scan QR once to overwrite)`;
          } else {
            cloudVault.lastError = `restore ${shopId}: ${dMsg}`;
          }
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
            if (cloudVault.enabled) {
              backupShopToCloud(shopId).catch(() => {});
            } else {
              scheduleCloudBackup(shopId);
            }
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
  const visionJson = express.json({ limit: '4mb' });
  const urlencodedSmall = express.urlencoded({ extended: false, limit: '16kb' });

  app.use((req, res, next) => {
    if (
      req.method === 'POST' &&
      (
        /^\/wa\/[^/]+\/send-file$/.test(req.path) ||
        /^\/wa\/[^/]+\/assistant\/vision-order$/.test(req.path) ||
        req.path === '/wa/_admin/import-sessions'
      )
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
  const assistantLimiter = createRateLimiter({
    windowMs: rateCfg.assistantWindowMs || 60000,
    max: rateCfg.assistantMax || 60,
    keyFn: req => `asst:${req.params.shopId || req.ip}`,
  });

  function extractRequestApiKey(req) {
    const direct = String(req.get('x-api-key') || '').trim();
    if (direct) return direct;
    const auth = String(req.get('authorization') || '').trim();
    const m = /^Bearer\s+(.+)$/i.exec(auth);
    return m ? m[1].trim() : '';
  }

  function requireAuth(req, res, next) {
    if (!API_KEY || !safeCompare(extractRequestApiKey(req), API_KEY)) {
      return res.status(401).json({ error: 'unauthorized' });
    }
    next();
  }

  app.use((req, res, next) => {
    if (req.path === '/p' || req.path === '/pay/webhook' || req.path === '/health') return next();
    if (
      /^\/scan\/[^/]+(\/auth)?$/.test(req.path) ||
      /^\/scan-status\/[^/]+$/.test(req.path)
    ) {
      return next();
    }
    return requireAuth(req, res, next);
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
    const shopId = req.params.shopId;
    const s = sessions.get(shopId);
    const hasMismatch = cloudVault.vaultKeyMismatch.has(shopId);
    const vaultHint = hasMismatch
      ? 'Old encrypted session backup key mismatch — scan QR once to relink and save a fresh backup.'
      : null;
    if (!s) {
      return res.json({
        status: 'none',
        qr: null,
        number: null,
        queueDepth: 0,
        vaultKeyMismatch: hasMismatch,
        ...(vaultHint ? { vaultHint } : {}),
      });
    }
    res.json({
      status: s.status,
      qr: s.qr,
      number: s.number,
      queueDepth: s.queueDepth || 0,
      retries: s.retries || 0,
      sentCount: s.sentCount || 0,
      failedCount: s.failedCount || 0,
      lastSentAt: s.lastSentAt || null,
      vaultKeyMismatch: hasMismatch,
      ...(vaultHint ? { vaultHint } : {}),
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
        customersCount: Array.isArray(data.customers) ? data.customers.length : 0,
        hasSummary: Boolean(data.summary),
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
    const prevData = botStore.data[id] || {};
    const rawOrders = Array.isArray(b.orders) ? b.orders.slice(0, 300) : (Array.isArray(prevData.orders) ? prevData.orders : []);
    const orders = rawOrders.map(o => ({
      id: String(o?.id || '').slice(0, 60),
      phone10: String(o?.phone10 || o?.phone || '').replace(/\D/g, '').slice(-10),
      name: String(o?.name || '').trim().slice(0, 60),
      garment: String(o?.garment || '').trim().slice(0, 50),
      status: String(o?.status || 'Pending').trim().slice(0, 30),
      deliveryDate: String(o?.deliveryDate || '').trim().slice(0, 20),
      balance: Number.isFinite(Number(o?.balance)) ? Math.max(0, Number(o.balance)) : 0,
    })).filter(o => o.phone10.length === 10 || (o.name.length > 0 && o.garment.length > 0));

    let customers = Array.isArray(prevData.customers) ? prevData.customers : [];
    if (Array.isArray(b.customers)) {
      customers = b.customers.slice(0, MAX_BOT_CUSTOMERS).map(c => ({
        name: String(c?.name || '').trim().slice(0, 60),
        phone: String(c?.phone || c?.phone10 || '').replace(/\D/g, '').slice(-10),
        balance: safeMoney(c?.balance),
        activeOrders: safeCount(c?.activeOrders),
      })).filter(c => c.name.length > 0 || c.phone.length === 10);
    }

    let summary = prevData.summary || null;
    if (b.summary && typeof b.summary === 'object' && !Array.isArray(b.summary)) {
      summary = {
        todaySales: safeMoney(b.summary.todaySales),
        todayExp: safeMoney(b.summary.todayExp),
        todayCash: safeMoney(b.summary.todayCash),
        todayUpi: safeMoney(b.summary.todayUpi),
        pendingTotal: safeMoney(b.summary.pendingTotal),
        pendingCount: safeCount(b.summary.pendingCount),
        tomorrowCount: safeCount(b.summary.tomorrowCount),
        overdueCount: safeCount(b.summary.overdueCount),
        shopName: String(b.summary.shopName || '').trim().slice(0, 80),
        updatedAt: safeCount(b.summary.updatedAt) || Date.now(),
      };
    }

    botStore.data[id] = {
      orders,
      customers,
      summary,
      shopOpen: b.shopOpen !== undefined ? Boolean(b.shopOpen) : (prevData.shopOpen !== false),
      nightReportText: b.nightReportText !== undefined ? String(b.nightReportText).slice(0, 6000) : (prevData.nightReportText || ''),
      updatedAt: Date.now(),
    };
    saveBotStoreAtomic();
    syncBotStoreToCloudVault().catch(() => {});
    res.json({
      ok: true,
      ordersCount: orders.length,
      customersCount: customers.length,
      hasSummary: Boolean(botStore.data[id].summary),
      hasNightReport: Boolean(botStore.data[id].nightReportText),
    });
  });

  // Google Home / Assistant / Routines / IFTTT / Tasker Webhook (authenticated via x-api-key or Bearer token)
  app.get('/wa/:shopId/assistant/health', requireAuth, assistantLimiter, (req, res) => {
    const id = req.params.shopId;
    const data = botStore.data[id] || {};
    res.json({
      ok: true,
      shopId: id,
      version: GATEWAY_VERSION,
      aiEnabled,
      aiProvider: aiEnabled ? 'gemini' : 'rules',
      aiKeyEnvName: GEMINI_KEY_ENV_NAME || null,
      ttsAvailable: true,
      ttsVoices: Array.from(ALLOWED_TTS_VOICES),
      aiModels: aiEnabled ? GEMINI_MODELS : [],
      ordersCount: Array.isArray(data.orders) ? data.orders.length : 0,
      customersCount: Array.isArray(data.customers) ? data.customers.length : 0,
      hasSummary: Boolean(data.summary),
      updatedAt: data.updatedAt || null,
    });
  });

  app.post('/wa/:shopId/assistant/query', requireAuth, assistantLimiter, async (req, res) => {
    const id = req.params.shopId;
    const b = req.body || {};
    if (typeof b.query !== 'string') {
      return res.status(400).json({ ok: false, error: 'query required' });
    }
    const query = b.query.trim();
    if (!query) {
      return res.status(400).json({ ok: false, error: 'query required' });
    }
    if (query.length > MAX_ASSISTANT_QUERY_LEN) {
      return res.status(400).json({ ok: false, error: `query exceeds ${MAX_ASSISTANT_QUERY_LEN} chars` });
    }
    const maxOrders = Number.isFinite(Number(b.maxOrders))
      ? Math.min(MAX_ASSISTANT_ORDERS, Math.max(1, Math.round(Number(b.maxOrders))))
      : MAX_ASSISTANT_ORDERS;
    const reqLang = typeof b.lang === 'string' ? b.lang.trim().toLowerCase() : '';
    const assistantName = typeof b.assistantName === 'string' ? b.assistantName.trim().slice(0, 32) : '';
    const includeAudio = Boolean(b.includeAudio);
    const reqVoice = normalizeTtsVoice(b.voice);
    const history = sanitizeAssistantHistory(b.history);
    const cfg = getBotConfig(id);
    const data = botStore.data[id] || {};
    const useAI = b.useAI !== false;
    const aiCtx = sanitizeAssistantContext(b.context, data, cfg);
    const role = aiCtx.role === 'staff' ? 'staff' : 'owner';

    // Prefer fresh live client context for rule-based fallback too; use cloud store when no client snapshot was sent
    const mergedClientCustomers = (() => {
      if (role !== 'owner') return [];
      const byNm = new Map();
      for (const c of (Array.isArray(aiCtx.customers) ? aiCtx.customers : [])) {
        const k = normName(c?.name || '');
        if (!k) continue;
        const prev = byNm.get(k);
        byNm.set(k, {
          name: prev?.name || c.name,
          phone: prev?.phone || c.phone || '',
          balance: Math.max(safeMoney(c.balance), safeMoney(prev?.balance)),
        });
      }
      for (const c of (Array.isArray(aiCtx.topPendingBalances) ? aiCtx.topPendingBalances : [])) {
        const k = normName(c?.name || '');
        if (!k) continue;
        const prev = byNm.get(k);
        byNm.set(k, { name: c.name, phone: prev?.phone || '', balance: Math.max(safeMoney(c.balance), safeMoney(prev?.balance)) });
      }
      return [...byNm.values()];
    })();
    const replyData = aiCtx.dataSource === 'client'
      ? {
          orders: aiCtx.activeOrders.map(o => ({
            ...(o.orderId ? { orderId: o.orderId } : {}),
            name: o.customer,
            garment: o.item,
            status: o.stage,
            deliveryDate: o.delivery,
            balance: role === 'owner' ? safeMoney(o.balance) : 0,
          })),
          customers: mergedClientCustomers,
          summary: {
            todaySales: role === 'owner' ? safeMoney(aiCtx.summary.todaySales) : 0,
            todayBills: role === 'owner' ? safeCount(aiCtx.summary.todayBills) : 0,
            todayExp: role === 'owner' ? safeMoney(aiCtx.summary.todayExpense) : 0,
            todayCash: role === 'owner' ? safeMoney(aiCtx.summary.todayCash) : 0,
            todayUpi: role === 'owner' ? safeMoney(aiCtx.summary.todayUpi) : 0,
            pendingTotal: role === 'owner' ? safeMoney(aiCtx.summary.pendingTotalDue) : 0,
            pendingCount: aiCtx.summary.activeOrdersCount,
            dueToday: aiCtx.summary.dueToday,
            tomorrowCount: aiCtx.summary.dueTomorrow,
            overdueCount: aiCtx.summary.overdue,
            shopName: aiCtx.shop,
          },
          shopOpen: data.shopOpen !== false,
        }
      : data;

    const reply = buildAssistantReply(query, replyData, reqLang, cfg);
    const ruleExtras = buildRuleActionAndChips(reply, query, reply.lang, role);
    let source = 'rules';
    let model = null;
    let spokenText = reply.spokenText;
    let ttsText = '';
    let action = sanitizeAssistantAction(ruleExtras.action, aiCtx, role);
    let actions = action && action.type !== 'none' ? [action] : [];
    let quickReplies = ruleExtras.quickReplies;
    let aiFallbackReason = null;

    if (role === 'staff' && (reply.intent === 'today_summary' || reply.intent === 'customer_balance')) {
      spokenText = reply.lang === 'en'
        ? 'Sales totals and balances are visible to the owner only. You can ask about order stages and deliveries.'
        : 'விற்பனை மற்றும் பாக்கி விவரங்கள் ஓனருக்கு மட்டுமே தெரியும். ஆர்டர் நிலை மற்றும் டெலிவரி பற்றி கேட்கலாம்.';
    }

    if (aiEnabled && useAI) {
      try {
        const aiRes = await callGeminiBackend({
          query,
          lang: reqLang,
          assistantName,
          context: aiCtx,
          history,
          apiKey: GEMINI_API_KEY,
          models: GEMINI_MODELS,
          fetchImpl: aiFetch,
          timeoutMs: geminiTimeoutMs,
        });
        if (aiRes && aiRes.text) {
          source = 'gemini';
          model = aiRes.model;
          spokenText = aiRes.text;
          ttsText = aiRes.ttsText || '';
          const aiActions = sanitizeAssistantActions(aiRes.actions, aiRes.action, aiCtx, role);
          if (aiActions.length) {
            actions = aiActions;
            action = aiActions[0];
          } else if (aiRes.structured) {
            // Gemini intentionally returned structured JSON with no action (pure Q&A / general knowledge):
            // never leak stale local rule-fallback actions (e.g., send_whatsapp / open_page)!
            actions = [];
            action = { type: 'none' };
          }
          if (Array.isArray(aiRes.quickReplies) && aiRes.quickReplies.length) {
            quickReplies = aiRes.quickReplies;
          }
        }
      } catch (err) {
        aiFallbackReason = sanitizeAiError(err?.message || String(err), GEMINI_API_KEY);
        console.warn(`[assistant] gemini fallback (${id}): ${aiFallbackReason}`);
      }
    }

    let inlineAudio = null;
    let ttsFallbackReason = null;
    const textForTts = (ttsText && ttsText.length <= MAX_INLINE_AUDIO_CHARS)
      ? ttsText
      : spokenText;
    if (includeAudio && textForTts && textForTts.length <= MAX_INLINE_AUDIO_CHARS) {
      try {
        const ttsOut = await synthesizeNaturalVoice({
          text: textForTts,
          lang: reqLang || reply.lang || 'ta',
          voice: reqVoice,
          apiKey: GEMINI_API_KEY,
          preferGemini: true,
          fetchImpl: aiFetch,
          timeoutMs: 8500,
        });
        if (ttsOut && ttsOut.buffer && ttsOut.buffer.length > 0 && ttsOut.buffer.length <= MAX_INLINE_AUDIO_BYTES) {
          inlineAudio = {
            audioBase64: ttsOut.buffer.toString('base64'),
            audioContentType: ttsOut.contentType,
            ttsProvider: ttsOut.provider,
          };
        } else if (ttsOut && ttsOut.buffer && ttsOut.buffer.length > MAX_INLINE_AUDIO_BYTES) {
          ttsFallbackReason = `inline audio too large (${ttsOut.buffer.length} bytes)`;
          console.warn(`[assistant] inline tts skipped (${id}): ${ttsFallbackReason}`);
        }
      } catch (ttsErr) {
        ttsFallbackReason = sanitizeAiError(ttsErr?.message || String(ttsErr), GEMINI_API_KEY);
        console.warn(`[assistant] inline tts failed (${id}): ${ttsFallbackReason}`);
      }
    }

    res.json({
      ok: true,
      shopId: id,
      version: GATEWAY_VERSION,
      aiEnabled,
      source,
      role,
      ...(model ? { model } : {}),
      ...(aiFallbackReason ? { aiFallbackReason } : {}),
      ...(ttsFallbackReason ? { ttsFallbackReason } : {}),
      intent: reply.intent,
      lang: reply.lang,
      customer: role === 'owner' ? reply.customer : (reply.customer ? { name: reply.customer.name, phone: '', balance: 0 } : null),
      orders: Array.isArray(reply.orders) ? reply.orders.slice(0, maxOrders) : [],
      summary: role === 'owner' ? reply.summary : null,
      deepLink: reply.deepLink,
      spokenText,
      ...(ttsText ? { ttsText } : {}),
      action,
      actions,
      quickReplies,
      ...(inlineAudio || {}),
    });
  });

  // Vision Order Slip / Design Screenshot Scanner (stateless, zero server image retention)
  app.post('/wa/:shopId/assistant/vision-order', requireAuth, assistantLimiter, visionJson, async (req, res) => {
    if (!aiEnabled) {
      return res.status(503).json({ ok: false, error: 'Gemini AI not configured on server' });
    }
    try {
      const b = req.body || {};
      const imageBase64 = typeof b.imageBase64 === 'string' ? b.imageBase64 : '';
      const mimeType = typeof b.mimeType === 'string' ? b.mimeType : 'image/jpeg';
      const lang = typeof b.lang === 'string' ? b.lang.trim().toLowerCase() : 'ta';
      if (!imageBase64.trim()) return res.status(400).json({ ok: false, error: 'imageBase64 required' });
      const out = await callGeminiVisionOrder({
        imageBase64,
        mimeType,
        lang,
        apiKey: GEMINI_API_KEY,
        models: GEMINI_MODELS,
        fetchImpl: aiFetch,
        timeoutMs: 12000,
      });
      return res.json({ ok: true, version: GATEWAY_VERSION, draft: out.draft, model: out.model });
    } catch (err) {
      const safeMsg = sanitizeAiError(err?.message || String(err), GEMINI_API_KEY);
      return res.status(400).json({ ok: false, error: safeMsg });
    }
  });

  // Real Natural Human Voice TTS endpoint (Gemini Neural 'Aoede' -> Free Natural MP3 fallback)
  app.post('/wa/:shopId/assistant/tts', requireAuth, assistantLimiter, async (req, res) => {
    try {
      const b = req.body || {};
      const text = typeof b.text === 'string' ? b.text.trim() : '';
      if (!text) return res.status(400).json({ ok: false, error: 'text required' });
      if (text.length > 600) return res.status(400).json({ ok: false, error: 'text too long' });
      const lang = typeof b.lang === 'string' ? b.lang.trim().toLowerCase() : 'ta';
      const voice = normalizeTtsVoice(b.voice);
      const audio = await synthesizeNaturalVoice({
        text,
        lang,
        voice,
        apiKey: GEMINI_API_KEY,
        fetchImpl: aiFetch,
      });
      res.setHeader('Content-Type', audio.contentType);
      res.setHeader('X-TTS-Provider', audio.provider);
      res.setHeader('Cache-Control', 'no-store');
      return res.send(audio.buffer);
    } catch (err) {
      const safeMsg = sanitizeAiError(err?.message || String(err), GEMINI_API_KEY);
      return res.status(502).json({ ok: false, error: safeMsg });
    }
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
        vaultKeyMismatchShops: [...cloudVault.vaultKeyMismatch],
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
      prewarmTtsCache(resolveGeminiApiKey(process.env).key).catch(() => {});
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

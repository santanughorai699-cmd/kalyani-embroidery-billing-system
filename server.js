const path = require('path');
const fs = require('fs');
const express = require('express');
const helmet = require('helmet');
const compression = require('compression');
const crypto = require('crypto');
const { createClient } = require('@libsql/client');
const sec = require('./security');

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

const PORT = Number(process.env.PORT) || 8000;
const IS_PROD = process.env.NODE_ENV === 'production';

const APP_SECRET = (() => {
  const configured = process.env.APP_SECRET;
  if (configured && configured.length >= 32) return configured;
  if (IS_PROD) {
    console.error('FATAL: APP_SECRET must be set to at least 32 characters in production');
    process.exit(1);
  }
  console.warn('[WARN] APP_SECRET not set; using ephemeral secret (sessions will reset on restart)');
  return crypto.randomBytes(32).toString('hex');
})();

const RAW_ORIGINS = (process.env.ALLOWED_ORIGINS || '').trim();
const ALLOWED_ORIGINS = new Set(
  (RAW_ORIGINS || 'http://localhost:8000,http://127.0.0.1:8000')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean)
);
const ALLOW_ANY_ORIGIN = !IS_PROD && !RAW_ORIGINS;

const SEED_ADMIN_ID = (process.env.ADMIN_USER_ID || 'admin').trim().toLowerCase();
const SEED_ADMIN_NAME = (process.env.ADMIN_NAME || 'Administrator').trim();
const SEED_ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const SEED_ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';

const SESSION_TTL_MS = 12 * HOUR;
const IDLE_TTL_MS = 2 * HOUR;
const OTP_TTL_MS = 10 * MINUTE;
const OTP_RESEND_COOLDOWN_MS = 60_000;
const OTP_MAX_ATTEMPTS = 5;
const MIN_PASSWORD = 8;
const MAX_PASSWORD = 128;

const RESEND_API_KEY = (process.env.RESEND_API_KEY || '').trim();
const RESEND_FROM = (process.env.RESEND_FROM || 'onboarding@resend.dev').trim();
const SMTP_HOST = (process.env.SMTP_HOST || '').trim();
const SMTP_PORT = Number(process.env.SMTP_PORT) || 587;
const SMTP_USER = (process.env.SMTP_USER || '').trim();
const SMTP_PASS = process.env.SMTP_PASS || '';
const SMTP_FROM = (process.env.SMTP_FROM || SMTP_USER).trim();
const UPI_ID = (process.env.UPI_ID || '').trim();
const UPI_MERCHANT_NAME = (process.env.UPI_MERCHANT_NAME || 'Kalyani Embroidery').trim();
const MAIL_ENABLED = Boolean(RESEND_API_KEY || (SMTP_HOST && SMTP_USER && SMTP_PASS));

let mailer = null;
function getMailer() {
  if (mailer) return mailer;
  const nodemailer = require('nodemailer');
  mailer = nodemailer.createTransport({
    host: SMTP_HOST,
    port: SMTP_PORT,
    secure: SMTP_PORT === 465,
    auth: { user: SMTP_USER, pass: SMTP_PASS },
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 15_000,
  });
  return mailer;
}

if (!MAIL_ENABLED) {
  console.warn('[WARN] Email is not configured (set RESEND_API_KEY, or SMTP_HOST/SMTP_USER/SMTP_PASS) — password reset emails cannot be sent');
}

const LIMITS = {
  account: { max: 5, windowMs: 15 * MINUTE, lockMs: 15 * MINUTE },
  ip: { max: 20, windowMs: 15 * MINUTE, lockMs: 15 * MINUTE },
  otpSend: { max: 3, windowMs: HOUR, lockMs: HOUR },
  otpSendIp: { max: 10, windowMs: HOUR, lockMs: HOUR },
  otpVerify: { max: 5, windowMs: 15 * MINUTE, lockMs: 30 * MINUTE },
  otpVerifyIp: { max: 20, windowMs: 15 * MINUTE, lockMs: 30 * MINUTE },
  publicTrackIp: { max: 30, windowMs: 15 * MINUTE, lockMs: 15 * MINUTE },
};

const DUMMY_HASH = 'scrypt$00000000000000000000000000000000$000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000';

const normUserId = (v) => String(v ?? '').trim().toLowerCase();
const isValidUserId = (v) => /^[a-z0-9_]{2,32}$/.test(v);
const isValidEmail = (v) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v) && v.length <= 254;
const isValidLoginIdentifier = (v) => isValidUserId(v) || isValidEmail(v);
const isValidPassword = (v) => typeof v === 'string' && v.length >= MIN_PASSWORD && v.length <= MAX_PASSWORD;
const isValidName = (v) => typeof v === 'string' && /^[a-zA-Z\s]{1,80}$/.test(v.trim());
const isValidPhone = (v) => typeof v === 'string' && /^[0-9]{10}$/.test(v.trim());
const isValidOptionalPhone = (v) => v === '' || isValidPhone(v);
const isValidDesignation = (v) => typeof v === 'string' && v.trim().length <= 80;
const isValidDeliveryDate = (v) => {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const [y, m, d] = v.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
};
const isValidItem = (v) => typeof v === 'string' && v.trim().length <= 200;
const cleanBillNo = (v) => String(v ?? '').trim().slice(0, 50);

const TRACK_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function generateTrackingCode(length = 6) {
  const bytes = crypto.randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += TRACK_CODE_ALPHABET[bytes[i] % TRACK_CODE_ALPHABET.length];
  }
  return out;
}

const DEFAULT_MEASUREMENT_FIELDS = [
  'ঝুল', 'ছাতি', 'পে', 'কোমর', 'পুট', 'হাতা', 'মহরী', 'মহড়া', 'সামনে', 'পিছনে', 'কছ',
];
const LEGACY_COMBINED_MEASUREMENT = 'পিছনে (কছ)';

function parseMeasurements(raw) {
  if (!raw) return {};
  try {
    const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const out = {};
    for (const [k, v] of Object.entries(parsed)) {
      const key = String(k ?? '').trim().slice(0, 40);
      if (key) out[key] = String(v ?? '').trim().slice(0, 40);
    }
    if (out[LEGACY_COMBINED_MEASUREMENT] && !out['পিছনে'] && !out['কছ']) {
      out['পিছনে'] = out[LEGACY_COMBINED_MEASUREMENT];
    }
    delete out[LEGACY_COMBINED_MEASUREMENT];
    return out;
  } catch {
    return {};
  }
}

function serializeMeasurements(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return JSON.stringify(Object.fromEntries(DEFAULT_MEASUREMENT_FIELDS.map((f) => [f, ''])));
  }
  const entries = Object.entries(input).slice(0, 30);
  const out = {};
  for (const [k, v] of entries) {
    const key = String(k ?? '').trim().slice(0, 40);
    if (!key || key === LEGACY_COMBINED_MEASUREMENT) continue;
    out[key] = String(v ?? '').trim().slice(0, 40);
  }
  return JSON.stringify(out);
}

// --- Database (Turso / libSQL, with local SQLite file fallback for dev) ---
const DB_URL = (() => {
  if (process.env.TURSO_DATABASE_URL) return process.env.TURSO_DATABASE_URL.trim();
  const dataDir = path.join(__dirname, 'data');
  fs.mkdirSync(dataDir, { recursive: true });
  return `file:${path.join(dataDir, 'billing.db')}`;
})();
const db = createClient({
  url: DB_URL,
  authToken: process.env.TURSO_AUTH_TOKEN ? process.env.TURSO_AUTH_TOKEN.trim() : undefined,
});

const dbGet = async (sql, args = []) => (await db.execute({ sql, args })).rows[0];
const dbAll = async (sql, args = []) => (await db.execute({ sql, args })).rows;
const dbRun = (sql, args = []) => db.execute({ sql, args });
const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

async function initDb() {
  await db.executeMultiple(`
    CREATE TABLE IF NOT EXISTS users (
      user_id TEXT PRIMARY KEY,
      password TEXT NOT NULL,
      role TEXT NOT NULL,
      name TEXT NOT NULL,
      email TEXT NOT NULL DEFAULT '',
      phone TEXT NOT NULL DEFAULT '',
      designation TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS bills (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      phone TEXT NOT NULL,
      billNo TEXT NOT NULL,
      item TEXT NOT NULL DEFAULT '',
      delivery_date TEXT NOT NULL DEFAULT '',
      delivery_alert_accepted INTEGER NOT NULL DEFAULT 0,
      delivery_remind_on TEXT NOT NULL DEFAULT '',
      measurements TEXT NOT NULL DEFAULT '{}',
      amount REAL NOT NULL,
      down REAL NOT NULL,
      pending REAL NOT NULL,
      created_at TEXT NOT NULL,
      created_by TEXT NOT NULL,
      assigned_to TEXT NOT NULL DEFAULT '',
      assigned_to_name TEXT NOT NULL DEFAULT '',
      work_status TEXT NOT NULL DEFAULT 'received',
      work_completed_by TEXT NOT NULL DEFAULT '',
      work_completed_by_name TEXT NOT NULL DEFAULT '',
      work_completed_at TEXT NOT NULL DEFAULT '',
      work_change_requested_to TEXT NOT NULL DEFAULT '',
      work_change_requested_to_name TEXT NOT NULL DEFAULT '',
      work_change_requested_by TEXT NOT NULL DEFAULT '',
      work_change_requested_by_name TEXT NOT NULL DEFAULT '',
      work_change_requested_at TEXT NOT NULL DEFAULT '',
      tracking_code TEXT NOT NULL DEFAULT '',
      ready_whatsapp_sent INTEGER NOT NULL DEFAULT 0,
      last_payment_method TEXT NOT NULL DEFAULT '',
      last_payment_ref TEXT NOT NULL DEFAULT '',
      last_payment_at TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      role TEXT NOT NULL,
      name TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      last_seen INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    CREATE TABLE IF NOT EXISTS rate_limits (
      bucket TEXT PRIMARY KEY,
      count INTEGER NOT NULL,
      window_start INTEGER NOT NULL,
      locked_until INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS otp_codes (
      user_id TEXT PRIMARY KEY,
      code_hash TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      attempts INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS work_activity (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      bill_id INTEGER NOT NULL,
      bill_no TEXT NOT NULL DEFAULT '',
      customer_name TEXT NOT NULL DEFAULT '',
      event_type TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      actor_name TEXT NOT NULL,
      target_worker_id TEXT NOT NULL DEFAULT '',
      target_worker_name TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_work_activity_created_at ON work_activity(created_at);
  `);

  const userCols = new Set((await dbAll('PRAGMA table_info(users)')).map((c) => c.name));
  if (!userCols.has('email')) {
    await dbRun("ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''");
  }
  if (!userCols.has('phone')) {
    await dbRun("ALTER TABLE users ADD COLUMN phone TEXT NOT NULL DEFAULT ''");
  }
  if (!userCols.has('designation')) {
    await dbRun("ALTER TABLE users ADD COLUMN designation TEXT NOT NULL DEFAULT ''");
  }

  const billCols = new Set((await dbAll('PRAGMA table_info(bills)')).map((c) => c.name));
  const missingBillCols = [
    ['item', "TEXT NOT NULL DEFAULT ''"],
    ['delivery_date', "TEXT NOT NULL DEFAULT ''"],
    ['delivery_alert_accepted', 'INTEGER NOT NULL DEFAULT 0'],
    ['delivery_remind_on', "TEXT NOT NULL DEFAULT ''"],
    ['measurements', "TEXT NOT NULL DEFAULT '{}'"],
    ['assigned_to', "TEXT NOT NULL DEFAULT ''"],
    ['assigned_to_name', "TEXT NOT NULL DEFAULT ''"],
    ['work_status', "TEXT NOT NULL DEFAULT 'received'"],
    ['work_completed_by', "TEXT NOT NULL DEFAULT ''"],
    ['work_completed_by_name', "TEXT NOT NULL DEFAULT ''"],
    ['work_completed_at', "TEXT NOT NULL DEFAULT ''"],
    ['work_change_requested_to', "TEXT NOT NULL DEFAULT ''"],
    ['work_change_requested_to_name', "TEXT NOT NULL DEFAULT ''"],
    ['work_change_requested_by', "TEXT NOT NULL DEFAULT ''"],
    ['work_change_requested_by_name', "TEXT NOT NULL DEFAULT ''"],
    ['work_change_requested_at', "TEXT NOT NULL DEFAULT ''"],
    ['tracking_code', "TEXT NOT NULL DEFAULT ''"],
    ['ready_whatsapp_sent', 'INTEGER NOT NULL DEFAULT 0'],
    ['last_payment_method', "TEXT NOT NULL DEFAULT ''"],
    ['last_payment_ref', "TEXT NOT NULL DEFAULT ''"],
    ['last_payment_at', "TEXT NOT NULL DEFAULT ''"],
  ];
  for (const [col, def] of missingBillCols) {
    if (!billCols.has(col)) {
      await dbRun(`ALTER TABLE bills ADD COLUMN ${col} ${def}`);
    }
  }

  await dbRun(
    "UPDATE bills SET work_status = 'completed' WHERE work_completed_by != '' AND (work_status IS NULL OR work_status = '' OR work_status = 'received')"
  );
  await dbRun(
    "UPDATE bills SET work_status = 'in_progress' WHERE work_completed_by = '' AND assigned_to != '' AND (work_status IS NULL OR work_status = '' OR work_status = 'received')"
  );

  const missingCodeRows = await dbAll("SELECT id FROM bills WHERE tracking_code IS NULL OR tracking_code = ''");
  for (const r of missingCodeRows) {
    await dbRun('UPDATE bills SET tracking_code = ? WHERE id = ?', [generateTrackingCode(), Number(r.id)]);
  }
}

async function seedAdmin() {
  const existing = await dbGet('SELECT COUNT(*) AS n FROM users');
  if (Number(existing.n) > 0) return;

  if (!isValidUserId(SEED_ADMIN_ID)) {
    console.error('FATAL: ADMIN_USER_ID must be 2–32 characters (letters, numbers, underscore)');
    process.exit(1);
  }
  if (!isValidPassword(SEED_ADMIN_PASSWORD)) {
    console.error('FATAL: database has no users; set ADMIN_PASSWORD (min 8 chars) to bootstrap the initial owner');
    process.exit(1);
  }
  await dbRun(
    'INSERT INTO users (user_id, password, role, name, email, phone, designation, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    [
      SEED_ADMIN_ID,
      await sec.hashPassword(SEED_ADMIN_PASSWORD),
      'owner',
      SEED_ADMIN_NAME || 'Administrator',
      isValidEmail(SEED_ADMIN_EMAIL) ? SEED_ADMIN_EMAIL : '',
      '',
      'Owner / Founder',
      new Date().toISOString(),
    ]
  );
  console.log(`[INIT] Created initial owner "${SEED_ADMIN_ID}"`);
}

async function promoteInitialOwner() {
  const existingOwner = await dbGet("SELECT user_id FROM users WHERE role = 'owner' LIMIT 1");
  if (existingOwner) return;
  const preferredAdmin = isValidUserId(SEED_ADMIN_ID)
    ? await dbGet("SELECT user_id FROM users WHERE user_id = ? AND role = 'admin'", [SEED_ADMIN_ID])
    : null;
  const firstAdmin = preferredAdmin || await dbGet("SELECT user_id FROM users WHERE role = 'admin' ORDER BY created_at ASC, user_id ASC LIMIT 1");
  if (!firstAdmin) return;
  await dbRun("UPDATE users SET role = 'owner' WHERE user_id = ?", [firstAdmin.user_id]);
  await revokeSessions(firstAdmin.user_id);
  console.log(`[INIT] Promoted "${firstAdmin.user_id}" to owner`);
}

function getWorkDate(iso = new Date().toISOString()) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso.slice(0, 10);
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Kolkata',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(date);
}

async function logWorkActivity({
  billId,
  billNo = '',
  customerName = '',
  eventType,
  actorId,
  actorName,
  targetWorkerId = '',
  targetWorkerName = '',
}) {
  await dbRun(
    `INSERT INTO work_activity
       (bill_id, bill_no, customer_name, event_type, actor_id, actor_name, target_worker_id, target_worker_name, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      Number(billId) || 0,
      String(billNo || ''),
      String(customerName || ''),
      eventType,
      actorId,
      actorName,
      targetWorkerId,
      targetWorkerName,
      new Date().toISOString(),
    ]
  );
}

// --- Rate limiting ---
async function lockedForMs(bucket) {
  const row = await dbGet('SELECT locked_until FROM rate_limits WHERE bucket = ?', [bucket]);
  if (!row) return 0;
  const rem = Number(row.locked_until) - Date.now();
  return rem > 0 ? rem : 0;
}

async function recordFailure(bucket, limit) {
  const now = Date.now();
  const row = await dbGet('SELECT count, window_start, locked_until FROM rate_limits WHERE bucket = ?', [bucket]);
  if (!row || now - Number(row.window_start) > limit.windowMs) {
    const lockedUntil = limit.max <= 1 ? now + limit.lockMs : 0;
    await dbRun('INSERT OR REPLACE INTO rate_limits (bucket, count, window_start, locked_until) VALUES (?, 1, ?, ?)', [bucket, now, lockedUntil]);
    return;
  }
  const count = Number(row.count) + 1;
  const lockedUntil = count >= limit.max ? now + limit.lockMs : Number(row.locked_until);
  await dbRun('UPDATE rate_limits SET count = ?, locked_until = ? WHERE bucket = ?', [count, lockedUntil, bucket]);
}

const clearFailures = (bucket) => dbRun('DELETE FROM rate_limits WHERE bucket = ?', [bucket]);

function sendTooMany(res, waitMs) {
  const secs = Math.max(1, Math.ceil(waitMs / 1000));
  res.set('Retry-After', String(secs));
  return res.status(429).json({ detail: `Too many attempts. Try again in ${secs}s.` });
}

async function anyLocked(buckets) {
  let maxWait = 0;
  for (const b of buckets) {
    const w = await lockedForMs(b);
    if (w > maxWait) maxWait = w;
  }
  return maxWait;
}

function clientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim().slice(0, 64);
  }
  return String(req.ip || req.socket?.remoteAddress || 'unknown').slice(0, 64);
}

// --- Sessions ---
async function createSession(user) {
  const token = sec.generateToken();
  const now = Date.now();
  await dbRun(
    'INSERT INTO sessions (token_hash, user_id, role, name, created_at, expires_at, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?)',
    [sec.hashToken(token), user.user_id, user.role, user.name, now, now + SESSION_TTL_MS, now]
  );
  return token;
}

const revokeSessions = (userId) => dbRun('DELETE FROM sessions WHERE user_id = ?', [userId]);

async function purgeExpired() {
  const now = Date.now();
  await dbRun('DELETE FROM sessions WHERE expires_at < ? OR last_seen < ?', [now, now - IDLE_TTL_MS]);
  await dbRun('DELETE FROM otp_codes WHERE expires_at < ?', [now]);
  await dbRun('DELETE FROM rate_limits WHERE locked_until < ? AND window_start < ?', [now, now - HOUR]);
  await dbRun('DELETE FROM work_activity WHERE created_at < ?', [new Date(now - 30 * DAY).toISOString()]);
}

// --- Email (OTP) ---
async function sendOtpEmail(to, name, otp) {
  const subject = 'Kalyani Embroidery — Password Reset Code';
  const text = [
    `Hello ${name || 'there'},`,
    '',
    `Your password reset verification code is: ${otp}`,
    '',
    'This code expires in 10 minutes. If you did not request a password reset, you can ignore this email.',
  ].join('\n');

  if (RESEND_API_KEY) {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${RESEND_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ from: RESEND_FROM, to: [to], subject, text }),
    });
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      throw new Error(`Resend API ${res.status}: ${body.slice(0, 200)}`);
    }
    return;
  }

  if (!MAIL_ENABLED) throw new Error('Email is not configured');
  await getMailer().sendMail({ from: SMTP_FROM, to, subject, text });
}

// --- Express app ---
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false,
  referrerPolicy: { policy: 'no-referrer' },
}));
app.use(compression());
app.use(express.json({ limit: '64kb' }));

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && (ALLOW_ANY_ORIGIN || ALLOWED_ORIGINS.has(origin))) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

async function requireAuth(req, res, next) {
  try {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    if (!token) return res.status(401).json({ detail: 'Not authenticated' });

    const hash = sec.hashToken(token);
    const session = await dbGet('SELECT * FROM sessions WHERE token_hash = ?', [hash]);
    const now = Date.now();
    if (!session || Number(session.expires_at) < now || now - Number(session.last_seen) > IDLE_TTL_MS) {
      if (session) await dbRun('DELETE FROM sessions WHERE token_hash = ?', [hash]);
      return res.status(401).json({ detail: 'Session expired. Please sign in again.' });
    }
    await dbRun('UPDATE sessions SET last_seen = ? WHERE token_hash = ?', [now, hash]);
    req.user = { user_id: session.user_id, role: session.role, name: session.name };
    req.tokenHash = hash;
    next();
  } catch (err) {
    next(err);
  }
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin' && req.user.role !== 'owner') {
    return res.status(403).json({ detail: 'Admin access required' });
  }
  next();
}

function requireOwner(req, res, next) {
  if (req.user.role !== 'owner') {
    return res.status(403).json({ detail: 'Owner access required' });
  }
  next();
}

function toBillPayload(row) {
  const workStatus = row.work_completed_by
    ? 'completed'
    : (row.work_status === 'in_progress' || row.assigned_to ? 'in_progress' : 'received');
  return {
    id: Number(row.id),
    name: row.name,
    phone: row.phone,
    billNo: row.billNo,
    item: row.item || '',
    delivery_date: row.delivery_date || '',
    delivery_alert_accepted: Number(row.delivery_alert_accepted || 0),
    delivery_remind_on: row.delivery_remind_on || '',
    measurements: parseMeasurements(row.measurements),
    amount: Number(row.amount),
    down: Number(row.down),
    pending: Number(row.pending),
    created_at: row.created_at,
    created_by: row.created_by,
    assigned_to: row.assigned_to || '',
    assigned_to_name: row.assigned_to_name || '',
    work_status: workStatus,
    work_completed_by: row.work_completed_by || '',
    work_completed_by_name: row.work_completed_by_name || '',
    work_completed_at: row.work_completed_at || '',
    work_change_requested_to: row.work_change_requested_to || '',
    work_change_requested_to_name: row.work_change_requested_to_name || '',
    work_change_requested_by: row.work_change_requested_by || '',
    work_change_requested_by_name: row.work_change_requested_by_name || '',
    work_change_requested_at: row.work_change_requested_at || '',
    tracking_code: row.tracking_code || '',
    ready_whatsapp_sent: Number(row.ready_whatsapp_sent || 0),
    last_payment_method: row.last_payment_method || '',
    last_payment_ref: row.last_payment_ref || '',
    last_payment_at: row.last_payment_at || '',
  };
}

function toPublicTrackPayload(row) {
  const workStatus = row.work_completed_by
    ? 'completed'
    : (row.work_status === 'in_progress' || row.assigned_to ? 'in_progress' : 'received');
  return {
    billNo: row.billNo,
    name: row.name,
    item: row.item || '',
    delivery_date: row.delivery_date || '',
    amount: Number(row.amount),
    down: Number(row.down),
    pending: Number(row.pending),
    created_at: row.created_at,
    work_status: workStatus,
    assigned_to_name: row.assigned_to_name || '',
    work_completed_by_name: row.work_completed_by_name || '',
    work_completed_at: row.work_completed_at || '',
    upi_id: UPI_ID,
    merchant_name: UPI_MERCHANT_NAME,
    last_payment_method: row.last_payment_method || '',
    last_payment_ref: row.last_payment_ref || '',
    last_payment_at: row.last_payment_at || '',
    pending_verification: row.last_payment_method === 'UTR_PENDING' && Number(row.pending) > 0,
  };
}

// --- Public Customer Bill Tracking ---
app.post('/api/public/track', ah(async (req, res) => {
  const ip = clientIp(req);
  const ipKey = `pub-track:${ip}`;
  const locked = await lockedForMs(ipKey);
  if (locked) return sendTooMany(res, locked);

  const billNo = cleanBillNo(req.body.billNo);
  const code = String(req.body.code ?? '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');

  if (!billNo || !/^[A-Z0-9]{4,12}$/.test(code)) {
    await recordFailure(ipKey, LIMITS.publicTrackIp);
    return res.status(400).json({ detail: 'Enter a valid Bill Number and Unique Code.' });
  }

  const bill = await dbGet(
    'SELECT * FROM bills WHERE LOWER(TRIM(billNo)) = LOWER(?) AND UPPER(TRIM(tracking_code)) = ?',
    [billNo, code]
  );

  if (!bill) {
    await recordFailure(ipKey, LIMITS.publicTrackIp);
    return res.status(404).json({ detail: 'No bill found matching this Bill Number and Unique Code.' });
  }

  await clearFailures(ipKey);
  res.json(toPublicTrackPayload(bill));
}));

// --- Public Customer UPI UTR Submission ---
app.post('/api/public/submit-utr', ah(async (req, res) => {
  const ip = clientIp(req);
  const ipKey = `pub-track:${ip}`;
  const locked = await lockedForMs(ipKey);
  if (locked) return sendTooMany(res, locked);

  const billNo = cleanBillNo(req.body.billNo);
  const code = String(req.body.code ?? '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
  const utr = String(req.body.utr ?? '').trim().replace(/\s+/g, '');

  if (!billNo || !/^[A-Z0-9]{4,12}$/.test(code)) {
    await recordFailure(ipKey, LIMITS.publicTrackIp);
    return res.status(400).json({ detail: 'Invalid Bill Number or Unique Code.' });
  }
  if (!/^[A-Za-z0-9]{10,22}$/.test(utr)) {
    return res.status(400).json({ detail: 'Valid 12-digit UPI UTR / Transaction ID দিন (10-22 characters)।' });
  }

  const bill = await dbGet(
    'SELECT * FROM bills WHERE LOWER(TRIM(billNo)) = LOWER(?) AND UPPER(TRIM(tracking_code)) = ?',
    [billNo, code]
  );
  if (!bill) {
    await recordFailure(ipKey, LIMITS.publicTrackIp);
    return res.status(404).json({ detail: 'Bill not found.' });
  }

  const pendingNow = Math.max(0, Number(bill.pending) || 0);
  if (pendingNow <= 0) {
    return res.json(toPublicTrackPayload(bill));
  }

  const nowIso = new Date().toISOString();
  await dbRun(
    'UPDATE bills SET last_payment_method = ?, last_payment_ref = ?, last_payment_at = ? WHERE id = ?',
    ['UTR_PENDING', utr, nowIso, Number(bill.id)]
  );

  await logWorkActivity({
    billId: Number(bill.id),
    billNo: bill.billNo,
    customerName: bill.name,
    eventType: 'utr_submitted',
    actorId: 'customer',
    actorName: bill.name,
    targetWorkerId: '',
    targetWorkerName: `UTR: ${utr} (₹${pendingNow})`,
  });

  await clearFailures(ipKey);
  res.json({
    ok: true,
    utr,
    message: 'UTR জমা হয়েছে। দোকান থেকে পেমেন্ট যাচাই করার পর স্ট্যাটাস Payment Done দেখাবে।',
  });
}));

// --- Auth (Supports BOTH Username / User ID and Email) ---
async function finishLogin(res, user) {
  const token = await createSession(user);
  return res.json({
    token,
    user_id: user.user_id,
    role: user.role,
    name: user.name,
    email: user.email || '',
    phone: user.phone || '',
    designation: user.designation || '',
  });
}

app.post('/api/login', ah(async (req, res) => {
  const identifier = normUserId(req.body.identifier ?? req.body.user_id ?? req.body.email ?? req.body.username);
  const password = String(req.body.password ?? '');
  const ip = clientIp(req);

  const locked = await anyLocked([`acct:${identifier}`, `ip:${ip}`]);
  if (locked) return sendTooMany(res, locked);

  let user;
  if (isValidUserId(identifier)) {
    user = await dbGet('SELECT * FROM users WHERE LOWER(TRIM(user_id)) = ?', [identifier]);
  } else if (isValidEmail(identifier)) {
    user = await dbGet('SELECT * FROM users WHERE LOWER(TRIM(email)) = ?', [identifier]);
  }

  const acctKey = user ? `acct:${user.user_id}` : `acct:${identifier}`;
  if (user && acctKey !== `acct:${identifier}`) {
    const userLocked = await lockedForMs(acctKey);
    if (userLocked) return sendTooMany(res, userLocked);
  }

  const passwordOk = await sec.verifyPassword(password, user ? user.password : DUMMY_HASH);

  if (!user || !passwordOk) {
    await recordFailure(acctKey, LIMITS.account);
    await recordFailure(`ip:${ip}`, LIMITS.ip);
    return res.status(401).json({ detail: 'Invalid Username / Email or Password' });
  }

  await clearFailures(acctKey);
  await clearFailures(`acct:${identifier}`);

  if (!user.password.startsWith('scrypt$')) {
    await dbRun('UPDATE users SET password = ? WHERE user_id = ?', [
      await sec.hashPassword(password),
      user.user_id,
    ]);
  }

  return finishLogin(res, user);
}));

app.post('/api/logout', requireAuth, ah(async (req, res) => {
  await dbRun('DELETE FROM sessions WHERE token_hash = ?', [req.tokenHash]);
  res.json({ ok: true });
}));

app.post('/api/logout-all', requireAuth, ah(async (req, res) => {
  await revokeSessions(req.user.user_id);
  res.json({ ok: true });
}));

app.get('/api/me', requireAuth, ah(async (req, res) => {
  const row = await dbGet('SELECT user_id, role, name, email, phone, designation FROM users WHERE user_id = ?', [req.user.user_id]);
  if (!row) return res.status(404).json({ detail: 'User not found' });
  res.json({
    user_id: row.user_id,
    role: row.role,
    name: row.name,
    email: row.email || '',
    phone: row.phone || '',
    designation: row.designation || '',
  });
}));

app.put('/api/me/profile', requireAuth, ah(async (req, res) => {
  const name = String(req.body.name ?? '').trim();
  const email = String(req.body.email ?? '').trim().toLowerCase();
  const phone = String(req.body.phone ?? '').trim();
  const designation = String(req.body.designation ?? '').trim();
  const currentPassword = String(req.body.currentPassword ?? '');

  if (!isValidName(name)) {
    return res.status(400).json({ detail: 'Name must contain only letters and spaces (1–80 chars)' });
  }
  if (email && !isValidEmail(email)) {
    return res.status(400).json({ detail: 'Enter a valid email address' });
  }
  if (!isValidOptionalPhone(phone)) {
    return res.status(400).json({ detail: 'Phone must be 10 digits' });
  }
  if (!isValidDesignation(designation)) {
    return res.status(400).json({ detail: 'Designation must be under 80 characters' });
  }

  const existing = await dbGet('SELECT * FROM users WHERE user_id = ?', [req.user.user_id]);
  if (!existing) return res.status(404).json({ detail: 'User not found' });

  if (email) {
    const dupEmail = await dbGet('SELECT user_id FROM users WHERE LOWER(TRIM(email)) = ? AND user_id != ?', [email, req.user.user_id]);
    if (dupEmail) {
      return res.status(409).json({ detail: 'This email is already registered to another account' });
    }
  }

  const emailChanged = email !== String(existing.email || '').trim().toLowerCase();
  if (emailChanged) {
    if (!currentPassword) {
      return res.status(400).json({ detail: 'Current password is required to change your email address' });
    }
    const ok = await sec.verifyPassword(currentPassword, existing.password);
    if (!ok) return res.status(401).json({ detail: 'Current password is incorrect' });
  }

  await dbRun(
    'UPDATE users SET name = ?, email = ?, phone = ?, designation = ? WHERE user_id = ?',
    [name, email, phone, designation, req.user.user_id]
  );
  await dbRun('UPDATE sessions SET name = ? WHERE user_id = ?', [name, req.user.user_id]);

  res.json({
    user_id: req.user.user_id,
    role: existing.role,
    name,
    email,
    phone,
    designation,
  });
}));

app.put('/api/me/password', requireAuth, ah(async (req, res) => {
  const currentPassword = String(req.body.currentPassword ?? '');
  const newPassword = String(req.body.newPassword ?? '');

  if (!currentPassword) {
    return res.status(400).json({ detail: 'Current password is required' });
  }
  if (!isValidPassword(newPassword)) {
    return res.status(400).json({ detail: `New password must be ${MIN_PASSWORD}–${MAX_PASSWORD} characters` });
  }

  const user = await dbGet('SELECT * FROM users WHERE user_id = ?', [req.user.user_id]);
  if (!user) return res.status(404).json({ detail: 'User not found' });

  const valid = await sec.verifyPassword(currentPassword, user.password);
  if (!valid) return res.status(401).json({ detail: 'Current password is incorrect' });

  await dbRun('UPDATE users SET password = ? WHERE user_id = ?', [
    await sec.hashPassword(newPassword),
    req.user.user_id,
  ]);
  await revokeSessions(req.user.user_id);
  const token = await createSession(user);
  res.json({ token, message: 'Password changed successfully. All other devices have been signed out.' });
}));

const GENERIC_OTP_MESSAGE = 'If that account has an email on file, a 6-digit code has been sent.';
const GENERIC_OTP_INVALID = 'Invalid or expired code.';

app.post('/api/forgot-password/send', ah(async (req, res) => {
  const identifier = normUserId(req.body.identifier ?? req.body.user_id);
  if (!isValidLoginIdentifier(identifier)) {
    return res.status(400).json({ detail: 'Enter a valid Username or Email address' });
  }

  const ipKey = `otp-send-ip:${clientIp(req)}`;
  const ipLocked = await lockedForMs(ipKey);
  if (ipLocked) return sendTooMany(res, ipLocked);
  await recordFailure(ipKey, LIMITS.otpSendIp);

  const user = isValidEmail(identifier)
    ? await dbGet('SELECT user_id, name, email FROM users WHERE LOWER(TRIM(email)) = ?', [identifier])
    : await dbGet('SELECT user_id, name, email FROM users WHERE LOWER(TRIM(user_id)) = ?', [identifier]);

  if (user && isValidEmail(user.email || '')) {
    const existing = await dbGet('SELECT created_at FROM otp_codes WHERE user_id = ?', [user.user_id]);
    const cooldownOk = !existing || Date.now() - Number(existing.created_at) >= OTP_RESEND_COOLDOWN_MS;
    const acctKey = `otp-send:${user.user_id}`;
    const acctLocked = await lockedForMs(acctKey);

    if (cooldownOk && acctLocked === 0) {
      await recordFailure(acctKey, LIMITS.otpSend);
      const otp = sec.generateOtp();
      const now = Date.now();
      await dbRun(
        `INSERT INTO otp_codes (user_id, code_hash, expires_at, attempts, created_at) VALUES (?, ?, ?, 0, ?)
         ON CONFLICT(user_id) DO UPDATE SET
           code_hash = excluded.code_hash,
           expires_at = excluded.expires_at,
           attempts = 0,
           created_at = excluded.created_at`,
        [user.user_id, sec.hashOtp(APP_SECRET, user.user_id, otp), now + OTP_TTL_MS, now]
      );
      sendOtpEmail(user.email, user.name, otp).catch((err) =>
        console.error('[OTP] email send failed:', err.message)
      );
    }
  }

  res.json({ message: GENERIC_OTP_MESSAGE });
}));

app.post('/api/forgot-password/reset', ah(async (req, res) => {
  const identifier = normUserId(req.body.identifier ?? req.body.user_id);
  const otp = String(req.body.otp ?? '').trim();
  const password = String(req.body.password ?? '');
  const ip = clientIp(req);

  const locked = await anyLocked([`otp-verify:${identifier}`, `otp-verify-ip:${ip}`]);
  if (locked) return sendTooMany(res, locked);

  if (!isValidPassword(password)) {
    return res.status(400).json({ detail: `Password must be ${MIN_PASSWORD}–${MAX_PASSWORD} characters` });
  }

  const user = isValidEmail(identifier)
    ? await dbGet('SELECT user_id FROM users WHERE LOWER(TRIM(email)) = ?', [identifier])
    : isValidUserId(identifier)
      ? await dbGet('SELECT user_id FROM users WHERE LOWER(TRIM(user_id)) = ?', [identifier])
      : undefined;
  const record = user ? await dbGet('SELECT * FROM otp_codes WHERE user_id = ?', [user.user_id]) : undefined;

  const valid =
    Boolean(user) &&
    Boolean(record) &&
    /^\d{6}$/.test(otp) &&
    Number(record.expires_at) >= Date.now() &&
    Number(record.attempts) < OTP_MAX_ATTEMPTS &&
    sec.otpMatches(APP_SECRET, user.user_id, otp, record.code_hash);

  if (!valid) {
    if (user) {
      await dbRun('UPDATE otp_codes SET attempts = attempts + 1 WHERE user_id = ?', [user.user_id]);
      await recordFailure(`otp-verify:${user.user_id}`, LIMITS.otpVerify);
    }
    await recordFailure(`otp-verify-ip:${ip}`, LIMITS.otpVerifyIp);
    return res.status(400).json({ detail: GENERIC_OTP_INVALID });
  }

  await dbRun('DELETE FROM otp_codes WHERE user_id = ?', [user.user_id]);
  await dbRun('UPDATE users SET password = ? WHERE user_id = ?', [
    await sec.hashPassword(password),
    user.user_id,
  ]);
  await revokeSessions(user.user_id);
  await clearFailures(`otp-verify:${user.user_id}`);
  await clearFailures(`acct:${user.user_id}`);
  res.json({ message: 'Password reset successfully! You can now sign in.' });
}));

// --- Users ---
app.get('/api/users', requireAuth, requireAdmin, ah(async (_req, res) => {
  res.json(await dbAll('SELECT user_id, role, name, email, phone, designation, created_at FROM users ORDER BY created_at ASC'));
}));

app.get('/api/workers', requireAuth, ah(async (_req, res) => {
  res.json(
    await dbAll(
      "SELECT user_id, name, role, designation FROM users WHERE role IN ('employee', 'admin', 'owner') ORDER BY name ASC, user_id ASC"
    )
  );
}));

app.post('/api/users', requireAuth, requireAdmin, ah(async (req, res) => {
  const name = String(req.body.name ?? '').trim();
  const role = req.body.role === 'admin' ? 'admin' : 'employee';
  const password = String(req.body.password ?? '');
  const email = String(req.body.email ?? '').trim().toLowerCase();
  const phone = String(req.body.phone ?? '').trim();
  const designation = String(req.body.designation ?? '').trim();

  if (!isValidName(name)) return res.status(400).json({ detail: 'Name must contain only letters and spaces (1–80 chars)' });
  if (!isValidPassword(password)) return res.status(400).json({ detail: `Password must be ${MIN_PASSWORD}–${MAX_PASSWORD} characters` });
  if (!isValidEmail(email)) return res.status(400).json({ detail: 'Valid email address is required' });
  if (!isValidOptionalPhone(phone)) return res.status(400).json({ detail: 'Phone must be 10 digits' });
  if (!isValidDesignation(designation)) return res.status(400).json({ detail: 'Designation must be under 80 characters' });

  const dupEmail = await dbGet('SELECT user_id FROM users WHERE LOWER(TRIM(email)) = ?', [email]);
  if (dupEmail) return res.status(409).json({ detail: 'This email is already assigned to another user' });

  let userId = normUserId(req.body.user_id);
  if (!userId) {
    const baseLetters = name.toLowerCase().replace(/[^a-z0-9_]/g, '');
    const base = (baseLetters.length >= 2 ? baseLetters : `${baseLetters}user`).slice(0, 24);
    const suffixes = ['', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'm', 'n', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z'];
    for (const suffix of suffixes) {
      const candidate = `${base}${suffix}`;
      if (!isValidUserId(candidate)) continue;
      if (!(await dbGet('SELECT 1 FROM users WHERE user_id = ?', [candidate]))) {
        userId = candidate;
        break;
      }
    }
    while (!userId) {
      const randSuffix = Array.from(crypto.randomBytes(4), (b) => String.fromCharCode(97 + (b % 26))).join('');
      const candidate = `${base.slice(0, 20)}${randSuffix}`;
      if (isValidUserId(candidate) && !(await dbGet('SELECT 1 FROM users WHERE user_id = ?', [candidate]))) {
        userId = candidate;
      }
    }
  }

  if (!isValidUserId(userId)) return res.status(400).json({ detail: 'Username must be 2–32 characters (letters, numbers, underscore)' });
  if (await dbGet('SELECT 1 FROM users WHERE user_id = ?', [userId])) {
    return res.status(409).json({ detail: 'Username already exists' });
  }

  const createdAt = new Date().toISOString();
  await dbRun(
    'INSERT INTO users (user_id, password, role, name, email, phone, designation, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    [userId, await sec.hashPassword(password), role, name, email, phone, designation, createdAt]
  );
  res.status(201).json({ user_id: userId, role, name, email, phone, designation, created_at: createdAt });
}));

app.put('/api/users/:id', requireAuth, requireAdmin, ah(async (req, res) => {
  const id = normUserId(req.params.id);
  const role = req.body.role;
  if (role !== 'admin' && role !== 'employee') return res.status(400).json({ detail: 'Invalid role' });
  if (id === req.user.user_id) return res.status(400).json({ detail: 'You cannot change your own role' });

  const target = await dbGet('SELECT user_id, role FROM users WHERE user_id = ?', [id]);
  if (!target) return res.status(404).json({ detail: 'User not found' });
  if (target.role === 'owner') return res.status(403).json({ detail: 'Owner role cannot be changed' });

  await dbRun('UPDATE users SET role = ? WHERE user_id = ?', [role, id]);
  await revokeSessions(id);
  res.json({ ok: true });
}));

app.put('/api/users/:id/password', requireAuth, requireAdmin, ah(async (req, res) => {
  const id = normUserId(req.params.id);
  const password = String(req.body.password ?? '');
  if (!isValidPassword(password)) return res.status(400).json({ detail: `Password must be ${MIN_PASSWORD}–${MAX_PASSWORD} characters` });

  const target = await dbGet('SELECT user_id, role FROM users WHERE user_id = ?', [id]);
  if (!target) return res.status(404).json({ detail: 'User not found' });
  if (target.role === 'owner' && req.user.role !== 'owner') {
    return res.status(403).json({ detail: 'Only the owner can reset the owner password' });
  }

  await dbRun('UPDATE users SET password = ? WHERE user_id = ?', [await sec.hashPassword(password), id]);
  if (id !== req.user.user_id) await revokeSessions(id);
  res.json({ ok: true });
}));

app.put('/api/users/:id/email', requireAuth, requireAdmin, ah(async (req, res) => {
  const id = normUserId(req.params.id);
  const email = String(req.body.email ?? '').trim().toLowerCase();
  if (!isValidEmail(email)) return res.status(400).json({ detail: 'Enter a valid email address' });

  const target = await dbGet('SELECT user_id, role FROM users WHERE user_id = ?', [id]);
  if (!target) return res.status(404).json({ detail: 'User not found' });
  if (target.role === 'owner' && req.user.role !== 'owner') {
    return res.status(403).json({ detail: 'Only the owner can update the owner email' });
  }

  const dupEmail = await dbGet('SELECT user_id FROM users WHERE LOWER(TRIM(email)) = ? AND user_id != ?', [email, id]);
  if (dupEmail) return res.status(409).json({ detail: 'This email is already assigned to another user' });

  await dbRun('UPDATE users SET email = ? WHERE user_id = ?', [email, id]);
  res.json({ ok: true });
}));

app.delete('/api/users/:id', requireAuth, requireAdmin, ah(async (req, res) => {
  const id = normUserId(req.params.id);
  if (id === req.user.user_id) return res.status(400).json({ detail: 'You cannot delete your own account' });
  const target = await dbGet('SELECT user_id, role FROM users WHERE user_id = ?', [id]);
  if (!target) return res.status(404).json({ detail: 'User not found' });
  if (target.role === 'owner') return res.status(403).json({ detail: 'Owner account cannot be deleted' });
  await dbRun('DELETE FROM users WHERE user_id = ?', [id]);
  await revokeSessions(id);
  res.json({ ok: true });
}));

// --- Bills ---
function validateBill(body) {
  const name = String(body.name ?? '').trim();
  const phone = String(body.phone ?? '').trim();
  const billNo = cleanBillNo(body.billNo);
  const item = String(body.item ?? '').trim();
  const deliveryDate = String(body.deliveryDate ?? body.delivery_date ?? '').trim();
  const amount = Number(body.amount);
  const down = Number(body.down);

  if (!isValidName(name)) return { error: 'Name must contain only letters and spaces' };
  if (!isValidPhone(phone)) return { error: 'Phone must be 10 digits' };
  if (!billNo) return { error: 'Bill No is required' };
  if (!isValidItem(item)) return { error: 'Item must be under 200 characters' };
  if (!isValidDeliveryDate(deliveryDate)) return { error: 'Delivery Date is required' };
  if (!Number.isFinite(amount) || amount < 0 || amount > 100_000_000) return { error: 'Invalid total amount' };
  if (!Number.isFinite(down) || down < 0 || down > amount) return { error: 'Invalid advance payment' };

  return {
    data: {
      name,
      phone: `91${phone}`,
      billNo,
      item,
      delivery_date: deliveryDate,
      measurements: serializeMeasurements(body.measurements),
      amount,
      down,
      pending: Math.max(0, amount - down),
    },
  };
}

app.get('/api/bills', requireAuth, ah(async (_req, res) => {
  const rows = await dbAll('SELECT * FROM bills ORDER BY id DESC');
  res.json(rows.map(toBillPayload));
}));

app.post('/api/bills', requireAuth, ah(async (req, res) => {
  const { error, data } = validateBill(req.body);
  if (error) return res.status(400).json({ detail: error });

  const now = new Date().toISOString();
  const trackingCode = generateTrackingCode();
  const info = await dbRun(
    'INSERT INTO bills (name, phone, billNo, item, delivery_date, measurements, amount, down, pending, created_at, created_by, tracking_code) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    [data.name, data.phone, data.billNo, data.item, data.delivery_date, data.measurements, data.amount, data.down, data.pending, now, req.user.user_id, trackingCode]
  );
  const createdId = Number(info.lastInsertRowid);
  await logWorkActivity({
    billId: createdId,
    billNo: data.billNo,
    customerName: data.name,
    eventType: 'bill_created',
    actorId: req.user.user_id,
    actorName: req.user.name,
  });
  res.status(201).json({
    id: createdId,
    ...data,
    measurements: parseMeasurements(data.measurements),
    created_at: now,
    created_by: req.user.user_id,
    assigned_to: '',
    assigned_to_name: '',
    work_status: 'received',
    work_completed_by: '',
    work_completed_by_name: '',
    work_completed_at: '',
    work_change_requested_to: '',
    work_change_requested_to_name: '',
    work_change_requested_by: '',
    work_change_requested_by_name: '',
    work_change_requested_at: '',
    tracking_code: trackingCode,
    ready_whatsapp_sent: 0,
  });
}));

app.put('/api/bills/:id', requireAuth, ah(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ detail: 'Invalid bill id' });

  const { error, data } = validateBill(req.body);
  if (error) return res.status(400).json({ detail: error });

  const existing = await dbGet('SELECT id, delivery_date, delivery_alert_accepted, delivery_remind_on, tracking_code FROM bills WHERE id = ?', [id]);
  if (!existing) return res.status(404).json({ detail: 'Bill not found' });

  const dateChanged = (existing.delivery_date || '') !== data.delivery_date;
  const alertAccepted = dateChanged ? 0 : Number(existing.delivery_alert_accepted || 0);
  const remindOn = dateChanged ? '' : (existing.delivery_remind_on || '');
  const trackingCode = existing.tracking_code || generateTrackingCode();

  await dbRun(
    'UPDATE bills SET name = ?, phone = ?, billNo = ?, item = ?, delivery_date = ?, delivery_alert_accepted = ?, delivery_remind_on = ?, measurements = ?, amount = ?, down = ?, pending = ?, tracking_code = ? WHERE id = ?',
    [data.name, data.phone, data.billNo, data.item, data.delivery_date, alertAccepted, remindOn, data.measurements, data.amount, data.down, data.pending, trackingCode, id]
  );
  await logWorkActivity({
    billId: id,
    billNo: data.billNo,
    customerName: data.name,
    eventType: 'bill_updated',
    actorId: req.user.user_id,
    actorName: req.user.name,
  });
  const updated = await dbGet('SELECT * FROM bills WHERE id = ?', [id]);
  res.json(toBillPayload(updated));
}));

app.post('/api/bills/:id/delivery-alert/accept', requireAuth, ah(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ detail: 'Invalid bill id' });
  const existing = await dbGet('SELECT id, billNo, name FROM bills WHERE id = ?', [id]);
  if (!existing) return res.status(404).json({ detail: 'Bill not found' });
  await dbRun('UPDATE bills SET delivery_alert_accepted = 1 WHERE id = ?', [id]);
  await logWorkActivity({
    billId: id,
    billNo: existing.billNo,
    customerName: existing.name,
    eventType: 'delivery_alert_accepted',
    actorId: req.user.user_id,
    actorName: req.user.name,
  });
  res.json({ ok: true });
}));

app.post('/api/bills/:id/delivery-alert/remind', requireAuth, ah(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ detail: 'Invalid bill id' });
  const remindOn = String(req.body.remindOn ?? req.body.delivery_remind_on ?? '').trim();
  if (!isValidDeliveryDate(remindOn)) {
    return res.status(400).json({ detail: 'Enter a valid reminder date in DD-MM-YY format' });
  }
  const existing = await dbGet('SELECT id, billNo, name FROM bills WHERE id = ?', [id]);
  if (!existing) return res.status(404).json({ detail: 'Bill not found' });
  await dbRun('UPDATE bills SET delivery_remind_on = ? WHERE id = ?', [remindOn, id]);
  await logWorkActivity({
    billId: id,
    billNo: existing.billNo,
    customerName: existing.name,
    eventType: 'delivery_alert_remind_later',
    actorId: req.user.user_id,
    actorName: req.user.name,
    targetWorkerName: remindOn,
  });
  res.json({ ok: true, delivery_remind_on: remindOn });
}));

app.put('/api/bills/:id/work-status', requireAuth, ah(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ detail: 'Invalid bill id' });

  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });

  const requestedStatus = String(req.body.status ?? '').trim();
  if (!['received', 'in_progress'].includes(requestedStatus)) {
    return res.status(400).json({ detail: 'Invalid work status' });
  }

  const isPrivileged = req.user.role === 'admin' || req.user.role === 'owner';
  const requestedWorkerId = normUserId(req.body.workerId ?? req.body.worker_id ?? req.body.assigned_to);

  if (requestedStatus === 'received') {
    if (!isPrivileged && bill.assigned_to && bill.assigned_to !== req.user.user_id) {
      return res.status(403).json({ detail: 'Only the assigned worker or admin can reset this status' });
    }
    await dbRun(
      `UPDATE bills SET
         work_status = 'received',
         assigned_to = '',
         assigned_to_name = '',
         work_completed_by = '',
         work_completed_by_name = '',
         work_completed_at = '',
         ready_whatsapp_sent = 0
       WHERE id = ?`,
      [id]
    );
    await logWorkActivity({
      billId: id,
      billNo: bill.billNo,
      customerName: bill.name,
      eventType: 'work_status_updated',
      actorId: req.user.user_id,
      actorName: req.user.name,
      targetWorkerName: 'Order Received',
    });
    const updated = await dbGet('SELECT * FROM bills WHERE id = ?', [id]);
    return res.json(toBillPayload(updated));
  }

  const targetWorkerId = isPrivileged && requestedWorkerId ? requestedWorkerId : req.user.user_id;
  const worker = await dbGet(
    "SELECT user_id, name, role FROM users WHERE user_id = ? AND role IN ('employee', 'admin', 'owner')",
    [targetWorkerId]
  );
  if (!worker) return res.status(400).json({ detail: 'Select a valid worker' });
  if (worker.role === 'owner' && req.user.role !== 'owner') {
    return res.status(403).json({ detail: 'Only the owner can assign work to the owner' });
  }
  if (!isPrivileged && bill.assigned_to && bill.assigned_to !== req.user.user_id) {
    return res.status(403).json({ detail: `Already in progress by ${bill.assigned_to_name || bill.assigned_to}` });
  }

  await dbRun(
    `UPDATE bills SET
       work_status = 'in_progress',
       assigned_to = ?,
       assigned_to_name = ?,
       work_completed_by = '',
       work_completed_by_name = '',
       work_completed_at = '',
       ready_whatsapp_sent = 0
     WHERE id = ?`,
    [worker.user_id, worker.name, id]
  );

  await logWorkActivity({
    billId: id,
    billNo: bill.billNo,
    customerName: bill.name,
    eventType: 'work_status_updated',
    actorId: req.user.user_id,
    actorName: req.user.name,
    targetWorkerId: worker.user_id,
    targetWorkerName: `In Progress (${worker.name})`,
  });

  const updated = await dbGet('SELECT * FROM bills WHERE id = ?', [id]);
  res.json(toBillPayload(updated));
}));

app.post('/api/bills/:id/work-complete', requireAuth, ah(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ detail: 'Invalid bill id' });

  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });

  if (!bill.assigned_to) {
    return res.status(400).json({ detail: 'Assign this job before marking it complete' });
  }
  const assignedWorker = await dbGet('SELECT user_id, name, role FROM users WHERE user_id = ?', [bill.assigned_to]);
  if (!assignedWorker) {
    return res.status(400).json({ detail: 'Assigned user no longer exists; reassign this job first' });
  }
  if (assignedWorker.role === 'owner' && req.user.role !== 'owner') {
    return res.status(403).json({ detail: 'Only the owner can complete a job assigned to the owner' });
  }
  const isPrivileged = req.user.role === 'admin' || req.user.role === 'owner';
  if (!isPrivileged && bill.assigned_to !== req.user.user_id) {
    return res.status(403).json({ detail: 'Only the assigned employee can complete this job' });
  }

  const completedAt = bill.work_completed_at || new Date().toISOString();
  await dbRun(
    `UPDATE bills
     SET work_status = 'completed',
         work_completed_by = ?,
         work_completed_by_name = ?,
         work_completed_at = ?,
         work_change_requested_to = '',
         work_change_requested_to_name = '',
         work_change_requested_by = '',
         work_change_requested_by_name = '',
         work_change_requested_at = ''
     WHERE id = ?`,
    [assignedWorker.user_id, assignedWorker.name, completedAt, id]
  );

  await logWorkActivity({
    billId: id,
    billNo: bill.billNo,
    customerName: bill.name,
    eventType: 'work_completed',
    actorId: req.user.user_id,
    actorName: req.user.name,
    targetWorkerId: assignedWorker.user_id,
    targetWorkerName: assignedWorker.name,
  });

  res.json({
    work_status: 'completed',
    work_completed_by: assignedWorker.user_id,
    work_completed_by_name: assignedWorker.name,
    work_completed_at: completedAt,
    work_change_requested_to: '',
    work_change_requested_to_name: '',
    work_change_requested_by: '',
    work_change_requested_by_name: '',
    work_change_requested_at: '',
  });
}));

app.post('/api/bills/:id/ready-whatsapp-sent', requireAuth, ah(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ detail: 'Invalid bill id' });

  const bill = await dbGet('SELECT id, billNo, name FROM bills WHERE id = ?', [id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });

  await dbRun('UPDATE bills SET ready_whatsapp_sent = 1 WHERE id = ?', [id]);
  await logWorkActivity({
    billId: id,
    billNo: bill.billNo,
    customerName: bill.name,
    eventType: 'ready_whatsapp_sent',
    actorId: req.user.user_id,
    actorName: req.user.name,
  });
  res.json({ ok: true, ready_whatsapp_sent: 1 });
}));

app.post('/api/bills/:id/record-payment', requireAuth, ah(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ detail: 'Invalid bill id' });

  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });

  const amount = Number(bill.amount) || 0;
  const currentDown = Number(bill.down) || 0;
  const currentPending = Math.max(0, amount - currentDown);
  if (currentPending <= 0) {
    return res.status(400).json({ detail: 'This bill is already fully paid.' });
  }

  const payAmount = Number(req.body.payAmount);
  if (!Number.isFinite(payAmount) || payAmount <= 0 || payAmount > currentPending + 0.001) {
    return res.status(400).json({ detail: `Enter a valid amount between ₹1 and ₹${currentPending}.` });
  }

  const method = String(req.body.method ?? 'UPI').trim().slice(0, 32) || 'UPI';
  const paymentRef = String(req.body.paymentRef ?? '').trim().slice(0, 64);
  const newDown = Math.min(amount, Math.round((currentDown + payAmount) * 100) / 100);
  const newPending = Math.max(0, Math.round((amount - newDown) * 100) / 100);
  const nowIso = new Date().toISOString();

  await dbRun(
    'UPDATE bills SET down = ?, pending = ?, last_payment_method = ?, last_payment_ref = ?, last_payment_at = ? WHERE id = ?',
    [newDown, newPending, method, paymentRef, nowIso, id]
  );

  await logWorkActivity({
    billId: id,
    billNo: bill.billNo,
    customerName: bill.name,
    eventType: 'payment_recorded',
    actorId: req.user.user_id,
    actorName: req.user.name,
    targetWorkerId: '',
    targetWorkerName: `₹${payAmount} (${method})${newPending === 0 ? ' — FULL PAID' : ''}`,
  });

  const updated = await dbGet('SELECT * FROM bills WHERE id = ?', [id]);
  res.json(toBillPayload(updated));
}));

app.put('/api/bills/:id/work-complete', requireAuth, requireAdmin, ah(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ detail: 'Invalid bill id' });

  const workerId = normUserId(req.body.workerId ?? req.body.worker_id);
  if (!isValidUserId(workerId)) return res.status(400).json({ detail: 'Select a valid worker' });

  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });

  if (bill.assigned_to) {
    const currentWorker = await dbGet('SELECT role FROM users WHERE user_id = ?', [bill.assigned_to]);
    if (currentWorker?.role === 'owner' && req.user.role !== 'owner') {
      return res.status(403).json({ detail: 'Only the owner can reassign a job assigned to the owner' });
    }
  }

  const worker = await dbGet(
    "SELECT user_id, name, role FROM users WHERE user_id = ? AND role IN ('employee', 'admin', 'owner')",
    [workerId]
  );
  if (!worker) return res.status(400).json({ detail: 'Select a valid worker' });
  if (worker.role === 'owner' && req.user.role !== 'owner') {
    return res.status(403).json({ detail: 'Only the owner can assign work to the owner' });
  }

  const isCompleted = Boolean(bill.work_completed_by);
  const completedBy = isCompleted ? worker.user_id : '';
  const completedByName = isCompleted ? worker.name : '';
  const completedAt = isCompleted ? (bill.work_completed_at || new Date().toISOString()) : '';
  const nextWorkStatus = isCompleted ? 'completed' : 'in_progress';

  await dbRun(
    `UPDATE bills
     SET assigned_to = ?,
         assigned_to_name = ?,
         work_status = ?,
         work_completed_by = ?,
         work_completed_by_name = ?,
         work_completed_at = ?,
         work_change_requested_to = '',
         work_change_requested_to_name = '',
         work_change_requested_by = '',
         work_change_requested_by_name = '',
         work_change_requested_at = ''
     WHERE id = ?`,
    [worker.user_id, worker.name, nextWorkStatus, completedBy, completedByName, completedAt, id]
  );

  await logWorkActivity({
    billId: id,
    billNo: bill.billNo,
    customerName: bill.name,
    eventType: 'work_assigned',
    actorId: req.user.user_id,
    actorName: req.user.name,
    targetWorkerId: worker.user_id,
    targetWorkerName: worker.name,
  });

  res.json({
    assigned_to: worker.user_id,
    assigned_to_name: worker.name,
    work_status: nextWorkStatus,
    work_completed_by: completedBy,
    work_completed_by_name: completedByName,
    work_completed_at: completedAt,
    work_change_requested_to: '',
    work_change_requested_to_name: '',
    work_change_requested_by: '',
    work_change_requested_by_name: '',
    work_change_requested_at: '',
  });
}));

app.post('/api/bills/:id/work-change-request', requireAuth, ah(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ detail: 'Invalid bill id' });

  const workerId = normUserId(req.body.workerId ?? req.body.worker_id);
  if (!isValidUserId(workerId)) return res.status(400).json({ detail: 'Select a valid employee' });

  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });

  const currentWorkerId = bill.assigned_to || bill.work_completed_by;
  if (!currentWorkerId) return res.status(400).json({ detail: 'This job has not been assigned yet' });
  if (currentWorkerId !== req.user.user_id) {
    return res.status(403).json({ detail: 'Only the assigned employee can request a change' });
  }
  if (workerId === currentWorkerId) {
    return res.status(400).json({ detail: 'Select a different employee' });
  }

  const target = await dbGet(
    "SELECT user_id, name, role FROM users WHERE user_id = ? AND role IN ('employee', 'admin', 'owner')",
    [workerId]
  );
  if (!target) return res.status(400).json({ detail: 'Selected user was not found' });
  if (target.role === 'owner') {
    return res.status(403).json({ detail: 'Owner cannot be selected for job transfer' });
  }

  const now = new Date().toISOString();
  await dbRun(
    `UPDATE bills
     SET work_change_requested_to = ?,
         work_change_requested_to_name = ?,
         work_change_requested_by = ?,
         work_change_requested_by_name = ?,
         work_change_requested_at = ?
     WHERE id = ?`,
    [target.user_id, target.name, req.user.user_id, req.user.name, now, id]
  );

  await logWorkActivity({
    billId: id,
    billNo: bill.billNo,
    customerName: bill.name,
    eventType: 'work_change_requested',
    actorId: req.user.user_id,
    actorName: req.user.name,
    targetWorkerId: target.user_id,
    targetWorkerName: target.name,
  });

  res.json({
    work_change_requested_to: target.user_id,
    work_change_requested_to_name: target.name,
    work_change_requested_by: req.user.user_id,
    work_change_requested_by_name: req.user.name,
    work_change_requested_at: now,
  });
}));

app.get('/api/work-change-requests', requireAuth, ah(async (req, res) => {
  const rows = await dbAll(
    `SELECT id AS bill_id, billNo, name AS customer_name, item,
            assigned_to, assigned_to_name,
            work_completed_by, work_completed_by_name,
            work_change_requested_by, work_change_requested_by_name, work_change_requested_at
     FROM bills
     WHERE work_change_requested_to = ?
     ORDER BY work_change_requested_at ASC, id ASC`,
    [req.user.user_id]
  );
  res.json(
    rows.map((r) => ({
      bill_id: Number(r.bill_id),
      billNo: r.billNo,
      customer_name: r.customer_name,
      item: r.item || '',
      assigned_to: r.assigned_to || '',
      assigned_to_name: r.assigned_to_name || '',
      work_completed_by: r.work_completed_by || '',
      work_completed_by_name: r.work_completed_by_name || '',
      requester_id: r.work_change_requested_by,
      requester_name: r.work_change_requested_by_name,
      requested_at: r.work_change_requested_at,
    }))
  );
}));

app.post('/api/bills/:id/work-change-response', requireAuth, ah(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ detail: 'Invalid bill id' });

  const accept = Boolean(req.body.accept);
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });
  if (bill.work_change_requested_to !== req.user.user_id) {
    return res.status(403).json({ detail: 'No pending change request for your account on this job' });
  }

  const requesterId = bill.work_change_requested_by;
  const requesterName = bill.work_change_requested_by_name;
  const isCompleted = Boolean(bill.work_completed_by);
  const nextAssignedTo = accept ? req.user.user_id : (bill.assigned_to || bill.work_completed_by);
  const nextAssignedToName = accept ? req.user.name : (bill.assigned_to_name || bill.work_completed_by_name);
  const nextCompletedBy = isCompleted ? (accept ? req.user.user_id : bill.work_completed_by) : '';
  const nextCompletedByName = isCompleted ? (accept ? req.user.name : bill.work_completed_by_name) : '';
  const nextCompletedAt = isCompleted ? (accept ? new Date().toISOString() : bill.work_completed_at) : '';
  const nextWorkStatus = isCompleted ? 'completed' : 'in_progress';

  await dbRun(
    `UPDATE bills
     SET assigned_to = ?,
         assigned_to_name = ?,
         work_status = ?,
         work_completed_by = ?,
         work_completed_by_name = ?,
         work_completed_at = ?,
         work_change_requested_to = '',
         work_change_requested_to_name = '',
         work_change_requested_by = '',
         work_change_requested_by_name = '',
         work_change_requested_at = ''
     WHERE id = ?`,
    [nextAssignedTo, nextAssignedToName, nextWorkStatus, nextCompletedBy, nextCompletedByName, nextCompletedAt, id]
  );

  await logWorkActivity({
    billId: id,
    billNo: bill.billNo,
    customerName: bill.name,
    eventType: accept ? 'work_change_accepted' : 'work_change_rejected',
    actorId: req.user.user_id,
    actorName: req.user.name,
    targetWorkerId: requesterId,
    targetWorkerName: requesterName,
  });

  res.json({
    assigned_to: nextAssignedTo,
    assigned_to_name: nextAssignedToName,
    work_status: nextWorkStatus,
    work_completed_by: nextCompletedBy,
    work_completed_by_name: nextCompletedByName,
    work_completed_at: nextCompletedAt,
    work_change_requested_to: '',
    work_change_requested_to_name: '',
    work_change_requested_by: '',
    work_change_requested_by_name: '',
    work_change_requested_at: '',
  });
}));

app.get('/api/work-activity', requireAuth, ah(async (_req, res) => {
  const cutoff = new Date(Date.now() - 24 * HOUR).toISOString();
  const rows = await dbAll(
    `SELECT id, bill_id, bill_no, customer_name, event_type, actor_id, actor_name,
            target_worker_id, target_worker_name, created_at
     FROM work_activity
     WHERE created_at >= ?
     ORDER BY created_at DESC, id DESC
     LIMIT 100`,
    [cutoff]
  );
  res.json(
    rows.map((r) => ({
      id: Number(r.id),
      bill_id: Number(r.bill_id),
      bill_no: r.bill_no || '',
      customer_name: r.customer_name || '',
      event_type: r.event_type,
      actor_id: r.actor_id,
      actor_name: r.actor_name,
      target_worker_id: r.target_worker_id || '',
      target_worker_name: r.target_worker_name || '',
      created_at: r.created_at,
    }))
  );
}));

app.get('/api/work-stats', requireAuth, requireAdmin, ah(async (_req, res) => {
  const rows = await dbAll(
    `SELECT b.work_completed_by AS worker_id,
            b.work_completed_by_name AS worker_name,
            COALESCE(u.role, 'employee') AS worker_role,
            b.work_completed_at
     FROM bills b
     LEFT JOIN users u ON u.user_id = b.work_completed_by
     WHERE b.work_completed_by != ''
     ORDER BY b.work_completed_at DESC`
  );

  const grouped = new Map();
  for (const r of rows) {
    const workDate = getWorkDate(r.work_completed_at);
    const key = `${workDate}|${r.worker_id}`;
    const existing = grouped.get(key);
    if (existing) {
      existing.job_count += 1;
      if (!existing.worker_name && r.worker_name) existing.worker_name = r.worker_name;
    } else {
      grouped.set(key, {
        work_date: workDate,
        worker_id: r.worker_id,
        worker_name: r.worker_name || r.worker_id,
        worker_role: r.worker_role,
        job_count: 1,
      });
    }
  }

  const stats = Array.from(grouped.values()).sort((a, b) =>
    b.work_date.localeCompare(a.work_date) || b.job_count - a.job_count || a.worker_name.localeCompare(b.worker_name)
  );
  res.json(stats);
}));

// Only owner can delete bills
app.delete('/api/bills/:id', requireAuth, requireOwner, ah(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ detail: 'Invalid bill id' });
  const existing = await dbGet('SELECT id, billNo, name FROM bills WHERE id = ?', [id]);
  if (!existing) return res.status(404).json({ detail: 'Bill not found' });
  await dbRun('DELETE FROM bills WHERE id = ?', [id]);
  await logWorkActivity({
    billId: id,
    billNo: existing.billNo,
    customerName: existing.name,
    eventType: 'bill_deleted',
    actorId: req.user.user_id,
    actorName: req.user.name,
  });
  res.json({ ok: true });
}));

app.get('/api/health', ah(async (_req, res) => {
  await dbGet('SELECT 1');
  res.json({ status: 'ok', mailConfigured: MAIL_ENABLED });
}));

const indexHtml = path.join(__dirname, 'index.html');
app.get(['/', '/index.html', '/track'], (_req, res) => res.sendFile(indexHtml));
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return next();
  res.sendFile(indexHtml);
});

app.use((err, _req, res, _next) => {
  console.error('[ERROR]', err);
  if (!res.headersSent) res.status(500).json({ detail: 'Internal server error' });
});

async function start() {
  await initDb();
  await seedAdmin();
  await promoteInitialOwner();
  await purgeExpired();
  setInterval(() => purgeExpired().catch((e) => console.error('[PURGE]', e.message)), 10 * MINUTE).unref();
  app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
}

start().catch((err) => {
  console.error('FATAL: startup failed', err);
  process.exit(1);
});

module.exports = app;
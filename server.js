'use strict';


const path = require('path');
const crypto = require('crypto');
const express = require('express');
const { createClient } = require('@libsql/client');
const sec = require('./security');

const IS_PROD = process.env.NODE_ENV === 'production';
const PORT = Number(process.env.PORT) || 8000;

function requiredSecret(name, minLength) {
  const value = (process.env[name] || '').trim();
  if (value.length < minLength) {
    console.error(`FATAL: ${name} must be set and at least ${minLength} characters long.`);
    process.exit(1);
  }
  return value;
}


const APP_SECRET = requiredSecret('APP_SECRET', 32);

const MINUTE = 60 * 1000;
const SESSION_TTL_MS = 24 * 60 * MINUTE;
const OTP_TTL_MS = 10 * MINUTE;
const OTP_RESEND_COOLDOWN_MS = MINUTE;
const OTP_MAX_ATTEMPTS = 5;
const MIN_PASSWORD = 8;
const MAX_PASSWORD = 128;

const LIMITS = {
  // Wrong password for an account: 5 failures in 15 min -> locked for 10 min.
  account: { max: 5, windowMs: 15 * MINUTE, blockMs: 10 * MINUTE },
  // All failures from one IP. High on purpose: shop staff often share one NAT IP.
  ip: { max: 100, windowMs: 15 * MINUTE, blockMs: 15 * MINUTE },
  otpSend: { max: 5, windowMs: 60 * MINUTE, blockMs: 60 * MINUTE },
  otpSendIp: { max: 30, windowMs: 60 * MINUTE, blockMs: 60 * MINUTE },
  otpVerify: { max: 5, windowMs: 15 * MINUTE, blockMs: 15 * MINUTE },
  otpVerifyIp: { max: 50, windowMs: 15 * MINUTE, blockMs: 15 * MINUTE },
  trackIp: { max: 30, windowMs: 15 * MINUTE, blockMs: 15 * MINUTE },
};

const GENERIC_OTP_MESSAGE = 'If this User ID has a registered email, a 6-digit OTP has been sent to it.';
const GENERIC_OTP_INVALID = 'Invalid or expired OTP';

const tursoUrl = (process.env.TURSO_DATABASE_URL || '').trim();
const tursoToken = (process.env.TURSO_AUTH_TOKEN || '').trim();
let dbConfig;
if (tursoUrl && tursoToken) {
  dbConfig = { url: tursoUrl, authToken: tursoToken };
} else if (process.env.DEV_LOCAL_DB === '1' && !IS_PROD) {
  dbConfig = { url: 'file:billing.db' };
} else {
  console.error('FATAL: TURSO_DATABASE_URL and TURSO_AUTH_TOKEN must be set.');
  process.exit(1);
}
const db = createClient(dbConfig);

const dbRun = async (sql, args = []) => {
  const r = await db.execute({ sql, args });
  return { lastID: Number(r.lastInsertRowid || 0), changes: Number(r.rowsAffected || 0) };
};
const dbGet = async (sql, args = []) => {
  const r = await db.execute({ sql, args });
  return r.rows[0] ? { ...r.rows[0] } : undefined;
};
const dbAll = async (sql, args = []) => {
  const r = await db.execute({ sql, args });
  return r.rows.map((row) => ({ ...row }));
};

async function ensureColumns(table, columns) {
  const existing = new Set((await dbAll(`PRAGMA table_info(${table})`)).map((c) => c.name));
  for (const [name, def] of columns) {
    if (!existing.has(name)) {
      await dbRun(`ALTER TABLE ${table} ADD COLUMN ${name} ${def}`);
    }
  }
}

const USER_COLUMNS = [
  ['email', "TEXT DEFAULT ''"],
  ['phone', "TEXT DEFAULT ''"],
  ['designation', "TEXT DEFAULT ''"],
];

const BILL_COLUMNS = [
  ['item', "TEXT DEFAULT ''"],
  ['delivery_date', "TEXT DEFAULT ''"],
  ['delivery_alert_accepted', 'INTEGER DEFAULT 0'],
  ['delivery_remind_on', "TEXT DEFAULT ''"],
  ['measurements', "TEXT DEFAULT '{}'"],
  ['amount', 'REAL DEFAULT 0'],
  ['down', 'REAL DEFAULT 0'],
  ['pending', 'REAL DEFAULT 0'],
  ['created_by', "TEXT DEFAULT ''"],
  ['created_by_name', "TEXT DEFAULT ''"],
  ['work_status', "TEXT DEFAULT 'received'"],
  ['assigned_to', "TEXT DEFAULT ''"],
  ['assigned_to_name', "TEXT DEFAULT ''"],
  ['work_completed_by', "TEXT DEFAULT ''"],
  ['work_completed_by_name', "TEXT DEFAULT ''"],
  ['work_completed_at', "TEXT DEFAULT ''"],
  ['work_change_requested_by', "TEXT DEFAULT ''"],
  ['work_change_requested_by_name', "TEXT DEFAULT ''"],
  ['work_change_requested_to', "TEXT DEFAULT ''"],
  ['work_change_requested_to_name', "TEXT DEFAULT ''"],
  ['work_change_requested_at', "TEXT DEFAULT ''"],
  ['tracking_code', "TEXT DEFAULT ''"],
  ['ready_whatsapp_sent', 'INTEGER NOT NULL DEFAULT 0'],
  ['last_payment_ref', "TEXT DEFAULT ''"],
  ['last_payment_method', "TEXT DEFAULT ''"],
  ['last_payment_at', "TEXT DEFAULT ''"],
];

const ACTIVITY_COLUMNS = [
  ['actor_id', "TEXT DEFAULT ''"],
  ['actor_name', "TEXT DEFAULT ''"],
  ['bill_id', 'INTEGER'],
  ['bill_no', "TEXT DEFAULT ''"],
  ['customer_name', "TEXT DEFAULT ''"],
  ['previous_worker_name', "TEXT DEFAULT ''"],
  ['target_worker_name', "TEXT DEFAULT ''"],
];

let DUMMY_HASH = null; // used to equalise timing for unknown user IDs

async function initDb() {
  await dbRun(`CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'employee'
  )`);
  await ensureColumns('users', USER_COLUMNS);

  await dbRun(`CREATE TABLE IF NOT EXISTS bills (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    phone TEXT NOT NULL,
    billNo TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`);
  await ensureColumns('bills', BILL_COLUMNS);

  await dbRun(`CREATE TABLE IF NOT EXISTS work_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`);
  await ensureColumns('work_activity', ACTIVITY_COLUMNS);

  const existingSessionCols = new Set((await dbAll('PRAGMA table_info(sessions)')).map((c) => c.name));
  if (existingSessionCols.size > 0 && (!existingSessionCols.has('token_hash') || !existingSessionCols.has('expires_at'))) {
    await dbRun('DROP TABLE sessions');
    console.log('[MIGRATE] Recreated legacy sessions table with token_hash and expires_at.');
  }
  await dbRun(`CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  )`);
  await dbRun(`CREATE TABLE IF NOT EXISTS auth_attempts (
    rate_key TEXT PRIMARY KEY,
    fail_count INTEGER NOT NULL DEFAULT 0,
    window_start INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0
  )`);
  await dbRun(`CREATE TABLE IF NOT EXISTS otp_codes (
    user_id TEXT PRIMARY KEY,
    code_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  )`);
  await dbRun('CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)');
  await dbRun('CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)');
  await dbRun('CREATE INDEX IF NOT EXISTS idx_work_activity_created_at ON work_activity(created_at)');
  await dbRun('CREATE INDEX IF NOT EXISTS idx_bills_work_completed ON bills(work_completed_by, work_completed_at)');
  try {
    await dbRun('CREATE UNIQUE INDEX IF NOT EXISTS idx_bills_billno_unique ON bills(billNo COLLATE NOCASE)');
  } catch (err) {
    console.warn('[DB] Skipping unique billNo index (duplicate bill numbers already exist):', err.message);
  }

  await dbRun('CREATE INDEX IF NOT EXISTS idx_bills_track_lookup ON bills(billNo COLLATE NOCASE, tracking_code)');
  await backfillTrackingCodes();
  await normalizeLegacyUserIds();
  await migrateLegacyPasswords();
  await seedInitialAdmin();
  DUMMY_HASH = await sec.hashPassword(sec.randomToken());
}

const TRACKING_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

function generateTrackingCode(length = 6) {
  let code = '';
  for (let i = 0; i < length; i += 1) {
    code += TRACKING_ALPHABET[crypto.randomInt(0, TRACKING_ALPHABET.length)];
  }
  return code;
}

async function backfillTrackingCodes() {
  const rows = await dbAll("SELECT id FROM bills WHERE tracking_code IS NULL OR TRIM(tracking_code) = ''");
  for (const row of rows) {
    await dbRun('UPDATE bills SET tracking_code = ? WHERE id = ?', [generateTrackingCode(), row.id]);
  }
  await dbRun(
    "UPDATE bills SET work_status = 'completed' WHERE work_completed_by != '' AND (work_status IS NULL OR work_status != 'completed')"
  );
  await dbRun(
    "UPDATE bills SET work_status = 'received' WHERE work_status IS NULL OR TRIM(work_status) = ''"
  );
}

// Normalize legacy mixed-case user_ids (e.g. "Samaresh" -> "samaresh") so lookups stay consistent.
async function normalizeLegacyUserIds() {
  const rows = await dbAll('SELECT user_id FROM users');
  for (const row of rows) {
    const lower = String(row.user_id || '').trim().toLowerCase();
    if (lower && lower !== row.user_id) {
      const clash = await dbGet('SELECT user_id FROM users WHERE user_id = ?', [lower]);
      if (!clash) {
        await dbRun('UPDATE users SET user_id = ? WHERE user_id = ?', [lower, row.user_id]);
        await dbRun('UPDATE sessions SET user_id = ? WHERE user_id = ?', [lower, row.user_id]);
        await dbRun('UPDATE bills SET created_by = ? WHERE created_by = ?', [lower, row.user_id]);
        await dbRun('UPDATE bills SET assigned_to = ? WHERE assigned_to = ?', [lower, row.user_id]);
        await dbRun('UPDATE bills SET work_completed_by = ? WHERE work_completed_by = ?', [lower, row.user_id]);
        console.log(`[MIGRATE] Normalized user_id "${row.user_id}" -> "${lower}".`);
      }
    }
  }
}

// Older versions could store plaintext passwords. Hash them in place so the DB holds no plaintext.
async function migrateLegacyPasswords() {
  const rows = await dbAll('SELECT user_id, password FROM users');
  for (const row of rows) {
    if (!sec.isHashedPassword(row.password)) {
      const hashed = await sec.hashPassword(row.password);
      await dbRun('UPDATE users SET password = ? WHERE user_id = ?', [hashed, row.user_id]);
      console.log(`[MIGRATE] Hashed a stored plaintext password for "${row.user_id}".`);
    }
  }
}

// Seeds the first admin only when the users table is empty. Deleting an account never re-creates it.
async function seedInitialAdmin() {
  const count = Number((await dbGet('SELECT COUNT(*) AS n FROM users')).n);
  if (count > 0) return;

  const adminId = (process.env.INITIAL_ADMIN_ID || 'admin').toLowerCase().replace(/[^a-z]/g, '') || 'admin';
  let password = process.env.INITIAL_ADMIN_PASSWORD || '';
  if (password.length < MIN_PASSWORD) {
    password = crypto.randomBytes(12).toString('base64url');
    console.log(`[SETUP] No INITIAL_ADMIN_PASSWORD set. Generated one for "${adminId}": ${password}`);
    console.log('[SETUP] Shown only once. Sign in and change it right away.');
  }
  await dbRun(
    'INSERT INTO users (user_id, name, password, role, email) VALUES (?, ?, ?, ?, ?)',
    [adminId, process.env.INITIAL_ADMIN_NAME || 'Admin', await sec.hashPassword(password), 'admin', '']
  );
  console.log(`[SETUP] Created initial admin "${adminId}".`);
}

async function purgeExpired() {
  const now = Date.now();
  await dbRun('DELETE FROM sessions WHERE expires_at < ?', [now]);
  await dbRun('DELETE FROM otp_codes WHERE expires_at < ?', [now]);
  const cutoff = now - 24 * 60 * MINUTE;
  await dbRun('DELETE FROM auth_attempts WHERE window_start < ? AND locked_until < ?', [cutoff, cutoff]);
}

const toState = (row) =>
  row
    ? {
        failCount: Number(row.fail_count),
        windowStart: Number(row.window_start),
        lockedUntil: Number(row.locked_until),
      }
    : null;

async function lockedForMs(rateKey) {
  const row = await dbGet('SELECT * FROM auth_attempts WHERE rate_key = ?', [rateKey]);
  return sec.remainingLock(toState(row), Date.now());
}

async function recordFailure(rateKey, cfg) {
  const row = await dbGet('SELECT * FROM auth_attempts WHERE rate_key = ?', [rateKey]);
  const next = sec.nextFailureState(toState(row), Date.now(), cfg);
  await dbRun(
    `INSERT INTO auth_attempts (rate_key, fail_count, window_start, locked_until) VALUES (?, ?, ?, ?)
     ON CONFLICT(rate_key) DO UPDATE SET
       fail_count = excluded.fail_count,
       window_start = excluded.window_start,
       locked_until = excluded.locked_until`,
    [rateKey, next.failCount, next.windowStart, next.lockedUntil]
  );
  return next.retryMs;
}

async function clearFailures(rateKey) {
  await dbRun('DELETE FROM auth_attempts WHERE rate_key = ?', [rateKey]);
}

async function anyLocked(keys) {
  for (const key of keys) {
    const ms = await lockedForMs(key);
    if (ms > 0) return ms;
  }
  return 0;
}

function sendTooMany(res, ms) {
  const minutes = Math.max(1, Math.ceil(ms / MINUTE));
  res.setHeader('Retry-After', String(Math.ceil(ms / 1000)));
  return res.status(429).json({ detail: `Too many attempts. Try again in ${minutes} minute(s).` });
}

async function createSession(userId) {
  const token = sec.randomToken();
  const now = Date.now();
  await dbRun(
    'INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)',
    [sec.sha256(token), userId, now, now + SESSION_TTL_MS]
  );
  return token;
}

async function revokeSessions(userId) {
  await dbRun('DELETE FROM sessions WHERE user_id = ?', [userId]);
}

async function finishLogin(res, user) {
  const token = await createSession(user.user_id);
  return res.json({ status: 'ok', token, user_id: user.user_id, role: user.role, name: user.name });
}

const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const isUniqueConstraintError = (err) =>
  Boolean(err && /UNIQUE constraint failed/i.test(String(err.message || '')));
const normUserId = (v) => String(v ?? '').trim().toLowerCase();
const isValidUserId = (v) => /^[a-z]{2,32}$/.test(v);
const isValidName = (v) => v.length > 0 && v.length <= 80 && /^[a-zA-Z\s]+$/.test(v);
const isValidEmail = (v) => v.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
const isValidPassword = (v) => typeof v === 'string' && v.length >= MIN_PASSWORD && v.length <= MAX_PASSWORD;
const isValidIsoDate = (v) => {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const d = new Date(`${v}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === v;
};
const clientIp = (req) => req.ip || (req.socket && req.socket.remoteAddress) || 'unknown';
const bearerToken = (req) => {
  const header = req.headers.authorization || '';
  return header.startsWith('Bearer ') ? header.slice(7).trim() : '';
};
const escapeHtml = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function letterSuffix(n) {
  let s = '';
  let x = n;
  while (x > 0) {
    x -= 1;
    s = String.fromCharCode(97 + (x % 26)) + s;
    x = Math.floor(x / 26);
  }
  return s;
}

async function uniqueUserId(name) {
  let base = name.toLowerCase().replace(/[^a-z]/g, '').slice(0, 16);
  if (base.length < 2) base = `${base}staff`;
  let candidate = base;
  let n = 1;
  while (await dbGet('SELECT user_id FROM users WHERE user_id = ?', [candidate])) {
    candidate = base + letterSuffix(n);
    n += 1;
  }
  return candidate;
}

function parseMoney(value) {
  if (value === '' || value === null || value === undefined) return 0;
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 && n <= 1e9 ? Math.round(n * 100) / 100 : null;
}

function sanitizeMeasurements(input) {
  const out = {};
  if (!input || typeof input !== 'object' || Array.isArray(input)) return out;
  for (const [key, value] of Object.entries(input).slice(0, 30)) {
    const k = String(key).slice(0, 40);
    const v = String(value ?? '').trim().slice(0, 40);
    if (k && v) out[k] = v;
  }
  return out;
}

function parseBillInput(body) {
  const errors = [];
  const name = String(body.name ?? '').trim();
  if (!isValidName(name)) errors.push('Name must contain only letters and spaces');

  const digits = String(body.phone ?? '').replace(/\D/g, '');
  if (!/^\d{10}$/.test(digits)) errors.push('Phone must be 10 digits (India only)');

  const billNo = String(body.billNo ?? '').trim();
  if (!billNo || billNo.length > 50) errors.push('Bill No is required (max 50 characters)');

  const item = String(body.item ?? '').trim().slice(0, 500);

  const deliveryDate = String(body.deliveryDate ?? '').trim();
  if (deliveryDate && !isValidIsoDate(deliveryDate)) errors.push('Enter a valid delivery date');

  const amount = parseMoney(body.amount);
  const down = parseMoney(body.down);
  if (amount === null) errors.push('Total amount is invalid');
  if (down === null) errors.push('Advance amount is invalid');

  return {
    errors,
    value: {
      name,
      phone: `91${digits}`,
      billNo,
      item,
      deliveryDate,
      amount: amount ?? 0,
      down: down ?? 0,
      measurements: sanitizeMeasurements(body.measurements),
    },
  };
}

const parseBillRow = (row) => {
  if (!row) return null;
  let measurements = {};
  try {
    measurements = JSON.parse(row.measurements || '{}');
  } catch {
    measurements = {};
  }
  return { ...row, measurements };
};

async function logActivity({
  event_type,
  actor_id,
  actor_name,
  bill_id = null,
  bill_no = '',
  customer_name = '',
  previous_worker_name = '',
  target_worker_name = '',
}) {
  await dbRun(
    `INSERT INTO work_activity
     (event_type, actor_id, actor_name, bill_id, bill_no, customer_name, previous_worker_name, target_worker_name, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      event_type,
      actor_id,
      actor_name,
      bill_id,
      bill_no,
      customer_name,
      previous_worker_name,
      target_worker_name,
      new Date().toISOString(),
    ]
  );
}

async function sendOtpEmail(toEmail, userName, otp) {
  // The OTP is kept out of the subject line, since subjects show on lock screens.
  const subject = 'Kalyani Embroidery - Password reset code';
  const html = `
    <div style="font-family:sans-serif;max-width:480px;margin:auto;padding:24px;border:1px solid #e4d5bf;border-radius:12px;">
      <h2 style="color:#7a1f3d;margin-top:0;">Kalyani Embroidery</h2>
      <p>Hello <strong>${escapeHtml(userName)}</strong>,</p>
      <p>Your 6-digit OTP to reset your password is:</p>
      <div style="font-size:28px;font-weight:bold;letter-spacing:6px;background:#fdf8f0;padding:14px;text-align:center;border-radius:8px;color:#7a1f3d;border:1px dashed #c9a24a;">
        ${otp}
      </div>
      <p style="font-size:12px;color:#666;margin-top:16px;">This OTP is valid for 10 minutes. If you did not request this, ignore this email.</p>
    </div>`;

  if (process.env.GMAIL_USER && process.env.GMAIL_APP_PASSWORD) {
    const nodemailer = require('nodemailer');
    const transporter = nodemailer.createTransport({
      service: 'gmail',
      auth: { user: process.env.GMAIL_USER, pass: process.env.GMAIL_APP_PASSWORD },
    });
    await transporter.sendMail({
      from: `"Kalyani Embroidery" <${process.env.GMAIL_USER}>`,
      to: toEmail,
      subject,
      html,
    });
    return;
  }

  if (process.env.RESEND_API_KEY) {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: process.env.RESEND_FROM || 'Kalyani Embroidery <onboarding@resend.dev>',
        to: [toEmail],
        subject,
        html,
      }),
    });
    if (!r.ok) throw new Error(`Email provider returned HTTP ${r.status}`);
    return;
  }

  if (!IS_PROD) {
    // Development only. The OTP is never logged in production.
    console.log(`[DEV OTP] ${userName} <${toEmail}> : ${otp}  (no email provider configured)`);
    return;
  }
  throw new Error('No email provider configured (set GMAIL_* or RESEND_API_KEY)');
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', process.env.TRUST_PROXY === '1' ? 1 : false);
app.use(express.json({ limit: '100kb' }));
app.use((req, res, next) => {
  req.body = req.body || {};
  next();
});

const CSP = [
  "default-src 'self'",
  // 'unsafe-inline' and 'unsafe-eval' are needed by the in-browser Babel and Tailwind CDN.
  "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://unpkg.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://cdn.tailwindcss.com",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "img-src 'self' data: blob:",
  // connect-src 'self' is the key control: a session-replay script cannot send recordings to a third-party server.
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (IS_PROD) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  if (req.path.startsWith('/api/')) res.setHeader('Cache-Control', 'no-store');
  next();
});

// Only explicitly listed origins may call the API cross-origin. The app itself is same-origin.
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
app.use('/api', (req, res, next) => {
  const origin = req.headers.origin;
  if (origin && allowedOrigins.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

const authRequired = ah(async (req, res, next) => {
  const token = bearerToken(req);
  const row = token
    ? await dbGet(
        `SELECT u.user_id, u.name, u.role, u.email, u.phone, u.designation, s.expires_at
           FROM sessions s JOIN users u ON u.user_id = s.user_id
          WHERE s.token_hash = ?`,
        [sec.sha256(token)]
      )
    : undefined;
  if (!row || Number(row.expires_at) < Date.now()) {
    return res.status(401).json({ detail: 'Session expired. Please sign in again.' });
  }
  req.user = {
    user_id: row.user_id,
    name: row.name,
    role: row.role,
    email: row.email || '',
    phone: row.phone || '',
    designation: row.designation || '',
  };
  req.token = token;
  next();
});

function adminOnly(req, res, next) {
  if (!req.user || !sec.isAdminOrOwner(req.user.role)) {
    return res.status(403).json({ detail: 'Admin access required.' });
  }
  next();
}

app.post('/api/login', ah(async (req, res) => {
  const userId = normUserId(req.body.user_id);
  const password = String(req.body.password ?? '');
  const ip = clientIp(req);

  const locked = await anyLocked([`acct:${userId}`, `ip:${ip}`]);
  if (locked) return sendTooMany(res, locked);

  const user = isValidUserId(userId)
    ? await dbGet('SELECT * FROM users WHERE LOWER(TRIM(user_id)) = ?', [userId])
    : undefined;
  const passwordOk = await sec.verifyPassword(password, user ? user.password : DUMMY_HASH);

  if (!user || !passwordOk) {
    await recordFailure(`acct:${userId}`, LIMITS.account);
    await recordFailure(`ip:${ip}`, LIMITS.ip);
    return res.status(401).json({ detail: 'Invalid User ID or Password' });
  }

  await clearFailures(`acct:${userId}`);

  if (!user.password.startsWith('scrypt$')) {
    await dbRun('UPDATE users SET password = ? WHERE user_id = ?', [
      await sec.hashPassword(password),
      user.user_id,
    ]);
  }

  return finishLogin(res, user);
}));

app.post('/api/logout', ah(async (req, res) => {
  const token = bearerToken(req);
  if (token) await dbRun('DELETE FROM sessions WHERE token_hash = ?', [sec.sha256(token)]);
  res.json({ ok: true });
}));

app.post('/api/logout-all', authRequired, ah(async (req, res) => {
  await revokeSessions(req.user.user_id);
  res.json({ ok: true });
}));

app.get('/api/me', authRequired, (req, res) => {
  res.json(req.user);
});

app.put('/api/me/profile', authRequired, ah(async (req, res) => {
  const name = String(req.body.name ?? req.user.name).trim();
  if (!isValidName(name)) {
    return res.status(400).json({ detail: 'Name must contain only letters and spaces' });
  }
  const phoneDigits = String(req.body.phone ?? '').replace(/\D/g, '').replace(/^91(?=[0-9]{10}$)/, '');
  if (phoneDigits && !/^\d{10}$/.test(phoneDigits)) {
    return res.status(400).json({ detail: 'Phone must be 10 digits (India only)' });
  }
  const designation = String(req.body.designation ?? req.user.designation ?? '').trim().slice(0, 80);

  let nextEmail = req.user.email || '';
  const requestedEmail = req.body.email !== undefined ? String(req.body.email).trim().toLowerCase() : nextEmail;
  if (requestedEmail !== nextEmail) {
    if (!isValidEmail(requestedEmail)) {
      return res.status(400).json({ detail: 'Invalid email address' });
    }
    const target = await dbGet('SELECT password FROM users WHERE user_id = ?', [req.user.user_id]);
    const ok = await sec.verifyPassword(String(req.body.currentPassword ?? ''), target ? target.password : DUMMY_HASH);
    if (!ok) {
      return res.status(403).json({ detail: 'Current password is required to change your email address' });
    }
    nextEmail = requestedEmail;
  }

  await dbRun(
    'UPDATE users SET name = ?, phone = ?, designation = ?, email = ? WHERE user_id = ?',
    [name, phoneDigits, designation, nextEmail, req.user.user_id]
  );
  res.json({
    ok: true,
    user_id: req.user.user_id,
    name,
    role: req.user.role,
    email: nextEmail,
    phone: phoneDigits,
    designation,
  });
}));

app.put('/api/me/password', authRequired, ah(async (req, res) => {
  const currentPassword = String(req.body.currentPassword ?? '');
  const newPassword = String(req.body.newPassword ?? '');
  if (!isValidPassword(newPassword)) {
    return res.status(400).json({ detail: `Password must be ${MIN_PASSWORD}–${MAX_PASSWORD} characters` });
  }
  const target = await dbGet('SELECT user_id, password FROM users WHERE user_id = ?', [req.user.user_id]);
  if (!target) return res.status(404).json({ detail: 'User not found' });

  const ok = await sec.verifyPassword(currentPassword, target.password);
  if (!ok) return res.status(403).json({ detail: 'Current password is incorrect' });

  await dbRun('UPDATE users SET password = ? WHERE user_id = ?', [
    await sec.hashPassword(newPassword),
    target.user_id,
  ]);
  await revokeSessions(target.user_id);
  const freshToken = await createSession(target.user_id);
  await logActivity({
    event_type: 'user_password_updated',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    customer_name: target.user_id,
  });
  res.json({ ok: true, token: freshToken, message: 'Password updated. All other devices have been signed out.' });
}));

app.post('/api/forgot-password/send', ah(async (req, res) => {
  const userId = normUserId(req.body.user_id);
  if (!isValidUserId(userId)) {
    return res.status(400).json({ detail: 'User ID must contain only letters' });
  }

  const ipKey = `otp-send-ip:${clientIp(req)}`;
  const ipLocked = await lockedForMs(ipKey);
  if (ipLocked) return sendTooMany(res, ipLocked);
  await recordFailure(ipKey, LIMITS.otpSendIp);

  const user = await dbGet('SELECT user_id, name, email FROM users WHERE LOWER(TRIM(user_id)) = ?', [userId]);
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
      // Not awaited, so the response time does not reveal whether the account exists.
      sendOtpEmail(user.email, user.name, otp).catch((err) =>
        console.error('[OTP] email send failed:', err.message)
      );
    }
  }

  // Same answer whether or not the account exists.
  res.json({ message: GENERIC_OTP_MESSAGE });
}));

app.post('/api/forgot-password/reset', ah(async (req, res) => {
  const userId = normUserId(req.body.user_id);
  const otp = String(req.body.otp ?? '').trim();
  const password = String(req.body.password ?? '');
  const ip = clientIp(req);

  const locked = await anyLocked([`otp-verify:${userId}`, `otp-verify-ip:${ip}`]);
  if (locked) return sendTooMany(res, locked);

  if (!isValidPassword(password)) {
    return res.status(400).json({ detail: `Password must be ${MIN_PASSWORD}–${MAX_PASSWORD} characters` });
  }

  const user = isValidUserId(userId)
    ? await dbGet('SELECT user_id FROM users WHERE LOWER(TRIM(user_id)) = ?', [userId])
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

  // OTP is single-use. Changing the password signs out every existing session.
  await dbRun('DELETE FROM otp_codes WHERE user_id = ?', [user.user_id]);
  await dbRun('UPDATE users SET password = ? WHERE user_id = ?', [
    await sec.hashPassword(password),
    user.user_id,
  ]);
  await revokeSessions(user.user_id);
  await clearFailures(`otp-verify:${user.user_id}`);
  await clearFailures(`acct:${user.user_id}`); // proved inbox ownership, so lift the login lock
  res.json({ message: 'Password reset successfully! You can now sign in.' });
}));

app.get('/api/users', authRequired, adminOnly, ah(async (req, res) => {
  const rows = await dbAll('SELECT user_id, name, role, email, phone, designation FROM users ORDER BY rowid ASC');
  res.json(rows);
}));

app.get('/api/workers', authRequired, ah(async (req, res) => {
  const workers = await dbAll('SELECT user_id, name, role, designation FROM users ORDER BY name ASC');
  res.json(workers);
}));

app.post('/api/users', authRequired, adminOnly, ah(async (req, res) => {
  const name = String(req.body.name ?? '').trim();
  const email = String(req.body.email ?? '').trim().toLowerCase();
  const password = String(req.body.password ?? '');
  const role = req.body.role === 'admin' ? 'admin' : 'employee';
  const designation = String(req.body.designation ?? '').trim().slice(0, 80);
  const phoneDigits = String(req.body.phone ?? '').replace(/\D/g, '').replace(/^91(?=[0-9]{10}$)/, '');

  if (!isValidName(name)) return res.status(400).json({ detail: 'Name must contain only letters and spaces' });
  if (!isValidEmail(email)) return res.status(400).json({ detail: 'Please enter a valid email address' });
  if (!isValidPassword(password)) {
    return res.status(400).json({ detail: `Password must be ${MIN_PASSWORD}–${MAX_PASSWORD} characters` });
  }
  if (phoneDigits && !/^\d{10}$/.test(phoneDigits)) {
    return res.status(400).json({ detail: 'Phone must be 10 digits (India only)' });
  }

  const candidateId = await uniqueUserId(name);
  await dbRun(
    'INSERT INTO users (user_id, name, password, role, email, phone, designation) VALUES (?, ?, ?, ?, ?, ?, ?)',
    [candidateId, name, await sec.hashPassword(password), role, email, phoneDigits, designation]
  );
  await logActivity({
    event_type: 'user_created',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    customer_name: name,
    target_worker_name: candidateId,
  });
  res.json({ user_id: candidateId, name, role, email, phone: phoneDigits, designation });
}));

app.put('/api/users/:id', authRequired, adminOnly, ah(async (req, res) => {
  const target = await dbGet('SELECT user_id, role FROM users WHERE user_id = ?', [req.params.id]);
  if (!target) return res.status(404).json({ detail: 'User not found' });
  if (target.user_id === req.user.user_id) {
    return res.status(400).json({ detail: "You can't change your own role" });
  }
  const role = req.body.role === 'admin' ? 'admin' : 'employee';
  await dbRun('UPDATE users SET role = ? WHERE user_id = ?', [role, target.user_id]);
  if (role !== target.role) await revokeSessions(target.user_id);
  await logActivity({
    event_type: 'user_role_updated',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    customer_name: target.user_id,
    target_worker_name: role.toUpperCase(),
  });
  res.json({ ok: true });
}));

app.put('/api/users/:id/password', authRequired, adminOnly, ah(async (req, res) => {
  const password = String(req.body.password ?? '');
  if (!isValidPassword(password)) {
    return res.status(400).json({ detail: `Password must be ${MIN_PASSWORD}–${MAX_PASSWORD} characters` });
  }
  const target = await dbGet('SELECT user_id FROM users WHERE user_id = ?', [req.params.id]);
  if (!target) return res.status(404).json({ detail: 'User not found' });
  await dbRun('UPDATE users SET password = ? WHERE user_id = ?', [await sec.hashPassword(password), target.user_id]);
  await revokeSessions(target.user_id);
  await logActivity({
    event_type: 'user_password_updated',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    customer_name: target.user_id,
  });
  res.json({ ok: true });
}));

app.put('/api/users/:id/email', authRequired, ah(async (req, res) => {
  const isSelf = req.user.user_id === req.params.id;
  if (req.user.role !== 'admin' && !isSelf) return res.status(403).json({ detail: 'Not allowed' });

  const email = String(req.body.email ?? '').trim().toLowerCase();
  if (!isValidEmail(email)) return res.status(400).json({ detail: 'Invalid email address' });

  const target = await dbGet('SELECT user_id, password FROM users WHERE user_id = ?', [req.params.id]);
  if (!target) return res.status(404).json({ detail: 'User not found' });

  // Changing your own email needs your current password. Otherwise a hijacked session could
  // point the account at an attacker's inbox and then reset the password.
  if (isSelf) {
    const ok = await sec.verifyPassword(String(req.body.currentPassword ?? ''), target.password);
    if (!ok) return res.status(403).json({ detail: 'Current password is incorrect' });
  }

  await dbRun('UPDATE users SET email = ? WHERE user_id = ?', [email, target.user_id]);
  await logActivity({
    event_type: 'user_email_updated',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    customer_name: target.user_id,
    target_worker_name: email,
  });
  res.json({ ok: true, email });
}));

app.delete('/api/users/:id', authRequired, adminOnly, ah(async (req, res) => {
  if (req.params.id === req.user.user_id) {
    return res.status(400).json({ detail: "You can't delete yourself" });
  }
  const target = await dbGet('SELECT user_id FROM users WHERE user_id = ?', [req.params.id]);
  if (!target) return res.status(404).json({ detail: 'User not found' });
  await dbRun('DELETE FROM sessions WHERE user_id = ?', [target.user_id]);
  await dbRun('DELETE FROM otp_codes WHERE user_id = ?', [target.user_id]);
  await dbRun('DELETE FROM users WHERE user_id = ?', [target.user_id]);
  await logActivity({
    event_type: 'user_deleted',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    customer_name: target.user_id,
  });
  res.json({ ok: true });
}));

app.get('/api/bills', authRequired, ah(async (req, res) => {
  const rows = await dbAll('SELECT * FROM bills ORDER BY id DESC');
  res.json(rows.map(parseBillRow));
}));

app.post('/api/bills', authRequired, ah(async (req, res) => {
  const { errors, value } = parseBillInput(req.body);
  if (errors.length) return res.status(400).json({ detail: errors.join(', ') });

  const duplicate = await dbGet('SELECT id FROM bills WHERE LOWER(TRIM(billNo)) = LOWER(?)', [value.billNo]);
  if (duplicate) {
    return res.status(409).json({ detail: `Bill No "${value.billNo}" already exists.` });
  }

  const pending = Math.max(0, value.amount - value.down);
  const createdAt = new Date().toISOString();
  const trackingCode = generateTrackingCode();
  let result;
  try {
    result = await dbRun(
      `INSERT INTO bills (name, phone, billNo, item, delivery_date, measurements, amount, down, pending, created_by, created_by_name, created_at, tracking_code)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        value.name, value.phone, value.billNo, value.item, value.deliveryDate,
        JSON.stringify(value.measurements), value.amount, value.down, pending,
        req.user.user_id, req.user.name, createdAt, trackingCode,
      ]
    );
  } catch (err) {
    if (isUniqueConstraintError(err)) {
      return res.status(409).json({ detail: `Bill No "${value.billNo}" already exists.` });
    }
    throw err;
  }

  await logActivity({
    event_type: 'bill_created',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: result.lastID,
    bill_no: value.billNo,
    customer_name: value.name,
    target_worker_name: `Bill #${value.billNo}`,
  });

  const created = await dbGet('SELECT * FROM bills WHERE id = ?', [result.lastID]);
  res.json(parseBillRow(created));
}));

app.put('/api/bills/:id', authRequired, ah(async (req, res) => {
  const existing = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!existing) return res.status(404).json({ detail: 'Bill not found' });

  const { errors, value } = parseBillInput(req.body);
  if (errors.length) return res.status(400).json({ detail: errors.join(', ') });

  const duplicate = await dbGet(
    'SELECT id FROM bills WHERE LOWER(TRIM(billNo)) = LOWER(?) AND id != ?',
    [value.billNo, existing.id]
  );
  if (duplicate) {
    return res.status(409).json({ detail: `Bill No "${value.billNo}" already exists.` });
  }

  const pending = Math.max(0, value.amount - value.down);
  try {
    await dbRun(
      `UPDATE bills SET name = ?, phone = ?, billNo = ?, item = ?, delivery_date = ?, measurements = ?, amount = ?, down = ?, pending = ?
       WHERE id = ?`,
      [
        value.name, value.phone, value.billNo, value.item, value.deliveryDate,
        JSON.stringify(value.measurements), value.amount, value.down, pending, existing.id,
      ]
    );
  } catch (err) {
    if (isUniqueConstraintError(err)) {
      return res.status(409).json({ detail: `Bill No "${value.billNo}" already exists.` });
    }
    throw err;
  }

  await logActivity({
    event_type: 'bill_updated',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: existing.id,
    bill_no: value.billNo,
    customer_name: value.name,
    target_worker_name: `Bill #${value.billNo}`,
  });

  const updated = await dbGet('SELECT * FROM bills WHERE id = ?', [existing.id]);
  res.json(parseBillRow(updated));
}));

app.delete('/api/bills/:id', authRequired, adminOnly, ah(async (req, res) => {
  const existing = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!existing) return res.status(404).json({ detail: 'Bill not found' });
  await dbRun('DELETE FROM bills WHERE id = ?', [existing.id]);
  await logActivity({
    event_type: 'bill_deleted',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: existing.id,
    bill_no: existing.billNo,
    customer_name: existing.name,
    target_worker_name: `Bill #${existing.billNo}`,
  });
  res.json({ ok: true });
}));

app.post('/api/bills/:id/delivery-alert/accept', authRequired, ah(async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });
  await dbRun('UPDATE bills SET delivery_alert_accepted = 1 WHERE id = ?', [bill.id]);
  await logActivity({
    event_type: 'delivery_reminder_accepted',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    target_worker_name: `Bill #${bill.billNo}`,
  });
  res.json({ ok: true });
}));

app.post('/api/bills/:id/delivery-alert/remind', authRequired, ah(async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });
  const remindOn = String(req.body.remindOn ?? '').trim();
  if (!isValidIsoDate(remindOn)) return res.status(400).json({ detail: 'Invalid reminder date' });
  await dbRun('UPDATE bills SET delivery_remind_on = ? WHERE id = ?', [remindOn, bill.id]);
  await logActivity({
    event_type: 'delivery_reminder_rescheduled',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    target_worker_name: remindOn,
  });
  res.json({ ok: true });
}));

app.post('/api/bills/:id/work-complete', authRequired, ah(async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });
  if (bill.work_completed_by) {
    return res.status(409).json({ detail: 'This job is already marked as completed.' });
  }

  if (!bill.assigned_to) {
    return res.status(409).json({ detail: 'Assign this job before marking it as complete.' });
  }
  const worker = await dbGet('SELECT user_id, name, role FROM users WHERE user_id = ?', [bill.assigned_to]);
  if (!worker) return res.status(404).json({ detail: 'Assigned employee not found' });
  if (req.user.role === 'admin' && worker.role === 'owner') {
    return res.status(403).json({ detail: 'Only the owner can update a job assigned to the owner.' });
  }
  if (!sec.isAdminOrOwner(req.user.role) && req.user.user_id !== worker.user_id) {
    return res.status(403).json({ detail: 'Only the assigned employee can complete this job.' });
  }

  const completedAt = new Date().toISOString();
  const update = await dbRun(
    `UPDATE bills SET work_status = 'completed', assigned_to = ?, assigned_to_name = ?,
     work_completed_by = ?, work_completed_by_name = ?, work_completed_at = ?
     WHERE id = ? AND (work_completed_by IS NULL OR work_completed_by = '')`,
    [worker.user_id, worker.name, worker.user_id, worker.name, completedAt, bill.id]
  );
  if (update.changes === 0) {
    return res.status(409).json({ detail: 'This job is already marked as completed.' });
  }
  await logActivity({
    event_type: 'work_completed',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    target_worker_name: worker.name,
  });
  res.json({
    work_status: 'completed',
    assigned_to: worker.user_id,
    assigned_to_name: worker.name,
    work_completed_by: worker.user_id,
    work_completed_by_name: worker.name,
    work_completed_at: completedAt,
    tracking_code: bill.tracking_code || '',
    ready_whatsapp_sent: Number(bill.ready_whatsapp_sent) === 1 ? 1 : 0,
  });
}));

app.put('/api/bills/:id/work-status', authRequired, ah(async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });
  if (bill.work_completed_by) {
    return res.status(409).json({ detail: 'This job is already completed.' });
  }
  const existingAssignee = bill.assigned_to
    ? await dbGet('SELECT role FROM users WHERE user_id = ?', [bill.assigned_to])
    : undefined;
  if (req.user.role === 'admin' && existingAssignee?.role === 'owner') {
    return res.status(403).json({ detail: 'Only the owner can update a job assigned to the owner.' });
  }
  if (!sec.isAdminOrOwner(req.user.role) && bill.assigned_to && bill.assigned_to !== req.user.user_id) {
    return res.status(403).json({ detail: 'Only the assigned employee or an admin can update this job.' });
  }

  const nextStatus = req.body.status === 'in_progress' ? 'in_progress' : 'received';
  let assignedId = '';
  let assignedName = '';
  const requestedWorker = String(req.body.workerId ?? '').trim();
  if (requestedWorker && !sec.isAdminOrOwner(req.user.role) && requestedWorker !== req.user.user_id) {
    return res.status(403).json({ detail: 'You can only assign work to yourself.' });
  }
  if (nextStatus === 'in_progress' && sec.isAdminOrOwner(req.user.role) && !requestedWorker) {
    return res.status(400).json({ detail: 'Select a staff member before starting the job.' });
  }
  if (requestedWorker) {
    const worker = await dbGet('SELECT user_id, name FROM users WHERE user_id = ?', [requestedWorker]);
    if (!worker) return res.status(404).json({ detail: 'Employee not found' });
    assignedId = worker.user_id;
    assignedName = worker.name;
  } else if (nextStatus === 'in_progress' && req.user.role !== 'admin') {
    assignedId = req.user.user_id;
    assignedName = req.user.name;
  }

  await dbRun(
    'UPDATE bills SET work_status = ?, assigned_to = ?, assigned_to_name = ? WHERE id = ?',
    [nextStatus, assignedId, assignedName, bill.id]
  );
  await logActivity({
    event_type: 'work_status_updated',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    target_worker_name: assignedName || (nextStatus === 'in_progress' ? 'In Progress' : 'Order Received'),
  });
  res.json({
    work_status: nextStatus,
    assigned_to: assignedId,
    assigned_to_name: assignedName,
  });
}));

app.post('/api/bills/:id/ready-whatsapp-sent', authRequired, ah(async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });
  await dbRun('UPDATE bills SET ready_whatsapp_sent = 1 WHERE id = ?', [bill.id]);
  await logActivity({
    event_type: 'ready_whatsapp_sent',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    target_worker_name: `Bill #${bill.billNo}`,
  });
  res.json({ ok: true, ready_whatsapp_sent: 1 });
}));

// Record advance/due payment (UPI QR / Cash) and recalculate down & pending safely
app.post('/api/bills/:id/record-payment', authRequired, ah(async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });

  const currentPending = Math.max(0, Number(bill.pending) || 0);
  if (currentPending <= 0) {
    return res.status(400).json({ detail: 'No pending due amount left on this bill.' });
  }

  const rawPay = Number(req.body?.payAmount);
  if (!Number.isFinite(rawPay) || rawPay <= 0) {
    return res.status(400).json({ detail: 'Enter a valid payment amount greater than 0.' });
  }
  if (rawPay > currentPending + 0.001) {
    return res.status(400).json({ detail: `Payment cannot exceed remaining due (₹${currentPending}).` });
  }

  const applied = Number(Math.min(rawPay, currentPending).toFixed(2));
  const currentDown = Number(bill.down) || 0;
  const totalAmount = Number(bill.amount) || 0;
  const nextDown = Number((currentDown + applied).toFixed(2));
  const nextPending = Math.max(0, Number((totalAmount - nextDown).toFixed(2)));
  const method = String(req.body?.method || 'UPI').trim().slice(0, 30) || 'UPI';
  const paymentRef = String(req.body?.paymentRef || '').trim().slice(0, 80);
  if (paymentRef) {
    const dupUtr = await dbGet(
      "SELECT id FROM bills WHERE id != ? AND last_payment_method != 'UTR_PENDING' AND UPPER(TRIM(last_payment_ref)) = UPPER(?)",
      [bill.id, paymentRef]
    );
    if (dupUtr) {
      return res.status(409).json({ detail: 'This UTR / reference is already recorded on another paid bill.' });
    }
  }
  const nowIso = new Date().toISOString();

  await dbRun(
    `UPDATE bills
        SET down = ?, pending = ?, last_payment_ref = ?, last_payment_method = ?, last_payment_at = ?
      WHERE id = ?`,
    [nextDown, nextPending, paymentRef, method, nowIso, bill.id]
  );

  await logActivity({
    event_type: 'payment_recorded',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    target_worker_name: `₹${applied} (${method})`,
  });

  const updated = await dbGet('SELECT * FROM bills WHERE id = ?', [bill.id]);
  res.json(updated);
}));

app.put('/api/bills/:id/work-complete', authRequired, adminOnly, ah(async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });
  const currentAssignee = bill.work_completed_by
    ? await dbGet('SELECT role FROM users WHERE user_id = ?', [bill.work_completed_by])
    : undefined;
  if (req.user.role === 'admin' && currentAssignee?.role === 'owner') {
    return res.status(403).json({ detail: 'Only the owner can update a job assigned to the owner.' });
  }
  const worker = await dbGet('SELECT user_id, name FROM users WHERE user_id = ?', [String(req.body.workerId ?? '')]);
  if (!worker) return res.status(404).json({ detail: 'Employee not found' });

  await dbRun(
    `UPDATE bills SET assigned_to = ?, assigned_to_name = ?, work_completed_by = ?, work_completed_by_name = ?,
     work_change_requested_by = '', work_change_requested_by_name = '',
     work_change_requested_to = '', work_change_requested_to_name = '', work_change_requested_at = ''
     WHERE id = ?`,
    [worker.user_id, worker.name, worker.user_id, worker.name, bill.id]
  );
  await logActivity({
    event_type: 'work_assigned',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    previous_worker_name: bill.work_completed_by_name,
    target_worker_name: worker.name,
  });
  res.json({
    work_completed_by: worker.user_id,
    work_completed_by_name: worker.name,
    work_change_requested_to: '',
    work_change_requested_to_name: '',
  });
}));

app.post('/api/bills/:id/work-change-request', authRequired, ah(async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill) return res.status(404).json({ detail: 'Bill not found' });
  if (!bill.work_completed_by) {
    return res.status(400).json({ detail: 'This job is not marked as completed yet.' });
  }
  if (bill.work_change_requested_to) {
    return res.status(409).json({ detail: 'An employee change request is already pending for this bill.' });
  }
  if (bill.work_completed_by !== req.user.user_id) {
    return res.status(403).json({ detail: 'Only the assigned employee can request a job transfer.' });
  }
  const target = await dbGet('SELECT user_id, name, role FROM users WHERE user_id = ?', [String(req.body.workerId ?? '')]);
  if (!target) return res.status(404).json({ detail: 'Employee not found' });
  if (target.user_id === bill.work_completed_by) {
    return res.status(400).json({ detail: 'This employee is already assigned to this job.' });
  }

  if (!sec.requiresWorkChangeApproval(req.user.role, target.role)) {
    await dbRun(
      `UPDATE bills SET assigned_to = ?, assigned_to_name = ?, work_completed_by = ?, work_completed_by_name = ?,
       work_change_requested_by = '', work_change_requested_by_name = '',
       work_change_requested_to = '', work_change_requested_to_name = '', work_change_requested_at = ''
       WHERE id = ?`,
      [target.user_id, target.name, target.user_id, target.name, bill.id]
    );
    await logActivity({
      event_type: 'work_assigned',
      actor_id: req.user.user_id,
      actor_name: req.user.name,
      bill_id: bill.id,
      bill_no: bill.billNo,
      customer_name: bill.name,
      previous_worker_name: bill.work_completed_by_name,
      target_worker_name: target.name,
    });
    return res.json({
      assigned_to: target.user_id,
      assigned_to_name: target.name,
      work_completed_by: target.user_id,
      work_completed_by_name: target.name,
      work_change_requested_by: '',
      work_change_requested_by_name: '',
      work_change_requested_to: '',
      work_change_requested_to_name: '',
    });
  }

  const requestedAt = new Date().toISOString();
  const update = await dbRun(
    `UPDATE bills SET work_change_requested_by = ?, work_change_requested_by_name = ?,
     work_change_requested_to = ?, work_change_requested_to_name = ?, work_change_requested_at = ?
     WHERE id = ? AND work_completed_by != '' AND (work_change_requested_to IS NULL OR work_change_requested_to = '')`,
    [req.user.user_id, req.user.name, target.user_id, target.name, requestedAt, bill.id]
  );
  if (update.changes === 0) {
    return res.status(409).json({ detail: 'An employee change request is already pending for this bill.' });
  }
  await logActivity({
    event_type: 'work_change_requested',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    previous_worker_name: bill.work_completed_by_name,
    target_worker_name: target.name,
  });
  res.json({
    work_change_requested_by: req.user.user_id,
    work_change_requested_by_name: req.user.name,
    work_change_requested_to: target.user_id,
    work_change_requested_to_name: target.name,
    work_change_requested_at: requestedAt,
  });
}));

app.get('/api/work-change-requests', authRequired, ah(async (req, res) => {
  const rows = await dbAll(
    `SELECT id AS bill_id, billNo, name AS customer_name,
     work_completed_by, work_completed_by_name AS current_worker_name,
     work_change_requested_by, work_change_requested_by_name AS requester_name,
     work_change_requested_to, work_change_requested_to_name AS target_name
     FROM bills WHERE work_change_requested_to != ''`
  );
  const visible = rows.filter((r) => r.work_change_requested_to === req.user.user_id);
  res.json(visible);
}));

app.post('/api/bills/:id/work-change-response', authRequired, ah(async (req, res) => {
  const bill = await dbGet('SELECT * FROM bills WHERE id = ?', [req.params.id]);
  if (!bill || !bill.work_change_requested_to) {
    return res.status(404).json({ detail: 'No pending change request' });
  }

  if (bill.work_change_requested_to !== req.user.user_id) {
    return res.status(403).json({ detail: 'Only the employee receiving this job can respond to the request.' });
  }

  const accept = Boolean(req.body.accept);
  const newWorkerId = accept ? bill.work_change_requested_to : bill.work_completed_by;
  const newWorkerName = accept ? bill.work_change_requested_to_name : bill.work_completed_by_name;

  await dbRun(
    `UPDATE bills SET assigned_to = ?, assigned_to_name = ?, work_completed_by = ?, work_completed_by_name = ?,
     work_change_requested_by = '', work_change_requested_by_name = '',
     work_change_requested_to = '', work_change_requested_to_name = '', work_change_requested_at = ''
     WHERE id = ?`,
    [newWorkerId, newWorkerName, newWorkerId, newWorkerName, bill.id]
  );
  await logActivity({
    event_type: accept ? 'work_change_accepted' : 'work_change_rejected',
    actor_id: req.user.user_id,
    actor_name: req.user.name,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    previous_worker_name: bill.work_completed_by_name,
    target_worker_name: bill.work_change_requested_to_name,
  });
  res.json({
    assigned_to: newWorkerId,
    assigned_to_name: newWorkerName,
    work_completed_by: newWorkerId,
    work_completed_by_name: newWorkerName,
    work_change_requested_to: '',
    work_change_requested_to_name: '',
  });
}));

app.get('/api/work-activity', authRequired, ah(async (req, res) => {
  const cutoff = new Date(Date.now() - 24 * 60 * MINUTE).toISOString();
  const rows = await dbAll(
    'SELECT * FROM work_activity WHERE created_at >= ? ORDER BY id DESC LIMIT 100',
    [cutoff]
  );
  res.json(rows);
}));

app.get('/api/work-stats', authRequired, adminOnly, ah(async (req, res) => {
  const rows = await dbAll(`
    SELECT
      date(b.work_completed_at, '+5 hours', '+30 minutes') AS work_date,
      b.work_completed_by AS worker_id,
      COALESCE(u.name, b.work_completed_by_name) AS worker_name,
      COALESCE(u.role, 'employee') AS worker_role,
      COUNT(*) AS job_count
    FROM bills b
    LEFT JOIN users u ON u.user_id = b.work_completed_by
    WHERE b.work_completed_by != '' AND b.work_completed_at != ''
    GROUP BY work_date, b.work_completed_by
    ORDER BY work_date DESC, job_count DESC
  `);
  res.json(rows);
}));


function crc32Table() {
  const tbl = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    tbl[n] = c >>> 0;
  }
  return tbl;
}
const CRC_TABLE = crc32Table();
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function adler32(buf) {
  let a = 1, b = 0;
  for (let i = 0; i < buf.length; i++) {
    a = (a + buf[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}
function makePngChunk(typeStr, dataBuf) {
  const typeBuf = Buffer.from(typeStr, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(dataBuf.length, 0);
  const crcInput = Buffer.concat([typeBuf, dataBuf]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, dataBuf, crcBuf]);
}
function buildServerQrMatrix(text) {
  const utf8 = Array.from(Buffer.from(String(text || ''), 'utf8'));
  if (!utf8.length) return null;
  const capacities = [0, 19, 34, 55, 80, 108, 136, 156, 194, 232, 274];
  const sizes = [0, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57];
  const rsTable = [
    null,
    [1, 1, 19, 0, 0, 7],
    [1, 1, 34, 0, 0, 10],
    [1, 1, 55, 0, 0, 15],
    [1, 1, 80, 0, 0, 20],
    [1, 1, 108, 0, 0, 26],
    [2, 2, 68, 0, 0, 18],
    [2, 2, 78, 0, 0, 20],
    [2, 2, 97, 0, 0, 24],
    [2, 2, 116, 0, 0, 30],
    [4, 2, 68, 2, 69, 18],
  ];
  let ver = 0;
  for (let v = 1; v <= 10; v++) {
    const ccBits = v < 10 ? 8 : 16;
    if (4 + ccBits + utf8.length * 8 <= capacities[v] * 8) { ver = v; break; }
  }
  if (!ver) return null;

  const bits = [];
  const pushBits = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  pushBits(0b0100, 4);
  pushBits(utf8.length, ver < 10 ? 8 : 16);
  for (const b of utf8) pushBits(b, 8);

  const totalDataBits = capacities[ver] * 8;
  const termLen = Math.min(4, totalDataBits - bits.length);
  if (termLen > 0) pushBits(0, termLen);
  while (bits.length % 8 !== 0) bits.push(0);
  const padBytes = [0xec, 0x11];
  let pIdx = 0;
  while (bits.length < totalDataBits) { pushBits(padBytes[pIdx % 2], 8); pIdx++; }

  const dataCW = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    dataCW.push(byte);
  }

  const exp = new Array(512), log = new Array(256);
  let x = 1;
  for (let i = 0; i < 255; i++) { exp[i] = x; log[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
  for (let i = 255; i < 512; i++) exp[i] = exp[i - 255];
  const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : exp[(log[a] + log[b]) % 255]);
  const rsGenPoly = (ecLen) => {
    let poly = [1];
    for (let i = 0; i < ecLen; i++) {
      const next = new Array(poly.length + 1).fill(0);
      for (let j = 0; j < poly.length; j++) { next[j] ^= poly[j]; next[j + 1] ^= gfMul(poly[j], exp[i]); }
      poly = next;
    }
    return poly;
  };
  const rsEncode = (msg, ecLen) => {
    const gen = rsGenPoly(ecLen);
    const ecc = new Array(ecLen).fill(0);
    for (let i = 0; i < msg.length; i++) {
      const factor = msg[i] ^ ecc[0];
      ecc.shift(); ecc.push(0);
      for (let j = 0; j < ecLen; j++) ecc[j] ^= gfMul(gen[j + 1], factor);
    }
    return ecc;
  };

  const [, g1Count, g1Len, g2Count, g2Len, ecPerBlock] = rsTable[ver];
  const blocksData = [], blocksEcc = [];
  let offset = 0;
  for (let g = 0; g < 2; g++) {
    const cnt = g === 0 ? g1Count : g2Count;
    const len = g === 0 ? g1Len : g2Len;
    for (let b = 0; b < cnt; b++) {
      const slice = dataCW.slice(offset, offset + len);
      offset += len;
      blocksData.push(slice);
      blocksEcc.push(rsEncode(slice, ecPerBlock));
    }
  }

  const interleaved = [];
  const maxDataLen = Math.max(g1Len, g2Len || 0);
  for (let i = 0; i < maxDataLen; i++) for (const blk of blocksData) if (i < blk.length) interleaved.push(blk[i]);
  for (let i = 0; i < ecPerBlock; i++) for (const ecc of blocksEcc) if (i < ecc.length) interleaved.push(ecc[i]);

  const finalBits = [];
  for (const cw of interleaved) for (let i = 7; i >= 0; i--) finalBits.push((cw >>> i) & 1);
  const remBits = [0, 0, 7, 7, 7, 7, 7, 0, 0, 0, 0][ver] || 0;
  for (let i = 0; i < remBits; i++) finalBits.push(0);

  const n = sizes[ver];
  const grid = Array.from({ length: n }, () => new Array(n).fill(null));
  const reserved = Array.from({ length: n }, () => new Array(n).fill(false));

  const placeFinder = (r0, c0) => {
    for (let r = -1; r <= 7; r++) for (let c = -1; c <= 7; c++) {
      const rr = r0 + r, cc = c0 + c;
      if (rr < 0 || rr >= n || cc < 0 || cc >= n) continue;
      const inBox = r >= 0 && r <= 6 && c >= 0 && c <= 6;
      const border = r === 0 || r === 6 || c === 0 || c === 6;
      const center = r >= 2 && r <= 4 && c >= 2 && c <= 4;
      grid[rr][cc] = inBox && (border || center) ? 1 : 0;
      reserved[rr][cc] = true;
    }
  };
  placeFinder(0, 0); placeFinder(0, n - 7); placeFinder(n - 7, 0);
  for (let i = 8; i < n - 8; i++) {
    const val = i % 2 === 0 ? 1 : 0;
    grid[6][i] = val; reserved[6][i] = true;
    grid[i][6] = val; reserved[i][6] = true;
  }
  grid[n - 8][8] = 1; reserved[n - 8][8] = true;

  const alignCenters = { 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50] };
  if (ver >= 2) {
    for (const r of alignCenters[ver]) for (const c of alignCenters[ver]) {
      if (reserved[r][c]) continue;
      for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) {
        const mDr = Math.abs(dr), mDc = Math.abs(dc);
        grid[r + dr][c + dc] = (mDr === 2 || mDc === 2 || (dr === 0 && dc === 0)) ? 1 : 0;
        reserved[r + dr][c + dc] = true;
      }
    }
  }
  for (let i = 0; i < 9; i++) { if (i < n) { reserved[8][i] = true; reserved[i][8] = true; } }
  for (let i = 0; i < 8; i++) { reserved[8][n - 1 - i] = true; reserved[n - 1 - i][8] = true; }
  if (ver >= 7) {
    for (let i = 0; i < 6; i++) for (let j = 0; j < 3; j++) { reserved[n - 11 + j][i] = true; reserved[i][n - 11 + j] = true; }
  }

  let bitIdx = 0, upward = true;
  for (let col = n - 1; col >= 1; col -= 2) {
    if (col === 6) col = 5;
    for (let count = 0; count < n; count++) {
      const row = upward ? (n - 1 - count) : count;
      for (const c of [col, col - 1]) {
        if (!reserved[row][c]) grid[row][c] = bitIdx < finalBits.length ? finalBits[bitIdx++] : 0;
      }
    }
    upward = !upward;
  }

  const maskFns = [
    (r, c) => (r + c) % 2 === 0,
    (r) => r % 2 === 0,
    (_, c) => c % 3 === 0,
    (r, c) => (r + c) % 3 === 0,
    (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
    (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
    (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
    (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
  ];
  const writeFormat = (g, maskId) => {
    const d = (0b01 << 3) | maskId;
    let rem = d << 10;
    const poly = 0x537;
    for (let i = 14; i >= 10; i--) if ((rem >>> i) & 1) rem ^= poly << (i - 10);
    const fmt = ((d << 10) | rem) ^ 0x5412;
    const fmtBit = (idx) => (fmt >>> (14 - idx)) & 1;
    const tlCoords = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
    for (let i = 0; i < 15; i++) { const [r, c] = tlCoords[i]; g[r][c] = fmtBit(i); }
    for (let i = 0; i < 7; i++) g[n - 1 - i][8] = fmtBit(i);
    for (let i = 7; i < 15; i++) g[8][n - 15 + i] = fmtBit(i);
  };
  if (ver >= 7) {
    let rem = ver << 12;
    const vPoly = 0x1f25;
    for (let i = 17; i >= 12; i--) if ((rem >>> i) & 1) rem ^= vPoly << (i - 12);
    const vInfo = (ver << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const bit = (vInfo >>> i) & 1;
      const r = Math.floor(i / 3), c = n - 11 + (i % 3);
      grid[r][c] = bit; grid[c][r] = bit;
    }
  }

  let bestGrid = null, bestScore = Infinity;
  for (let m = 0; m < 8; m++) {
    const candidate = grid.map((row, r) => row.map((cell, c) => (reserved[r][c] ? cell : (cell ^ (maskFns[m](r, c) ? 1 : 0)))));
    writeFormat(candidate, m);
    let penalty = 0;
    for (let r = 0; r < n; r++) {
      let run = 1;
      for (let c = 1; c < n; c++) { if (candidate[r][c] === candidate[r][c - 1]) run++; else { if (run >= 5) penalty += 3 + (run - 5); run = 1; } }
      if (run >= 5) penalty += 3 + (run - 5);
    }
    for (let c = 0; c < n; c++) {
      let run = 1;
      for (let r = 1; r < n; r++) { if (candidate[r][c] === candidate[r - 1][c]) run++; else { if (run >= 5) penalty += 3 + (run - 5); run = 1; } }
      if (run >= 5) penalty += 3 + (run - 5);
    }
    for (let r = 0; r < n - 1; r++) for (let c = 0; c < n - 1; c++) {
      const v = candidate[r][c];
      if (v === candidate[r][c + 1] && v === candidate[r + 1][c] && v === candidate[r + 1][c + 1]) penalty += 3;
    }
    let darkCount = 0;
    for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (candidate[r][c]) darkCount++;
    penalty += Math.floor(Math.abs((darkCount * 100) / (n * n) - 50) / 5) * 10;
    if (penalty < bestScore) { bestScore = penalty; bestGrid = candidate; }
  }
  return bestGrid;
}

function renderQrPngBuffer(text, scale = 8) {
  const mat = buildServerQrMatrix(text);
  const n = mat.length;
  const quiet = 2;
  const totalMod = n + quiet * 2;
  const width = totalMod * scale;
  const height = totalMod * scale;

  // Uncompressed DEFLATE blocks (BTYPE=00) so zero extra libraries are needed
  const rawScanlines = [];
  for (let y = 0; y < height; y++) {
    const modR = Math.floor(y / scale) - quiet;
    const row = Buffer.alloc(1 + width * 4);
    row[0] = 0; // filter type 0
    for (let x = 0; x < width; x++) {
      const modC = Math.floor(x / scale) - quiet;
      const isDark = modR >= 0 && modR < n && modC >= 0 && modC < n && mat[modR][modC] === 1;
      const px = isDark ? 17 : 255;
      const idx = 1 + x * 4;
      row[idx] = px; row[idx + 1] = px; row[idx + 2] = px; row[idx + 3] = 255;
    }
    rawScanlines.push(row);
  }
  const raw = Buffer.concat(rawScanlines);
  const maxBlock = 65535;
  const deflateParts = [];
  for (let i = 0; i < raw.length; i += maxBlock) {
    const chunk = raw.subarray(i, i + maxBlock);
    const isLast = i + maxBlock >= raw.length ? 1 : 0;
    const hdr = Buffer.alloc(5);
    hdr[0] = isLast;
    hdr.writeUInt16LE(chunk.length, 1);
    hdr.writeUInt16LE((~chunk.length) & 0xffff, 3);
    deflateParts.push(hdr, chunk);
  }
  const adlerBuf = Buffer.alloc(4);
  adlerBuf.writeUInt32BE(adler32(raw), 0);
  const zlibStream = Buffer.concat([Buffer.from([0x78, 0x01]), ...deflateParts, adlerBuf]);

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;

  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    makePngChunk('IHDR', ihdr),
    makePngChunk('IDAT', zlibStream),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]);
}


// Public PNG QR endpoint for a verified bill's pending amount (no secrets exposed)
app.get('/api/public/qr', ah(async (req, res) => {
  const billNo = String(req.query.billNo ?? '').trim();
  const code = String(req.query.code ?? '').trim().toUpperCase().replace(/\s+/g, '');
  const upiId = String(process.env.UPI_ID || req.query.upi || '').trim();
  const merchantName = String(process.env.UPI_MERCHANT_NAME || 'Kalyani Embroidery').trim() || 'Kalyani Embroidery';

  if (!billNo || billNo.length > 50 || !code || code.length > 20 || !upiId) {
    return res.status(400).json({ detail: 'Missing billNo, code, or UPI_ID.' });
  }

  const bill = await dbGet(
    `SELECT billNo, name, pending
       FROM bills
      WHERE LOWER(TRIM(billNo)) = LOWER(?)
        AND UPPER(TRIM(tracking_code)) = UPPER(?)`,
    [billNo, code]
  );
  if (!bill) {
    return res.status(404).json({ detail: 'Bill not found.' });
  }

  const pendingAmt = Math.max(0, Number(bill.pending) || 0);
  if (pendingAmt <= 0) {
    return res.status(400).json({ detail: 'No pending amount on this bill.' });
  }

  const upiUri = `upi://pay?pa=${encodeURIComponent(upiId)}&pn=${encodeURIComponent(merchantName)}&am=${encodeURIComponent(pendingAmt.toFixed(2))}&tn=${encodeURIComponent(`Bill #${bill.billNo}`)}&cu=INR`;
  // Build clean QR matrix & render a crisp PNG without external network dependencies
  const pngBuf = renderQrPngBuffer(upiUri, 8);
  res.setHeader('Content-Type', 'image/png');
  res.setHeader('Cache-Control', 'no-store');
  return res.send(pngBuf);
}));

// Public customer tracking endpoint (no login required, exact Bill No + Unique Code match, rate-limited).
app.post('/api/public/track', ah(async (req, res) => {
  const ip = clientIp(req);
  const ipKey = `track-ip:${ip}`;
  const locked = await lockedForMs(ipKey);
  if (locked) return sendTooMany(res, locked);

  const billNo = String(req.body.billNo ?? '').trim();
  const code = String(req.body.code ?? '').trim().toUpperCase().replace(/\s+/g, '');

  if (!billNo || billNo.length > 50 || !code || code.length > 20) {
    await recordFailure(ipKey, LIMITS.trackIp);
    return res.status(400).json({ detail: 'Please enter both Bill Number and Unique Code.' });
  }

  const bill = await dbGet(
    `SELECT name, billNo, item, delivery_date, amount, down, pending, created_at,
            work_status, assigned_to_name,
            work_completed_by, work_completed_by_name, work_completed_at,
            last_payment_ref, last_payment_method, last_payment_at
       FROM bills
      WHERE LOWER(TRIM(billNo)) = LOWER(?)
        AND UPPER(TRIM(tracking_code)) = UPPER(?)`,
    [billNo, code]
  );

  if (!bill) {
    await recordFailure(ipKey, LIMITS.trackIp);
    return res.status(404).json({ detail: 'Bill number and unique code do not match.' });
  }

  const isCompleted = Boolean(bill.work_completed_by);
  const workStatus = isCompleted
    ? 'completed'
    : bill.work_status === 'in_progress'
      ? 'in_progress'
      : 'received';

  return res.json({
    name: bill.name,
    billNo: bill.billNo,
    item: bill.item || '',
    delivery_date: bill.delivery_date || '',
    amount: Number(bill.amount) || 0,
    down: Number(bill.down) || 0,
    pending: Number(bill.pending) || 0,
    created_at: bill.created_at || '',
    work_status: workStatus,
    assigned_to_name: bill.assigned_to_name || '',
    is_completed: isCompleted,
    work_completed_by_name: bill.work_completed_by_name || '',
    work_completed_at: bill.work_completed_at || '',
    payment_status: (Number(bill.pending) || 0) <= 0 ? 'paid' : (Number(bill.down) || 0) > 0 ? 'partial' : 'unpaid',
    pending_verification: bill.last_payment_method === 'UTR_PENDING' && (Number(bill.pending) || 0) > 0,
    last_payment_ref: bill.last_payment_ref || '',
    last_payment_method: bill.last_payment_method || '',
    last_payment_at: bill.last_payment_at || '',
    upi_id: String(process.env.UPI_ID || '').trim(),
    merchant_name: String(process.env.UPI_MERCHANT_NAME || 'Kalyani Embroidery').trim() || 'Kalyani Embroidery',
  });
}));

// Public customer UTR claim endpoint: NEVER marks the bill as paid automatically!
// Requires a valid 12-digit UPI UTR / Reference number and stores it as a pending verification claim
// for the shop owner/staff to verify against their actual bank/UPI statement.
app.post('/api/public/submit-utr', ah(async (req, res) => {
  const ip = clientIp(req);
  const ipKey = `track-ip:${ip}`;
  const locked = await lockedForMs(ipKey);
  if (locked) return sendTooMany(res, locked);

  const billNo = String(req.body.billNo ?? '').trim();
  const code = String(req.body.code ?? '').trim().toUpperCase().replace(/\s+/g, '');
  const utr = String(req.body.utr ?? '').trim().replace(/\s+/g, '');

  if (!billNo || billNo.length > 50 || !code || code.length > 20) {
    await recordFailure(ipKey, LIMITS.trackIp);
    return res.status(400).json({ detail: 'Bill Number and Unique Code are required.' });
  }
  if (!/^[A-Za-z0-9]{10,22}$/.test(utr)) {
    return res.status(400).json({ detail: 'Please enter a valid 12-digit UPI Transaction ID / UTR number.' });
  }

  const bill = await dbGet(
    `SELECT *
       FROM bills
      WHERE LOWER(TRIM(billNo)) = LOWER(?)
        AND UPPER(TRIM(tracking_code)) = UPPER(?)`,
    [billNo, code]
  );

  if (!bill) {
    await recordFailure(ipKey, LIMITS.trackIp);
    return res.status(404).json({ detail: 'Bill number and unique code do not match.' });
  }

  const currentPending = Math.max(0, Number(bill.pending) || 0);
  if (currentPending <= 0) {
    return res.status(400).json({ detail: 'This bill is already paid.' });
  }

  const existingDuplicate = await dbGet(
    'SELECT id, billNo FROM bills WHERE id != ? AND UPPER(TRIM(last_payment_ref)) = UPPER(?)',
    [bill.id, utr]
  );
  if (existingDuplicate) {
    return res.status(409).json({ detail: 'This UTR / Transaction ID has already been used on another bill.' });
  }

  await dbRun(
    `UPDATE bills
        SET last_payment_ref = ?, last_payment_method = 'UTR_PENDING'
      WHERE id = ?`,
    [utr, bill.id]
  );

  await logActivity({
    event_type: 'utr_submitted',
    actor_id: 'customer',
    actor_name: `${bill.name} (Customer)`,
    bill_id: bill.id,
    bill_no: bill.billNo,
    customer_name: bill.name,
    target_worker_name: `UTR ${utr} (Verify ₹${currentPending})`,
  });

  return res.json({
    ok: true,
    pending_verification: true,
    utr,
    pending: currentPending,
  });
}));

// Unknown API paths get JSON 404 instead of the HTML page.
app.use('/api', (req, res) => res.status(404).json({ detail: 'Not found' }));

app.get(/.*/, (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.use((err, req, res, next) => {
  if (err && (err.type === 'entity.parse.failed' || err.type === 'entity.too.large')) {
    return res.status(400).json({ detail: 'Invalid request' });
  }
  console.error('[ERROR]', req.method, req.path, err);
  res.status(500).json({ detail: 'Something went wrong. Please try again.' });
});

async function start() {
  await initDb();
  setInterval(() => purgeExpired().catch((e) => console.error('[PURGE]', e.message)), 10 * MINUTE).unref();
  app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
}

start().catch((err) => {
  console.error('FATAL: startup failed', err);
  process.exit(1);
});

module.exports = app;

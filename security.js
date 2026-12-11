'use strict';

const crypto = require('crypto');
const { promisify } = require('util');

const scryptAsync = promisify(crypto.scrypt);
const pbkdf2Async = promisify(crypto.pbkdf2);
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const KEY_LEN = 64;
const LEGACY_HASH_RE = /^[0-9a-f]{32}:[0-9a-f]{128}$/;
const PBKDF2_HASH_RE = /^pbkdf2_sha256\$(\d+)\$([^$]+)\$([0-9a-f]{64})$/i;

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function isValidBusinessRole(role) {
  return role === 'employee' || role === 'admin' || role === 'owner';
}

function isOwnerRole(role) {
  return role === 'owner';
}

function isAdminOrOwner(role) {
  return role === 'admin' || role === 'owner';
}

function requiresWorkChangeApproval(requesterRole, targetRole) {
  return !isAdminOrOwner(requesterRole) && targetRole !== 'owner';
}

function canEditAllBusinessData(role) {
  return isAdminOrOwner(role);
}


async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const key = await scryptAsync(String(password), salt, KEY_LEN, SCRYPT_PARAMS);
  return `scrypt$${salt}$${key.toString('hex')}`;
}

function isHashedPassword(stored) {
  return (
    typeof stored === 'string' &&
    (stored.startsWith('scrypt$') || LEGACY_HASH_RE.test(stored) || PBKDF2_HASH_RE.test(stored))
  );
}

async function verifyPassword(password, stored) {
  if (typeof stored !== 'string') return false;

  const pbkdf2Match = PBKDF2_HASH_RE.exec(stored);
  if (pbkdf2Match) {
    const iterations = Number(pbkdf2Match[1]);
    const pbkdf2Salt = pbkdf2Match[2];
    const expectedBuf = Buffer.from(pbkdf2Match[3], 'hex');
    if (!Number.isInteger(iterations) || iterations < 1000 || iterations > 2000000) return false;

    const actualUtf8 = await pbkdf2Async(String(password), pbkdf2Salt, iterations, expectedBuf.length, 'sha256');
    if (expectedBuf.length === actualUtf8.length && crypto.timingSafeEqual(actualUtf8, expectedBuf)) {
      return true;
    }
    if (/^[0-9a-f]+$/i.test(pbkdf2Salt) && pbkdf2Salt.length % 2 === 0) {
      const actualHex = await pbkdf2Async(
        String(password),
        Buffer.from(pbkdf2Salt, 'hex'),
        iterations,
        expectedBuf.length,
        'sha256'
      );
      if (expectedBuf.length === actualHex.length && crypto.timingSafeEqual(actualHex, expectedBuf)) {
        return true;
      }
    }
    return false;
  }

  let salt;
  let expectedHex;
  if (stored.startsWith('scrypt$')) {
    const parts = stored.split('$');
    if (parts.length !== 3) return false;
    salt = parts[1];
    expectedHex = parts[2];
    // Validate salt and hash are valid hex strings
    if (!/^[0-9a-f]{32}$/i.test(salt) || !/^[0-9a-f]{128}$/i.test(expectedHex)) return false;
  } else if (LEGACY_HASH_RE.test(stored)) {
    [salt, expectedHex] = stored.split(':');
    // Validate legacy salt and hash are valid hex strings
    if (!/^[0-9a-f]{32}$/i.test(salt) || !/^[0-9a-f]{128}$/i.test(expectedHex)) return false;
  } else {
    return false;
  }

  const expected = Buffer.from(expectedHex, 'hex');
  const actual = await scryptAsync(String(password), salt, KEY_LEN, SCRYPT_PARAMS);
  return expected.length === actual.length && crypto.timingSafeEqual(actual, expected);
}


function nextFailureState(state, now, { max, windowMs, blockMs }) {
  if (state && state.lockedUntil > now) {
    return {
      failCount: state.failCount || 0,
      windowStart: state.windowStart || now,
      lockedUntil: state.lockedUntil,
      retryMs: state.lockedUntil - now,
    };
  }

  let failCount = 1;
  let windowStart = now;
  if (state && state.failCount && now - (state.windowStart || now) < windowMs) {
    failCount = state.failCount + 1;
    windowStart = state.windowStart;
  }

  let lockedUntil = 0;
  if (failCount >= max) {
    lockedUntil = now + blockMs;
    failCount = 0;
  }

  return {
    failCount,
    windowStart,
    lockedUntil,
    retryMs: lockedUntil > now ? lockedUntil - now : 0,
  };
}

function remainingLock(state, now) {
  return state && state.lockedUntil > now ? state.lockedUntil - now : 0;
}


const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const TOTP_STEP_SECONDS = 30;

function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buffer) {
    value = ((value << 8) | byte) & 0xffffff;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(text) {
  const clean = String(text).toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const ch of clean) {
    const idx = BASE32.indexOf(ch);
    if (idx < 0) throw new Error('Invalid base32 character');
    value = ((value << 5) | idx) & 0xffffff;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function generateTotpSecret() {
  return crypto.randomBytes(20);
}

function totpAt(secret, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac('sha1', secret).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    (hmac[offset + 1] << 16) |
    (hmac[offset + 2] << 8) |
    hmac[offset + 3];
  return String(binary % 1000000).padStart(6, '0');
}

function verifyTotp(secret, code, { now = Date.now(), lastStep = -1, window = 1 } = {}) {
  const given = String(code || '');
  if (!/^\d{6}$/.test(given)) return null;
  const current = Math.floor(now / 1000 / TOTP_STEP_SECONDS);
  const givenBuf = Buffer.from(given);
  for (let step = current - window; step <= current + window; step += 1) {
    if (step <= lastStep) continue;
    const expected = Buffer.from(totpAt(secret, step));
    if (crypto.timingSafeEqual(expected, givenBuf)) return step;
  }
  return null;
}

function otpauthUri({ secretB32, issuer, account }) {
  const label = encodeURIComponent(`${issuer}:${account}`);
  return (
    `otpauth://totp/${label}?secret=${secretB32}` +
    `&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=${TOTP_STEP_SECONDS}`
  );
}


function deriveKey(appSecret) {
  return crypto.createHash('sha256').update(`kalyani-secret-box|${appSecret}`).digest();
}

function encryptText(plainText, appSecret) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', deriveKey(appSecret), iv);
  const enc = Buffer.concat([cipher.update(String(plainText), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return ['v1', iv.toString('hex'), tag.toString('hex'), enc.toString('hex')].join(':');
}

function decryptText(payload, appSecret) {
  const [version, ivHex, tagHex, encHex] = String(payload).split(':');
  if (version !== 'v1' || !ivHex || !tagHex || !encHex) throw new Error('Unknown secret format');
  const decipher = crypto.createDecipheriv('aes-256-gcm', deriveKey(appSecret), Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(encHex, 'hex')), decipher.final()]).toString('utf8');
}


function generateOtp() {
  return String(crypto.randomInt(0, 1000000)).padStart(6, '0');
}

function hashOtp(appSecret, userId, otp) {
  return crypto.createHmac('sha256', appSecret).update(`otp|${userId}|${otp}`).digest('hex');
}

function otpMatches(appSecret, userId, otp, storedHash) {
  if (!storedHash) return false;
  const a = Buffer.from(hashOtp(appSecret, userId, otp), 'hex');
  const b = Buffer.from(String(storedHash), 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

module.exports = {
  randomToken,
  sha256,
  hashPassword,
  isValidBusinessRole,
  isOwnerRole,
  isAdminOrOwner,
  requiresWorkChangeApproval,
  canEditAllBusinessData,
  verifyPassword,
  isHashedPassword,
  nextFailureState,
  remainingLock,
  base32Encode,
  base32Decode,
  generateTotpSecret,
  totpAt,
  verifyTotp,
  otpauthUri,
  encryptText,
  decryptText,
  generateOtp,
  hashOtp,
  otpMatches,
  TOTP_STEP_SECONDS,
};

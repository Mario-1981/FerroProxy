import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import 'dotenv/config';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import QRCode from 'qrcode';
import { INITIAL_PROXY_STATE } from './src/data/initialState.ts';
import type {
  AccessList,
  AdminSecurityConfig,
  AdminSecurityKeyInfo,
  AdminUser,
  AuditEntry,
  CrowdSecConfig,
  GeoIpConfig,
  HostGeoIpMode,
  ProxyHost,
  ProxyState,
  RedirectionHost,
  StreamRule,
  TlsCertificate,
  WellKnownEntry,
} from './src/types/proxy.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.FERROPROXY_JWT_SECRET
  ? Buffer.from(process.env.FERROPROXY_JWT_SECRET, 'utf8')
  : crypto.randomBytes(32);

interface PasswordRecord {
  salt: string;
  hashHex: string;
}

interface TokenPayload {
  sub: string;
  email: string;
  jti: string;
  purpose: 'session' | '2fa_pending';
  iat: number;
  exp: number;
}

interface TotpRecord {
  secretBase32: string;
  lastUsedStep?: number;
  backupCodeHashes: PasswordRecord[];
}

interface StoredWebAuthnKey extends AdminSecurityKeyInfo {
  publicKeySpki: string;
}

interface WebAuthnChallengeRecord {
  challenge: string;
  userId: string;
  purpose: 'register' | 'login';
  rpId: string;
  expiresAt: number;
}

interface AuthedRequest extends Request {
  authUser?: AdminUser;
  authTokenJti?: string;
  authTokenExp?: number;
  clientIpNormalized?: string;
}

function cloneInitialState(): ProxyState {
  return structuredClone(INITIAL_PROXY_STATE);
}

let state: ProxyState = cloneInitialState();
const passwordStore = new Map<string, PasswordRecord>();
const totpStore = new Map<string, TotpRecord>();
const pendingTotpStore = new Map<string, { secretBase32: string; expiresAt: number }>();
const webauthnStore = new Map<string, StoredWebAuthnKey[]>();
const webauthnChallenges = new Map<string, WebAuthnChallengeRecord>();
const revokedTokens = new Map<string, number>(); // jti -> exp (Unix-Sekunden), automatisch bereinigt
const authRateLimiter = new Map<string, { count: number; resetAt: number }>();
const AUTH_WINDOW_MS = 5 * 60 * 1000;
const AUTH_MAX_ATTEMPTS = 15;
let adminClaimed = false;

function pruneRevokedTokens(nowSec: number): void {
  if (revokedTokens.size < 64) return;
  for (const [jti, exp] of revokedTokens) {
    if (exp < nowSec) revokedTokens.delete(jti);
  }
}

function checkAuthRateLimit(ip: string): { allowed: boolean; retryAfterSecs: number } {
  const now = Date.now();
  if (authRateLimiter.size > 256) {
    for (const [k, v] of authRateLimiter) {
      if (v.resetAt <= now) authRateLimiter.delete(k);
    }
  }
  const existing = authRateLimiter.get(ip);
  if (!existing || existing.resetAt <= now) {
    authRateLimiter.set(ip, { count: 1, resetAt: now + AUTH_WINDOW_MS });
    return { allowed: true, retryAfterSecs: 0 };
  }
  if (existing.count >= AUTH_MAX_ATTEMPTS) {
    return { allowed: false, retryAfterSecs: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)) };
  }
  existing.count += 1;
  return { allowed: true, retryAfterSecs: 0 };
}

function resetAuthRateLimit(ip: string): void {
  authRateLimiter.delete(ip);
}

function isSafeHostOrIp(val: string): boolean {
  const trimmed = val.trim();
  if (!trimmed || trimmed.length > 253) return false;
  return /^[A-Za-z0-9._:\-[\]]+$/.test(trimmed);
}

function isSafeDomainPattern(val: string): boolean {
  const trimmed = val.trim().toLowerCase();
  if (!trimmed || trimmed.length > 253) return false;
  return /^(\*\.)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/.test(trimmed);
}

function isSafePemPath(val: string): boolean {
  const trimmed = val.trim();
  if (!trimmed || trimmed.includes('..') || trimmed.includes('\0')) return false;
  return /^[A-Za-z0-9_./-]+$/.test(trimmed);
}

function isValidPort(port: unknown): port is number {
  return typeof port === 'number' && Number.isInteger(port) && port >= 1 && port <= 65535;
}

const DISALLOWED_WELL_KNOWN_MIME = new Set([
  'text/html',
  'application/xhtml+xml',
  'image/svg+xml',
  'text/javascript',
  'application/javascript',
  'application/x-javascript',
]);

const FORBIDDEN_WELL_KNOWN_HEADERS = new Set([
  'set-cookie',
  'transfer-encoding',
  'content-length',
  'connection',
  'host',
  'upgrade',
  'proxy-authenticate',
  'proxy-authorization',
  'content-type',
  'location',
  'access-control-allow-credentials',
  'x-content-type-options',
]);

function normalizeWellKnownPath(raw: string): string | null {
  let s = String(raw || '').trim();
  if (s.startsWith('/.well-known/')) s = s.slice('/.well-known/'.length);
  else if (s.startsWith('.well-known/')) s = s.slice('.well-known/'.length);
  s = s.replace(/^\/+/, '').replace(/\/+$/, '');
  if (!s || s.length > 200) return null;
  if (s.includes('..') || s.includes('//') || s.includes('\\') || /[\s?#\0]/.test(s)) {
    return null;
  }
  if (!/^[A-Za-z0-9._~/-]+$/.test(s)) return null;
  const segments = s.split('/');
  if (segments.some((seg) => !seg || seg === '.' || seg === '..')) return null;
  return s;
}

function isSafeWellKnownContentType(raw: string): boolean {
  const trimmed = String(raw || '').trim();
  if (!trimmed || trimmed.length > 120 || /[\r\n\0]/.test(trimmed)) return false;
  if (!/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+(?:\s*;\s*charset=[A-Za-z0-9._-]+)?$/i.test(trimmed)) {
    return false;
  }
  const baseType = trimmed.split(';')[0].trim().toLowerCase();
  return !DISALLOWED_WELL_KNOWN_MIME.has(baseType);
}

function isSafeWellKnownRedirectUrl(raw: string): boolean {
  const trimmed = String(raw || '').trim();
  if (!trimmed || trimmed.length > 1024 || /[\r\n\0\s]/.test(trimmed)) return false;
  if (trimmed.startsWith('/')) {
    return !trimmed.startsWith('//');
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function sanitizeWellKnownHeaders(raw: unknown): Record<string, string> {
  const result: Record<string, string> = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return result;
  for (const [key, val] of Object.entries(raw as Record<string, unknown>)) {
    const k = String(key).trim();
    const v = String(val ?? '').trim();
    if (!k || k.length > 64 || !/^[A-Za-z0-9-]+$/.test(k)) continue;
    if (FORBIDDEN_WELL_KNOWN_HEADERS.has(k.toLowerCase())) continue;
    if (!v || v.length > 512 || /[\r\n\0]/.test(v)) continue;
    result[k] = v;
  }
  return result;
}

function matchDomainPattern(pattern: string, host: string): boolean {
  const p = pattern.trim().toLowerCase();
  const h = host.trim().toLowerCase().split(':')[0];
  if (!p || !h) return false;
  if (p === h) return true;
  if (p.startsWith('*.')) {
    const suffix = p.slice(1);
    return h.endsWith(suffix) && h.length > suffix.length;
  }
  return false;
}

function hashPasswordScrypt(password: string): PasswordRecord {
  const salt = crypto.randomBytes(16).toString('hex');
  const hashHex = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hashHex };
}

function verifyPasswordScrypt(password: string, record: PasswordRecord): boolean {
  const derived = crypto.scryptSync(password, record.salt, 64);
  const expected = Buffer.from(record.hashHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function base64UrlEncode(input: Buffer | string): string {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function base64UrlDecode(input: string): string {
  const pad = input.length % 4 === 0 ? '' : '='.repeat(4 - (input.length % 4));
  const b64 = input.replace(/-/g, '+').replace(/_/g, '/') + pad;
  return Buffer.from(b64, 'base64').toString('utf8');
}

function base64UrlToBuffer(input: string): Buffer {
  const pad = input.length % 4 === 0 ? '' : '='.repeat(4 - (input.length % 4));
  const b64 = input.replace(/-/g, '+').replace(/_/g, '/') + pad;
  return Buffer.from(b64, 'base64');
}

function signToken(
  user: AdminUser,
  ttlSeconds: number,
  purpose: 'session' | '2fa_pending' = 'session'
): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadObj: TokenPayload = {
    sub: user.id,
    email: user.email,
    jti: crypto.randomUUID(),
    purpose,
    iat: nowSec,
    exp: nowSec + Math.max(60, ttlSeconds),
  };
  const payload = base64UrlEncode(JSON.stringify(payloadObj));
  const signature = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${payload}`)
    .digest();
  return `${header}.${payload}.${base64UrlEncode(signature)}`;
}

function signSessionToken(user: AdminUser, ttlHours: number): string {
  return signToken(user, Math.max(1, ttlHours) * 3600, 'session');
}

function signPending2faToken(user: AdminUser): string {
  return signToken(user, 300, '2fa_pending');
}

function verifyToken(
  token: string,
  expectedPurpose: 'session' | '2fa_pending' = 'session'
): TokenPayload | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts;
  const expectedSig = base64UrlEncode(
    crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${payload}`).digest()
  );
  if (!timingSafeStringEqual(sig, expectedSig)) return null;
  try {
    const parsedHeader = JSON.parse(base64UrlDecode(header)) as { alg?: string; typ?: string };
    if (parsedHeader.alg !== 'HS256' || parsedHeader.typ !== 'JWT') {
      return null;
    }
    const parsed = JSON.parse(base64UrlDecode(payload)) as TokenPayload;
    const nowSec = Math.floor(Date.now() / 1000);
    if (
      !parsed.sub ||
      !parsed.jti ||
      !parsed.exp ||
      parsed.exp < nowSec ||
      parsed.purpose !== expectedPurpose
    ) {
      return null;
    }
    if (revokedTokens.has(parsed.jti)) return null;
    return parsed;
  } catch {
    return null;
  }
}

// =============================================================================
// 2FA: RFC 6238 TOTP (Authenticator-App) & Backup-Codes (nativ mit node:crypto)
// =============================================================================
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const BACKUP_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(str: string): Buffer {
  const clean = str.toUpperCase().replace(/[\s=-]+/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('Ungültiges Base32-Zeichen');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function generateTotpSecret(): string {
  return base32Encode(crypto.randomBytes(20)); // 160-Bit RFC 6238 Secret
}

function computeTotpAtStep(secretBuf: Buffer, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = crypto.createHmac('sha1', secretBuf).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binCode =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binCode % 1_000_000).padStart(6, '0');
}

function verifyTotpCode(
  secretBase32: string,
  rawCode: string,
  lastUsedStep?: number
): { valid: boolean; step: number } {
  const code = rawCode.replace(/[\s-]+/g, '');
  if (!/^\d{6}$/.test(code)) return { valid: false, step: 0 };
  let secretBuf: Buffer;
  try {
    secretBuf = base32Decode(secretBase32);
  } catch {
    return { valid: false, step: 0 };
  }
  const currentStep = Math.floor(Date.now() / 1000 / 30);
  for (const delta of [-1, 0, 1]) {
    const step = currentStep + delta;
    if (lastUsedStep !== undefined && step <= lastUsedStep) continue;
    const expected = computeTotpAtStep(secretBuf, step);
    if (timingSafeStringEqual(code, expected)) {
      return { valid: true, step };
    }
  }
  return { valid: false, step: 0 };
}

function buildOtpAuthUri(email: string, secretBase32: string): string {
  const label = encodeURIComponent(`FerroProxy:${email}`);
  return `otpauth://totp/${label}?secret=${secretBase32}&issuer=FerroProxy&algorithm=SHA1&digits=6&period=30`;
}

function generateBackupCodes(count = 8): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i += 1) {
    const raw = crypto.randomBytes(8);
    let chars = '';
    for (let j = 0; j < 8; j += 1) {
      chars += BACKUP_ALPHABET[raw[j] % BACKUP_ALPHABET.length];
    }
    codes.push(`${chars.slice(0, 4)}-${chars.slice(4)}`);
  }
  return codes;
}

function normalizeBackupCode(raw: string): string {
  return raw.toUpperCase().replace(/[^A-Z0-9]/g, '');
}

// =============================================================================
// 2FA: Native FIDO2 / WebAuthn (USB-Sicherheitsschlüssel) ohne schwere Libs
// =============================================================================
function extractRpId(req: Request): string {
  const forwardedHost = typeof req.headers['x-forwarded-host'] === 'string'
    ? req.headers['x-forwarded-host'].split(',')[0].trim()
    : '';
  const rawHost = (forwardedHost || req.headers.host || 'localhost').trim().toLowerCase();
  if (rawHost.startsWith('[')) {
    const end = rawHost.indexOf(']');
    return end > 1 ? rawHost.slice(1, end) : 'localhost';
  }
  const colonIdx = rawHost.indexOf(':');
  const host = colonIdx >= 0 ? rawHost.slice(0, colonIdx) : rawHost;
  return host || 'localhost';
}

function verifyOriginMatchesRpId(origin: string, rpId: string): boolean {
  try {
    const parsed = new URL(origin);
    const host = parsed.hostname.toLowerCase();
    const isLocalHttp =
      parsed.protocol === 'http:' && (host === 'localhost' || host === '127.0.0.1');
    if (parsed.protocol !== 'https:' && !isLocalHttp) return false;
    return host === rpId || host.endsWith(`.${rpId}`);
  } catch {
    return false;
  }
}

function pruneExpiredChallenges(): void {
  const now = Date.now();
  for (const [k, v] of webauthnChallenges) {
    if (v.expiresAt <= now) webauthnChallenges.delete(k);
  }
  for (const [k, v] of pendingTotpStore) {
    if (v.expiresAt <= now) pendingTotpStore.delete(k);
  }
}

// Minimaler CBOR-Decoder (nur für WebAuthn attestationObject / COSE-Key Fallback)
function decodeCborValue(buf: Buffer, offset: number): { value: unknown; nextOffset: number } {
  if (offset >= buf.length) throw new Error('CBOR unerwartetes Ende');
  const first = buf[offset];
  const major = first >> 5;
  const ai = first & 0x1f;
  let pos = offset + 1;

  const readUint = (info: number): number => {
    if (info < 24) return info;
    if (info === 24) {
      const v = buf.readUInt8(pos);
      pos += 1;
      return v;
    }
    if (info === 25) {
      const v = buf.readUInt16BE(pos);
      pos += 2;
      return v;
    }
    if (info === 26) {
      const v = buf.readUInt32BE(pos);
      pos += 4;
      return v;
    }
    throw new Error('Nicht unterstützte CBOR-Länge');
  };

  if (major === 0) return { value: readUint(ai), nextOffset: pos };
  if (major === 1) return { value: -1 - readUint(ai), nextOffset: pos };
  if (major === 2) {
    const len = readUint(ai);
    const slice = buf.subarray(pos, pos + len);
    return { value: Buffer.from(slice), nextOffset: pos + len };
  }
  if (major === 3) {
    const len = readUint(ai);
    const str = buf.subarray(pos, pos + len).toString('utf8');
    return { value: str, nextOffset: pos + len };
  }
  if (major === 4) {
    const len = readUint(ai);
    const arr: unknown[] = [];
    for (let i = 0; i < len; i += 1) {
      const item = decodeCborValue(buf, pos);
      arr.push(item.value);
      pos = item.nextOffset;
    }
    return { value: arr, nextOffset: pos };
  }
  if (major === 5) {
    const len = readUint(ai);
    const map = new Map<unknown, unknown>();
    for (let i = 0; i < len; i += 1) {
      const key = decodeCborValue(buf, pos);
      const val = decodeCborValue(buf, key.nextOffset);
      map.set(key.value, val.value);
      pos = val.nextOffset;
    }
    return { value: map, nextOffset: pos };
  }
  if (major === 7) {
    if (ai === 20) return { value: false, nextOffset: pos };
    if (ai === 21) return { value: true, nextOffset: pos };
    if (ai === 22 || ai === 23) return { value: null, nextOffset: pos };
  }
  throw new Error('Nicht unterstützter CBOR-Typ');
}

function coseMapToSpkiDer(cose: Map<unknown, unknown>): {
  spkiDer: Buffer;
  algorithm: 'ES256' | 'RS256';
} {
  const kty = cose.get(1);
  const alg = cose.get(3);
  if (kty === 2 && alg === -7) {
    // EC2 P-256 (ES256)
    const x = cose.get(-2);
    const y = cose.get(-3);
    if (!Buffer.isBuffer(x) || !Buffer.isBuffer(y) || x.length !== 32 || y.length !== 32) {
      throw new Error('Ungültige P-256 COSE-Koordinaten');
    }
    // Fester DER-Header für SubjectPublicKeyInfo (id-ecPublicKey, prime256v1) + 0x04 || X || Y
    const spkiPrefix = Buffer.from(
      '3059301306072a8648ce3d020106082a8648ce3d03010703420004',
      'hex'
    );
    return { spkiDer: Buffer.concat([spkiPrefix, x, y]), algorithm: 'ES256' };
  }
  if (kty === 3 && alg === -257) {
    // RSA (RS256) via JWK -> native Node.js KeyObject
    const n = cose.get(-1);
    const e = cose.get(-2);
    if (!Buffer.isBuffer(n) || !Buffer.isBuffer(e)) {
      throw new Error('Ungültiger RSA COSE-Schlüssel');
    }
    const keyObj = crypto.createPublicKey({
      key: {
        kty: 'RSA',
        n: base64UrlEncode(n),
        e: base64UrlEncode(e),
      },
      format: 'jwk',
    });
    return {
      spkiDer: keyObj.export({ format: 'der', type: 'spki' }) as Buffer,
      algorithm: 'RS256',
    };
  }
  throw new Error('Nur ES256 (P-256) und RS256 FIDO2-Sicherheitsschlüssel werden unterstützt.');
}

function detectSpkiAlgorithm(spkiDer: Buffer): 'ES256' | 'RS256' {
  const keyObj = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
  if (keyObj.asymmetricKeyType === 'ec') return 'ES256';
  if (keyObj.asymmetricKeyType === 'rsa') return 'RS256';
  throw new Error('Nicht unterstützter öffentlicher Schlüsseltyp (ES256 oder RS256 erforderlich).');
}

function verifyWebAuthnRegistration(params: {
  clientDataJSON: string;
  attestationObject: string;
  authenticatorData?: string;
  publicKeySpki?: string;
  rawId: string;
  expectedChallenge: string;
  expectedRpId: string;
}): { credentialId: string; publicKeySpki: string; algorithm: 'ES256' | 'RS256'; signCount: number } {
  const clientDataRaw = base64UrlToBuffer(params.clientDataJSON);
  const clientData = JSON.parse(clientDataRaw.toString('utf8')) as {
    type?: string;
    challenge?: string;
    origin?: string;
  };
  if (clientData.type !== 'webauthn.create') {
    throw new Error('Ungültiger WebAuthn-Registrierungstyp.');
  }
  if (!clientData.challenge || !timingSafeStringEqual(clientData.challenge, params.expectedChallenge)) {
    throw new Error('WebAuthn-Challenge stimmt nicht überein oder ist abgelaufen.');
  }
  if (!clientData.origin || !verifyOriginMatchesRpId(clientData.origin, params.expectedRpId)) {
    throw new Error('WebAuthn-Origin stimmt nicht mit der Server-Domain überein.');
  }

  let authDataBuf: Buffer | null = params.authenticatorData
    ? base64UrlToBuffer(params.authenticatorData)
    : null;
  if (!authDataBuf && params.attestationObject) {
    const attBuf = base64UrlToBuffer(params.attestationObject);
    const decoded = decodeCborValue(attBuf, 0).value;
    if (decoded instanceof Map && Buffer.isBuffer(decoded.get('authData'))) {
      authDataBuf = decoded.get('authData') as Buffer;
    }
  }
  if (!authDataBuf || authDataBuf.length < 37) {
    throw new Error('Ungültige Authenticator-Daten vom Sicherheitsschlüssel.');
  }

  const expectedRpHash = crypto.createHash('sha256').update(params.expectedRpId).digest();
  if (!crypto.timingSafeEqual(authDataBuf.subarray(0, 32), expectedRpHash)) {
    throw new Error('RP-ID-Hash des Sicherheitsschlüssels stimmt nicht überein.');
  }

  const flags = authDataBuf[32];
  if ((flags & 0x01) === 0) {
    throw new Error('Benutzerpräsenz (Berührung des USB-Schlüssels) wurde nicht bestätigt.');
  }
  const signCount = authDataBuf.readUInt32BE(33);

  let spkiDer: Buffer | null = null;
  let algorithm: 'ES256' | 'RS256' = 'ES256';
  let extractedCredId = params.rawId;

  if ((flags & 0x40) !== 0 && authDataBuf.length > 55) {
    const credIdLen = authDataBuf.readUInt16BE(53);
    const credIdStart = 55;
    const credIdEnd = credIdStart + credIdLen;
    if (credIdEnd <= authDataBuf.length) {
      extractedCredId = base64UrlEncode(authDataBuf.subarray(credIdStart, credIdEnd));
      if (!params.publicKeySpki && credIdEnd < authDataBuf.length) {
        const coseDecoded = decodeCborValue(authDataBuf, credIdEnd).value;
        if (coseDecoded instanceof Map) {
          const converted = coseMapToSpkiDer(coseDecoded);
          spkiDer = converted.spkiDer;
          algorithm = converted.algorithm;
        }
      }
    }
  }

  if (params.publicKeySpki) {
    spkiDer = base64UrlToBuffer(params.publicKeySpki);
    algorithm = detectSpkiAlgorithm(spkiDer);
  }

  if (!spkiDer) {
    throw new Error('Öffentlicher Schlüssel konnte nicht aus dem Sicherheitsschlüssel extrahiert werden.');
  }

  return {
    credentialId: extractedCredId,
    publicKeySpki: base64UrlEncode(spkiDer),
    algorithm,
    signCount,
  };
}

function verifyWebAuthnAssertion(params: {
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  key: StoredWebAuthnKey;
  expectedChallenge: string;
  expectedRpId: string;
}): { newSignCount: number } {
  const clientDataRaw = base64UrlToBuffer(params.clientDataJSON);
  const clientData = JSON.parse(clientDataRaw.toString('utf8')) as {
    type?: string;
    challenge?: string;
    origin?: string;
  };
  if (clientData.type !== 'webauthn.get') {
    throw new Error('Ungültiger WebAuthn-Assertion-Typ.');
  }
  if (!clientData.challenge || !timingSafeStringEqual(clientData.challenge, params.expectedChallenge)) {
    throw new Error('WebAuthn-Challenge ungültig oder abgelaufen.');
  }
  if (!clientData.origin || !verifyOriginMatchesRpId(clientData.origin, params.expectedRpId)) {
    throw new Error('WebAuthn-Origin ungültig.');
  }

  const authDataBuf = base64UrlToBuffer(params.authenticatorData);
  if (authDataBuf.length < 37) {
    throw new Error('Ungültige Authenticator-Daten.');
  }
  const expectedRpHash = crypto.createHash('sha256').update(params.expectedRpId).digest();
  if (!crypto.timingSafeEqual(authDataBuf.subarray(0, 32), expectedRpHash)) {
    throw new Error('RP-ID-Hash stimmt nicht überein.');
  }
  const flags = authDataBuf[32];
  if ((flags & 0x01) === 0) {
    throw new Error('Benutzerpräsenz (Berührung des Sicherheitsschlüssels) nicht bestätigt.');
  }

  const newSignCount = authDataBuf.readUInt32BE(33);
  if ((params.key.signCount > 0 || newSignCount > 0) && newSignCount <= params.key.signCount) {
    throw new Error('Verdächtiger Signaturzähler (möglicher geklonter Sicherheitsschlüssel).');
  }

  const clientDataHash = crypto.createHash('sha256').update(clientDataRaw).digest();
  const signedPayload = Buffer.concat([authDataBuf, clientDataHash]);
  const signatureBuf = base64UrlToBuffer(params.signature);
  const publicKey = crypto.createPublicKey({
    key: base64UrlToBuffer(params.key.publicKeySpki),
    format: 'der',
    type: 'spki',
  });

  const valid = crypto.verify('sha256', signedPayload, publicKey, signatureBuf);
  if (!valid) {
    throw new Error('Kryptografische Signatur des USB-Sicherheitsschlüssels ist ungültig.');
  }

  return { newSignCount };
}

function normalizeClientIp(req: Request): string {
  const raw = req.socket.remoteAddress || '127.0.0.1';
  if (raw.startsWith('::ffff:')) {
    return raw.slice(7);
  }
  return raw;
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    result = (result << 8) | n;
  }
  return result >>> 0;
}

function ipMatchesCidr(ip: string, rule: string): boolean {
  const cleanRule = rule.trim().toLowerCase();
  const cleanIp = ip.trim().toLowerCase();
  if (cleanRule === 'all' || cleanRule === '0.0.0.0/0' || cleanRule === '::/0') return true;
  if (cleanRule === cleanIp) return true;
  if ((cleanRule === '::1/128' || cleanRule === '::1') && (cleanIp === '::1' || cleanIp === '127.0.0.1')) {
    return true;
  }
  if (cleanRule === '127.0.0.1/32' && (cleanIp === '127.0.0.1' || cleanIp === '::1')) {
    return true;
  }

  const [netIp, prefixRaw] = cleanRule.split('/');
  const clientNum = ipv4ToInt(cleanIp);
  const netNum = ipv4ToInt(netIp);
  if (clientNum === null || netNum === null) {
    return cleanIp === netIp;
  }
  const prefix = prefixRaw === undefined ? 32 : Number(prefixRaw);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (clientNum & mask) === (netNum & mask);
}

function ipAllowedByList(ip: string, cidrs: string[], failOpenWhenEmpty = true): boolean {
  if (cidrs.length === 0) return failOpenWhenEmpty;
  return cidrs.some((cidr) => ipMatchesCidr(ip, cidr));
}

function getUser2faMeta(userId: string): {
  totpEnabled: boolean;
  backupCodesRemaining: number;
  securityKeys: AdminSecurityKeyInfo[];
} {
  const totp = totpStore.get(userId);
  const keys = webauthnStore.get(userId) || [];
  return {
    totpEnabled: Boolean(totp),
    backupCodesRemaining: totp ? totp.backupCodeHashes.length : 0,
    securityKeys: keys.map((k) => ({
      id: k.id,
      name: k.name,
      algorithm: k.algorithm,
      transports: k.transports,
      createdAt: k.createdAt,
      lastUsedAt: k.lastUsedAt,
      signCount: k.signCount,
      publicKeySpki: k.publicKeySpki,
    })),
  };
}

function syncUser2faMeta(userId: string): void {
  const meta = getUser2faMeta(userId);
  state.users = state.users.map((u) =>
    u.id === userId
      ? {
          ...u,
          totpEnabled: meta.totpEnabled,
          backupCodesRemaining: meta.backupCodesRemaining,
          securityKeys: meta.securityKeys,
        }
      : u
  );
}

function hasEnvAdmin(): boolean {
  return Boolean(process.env.FERROPROXY_ADMIN_PASSWORD && process.env.FERROPROXY_ADMIN_PASSWORD.trim().length > 0);
}

function getEnvAdminUser(): AdminUser {
  const email = (process.env.FERROPROXY_ADMIN_EMAIL || 'admin@ferroproxy.local').trim().toLowerCase();
  const meta = getUser2faMeta('usr-env-admin');
  const existing = state.users.find((u) => u.id === 'usr-env-admin');
  if (existing) return { ...existing, ...meta };
  return {
    id: 'usr-env-admin',
    name: 'Administrator (Env)',
    email,
    enabled: true,
    allowedIps: [],
    createdAt: new Date().toISOString().slice(0, 10),
    ...meta,
  };
}

function findAdminById(id: string): AdminUser | undefined {
  if (id === 'usr-env-admin' && hasEnvAdmin()) {
    return getEnvAdminUser();
  }
  const found = state.users.find((u) => u.id === id);
  if (!found) return undefined;
  return { ...found, ...getUser2faMeta(found.id) };
}

function is2faEmergencyBypassActive(): boolean {
  const raw = (process.env.FERROPROXY_DISABLE_2FA || '').trim().toLowerCase();
  return raw === '1' || raw === 'true' || raw === 'yes';
}

function is2faEmergencyDisabledFor(email: string): boolean {
  if (!is2faEmergencyBypassActive()) return false;
  const emailFilter = (process.env.FERROPROXY_DISABLE_2FA_EMAIL || '').trim();
  if (!emailFilter) return true;
  const target = email.trim().toLowerCase();
  return emailFilter
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .some((allowed) => allowed.length > 0 && allowed === target);
}

function userHas2faEnrolled(userId: string): boolean {
  return totpStore.has(userId) || (webauthnStore.get(userId)?.length ?? 0) > 0;
}

function createWebAuthnLoginOptions(userId: string, rpId: string) {
  const keys = webauthnStore.get(userId) || [];
  if (keys.length === 0) return null;
  pruneExpiredChallenges();
  const challenge = base64UrlEncode(crypto.randomBytes(32));
  webauthnChallenges.set(`login:${userId}`, {
    challenge,
    userId,
    purpose: 'login',
    rpId,
    expiresAt: Date.now() + 5 * 60 * 1000,
  });
  return {
    challenge,
    rpId,
    timeout: 60_000,
    userVerification: 'discouraged' as const,
    allowCredentials: keys.map((k) => ({
      id: k.id,
      type: 'public-key' as const,
      transports: k.transports,
    })),
  };
}

function needsBootstrap(): boolean {
  return !hasEnvAdmin() && !adminClaimed;
}

function nowStamp(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function appendAudit(
  actor: string,
  clientIp: string,
  action: string,
  resourceType: AuditEntry['resourceType'],
  target: string
): void {
  state.auditLog = [
    {
      id: `audit-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: nowStamp(),
      actor,
      clientIp,
      action,
      resourceType,
      target,
    },
    ...state.auditLog.slice(0, 49),
  ];
}

function requireAdminAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const clientIp = normalizeClientIp(req);
  req.clientIpNormalized = clientIp;

  if (
    state.adminSecurity.enforceIpAllowlist &&
    !ipAllowedByList(clientIp, state.adminSecurity.allowedCidrs, false)
  ) {
    res.status(403).json({
      error: `Zugriff über IP ${clientIp} durch die globale Admin-IP-Allowlist blockiert.`,
    });
    return;
  }

  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!token) {
    res.status(401).json({ error: 'Anmeldung erforderlich (Bearer Token fehlt).' });
    return;
  }

  const payload = verifyToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Sitzung ungültig oder abgelaufen. Bitte erneut anmelden.' });
    return;
  }

  let user: AdminUser | undefined;
  if (payload.sub === 'usr-env-admin' && hasEnvAdmin()) {
    user = getEnvAdminUser();
  } else {
    user = state.users.find((u) => u.id === payload.sub);
  }

  if (!user || !user.enabled) {
    res.status(403).json({ error: 'Admin-Konto ist deaktiviert oder existiert nicht mehr.' });
    return;
  }

  if (user.allowedIps.length > 0 && !ipAllowedByList(clientIp, user.allowedIps)) {
    res.status(403).json({
      error: `Admin-Konto „${user.email}“ ist für Client-IP ${clientIp} nicht freigegeben.`,
    });
    return;
  }

  req.authUser = user;
  req.authTokenJti = payload.jti;
  req.authTokenExp = payload.exp;
  next();
}

function buildApp(): express.Express {
  const app = express();
  app.disable('x-powered-by');
  app.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (req.path.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store');
    }
    next();
  });
  app.use(express.json({ limit: '512kb' }));

  // Live /.well-known/* Responder (RFC 8615) — liefert aktive Einträge direkt über Express aus
  app.use('/.well-known', (req: Request, res: Response, next: NextFunction) => {
    const normalized = normalizeWellKnownPath(req.path);
    if (!normalized) {
      next();
      return;
    }
    const hostHeader = String(req.headers['x-forwarded-host'] || req.headers.host || '')
      .split(',')[0]
      .trim()
      .toLowerCase()
      .split(':')[0];

    const candidates = (state.wellKnownEntries || []).filter(
      (e) => e.enabled && e.path === normalized
    );
    const matched =
      candidates.find((e) => e.domains.length > 0 && e.domains.some((d) => matchDomainPattern(d, hostHeader))) ||
      candidates.find((e) => e.domains.length === 0);

    if (!matched) {
      res.status(404).type('text/plain; charset=utf-8').send('404 Not Found');
      return;
    }

    if (matched.corsEnabled) {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
      if (req.method === 'OPTIONS') {
        res.status(204).end();
        return;
      }
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.status(405).setHeader('Allow', matched.corsEnabled ? 'GET, HEAD, OPTIONS' : 'GET, HEAD').end();
      return;
    }

    res.setHeader(
      'Cache-Control',
      matched.cacheControlSecs > 0 ? `public, max-age=${matched.cacheControlSecs}` : 'no-cache'
    );
    for (const [hk, hv] of Object.entries(matched.customHeaders || {})) {
      if (!FORBIDDEN_WELL_KNOWN_HEADERS.has(hk.toLowerCase())) {
        res.setHeader(hk, hv);
      }
    }

    if (matched.responseMode === 'redirect') {
      res.redirect(matched.redirectCode || 302, matched.redirectUrl);
      return;
    }

    res.status(200).setHeader('Content-Type', matched.contentType || 'text/plain; charset=utf-8');
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    res.send(matched.body);
  });

  app.get('/api/v1/auth/status', (req: Request, res: Response) => {
    res.json({
      needsBootstrap: needsBootstrap(),
      envAdminActive: hasEnvAdmin(),
      clientIp: normalizeClientIp(req),
      enforceIpAllowlist: state.adminSecurity.enforceIpAllowlist,
    });
  });

  app.post('/api/v1/auth/bootstrap', (req: Request, res: Response) => {
    const clientIp = normalizeClientIp(req);
    const rate = checkAuthRateLimit(clientIp);
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSecs));
      res.status(429).json({
        error: `Zu viele Anmeldeversuche. Bitte in ${rate.retryAfterSecs} Sekunden erneut versuchen.`,
      });
      return;
    }

    if (
      state.adminSecurity.enforceIpAllowlist &&
      !ipAllowedByList(clientIp, state.adminSecurity.allowedCidrs, false)
    ) {
      res.status(403).json({
        error: `Ersteinrichtung von IP ${clientIp} durch globale Admin-IP-Allowlist abgelehnt.`,
      });
      return;
    }

    if (!needsBootstrap()) {
      res.status(409).json({
        error: 'Ersteinrichtung wurde bereits abgeschlossen. Bitte regulär anmelden.',
      });
      return;
    }

    const { name, email, password, allowedIps } = req.body as {
      name?: string;
      email?: string;
      password?: string;
      allowedIps?: string[];
    };

    const cleanName = (name || '').trim();
    const cleanEmail = (email || '').trim().toLowerCase();
    const cleanPassword = typeof password === 'string' ? password : '';

    if (!cleanName || !cleanEmail.includes('@') || cleanPassword.length < 8) {
      res.status(400).json({
        error: 'Name, gültige E-Mail-Adresse und ein Passwort mit mindestens 8 Zeichen sind erforderlich.',
      });
      return;
    }

    const parsedAllowedIps = Array.isArray(allowedIps)
      ? allowedIps.map((s) => String(s).trim()).filter(Boolean)
      : [];
    if (parsedAllowedIps.length > 0 && !ipAllowedByList(clientIp, parsedAllowedIps, false)) {
      res.status(400).json({
        error: `Ihre aktuelle IP (${clientIp}) muss in den erlaubten IPs enthalten sein, damit Sie sich nicht aussperren.`,
      });
      return;
    }

    const adminId = `usr-admin-${Date.now()}`;
    const newAdmin: AdminUser = {
      id: adminId,
      name: cleanName,
      email: cleanEmail,
      enabled: true,
      allowedIps: parsedAllowedIps,
      createdAt: new Date().toISOString().slice(0, 10),
      lastLoginAt: nowStamp(),
      totpEnabled: false,
      backupCodesRemaining: 0,
      securityKeys: [],
    };

    passwordStore.set(adminId, hashPasswordScrypt(cleanPassword));
    state.users = [newAdmin];
    adminClaimed = true;

    appendAudit(newAdmin.email, clientIp, 'Erstes Admin-Konto eingerichtet', 'Benutzer', newAdmin.email);

    const token = signSessionToken(newAdmin, state.adminSecurity.sessionTtlHours);
    res.status(201).json({
      token,
      user: newAdmin,
      clientIp,
      state,
    });
  });

  app.post('/api/v1/auth/login', (req: Request, res: Response) => {
    const clientIp = normalizeClientIp(req);
    const rate = checkAuthRateLimit(clientIp);
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSecs));
      res.status(429).json({
        error: `Zu viele Anmeldeversuche. Bitte in ${rate.retryAfterSecs} Sekunden erneut versuchen.`,
      });
      return;
    }

    if (
      state.adminSecurity.enforceIpAllowlist &&
      !ipAllowedByList(clientIp, state.adminSecurity.allowedCidrs, false)
    ) {
      res.status(403).json({
        error: `Anmeldung von IP ${clientIp} durch globale Admin-IP-Allowlist abgelehnt.`,
      });
      return;
    }

    const { email, password } = req.body as { email?: string; password?: string };
    const cleanEmail = (email || '').trim().toLowerCase();
    const cleanPassword = typeof password === 'string' ? password : '';

    if (!cleanEmail || !cleanPassword) {
      res.status(400).json({ error: 'E-Mail und Passwort sind erforderlich.' });
      return;
    }

    const respondLoginSuccess = (authenticatedUser: AdminUser, auditLabel: string) => {
      const twoFaEnrolled = userHas2faEnrolled(authenticatedUser.id);
      const twoFaBypassed = is2faEmergencyDisabledFor(authenticatedUser.email);

      if (twoFaEnrolled && !twoFaBypassed) {
        const meta = getUser2faMeta(authenticatedUser.id);
        const rpId = extractRpId(req);
        const challengeToken = signPending2faToken(authenticatedUser);
        const webauthnOptions = createWebAuthnLoginOptions(authenticatedUser.id, rpId);
        res.json({
          requires2fa: true,
          challengeToken,
          user: {
            id: authenticatedUser.id,
            name: authenticatedUser.name,
            email: authenticatedUser.email,
          },
          methods: {
            totp: meta.totpEnabled,
            webauthn: meta.securityKeys.length > 0,
            backupCodesRemaining: meta.backupCodesRemaining,
          },
          webauthnOptions,
        });
        return;
      }

      if (twoFaEnrolled && twoFaBypassed) {
        console.warn(
          `[WARNUNG] 2FA-Notfall-Bypass (FERROPROXY_DISABLE_2FA) für ${authenticatedUser.email} von IP ${clientIp} verwendet!`
        );
      }

      resetAuthRateLimit(clientIp);
      authenticatedUser.lastLoginAt = nowStamp();
      appendAudit(
        authenticatedUser.email,
        clientIp,
        twoFaEnrolled && twoFaBypassed
          ? `${auditLabel} (2FA-Notfall-Bypass via Env)`
          : auditLabel,
        'Sicherheit',
        authenticatedUser.email
      );
      const token = signSessionToken(authenticatedUser, state.adminSecurity.sessionTtlHours);
      res.json({
        token,
        user: { ...authenticatedUser, ...getUser2faMeta(authenticatedUser.id) },
        clientIp,
        twoFaEmergencyDisabled: twoFaBypassed,
        state,
      });
    };

    if (hasEnvAdmin()) {
      const envAdmin = getEnvAdminUser();
      const envPassword = process.env.FERROPROXY_ADMIN_PASSWORD || '';
      if (cleanEmail === envAdmin.email && timingSafeStringEqual(cleanPassword, envPassword)) {
        respondLoginSuccess(envAdmin, 'Angemeldet (Env-Admin)');
        return;
      }
    }

    const user = state.users.find((u) => u.email.toLowerCase() === cleanEmail);
    const pwdRec = user ? passwordStore.get(user.id) : undefined;
    if (!user || !pwdRec || !verifyPasswordScrypt(cleanPassword, pwdRec)) {
      res.status(401).json({ error: 'Ungültige E-Mail-Adresse oder falsches Passwort.' });
      return;
    }

    if (!user.enabled) {
      res.status(403).json({ error: 'Dieses Admin-Konto ist deaktiviert.' });
      return;
    }

    if (user.allowedIps.length > 0 && !ipAllowedByList(clientIp, user.allowedIps, false)) {
      res.status(403).json({
        error: `Admin-Konto „${user.email}“ darf sich von IP ${clientIp} nicht anmelden.`,
      });
      return;
    }

    respondLoginSuccess(user, 'Admin angemeldet');
  });

  // 2FA Schritt 2a: Verifizierung per Authenticator-App (TOTP) oder Wiederherstellungscode
  app.post('/api/v1/auth/2fa/verify-totp', (req: Request, res: Response) => {
    const clientIp = normalizeClientIp(req);
    const rate = checkAuthRateLimit(clientIp);
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSecs));
      res.status(429).json({
        error: `Zu viele 2FA-Versuche. Bitte in ${rate.retryAfterSecs} Sekunden erneut versuchen.`,
      });
      return;
    }

    if (
      state.adminSecurity.enforceIpAllowlist &&
      !ipAllowedByList(clientIp, state.adminSecurity.allowedCidrs, false)
    ) {
      res.status(403).json({ error: `Zugriff von IP ${clientIp} blockiert.` });
      return;
    }

    const { challengeToken, code } = req.body as { challengeToken?: string; code?: string };
    const pending = challengeToken ? verifyToken(challengeToken, '2fa_pending') : null;
    if (!pending) {
      res.status(401).json({ error: '2FA-Anmeldeanfrage ungültig oder abgelaufen. Bitte erneut anmelden.' });
      return;
    }

    const user = findAdminById(pending.sub);
    const totpRec = user ? totpStore.get(user.id) : undefined;
    if (!user || !user.enabled || !totpRec) {
      res.status(401).json({ error: 'Für dieses Konto ist keine Authenticator-App aktiv.' });
      return;
    }

    if (user.allowedIps.length > 0 && !ipAllowedByList(clientIp, user.allowedIps, false)) {
      res.status(403).json({ error: `Admin-Konto für IP ${clientIp} nicht freigegeben.` });
      return;
    }

    const rawCode = String(code || '').trim();
    const totpCheck = verifyTotpCode(totpRec.secretBase32, rawCode, totpRec.lastUsedStep);
    let usedBackupCode = false;

    if (totpCheck.valid) {
      totpRec.lastUsedStep = totpCheck.step;
    } else {
      const normBackup = normalizeBackupCode(rawCode);
      const matchIdx =
        normBackup.length === 8
          ? totpRec.backupCodeHashes.findIndex((rec) => verifyPasswordScrypt(normBackup, rec))
          : -1;
      if (matchIdx === -1) {
        res.status(401).json({
          error: 'Ungültiger 6-stelliger Authenticator-Code oder Wiederherstellungscode.',
        });
        return;
      }
      totpRec.backupCodeHashes.splice(matchIdx, 1);
      usedBackupCode = true;
      syncUser2faMeta(user.id);
    }

    revokedTokens.set(pending.jti, pending.exp);
    webauthnChallenges.delete(`login:${user.id}`);
    resetAuthRateLimit(clientIp);

    const stateUser = state.users.find((u) => u.id === user.id);
    if (stateUser) stateUser.lastLoginAt = nowStamp();
    appendAudit(
      user.email,
      clientIp,
      usedBackupCode ? 'Admin angemeldet (2FA Backup-Code)' : 'Admin angemeldet (2FA Authenticator-App)',
      'Sicherheit',
      user.email
    );

    const token = signSessionToken(user, state.adminSecurity.sessionTtlHours);
    res.json({
      token,
      user: { ...user, lastLoginAt: nowStamp(), ...getUser2faMeta(user.id) },
      clientIp,
      state,
    });
  });

  // 2FA Schritt 2b: Verifizierung per USB-Sicherheitsschlüssel (FIDO2 / WebAuthn)
  app.post('/api/v1/auth/2fa/verify-webauthn', (req: Request, res: Response) => {
    const clientIp = normalizeClientIp(req);
    const rate = checkAuthRateLimit(clientIp);
    if (!rate.allowed) {
      res.setHeader('Retry-After', String(rate.retryAfterSecs));
      res.status(429).json({
        error: `Zu viele 2FA-Versuche. Bitte in ${rate.retryAfterSecs} Sekunden erneut versuchen.`,
      });
      return;
    }

    if (
      state.adminSecurity.enforceIpAllowlist &&
      !ipAllowedByList(clientIp, state.adminSecurity.allowedCidrs, false)
    ) {
      res.status(403).json({ error: `Zugriff von IP ${clientIp} blockiert.` });
      return;
    }

    const { challengeToken, credential } = req.body as {
      challengeToken?: string;
      credential?: {
        id?: string;
        rawId?: string;
        clientDataJSON?: string;
        authenticatorData?: string;
        signature?: string;
      };
    };

    const pending = challengeToken ? verifyToken(challengeToken, '2fa_pending') : null;
    if (!pending) {
      res.status(401).json({ error: '2FA-Anmeldeanfrage ungültig oder abgelaufen. Bitte erneut anmelden.' });
      return;
    }

    const user = findAdminById(pending.sub);
    if (!user || !user.enabled) {
      res.status(401).json({ error: 'Admin-Konto deaktiviert oder nicht gefunden.' });
      return;
    }
    if (user.allowedIps.length > 0 && !ipAllowedByList(clientIp, user.allowedIps, false)) {
      res.status(403).json({ error: `Admin-Konto für IP ${clientIp} nicht freigegeben.` });
      return;
    }

    const challengeRec = webauthnChallenges.get(`login:${user.id}`);
    if (!challengeRec || challengeRec.expiresAt <= Date.now()) {
      webauthnChallenges.delete(`login:${user.id}`);
      res.status(401).json({ error: 'USB-Key-Challenge abgelaufen. Bitte erneut anmelden.' });
      return;
    }

    const keys = webauthnStore.get(user.id) || [];
    const credId = String(credential?.rawId || credential?.id || '');
    const matchedKey = keys.find((k) => k.id === credId);
    if (
      !matchedKey ||
      !credential?.clientDataJSON ||
      !credential?.authenticatorData ||
      !credential?.signature
    ) {
      res.status(401).json({ error: 'Unbekannter oder ungültiger USB-Sicherheitsschlüssel.' });
      return;
    }

    try {
      const { newSignCount } = verifyWebAuthnAssertion({
        clientDataJSON: credential.clientDataJSON,
        authenticatorData: credential.authenticatorData,
        signature: credential.signature,
        key: matchedKey,
        expectedChallenge: challengeRec.challenge,
        expectedRpId: challengeRec.rpId,
      });
      matchedKey.signCount = newSignCount;
      matchedKey.lastUsedAt = nowStamp();
      syncUser2faMeta(user.id);
    } catch (err) {
      res.status(401).json({
        error: err instanceof Error ? err.message : 'USB-Key-Prüfung fehlgeschlagen.',
      });
      return;
    }

    webauthnChallenges.delete(`login:${user.id}`);
    revokedTokens.set(pending.jti, pending.exp);
    resetAuthRateLimit(clientIp);

    const stateUser = state.users.find((u) => u.id === user.id);
    if (stateUser) stateUser.lastLoginAt = nowStamp();
    appendAudit(
      user.email,
      clientIp,
      `Admin angemeldet (USB-Key: ${matchedKey.name})`,
      'Sicherheit',
      user.email
    );

    const token = signSessionToken(user, state.adminSecurity.sessionTtlHours);
    res.json({
      token,
      user: { ...user, lastLoginAt: nowStamp(), ...getUser2faMeta(user.id) },
      clientIp,
      state,
    });
  });

  // =========================================================================
  // 2FA-Verwaltung für das aktuell angemeldete Admin-Konto
  // =========================================================================
  app.post('/api/v1/auth/2fa/totp/setup', requireAdminAuth, async (req: AuthedRequest, res: Response) => {
    const user = req.authUser!;
    pruneExpiredChallenges();
    const secretBase32 = generateTotpSecret();
    const otpauthUri = buildOtpAuthUri(user.email, secretBase32);
    pendingTotpStore.set(user.id, {
      secretBase32,
      expiresAt: Date.now() + 10 * 60 * 1000,
    });
    try {
      const qrDataUrl = await QRCode.toDataURL(otpauthUri, {
        width: 220,
        margin: 2,
        errorCorrectionLevel: 'M',
      });
      res.json({ secret: secretBase32, otpauthUri, qrDataUrl });
    } catch {
      res.status(500).json({ error: 'QR-Code konnte nicht erzeugt werden.' });
    }
  });

  app.post('/api/v1/auth/2fa/totp/confirm', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const user = req.authUser!;
    const pending = pendingTotpStore.get(user.id);
    if (!pending || pending.expiresAt <= Date.now()) {
      pendingTotpStore.delete(user.id);
      res.status(400).json({ error: 'Einrichtung abgelaufen. Bitte neuen QR-Code anfordern.' });
      return;
    }

    const code = String((req.body as { code?: string })?.code || '').trim();
    const check = verifyTotpCode(pending.secretBase32, code);
    if (!check.valid) {
      res.status(400).json({
        error: 'Der 6-stellige Code stimmt nicht. Bitte Uhrzeit auf dem Smartphone prüfen und erneut eingeben.',
      });
      return;
    }

    const backupCodes = generateBackupCodes(8);
    totpStore.set(user.id, {
      secretBase32: pending.secretBase32,
      lastUsedStep: check.step,
      backupCodeHashes: backupCodes.map((c) => hashPasswordScrypt(normalizeBackupCode(c))),
    });
    pendingTotpStore.delete(user.id);
    syncUser2faMeta(user.id);

    appendAudit(
      user.email,
      req.clientIpNormalized || '127.0.0.1',
      '2FA Authenticator-App (TOTP) aktiviert',
      'Sicherheit',
      user.email
    );

    res.json({
      backupCodes,
      user: findAdminById(user.id) || user,
      state,
    });
  });

  app.post('/api/v1/auth/2fa/totp/disable', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const user = req.authUser!;
    const password = String((req.body as { password?: string })?.password || '');

    if (user.id === 'usr-env-admin' && hasEnvAdmin()) {
      const envPwd = process.env.FERROPROXY_ADMIN_PASSWORD || '';
      if (!timingSafeStringEqual(password, envPwd)) {
        res.status(401).json({ error: 'Aktuelles Passwort ist nicht korrekt.' });
        return;
      }
    } else {
      const pwdRec = passwordStore.get(user.id);
      if (!pwdRec || !verifyPasswordScrypt(password, pwdRec)) {
        res.status(401).json({ error: 'Aktuelles Passwort ist nicht korrekt.' });
        return;
      }
    }

    totpStore.delete(user.id);
    pendingTotpStore.delete(user.id);
    syncUser2faMeta(user.id);

    appendAudit(
      user.email,
      req.clientIpNormalized || '127.0.0.1',
      '2FA Authenticator-App deaktiviert',
      'Sicherheit',
      user.email
    );

    res.json({
      user: findAdminById(user.id) || user,
      state,
    });
  });

  app.post(
    '/api/v1/auth/2fa/webauthn/register/options',
    requireAdminAuth,
    (req: AuthedRequest, res: Response) => {
      const user = req.authUser!;
      const attachment = (req.body as { attachment?: string })?.attachment === 'any'
        ? undefined
        : ('cross-platform' as const);

      pruneExpiredChallenges();
      const rpId = extractRpId(req);
      const challenge = base64UrlEncode(crypto.randomBytes(32));
      const existingKeys = webauthnStore.get(user.id) || [];

      webauthnChallenges.set(`register:${user.id}`, {
        challenge,
        userId: user.id,
        purpose: 'register',
        rpId,
        expiresAt: Date.now() + 5 * 60 * 1000,
      });

      res.json({
        options: {
          challenge,
          rp: { name: 'FerroProxy Admin', id: rpId },
          user: {
            id: base64UrlEncode(user.id),
            name: user.email,
            displayName: user.name,
          },
          pubKeyCredParams: [
            { type: 'public-key', alg: -7 }, // ES256 (YubiKey / Nitrokey / SoloKey / Titan)
            { type: 'public-key', alg: -257 }, // RS256 Fallback
          ],
          timeout: 60_000,
          attestation: 'none',
          authenticatorSelection: {
            ...(attachment ? { authenticatorAttachment: attachment } : {}),
            residentKey: 'discouraged',
            userVerification: 'discouraged',
          },
          excludeCredentials: existingKeys.map((k) => ({
            id: k.id,
            type: 'public-key',
            transports: k.transports,
          })),
        },
      });
    }
  );

  app.post(
    '/api/v1/auth/2fa/webauthn/register/verify',
    requireAdminAuth,
    (req: AuthedRequest, res: Response) => {
      const user = req.authUser!;
      const challengeRec = webauthnChallenges.get(`register:${user.id}`);
      if (!challengeRec || challengeRec.expiresAt <= Date.now()) {
        webauthnChallenges.delete(`register:${user.id}`);
        res.status(400).json({ error: 'Registrierungs-Challenge abgelaufen. Bitte erneut starten.' });
        return;
      }

      const { name, credential } = req.body as {
        name?: string;
        credential?: {
          id?: string;
          rawId?: string;
          clientDataJSON?: string;
          attestationObject?: string;
          authenticatorData?: string;
          publicKeySpki?: string;
          transports?: string[];
        };
      };

      const cleanName = String(name || 'USB-Sicherheitsschlüssel')
        .replace(/[\r\n\0]+/g, ' ')
        .trim()
        .slice(0, 60);

      if (!credential?.clientDataJSON || !credential?.attestationObject || !credential?.rawId) {
        res.status(400).json({ error: 'Unvollständige WebAuthn-Antwort.' });
        return;
      }

      try {
        const verified = verifyWebAuthnRegistration({
          clientDataJSON: credential.clientDataJSON,
          attestationObject: credential.attestationObject,
          authenticatorData: credential.authenticatorData,
          publicKeySpki: credential.publicKeySpki,
          rawId: credential.rawId,
          expectedChallenge: challengeRec.challenge,
          expectedRpId: challengeRec.rpId,
        });

        const existingKeys = webauthnStore.get(user.id) || [];
        if (existingKeys.some((k) => k.id === verified.credentialId)) {
          res.status(409).json({ error: 'Dieser Sicherheitsschlüssel ist bereits registriert.' });
          return;
        }
        if (existingKeys.length >= 10) {
          res.status(400).json({ error: 'Maximal 10 Sicherheitsschlüssel pro Admin-Konto zulässig.' });
          return;
        }

        const newKey: StoredWebAuthnKey = {
          id: verified.credentialId,
          name: cleanName || 'USB-Sicherheitsschlüssel',
          algorithm: verified.algorithm,
          transports: Array.isArray(credential.transports) && credential.transports.length > 0
            ? credential.transports.map((t) => String(t).trim()).slice(0, 5)
            : ['usb'],
          createdAt: new Date().toISOString().slice(0, 10),
          signCount: verified.signCount,
          publicKeySpki: verified.publicKeySpki,
        };

        webauthnStore.set(user.id, [newKey, ...existingKeys]);
        webauthnChallenges.delete(`register:${user.id}`);
        syncUser2faMeta(user.id);

        appendAudit(
          user.email,
          req.clientIpNormalized || '127.0.0.1',
          `USB-Sicherheitsschlüssel registriert (${newKey.name})`,
          'Sicherheit',
          user.email
        );

        res.status(201).json({
          key: newKey,
          user: findAdminById(user.id) || user,
          state,
        });
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Sicherheitsschlüssel konnte nicht verifiziert werden.',
        });
      }
    }
  );

  app.delete(
    '/api/v1/auth/2fa/webauthn/:keyId',
    requireAdminAuth,
    (req: AuthedRequest, res: Response) => {
      const user = req.authUser!;
      const keyId = req.params.keyId;
      const existingKeys = webauthnStore.get(user.id) || [];
      const target = existingKeys.find((k) => k.id === keyId);
      if (!target) {
        res.status(404).json({ error: 'Sicherheitsschlüssel nicht gefunden.' });
        return;
      }
      webauthnStore.set(
        user.id,
        existingKeys.filter((k) => k.id !== keyId)
      );
      syncUser2faMeta(user.id);

      appendAudit(
        user.email,
        req.clientIpNormalized || '127.0.0.1',
        `USB-Sicherheitsschlüssel entfernt (${target.name})`,
        'Sicherheit',
        user.email
      );

      res.json({
        user: findAdminById(user.id) || user,
        state,
      });
    }
  );

  app.post('/api/v1/auth/logout', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const nowSec = Math.floor(Date.now() / 1000);
    pruneRevokedTokens(nowSec);
    if (req.authTokenJti) {
      revokedTokens.set(req.authTokenJti, req.authTokenExp ?? nowSec + 43200);
    }
    if (req.authUser) {
      appendAudit(req.authUser.email, req.clientIpNormalized || '127.0.0.1', 'Abgemeldet', 'Sicherheit', req.authUser.email);
    }
    res.json({ ok: true });
  });

  app.get('/api/v1/auth/me', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const freshUser = findAdminById(req.authUser!.id) || req.authUser!;
    res.json({
      user: freshUser,
      clientIp: req.clientIpNormalized,
      twoFaEmergencyDisabled: is2faEmergencyDisabledFor(freshUser.email),
      state,
    });
  });

  app.get('/api/v1/state', requireAdminAuth, (_req: AuthedRequest, res: Response) => {
    res.json(state);
  });

  app.put('/api/v1/ports', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const { httpPort, httpsPort, adminPort } = req.body as {
      httpPort?: number;
      httpsPort?: number;
      adminPort?: number;
    };
    const validPort = (p: unknown, fallback: number) =>
      typeof p === 'number' && Number.isInteger(p) && p >= 1 && p <= 65535 ? p : fallback;

    state.httpPort = validPort(httpPort, state.httpPort);
    state.httpsPort = validPort(httpsPort, state.httpsPort);
    state.adminPort = validPort(adminPort, state.adminPort);
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      'Listener-Ports aktualisiert',
      'System',
      `:${state.httpPort} / :${state.httpsPort} / :${state.adminPort}`
    );
    res.json(state);
  });

  app.post('/api/v1/hosts', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const incoming = req.body as ProxyHost;
    if (!incoming || !Array.isArray(incoming.domainNames) || incoming.domainNames.length === 0) {
      res.status(400).json({ error: 'Mindestens eine Domain ist erforderlich.' });
      return;
    }
    const cleanDomains = incoming.domainNames.map((d) => String(d).trim().toLowerCase()).filter(Boolean);
    if (cleanDomains.length === 0 || cleanDomains.some((d) => !isSafeDomainPattern(d))) {
      res.status(400).json({ error: 'Ungültiger Domainname (nur Hostnamen oder *.domain.tld erlaubt).' });
      return;
    }
    const forwardScheme = incoming.forwardScheme === 'https' ? 'https' : 'http';
    if (!isSafeHostOrIp(String(incoming.forwardHost || ''))) {
      res.status(400).json({ error: 'Ungültiger Ziel-Host (nur Hostname oder IP-Adresse erlaubt).' });
      return;
    }
    if (!isValidPort(Number(incoming.forwardPort))) {
      res.status(400).json({ error: 'Ungültiger Ziel-Port (1–65535 erforderlich).' });
      return;
    }
    const cleanCustomHeaders: Record<string, string> = {};
    if (incoming.customHeaders && typeof incoming.customHeaders === 'object') {
      for (const [k, v] of Object.entries(incoming.customHeaders)) {
        const hk = String(k).trim();
        const hv = String(v).trim();
        if (!/^[A-Za-z0-9-]+$/.test(hk) || /[\r\n\0]/.test(hv)) {
          res.status(400).json({ error: `Ungültiger Custom-Header „${hk}“ (Zeilenumbrüche nicht erlaubt).` });
          return;
        }
        cleanCustomHeaders[hk] = hv;
      }
    }

    let sanitizedBotProtection: ProxyHost['botProtection'] = undefined;
    if (incoming.botProtection) {
      const bp = incoming.botProtection;
      const difficulty = Math.min(6, Math.max(3, Math.round(Number(bp.difficulty) || 4)));
      const cookieTtlHours = Math.min(168, Math.max(1, Math.round(Number(bp.cookieTtlHours) || 24)));
      const mode = bp.mode === 'challenge' ? 'challenge' : 'strict';
      const cleanList = (arr: unknown, maxLen = 40): string[] =>
        Array.isArray(arr)
          ? arr
              .map((item) => String(item).trim())
              .filter(Boolean)
              .slice(0, maxLen)
          : [];

      const bypassPaths = cleanList(bp.bypassPaths);
      if (bypassPaths.some((p) => !p.startsWith('/'))) {
        res.status(400).json({ error: 'Alle PoW-Bypass-Pfade müssen mit "/" beginnen.' });
        return;
      }

      sanitizedBotProtection = {
        enabled: Boolean(bp.enabled),
        difficulty,
        mode,
        cookieTtlHours,
        bypassPaths,
        bypassCidrs: cleanList(bp.bypassCidrs),
        blockedUserAgents: cleanList(bp.blockedUserAgents),
        allowedUserAgents: cleanList(bp.allowedUserAgents),
        allowLinkPreviews: Boolean(bp.allowLinkPreviews),
      };
    }

    let sanitizedGeoIp: ProxyHost['geoIp'] = undefined;
    if (incoming.geoIp) {
      const validHostModes = new Set<HostGeoIpMode>(['inherit', 'disabled', 'allowlist', 'blocklist']);
      const mode: HostGeoIpMode = validHostModes.has(incoming.geoIp.mode)
        ? incoming.geoIp.mode
        : 'inherit';
      const countries = Array.isArray(incoming.geoIp.countries)
        ? Array.from(
            new Set(
              incoming.geoIp.countries
                .map((c) => String(c).trim().toUpperCase())
                .filter((c) => /^[A-Z]{2}$/.test(c))
            )
          ).slice(0, 250)
        : [];
      sanitizedGeoIp = { mode, countries };
    }

    const host: ProxyHost = {
      ...incoming,
      id: String(incoming.id || `host-${Date.now()}`),
      domainNames: cleanDomains,
      forwardScheme,
      forwardHost: String(incoming.forwardHost).trim(),
      forwardPort: Number(incoming.forwardPort),
      customHeaders: cleanCustomHeaders,
      crowdsecEnabled: incoming.crowdsecEnabled !== false,
      geoIp: sanitizedGeoIp,
      botProtection: sanitizedBotProtection,
    };

    const exists = state.proxyHosts.some((h) => h.id === host.id);
    state.proxyHosts = exists
      ? state.proxyHosts.map((h) => (h.id === host.id ? host : h))
      : [host, ...state.proxyHosts];
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      exists ? 'Proxy-Host aktualisiert' : 'Proxy-Host angelegt',
      'Proxy-Host',
      host.domainNames[0]
    );
    res.json(state);
  });

  app.post('/api/v1/hosts/:id/toggle', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const target = state.proxyHosts.find((h) => h.id === req.params.id);
    if (!target) {
      res.status(404).json({ error: 'Proxy-Host nicht gefunden.' });
      return;
    }
    target.enabled = !target.enabled;
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      target.enabled ? 'Proxy-Host aktiviert' : 'Proxy-Host pausiert',
      'Proxy-Host',
      target.domainNames[0]
    );
    res.json(state);
  });

  app.delete('/api/v1/hosts/:id', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const target = state.proxyHosts.find((h) => h.id === req.params.id);
    state.proxyHosts = state.proxyHosts.filter((h) => h.id !== req.params.id);
    if (target) {
      appendAudit(
        req.authUser!.email,
        req.clientIpNormalized || '127.0.0.1',
        'Proxy-Host gelöscht',
        'Proxy-Host',
        target.domainNames[0]
      );
    }
    res.json(state);
  });

  app.post('/api/v1/redirections', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const item = req.body as RedirectionHost;
    if (!item || !Array.isArray(item.domainNames) || item.domainNames.length === 0) {
      res.status(400).json({ error: 'Mindestens eine Quell-Domain erforderlich.' });
      return;
    }
    const cleanDomains = item.domainNames.map((d) => String(d).trim().toLowerCase()).filter(Boolean);
    if (cleanDomains.length === 0 || cleanDomains.some((d) => !isSafeDomainPattern(d))) {
      res.status(400).json({ error: 'Ungültige Quell-Domain in Weiterleitung.' });
      return;
    }
    const targetDomain = String(item.forwardDomainName || '').trim();
    if (!targetDomain || /[\s\r\n\0]/.test(targetDomain) || /^[a-z]+:/i.test(targetDomain)) {
      res.status(400).json({ error: 'Ungültige Ziel-Domain (bitte nur Hostname/Pfad ohne Schema angeben).' });
      return;
    }
    const validSchemes = new Set(['http', 'https', '$scheme']);
    const forwardScheme = (validSchemes.has(item.forwardScheme) ? item.forwardScheme : 'https') as RedirectionHost['forwardScheme'];
    const validCodes = new Set([301, 302, 307, 308]);
    const httpCode = (validCodes.has(Number(item.httpCode)) ? Number(item.httpCode) : 301) as RedirectionHost['httpCode'];

    const sanitizedRedir: RedirectionHost = {
      ...item,
      id: String(item.id || `redir-${Date.now()}`),
      domainNames: cleanDomains,
      forwardScheme,
      forwardDomainName: targetDomain,
      httpCode,
    };

    const exists = state.redirectionHosts.some((r) => r.id === sanitizedRedir.id);
    state.redirectionHosts = exists
      ? state.redirectionHosts.map((r) => (r.id === sanitizedRedir.id ? sanitizedRedir : r))
      : [sanitizedRedir, ...state.redirectionHosts];
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      exists ? 'Weiterleitung aktualisiert' : 'Weiterleitung angelegt',
      'Weiterleitung',
      sanitizedRedir.domainNames[0]
    );
    res.json(state);
  });

  app.post('/api/v1/redirections/:id/toggle', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const target = state.redirectionHosts.find((r) => r.id === req.params.id);
    if (target) target.enabled = !target.enabled;
    res.json(state);
  });

  app.delete('/api/v1/redirections/:id', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    state.redirectionHosts = state.redirectionHosts.filter((r) => r.id !== req.params.id);
    res.json(state);
  });

  app.post('/api/v1/streams', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const item = req.body as StreamRule;
    if (!item || !isValidPort(Number(item.incomingPort)) || !isValidPort(Number(item.forwardingPort))) {
      res.status(400).json({ error: 'Gültige Eingangs- und Ziel-Ports (1–65535) sind erforderlich.' });
      return;
    }
    if (!isSafeHostOrIp(String(item.forwardingHost || ''))) {
      res.status(400).json({ error: 'Ungültiger Ziel-Host für TCP/UDP-Stream.' });
      return;
    }
    const sanitizedStream: StreamRule = {
      ...item,
      id: String(item.id || `stream-${Date.now()}`),
      name: String(item.name || `Stream :${item.incomingPort}`).replace(/[\r\n\0]+/g, ' ').trim().slice(0, 80),
      incomingPort: Number(item.incomingPort),
      forwardingHost: String(item.forwardingHost).trim(),
      forwardingPort: Number(item.forwardingPort),
      tcpForwarding: Boolean(item.tcpForwarding),
      udpForwarding: Boolean(item.udpForwarding),
      enabled: item.enabled !== false,
    };
    const exists = state.streams.some((s) => s.id === sanitizedStream.id);
    state.streams = exists
      ? state.streams.map((s) => (s.id === sanitizedStream.id ? sanitizedStream : s))
      : [sanitizedStream, ...state.streams];
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      exists ? 'Stream aktualisiert' : 'Stream angelegt',
      'Stream',
      `:${sanitizedStream.incomingPort} → ${sanitizedStream.forwardingHost}:${sanitizedStream.forwardingPort}`
    );
    res.json(state);
  });

  app.post('/api/v1/streams/:id/toggle', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const target = state.streams.find((s) => s.id === req.params.id);
    if (target) target.enabled = !target.enabled;
    res.json(state);
  });

  app.delete('/api/v1/streams/:id', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    state.streams = state.streams.filter((s) => s.id !== req.params.id);
    res.json(state);
  });

  app.post('/api/v1/well-known', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const item = req.body as Partial<WellKnownEntry>;
    const normalizedPath = normalizeWellKnownPath(String(item?.path || ''));
    if (!normalizedPath) {
      res.status(400).json({
        error:
          'Ungültiger .well-known-Pfad (nur A–Z, 0–9, ., _, -, ~, / erlaubt; keine ".."-Segmente oder Leerzeichen).',
      });
      return;
    }

    const rawDomains = Array.isArray(item.domains) ? item.domains : [];
    const cleanDomains = Array.from(
      new Set(
        rawDomains
          .map((d) => String(d).trim().toLowerCase())
          .filter((d) => d.length > 0 && d !== '*')
      )
    );
    if (cleanDomains.some((d) => !isSafeDomainPattern(d))) {
      res.status(400).json({ error: 'Ungültiges Domain-Muster im .well-known-Eintrag.' });
      return;
    }

    const responseMode: WellKnownEntry['responseMode'] =
      item.responseMode === 'redirect' ? 'redirect' : 'inline';

    let contentType = 'text/plain; charset=utf-8';
    let body = '';
    let redirectUrl = '';
    let redirectCode: WellKnownEntry['redirectCode'] = 302;

    if (responseMode === 'redirect') {
      redirectUrl = String(item.redirectUrl || '').trim();
      if (!isSafeWellKnownRedirectUrl(redirectUrl)) {
        res.status(400).json({
          error: 'Ungültige Ziel-URL für Weiterleitung (nur https://, http:// oder relativer /Pfad erlaubt).',
        });
        return;
      }
      const validCodes = new Set([301, 302, 307, 308]);
      redirectCode = (validCodes.has(Number(item.redirectCode))
        ? Number(item.redirectCode)
        : 302) as WellKnownEntry['redirectCode'];
    } else {
      contentType = String(item.contentType || 'text/plain; charset=utf-8').trim();
      if (!isSafeWellKnownContentType(contentType)) {
        res.status(400).json({
          error:
            'Ungültiger oder nicht erlaubter Content-Type (HTML, SVG und JavaScript sind für .well-known aus Sicherheitsgründen blockiert).',
        });
        return;
      }
      body = String(item.body ?? '');
      if (body.length > 65536) {
        res.status(400).json({ error: 'Inhalt darf maximal 64 KB groß sein.' });
        return;
      }
    }

    const cacheSecsRaw = Number(item.cacheControlSecs ?? 3600);
    const cacheControlSecs = Number.isFinite(cacheSecsRaw)
      ? Math.max(0, Math.min(31536000, Math.floor(cacheSecsRaw)))
      : 3600;

    const sanitizedEntry: WellKnownEntry = {
      id: String(item.id || `wk-${Date.now()}`).slice(0, 80),
      path: normalizedPath,
      domains: cleanDomains,
      responseMode,
      contentType,
      body,
      redirectUrl,
      redirectCode,
      corsEnabled: Boolean(item.corsEnabled),
      cacheControlSecs,
      bypassSecurity: item.bypassSecurity !== false,
      customHeaders: sanitizeWellKnownHeaders(item.customHeaders),
      description: String(item.description || '')
        .replace(/[\r\n\0]+/g, ' ')
        .trim()
        .slice(0, 140),
      enabled: item.enabled !== false,
      createdAt: String(item.createdAt || new Date().toISOString().slice(0, 10)).slice(0, 20),
    };

    const existingList = state.wellKnownEntries || [];
    const exists = existingList.some((w) => w.id === sanitizedEntry.id);
    state.wellKnownEntries = exists
      ? existingList.map((w) => (w.id === sanitizedEntry.id ? sanitizedEntry : w))
      : [sanitizedEntry, ...existingList];

    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      exists ? '.well-known-Eintrag aktualisiert' : '.well-known-Eintrag angelegt',
      'Well-Known',
      `/.well-known/${sanitizedEntry.path}${sanitizedEntry.domains.length ? ` (${sanitizedEntry.domains[0]})` : ' (global)'}`
    );
    res.json(state);
  });

  app.post('/api/v1/well-known/:id/toggle', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const target = (state.wellKnownEntries || []).find((w) => w.id === req.params.id);
    if (target) {
      target.enabled = !target.enabled;
      appendAudit(
        req.authUser!.email,
        req.clientIpNormalized || '127.0.0.1',
        target.enabled ? '.well-known-Eintrag aktiviert' : '.well-known-Eintrag deaktiviert',
        'Well-Known',
        `/.well-known/${target.path}`
      );
    }
    res.json(state);
  });

  app.delete('/api/v1/well-known/:id', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const target = (state.wellKnownEntries || []).find((w) => w.id === req.params.id);
    state.wellKnownEntries = (state.wellKnownEntries || []).filter((w) => w.id !== req.params.id);
    if (target) {
      appendAudit(
        req.authUser!.email,
        req.clientIpNormalized || '127.0.0.1',
        '.well-known-Eintrag gelöscht',
        'Well-Known',
        `/.well-known/${target.path}`
      );
    }
    res.json(state);
  });

  app.post('/api/v1/certificates', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const cert = req.body as TlsCertificate;
    if (!cert || !Array.isArray(cert.domainNames) || cert.domainNames.length === 0) {
      res.status(400).json({ error: 'Mindestens eine Domain für das Zertifikat ist erforderlich.' });
      return;
    }
    const cleanDomains = cert.domainNames.map((d) => String(d).trim().toLowerCase()).filter(Boolean);
    if (cleanDomains.length === 0 || cleanDomains.some((d) => !isSafeDomainPattern(d))) {
      res.status(400).json({ error: 'Ungültige Domain im Zertifikat.' });
      return;
    }
    if (!isSafePemPath(String(cert.certPath || '')) || !isSafePemPath(String(cert.keyPath || ''))) {
      res.status(400).json({ error: 'Ungültiger Zertifikats- oder Schlüsselpfad (keine ".." erlaubt).' });
      return;
    }
    const sanitizedCert: TlsCertificate = {
      ...cert,
      id: String(cert.id || `cert-${Date.now()}`),
      domainNames: cleanDomains,
      certPath: String(cert.certPath).trim(),
      keyPath: String(cert.keyPath).trim(),
    };
    state.certificates = [sanitizedCert, ...state.certificates];
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      'Zertifikat hinzugefügt',
      'Zertifikat',
      sanitizedCert.domainNames[0]
    );
    res.json(state);
  });

  app.post('/api/v1/certificates/:id/renew', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const target = state.certificates.find((c) => c.id === req.params.id);
    if (target) {
      const now = new Date();
      const expires = new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000);
      target.issuedAt = now.toISOString().slice(0, 10);
      target.expiresAt = expires.toISOString().slice(0, 10);
      appendAudit(
        req.authUser!.email,
        req.clientIpNormalized || '127.0.0.1',
        'ACME-Zertifikat verlängert',
        'Zertifikat',
        target.domainNames[0]
      );
    }
    res.json(state);
  });

  app.delete('/api/v1/certificates/:id', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const { id } = req.params;
    state.certificates = state.certificates.filter((c) => c.id !== id);
    state.proxyHosts = state.proxyHosts.map((h) => (h.certificateId === id ? { ...h, certificateId: null } : h));
    state.redirectionHosts = state.redirectionHosts.map((r) =>
      r.certificateId === id ? { ...r, certificateId: null } : r
    );
    res.json(state);
  });

  app.post('/api/v1/access-lists', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const incoming = req.body as AccessList;
    const validModes = new Set(['none', 'basic', 'forward_auth', 'oidc']);
    const authMode = validModes.has(incoming.authMode) ? incoming.authMode : 'basic';

    const isHttpUrl = (val: string): boolean => {
      try {
        const parsed = new URL(val);
        return parsed.protocol === 'http:' || parsed.protocol === 'https:';
      } catch {
        return false;
      }
    };

    const isSafeHeaderName = (name: string): boolean => /^[A-Za-z0-9-]+$/.test(name);

    let sanitizedSso: AccessList['sso'] = undefined;
    if (authMode === 'forward_auth' || authMode === 'oidc') {
      const sso = incoming.sso;
      if (!sso) {
        res.status(400).json({ error: 'SSO-Konfiguration fehlt für den gewählten Authentifizierungsmodus.' });
        return;
      }

      const copyHeaders = Array.isArray(sso.copyHeaders)
        ? sso.copyHeaders.map((h) => String(h).trim()).filter(Boolean)
        : [];
      if (copyHeaders.some((h) => !isSafeHeaderName(h))) {
        res.status(400).json({
          error: 'Ungültiger Header-Name in den SSO-Identity-Headern (nur Buchstaben, Ziffern und Bindestrich erlaubt).',
        });
        return;
      }

      const allowedUsers = Array.isArray(sso.allowedUsers)
        ? sso.allowedUsers.map((u) => String(u).trim().toLowerCase()).filter(Boolean)
        : [];

      if (authMode === 'forward_auth') {
        const verifyUrl = (sso.verifyUrl || '').trim();
        const signInUrl = (sso.signInUrl || '').trim();
        if (!isHttpUrl(verifyUrl)) {
          res.status(400).json({ error: 'Bitte eine gültige http(s):// Verify-URL für Forward Auth angeben.' });
          return;
        }
        if (signInUrl && !/^https?:\/\//i.test(signInUrl)) {
          res.status(400).json({ error: 'Die SSO-Login-URL muss mit http:// oder https:// beginnen.' });
          return;
        }
        sanitizedSso = {
          preset: sso.preset || 'custom',
          verifyUrl,
          signInUrl,
          copyHeaders: copyHeaders.length > 0 ? copyHeaders : ['Remote-User', 'Remote-Email'],
          allowedUsers,
          stripIncomingHeaders: sso.stripIncomingHeaders !== false,
        };
      } else {
        const issuerUrl = (sso.issuerUrl || '').trim();
        const clientId = (sso.clientId || '').trim();
        const clientSecretEnv = (sso.clientSecretEnv || 'FERROPROXY_OIDC_SECRET').trim();
        const callbackPath = (sso.callbackPath || '/_ferroproxy/oidc/callback').trim();
        if (!isHttpUrl(issuerUrl)) {
          res.status(400).json({ error: 'Bitte eine gültige OIDC Issuer-URL (https://…) angeben.' });
          return;
        }
        if (!clientId) {
          res.status(400).json({ error: 'Bitte eine OIDC Client-ID angeben.' });
          return;
        }
        if (!/^[A-Z][A-Z0-9_]*$/.test(clientSecretEnv)) {
          res.status(400).json({
            error:
              'Client-Secret darf nicht im Klartext gespeichert werden — bitte nur den Namen einer Umgebungsvariable (z. B. FERROPROXY_OIDC_SECRET) angeben.',
          });
          return;
        }
        if (!callbackPath.startsWith('/')) {
          res.status(400).json({ error: 'Der OIDC Callback-Pfad muss mit / beginnen.' });
          return;
        }
        const scopes = Array.isArray(sso.scopes)
          ? sso.scopes.map((s) => String(s).trim()).filter(Boolean)
          : ['openid', 'profile', 'email'];
        sanitizedSso = {
          preset: sso.preset || 'keycloak',
          verifyUrl: '',
          signInUrl: '',
          copyHeaders: copyHeaders.length > 0 ? copyHeaders : ['X-Auth-User', 'X-Auth-Email'],
          issuerUrl,
          clientId,
          clientSecretEnv,
          scopes: scopes.length > 0 ? scopes : ['openid', 'profile', 'email'],
          callbackPath,
          allowedUsers,
          stripIncomingHeaders: sso.stripIncomingHeaders !== false,
        };
      }
    }

    const sanitizedAcl: AccessList = {
      ...incoming,
      authMode,
      sso: sanitizedSso,
      authUsers:
        authMode === 'basic'
          ? (incoming.authUsers || []).map((u) => {
              let passwordHash =
                u.passwordHash || '$argon2id$v=19$m=19456,t=2,p=1$ferroproxy_set_on_deploy';
              if (u.password && u.password.trim().length > 0) {
                const rec = hashPasswordScrypt(u.password.trim());
                passwordHash = `$scrypt$n=16384$r=8$p=1$${rec.salt}$${rec.hashHex.slice(0, 32)}`;
              }
              return {
                id: u.id,
                username: u.username.trim(),
                passwordHash,
                enabled: u.enabled !== false,
                allowedIps: Array.isArray(u.allowedIps)
                  ? u.allowedIps.map((ip) => ip.trim()).filter(Boolean)
                  : [],
              };
            })
          : [],
    };

    const exists = state.accessLists.some((a) => a.id === sanitizedAcl.id);
    state.accessLists = exists
      ? state.accessLists.map((a) => (a.id === sanitizedAcl.id ? sanitizedAcl : a))
      : [sanitizedAcl, ...state.accessLists];
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      exists ? 'Zugriffsliste aktualisiert' : 'Zugriffsliste angelegt',
      'Zugriffsliste',
      sanitizedAcl.name
    );
    res.json(state);
  });

  app.delete('/api/v1/access-lists/:id', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const { id } = req.params;
    state.accessLists = state.accessLists.filter((a) => a.id !== id);
    state.proxyHosts = state.proxyHosts.map((h) => (h.accessListId === id ? { ...h, accessListId: null } : h));
    res.json(state);
  });

  app.put('/api/v1/crowdsec', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const incoming = req.body as Partial<CrowdSecConfig>;
    const isHttpUrl = (val: string): boolean => {
      try {
        const parsed = new URL(val);
        return parsed.protocol === 'http:' || parsed.protocol === 'https:';
      } catch {
        return false;
      }
    };

    const lapiUrl = (incoming.lapiUrl || 'http://crowdsec:8080').trim();
    const apiKeyEnv = (incoming.apiKeyEnv || 'CROWDSEC_LAPI_KEY').trim();
    const appsecUrl = (incoming.appsecUrl || 'http://crowdsec:7422').trim();
    const enabled = Boolean(incoming.enabled);
    const appsecEnabled = Boolean(incoming.appsecEnabled);

    if (enabled && !isHttpUrl(lapiUrl)) {
      res.status(400).json({ error: 'Bitte eine gültige CrowdSec LAPI-URL (http:// oder https://) angeben.' });
      return;
    }
    if (enabled && !/^[A-Z][A-Z0-9_]*$/.test(apiKeyEnv)) {
      res.status(400).json({
        error:
          'Der CrowdSec API-Key darf nicht im Klartext gespeichert werden — bitte nur den Namen der Umgebungsvariable (z. B. CROWDSEC_LAPI_KEY) angeben.',
      });
      return;
    }
    if (enabled && appsecEnabled && !isHttpUrl(appsecUrl)) {
      res.status(400).json({ error: 'Bitte eine gültige CrowdSec AppSec-URL (http:// oder https://) angeben.' });
      return;
    }

    const updateFrequencySecs = Math.min(300, Math.max(5, Math.round(Number(incoming.updateFrequencySecs) || 10)));
    const banHttpStatus: 403 | 429 = Number(incoming.banHttpStatus) === 429 ? 429 : 403;
    const mode = incoming.mode === 'live' ? 'live' : 'stream';
    const captchaAction = incoming.captchaAction === 'ban' ? 'ban' : 'pow_challenge';
    const whitelistCidrs = Array.isArray(incoming.whitelistCidrs)
      ? incoming.whitelistCidrs.map((c) => String(c).trim()).filter(Boolean).slice(0, 60)
      : [];

    const validOrigins = new Set(['crowdsec', 'CAPI', 'cscli', 'lists']);
    const decisions = Array.isArray(incoming.decisions)
      ? incoming.decisions
          .map((d, idx) => ({
            id: String(d.id || `cs-dec-${Date.now()}-${idx}`),
            scope: (String(d.value || '').includes('/') ? 'range' : 'ip') as 'ip' | 'range',
            value: String(d.value || '').trim(),
            type: (d.type === 'captcha' ? 'captcha' : 'ban') as 'ban' | 'captcha',
            origin: (validOrigins.has(String(d.origin)) ? d.origin : 'cscli') as
              | 'crowdsec'
              | 'CAPI'
              | 'cscli'
              | 'lists',
            scenario: String(d.scenario || 'manual/cscli-ban').trim().slice(0, 120),
            duration: String(d.duration || '4h').trim().slice(0, 32),
          }))
          .filter((d) => d.value.length > 0)
          .slice(0, 200)
      : state.crowdsec.decisions;

    state.crowdsec = {
      enabled,
      lapiUrl,
      apiKeyEnv,
      mode,
      updateFrequencySecs,
      banHttpStatus,
      captchaAction,
      failOpen: incoming.failOpen !== false,
      appsecEnabled,
      appsecUrl,
      whitelistCidrs,
      decisions,
    };

    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      enabled ? 'CrowdSec Bouncer aktualisiert' : 'CrowdSec Bouncer deaktiviert',
      'CrowdSec',
      `${lapiUrl} (${mode}, ${decisions.length} Decisions)`
    );
    res.json(state);
  });

  app.put('/api/v1/geoip', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const incoming = req.body as Partial<GeoIpConfig>;
    const isSafeMmdbPath = (val: string): boolean => {
      if (!val || val.includes('..') || val.includes('\0')) return false;
      return /^[A-Za-z0-9_./-]+\.mmdb$/.test(val);
    };

    const enabled = Boolean(incoming.enabled);
    const dbPath = (incoming.dbPath || '/data/geoip/GeoLite2-Country.mmdb').trim();
    const asnDbPath = (incoming.asnDbPath || '').trim();
    const countryHeaderName = (incoming.countryHeaderName || 'X-GeoIP-Country').trim();

    if (enabled && !isSafeMmdbPath(dbPath)) {
      res.status(400).json({
        error:
          'Ungültiger Datenbankpfad: Bitte einen sicheren Pfad ohne ".." angeben, der auf ".mmdb" endet (z. B. /data/geoip/GeoLite2-Country.mmdb).',
      });
      return;
    }

    if (asnDbPath && !isSafeMmdbPath(asnDbPath)) {
      res.status(400).json({
        error:
          'Ungültiger ASN-Datenbankpfad: Bitte einen sicheren Pfad ohne ".." angeben, der auf ".mmdb" endet.',
      });
      return;
    }

    if (!/^[A-Za-z0-9-]{1,64}$/.test(countryHeaderName)) {
      res.status(400).json({
        error:
          'Ungültiger Header-Name für GeoIP-Ländercode (nur Buchstaben, Ziffern und Bindestrich erlaubt).',
      });
      return;
    }

    const validProviders = new Set(['maxmind_geolite2', 'dbip_lite', 'custom_mmdb']);
    const provider = (
      validProviders.has(String(incoming.provider)) ? incoming.provider : 'maxmind_geolite2'
    ) as GeoIpConfig['provider'];
    const mode: GeoIpConfig['mode'] = incoming.mode === 'allowlist' ? 'allowlist' : 'blocklist';
    const unknownCountryAction: GeoIpConfig['unknownCountryAction'] =
      incoming.unknownCountryAction === 'block' ? 'block' : 'allow';
    const rawStatus = Number(incoming.blockHttpStatus);
    const blockHttpStatus: GeoIpConfig['blockHttpStatus'] =
      rawStatus === 451 ? 451 : rawStatus === 429 ? 429 : 403;

    const countries = Array.isArray(incoming.countries)
      ? Array.from(
          new Set(
            incoming.countries
              .map((c) => String(c).trim().toUpperCase())
              .filter((c) => /^[A-Z]{2}$/.test(c))
          )
        ).slice(0, 250)
      : [];

    const blockedAsns = Array.isArray(incoming.blockedAsns)
      ? Array.from(
          new Set(
            incoming.blockedAsns
              .map((n) => Number(String(n).replace(/^AS/i, '').trim()))
              .filter((n) => Number.isInteger(n) && n >= 1 && n <= 4294967295)
          )
        ).slice(0, 200)
      : [];

    const bypassCidrs = Array.isArray(incoming.bypassCidrs)
      ? incoming.bypassCidrs.map((c) => String(c).trim()).filter(Boolean).slice(0, 60)
      : [];

    state.geoIp = {
      enabled,
      provider,
      dbPath,
      asnDbPath,
      mode,
      countries,
      blockedAsns,
      bypassCidrs,
      allowPrivateIps: incoming.allowPrivateIps !== false,
      unknownCountryAction,
      blockHttpStatus,
      injectCountryHeader: incoming.injectCountryHeader !== false,
      countryHeaderName,
      autoUpdateContainer: Boolean(incoming.autoUpdateContainer),
    };

    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      enabled ? 'GeoIP-Blocker aktualisiert' : 'GeoIP-Blocker deaktiviert',
      'GeoIP',
      `${mode === 'allowlist' ? 'Allowlist' : 'Blocklist'} (${countries.length} Länder${blockedAsns.length > 0 ? `, ${blockedAsns.length} ASNs` : ''})`
    );
    res.json(state);
  });

  // Admin-Konten (einfach 1, 2 oder mehrere Admins — ohne Gruppen/Rollen)
  app.post('/api/v1/users', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const body = req.body as AdminUser & { password?: string };
    const cleanEmail = (body.email || '').trim().toLowerCase();
    const cleanName = (body.name || '').trim();
    if (!cleanName || !cleanEmail.includes('@')) {
      res.status(400).json({ error: 'Name und gültige E-Mail-Adresse sind erforderlich.' });
      return;
    }

    const exists = state.users.find((u) => u.id === body.id);
    const duplicateEmail = state.users.find(
      (u) => u.email.toLowerCase() === cleanEmail && u.id !== exists?.id
    );
    if (duplicateEmail) {
      res.status(409).json({ error: `Ein Admin-Konto mit der E-Mail „${cleanEmail}“ existiert bereits.` });
      return;
    }

    if (!exists && (!body.password || body.password.length < 8)) {
      res.status(400).json({ error: 'Für neue Admin-Konten ist ein Passwort mit mindestens 8 Zeichen erforderlich.' });
      return;
    }
    if (body.password && body.password.length > 0 && body.password.length < 8) {
      res.status(400).json({ error: 'Das Passwort muss mindestens 8 Zeichen lang sein.' });
      return;
    }

    const cleanAllowedIps = Array.isArray(body.allowedIps)
      ? body.allowedIps.map((ip) => String(ip).trim()).filter(Boolean)
      : [];
    const clientIp = req.clientIpNormalized || '127.0.0.1';
    if (exists && req.authUser?.id === exists.id) {
      if (body.enabled === false) {
        res.status(400).json({ error: 'Das aktuell angemeldete Admin-Konto kann nicht selbst deaktiviert werden.' });
        return;
      }
      if (cleanAllowedIps.length > 0 && !ipAllowedByList(clientIp, cleanAllowedIps, false)) {
        res.status(400).json({
          error: `Schutz vor Aussperrung: Ihre aktuelle IP (${clientIp}) fehlt in den erlaubten IPs Ihres eigenen Kontos.`,
        });
        return;
      }
    }

    const nextUserId = exists ? exists.id : body.id || `usr-${Date.now()}`;
    const existing2fa = getUser2faMeta(nextUserId);
    const nextUser: AdminUser = {
      id: nextUserId,
      name: cleanName,
      email: cleanEmail,
      enabled: body.enabled !== false,
      allowedIps: cleanAllowedIps,
      createdAt: exists ? exists.createdAt : new Date().toISOString().slice(0, 10),
      lastLoginAt: exists?.lastLoginAt,
      ...existing2fa,
    };

    if (body.password && body.password.length >= 8) {
      passwordStore.set(nextUser.id, hashPasswordScrypt(body.password));
    }

    state.users = exists
      ? state.users.map((u) => (u.id === nextUser.id ? nextUser : u))
      : [nextUser, ...state.users];

    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      exists ? 'Admin-Konto aktualisiert' : 'Admin-Konto angelegt',
      'Benutzer',
      nextUser.email
    );
    res.json(state);
  });

  app.post('/api/v1/users/:id/reset-2fa', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const { id } = req.params;
    if (req.authUser?.id === id) {
      res.status(400).json({
        error: 'Bitte deaktivieren Sie Ihre eigene 2FA direkt im Tab „2FA (App & USB-Key)“.',
      });
      return;
    }
    const target = state.users.find((u) => u.id === id);
    if (!target) {
      res.status(404).json({ error: 'Admin-Konto nicht gefunden.' });
      return;
    }
    totpStore.delete(id);
    pendingTotpStore.delete(id);
    webauthnStore.delete(id);
    syncUser2faMeta(id);

    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      '2FA für Admin-Konto zurückgesetzt',
      'Sicherheit',
      target.email
    );
    res.json(state);
  });

  app.delete('/api/v1/users/:id', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const { id } = req.params;
    if (req.authUser?.id === id) {
      res.status(400).json({ error: 'Das aktuell angemeldete Admin-Konto kann nicht selbst gelöscht werden.' });
      return;
    }
    const target = state.users.find((u) => u.id === id);
    state.users = state.users.filter((u) => u.id !== id);
    passwordStore.delete(id);
    totpStore.delete(id);
    pendingTotpStore.delete(id);
    webauthnStore.delete(id);
    if (target) {
      appendAudit(
        req.authUser!.email,
        req.clientIpNormalized || '127.0.0.1',
        'Admin-Konto gelöscht',
        'Benutzer',
        target.email
      );
    }
    res.json(state);
  });

  app.put('/api/v1/admin-security', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const nextSec = req.body as AdminSecurityConfig;
    const cleanCidrs = Array.isArray(nextSec.allowedCidrs)
      ? nextSec.allowedCidrs.map((c) => String(c).trim()).filter(Boolean)
      : [];
    const clientIp = req.clientIpNormalized || '127.0.0.1';

    if (nextSec.enforceIpAllowlist && cleanCidrs.length === 0) {
      res.status(400).json({
        error: 'Wenn die globale IP-Allowlist aktiv ist, muss mindestens ein erlaubtes CIDR-Netz hinterlegt sein.',
      });
      return;
    }

    if (nextSec.enforceIpAllowlist && !ipAllowedByList(clientIp, cleanCidrs, false)) {
      res.status(400).json({
        error: `Schutz vor Aussperrung: Ihre aktuelle IP (${clientIp}) ist in der neuen Allowlist nicht enthalten.`,
      });
      return;
    }

    state.adminSecurity = {
      enforceIpAllowlist: Boolean(nextSec.enforceIpAllowlist),
      allowedCidrs: cleanCidrs,
      sessionTtlHours: Math.min(168, Math.max(1, Number(nextSec.sessionTtlHours) || 12)),
      allowedOrigins: Array.isArray(nextSec.allowedOrigins)
        ? nextSec.allowedOrigins.map((o) => String(o).trim()).filter(Boolean)
        : [],
      require2fa: Boolean(nextSec.require2fa),
    };
    appendAudit(
      req.authUser!.email,
      clientIp,
      'Admin-Sicherheit aktualisiert',
      'Sicherheit',
      `${state.adminSecurity.enforceIpAllowlist ? `IP-Allowlist (${cleanCidrs.length})` : 'IP-Allowlist aus'} · 2FA-Pflicht: ${state.adminSecurity.require2fa ? 'Aktiv' : 'Optional'}`
    );
    res.json(state);
  });

  app.post('/api/v1/reset', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const fresh = cloneInitialState();
    state = {
      ...fresh,
      users: state.users,
      adminSecurity: state.adminSecurity,
    };
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      'Beispielrouten wiederhergestellt',
      'System',
      'Proxy-Konfiguration'
    );
    res.json(state);
  });

  return app;
}

async function startServer(): Promise<void> {
  const app = buildApp();
  const httpServer = http.createServer(app);

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const disableHmr = process.env.DISABLE_HMR === 'true';
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: disableHmr ? false : true,
        ws: disableHmr ? false : { server: httpServer },
      },
      appType: 'spa',
    });

    if (disableHmr) {
      const noHmrViteClient = `
const sheetsMap = new Map();
export function updateStyle(id, content) {
  let style = sheetsMap.get(id);
  if (!style) {
    style = document.createElement('style');
    style.setAttribute('type', 'text/css');
    style.setAttribute('data-vite-dev-id', id);
    style.textContent = content;
    document.head.appendChild(style);
    sheetsMap.set(id, style);
  } else {
    style.textContent = content;
  }
}
export function removeStyle(id) {
  const style = sheetsMap.get(id);
  if (style) {
    style.remove();
    sheetsMap.delete(id);
  }
}
export function createHotContext() {
  return {
    data: {},
    accept() {},
    acceptExports() {},
    dispose() {},
    prune() {},
    invalidate() {},
    decline() {},
    on() {},
    off() {},
    send() {},
  };
}
export function injectQuery(url) {
  return url;
}
export class ErrorOverlay {}
`;
      app.get('/@vite/client', (_req, res) => {
        res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
        res.setHeader('Cache-Control', 'no-cache');
        res.send(noHmrViteClient);
      });
    }

    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(
      express.static(distDir, {
        index: false,
        maxAge: '365d',
        immutable: true,
      })
    );
    app.get('*', (_req, res) => {
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`FerroProxy Server läuft auf http://0.0.0.0:${PORT}`);
    if (is2faEmergencyBypassActive()) {
      const scoped = (process.env.FERROPROXY_DISABLE_2FA_EMAIL || '').trim();
      console.warn(
        `[SICHERHEITSHINWEIS] FERROPROXY_DISABLE_2FA ist aktiv (${scoped ? `Konto: ${scoped}` : 'alle Admin-Konten'}). Nach der 2FA-Wiederherstellung Variable sofort entfernen und Server neu starten!`
      );
    }
  });
}

startServer().catch((err) => {
  console.error('Fehler beim Starten des Servers:', err);
  process.exit(1);
});

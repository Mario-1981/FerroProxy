import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import 'dotenv/config';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import QRCode from 'qrcode';
import { issueAcmeCertificate, validatePemPair } from './server/acmeService.ts';
import { BotProtectionService } from './server/botProtectionService.ts';
import { CrowdSecService } from './server/crowdsecService.ts';
import { GeoIpService } from './server/geoipService.ts';
import type { MaxMindCredentials } from './server/geoipService.ts';
import { PersistenceManager } from './server/persistence.ts';
import type { EncryptedSecretEnvelope } from './server/persistence.ts';
import { LiveProxyEngine } from './server/proxyEngine.ts';
import { SsoService } from './server/ssoService.ts';
import { INITIAL_PROXY_STATE } from './src/data/initialState.ts';
import type {
  AccessList,
  AcmeChallenge,
  AdminSecurityConfig,
  AdminSecurityKeyInfo,
  AdminSsoConfig,
  AdminUser,
  AuditEntry,
  CertApiConfig,
  CertApiToken,
  CertSyncSource,
  CrowdSecConfig,
  DefaultPageConfig,
  DefaultPageHtmlStatus,
  DnsProvider,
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
const RAW_JWT_SECRET = (process.env.FERROPROXY_JWT_SECRET || '').trim();
if (RAW_JWT_SECRET) {
  const WEAK_SECRETS = new Set([
    'changeme',
    'secret',
    'password',
    '123456',
    '12345678',
    'test',
    'admin',
    'ferroproxy',
    'default',
  ]);
  if (RAW_JWT_SECRET.length < 32 || WEAK_SECRETS.has(RAW_JWT_SECRET.toLowerCase())) {
    console.warn(
      '[FerroProxy][WARNUNG] FERROPROXY_JWT_SECRET ist schwach oder zu kurz (< 32 Zeichen). Bitte mindestens 32 zufällige Bytes (z. B. `openssl rand -hex 32`) setzen.'
    );
  }
}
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
  purpose: 'session' | '2fa_pending' | '2fa_setup_only';
  authMethod?: 'password' | 'sso';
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
  authTokenPurpose?: 'session' | '2fa_setup_only';
  authMethod?: 'password' | 'sso';
  authRawToken?: string;
  clientIpNormalized?: string;
}

const ADMIN_SESSION_COOKIE = '__fp_admin_session';
const ADMIN_SSO_NONCE_COOKIE = '__fp_admin_sso_nonce';
const REMEMBER_ME_TTL_HOURS = 24 * 30; // 30 Tage bei "Angemeldet bleiben"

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
const certExportRateLimiter = new Map<string, { count: number; resetAt: number }>();
const certPemStore = new Map<string, { fullchainPem: string; privkeyPem: string; etag: string }>();
const certSyncTokenStore = new Map<string, EncryptedSecretEnvelope>(); // sourceId -> AES-256-GCM verschlüsseltes Bearer-Token (nur in auth.json)
const certDnsTokenStore = new Map<string, string>(); // certId -> DNS-01 API-Token (nur serverseitig in auth.json)
const oidcClientSecretStore = new Map<string, EncryptedSecretEnvelope>(); // aclId -> AES-256-GCM verschlüsseltes OIDC Client-Secret
let adminSsoClientSecret: EncryptedSecretEnvelope | null = null; // AES-256-GCM verschlüsseltes Admin-SSO Client-Secret
let geoipMaxMindCreds: MaxMindCredentials | null = null; // Nur serverseitig in auth.json (mode 0o600)
let crowdsecStoredApiKey: string | null = null; // Optionaler LAPI-Key (nur serverseitig in auth.json, mode 0o600)

interface PendingAdminSsoFlow {
  nonceHash: string;
  codeVerifier: string;
  oidcNonce: string;
  redirectUri: string;
  rememberMe: boolean;
  expiresAt: number;
}

const adminSsoGlobal = globalThis as typeof globalThis & {
  __fpAdminSsoFlows?: Map<string, PendingAdminSsoFlow>;
};
const pendingAdminSsoFlows = (adminSsoGlobal.__fpAdminSsoFlows ??= new Map<string, PendingAdminSsoFlow>());

const OIDC_SECRET_ENC_KEY = Buffer.from(
  crypto.hkdfSync('sha256', JWT_SECRET, 'ferroproxy-oidc-secrets-v1', 'aes-256-gcm', 32)
);

function encryptSecretEnvelope(aad: string, plaintext: string): EncryptedSecretEnvelope {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', OIDC_SECRET_ENC_KEY, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    alg: 'aes-256-gcm',
    iv: iv.toString('base64url'),
    tag: tag.toString('base64url'),
    ct: ct.toString('base64url'),
  };
}

function decryptSecretEnvelope(aad: string, env: EncryptedSecretEnvelope): string | null {
  if (!env || env.alg !== 'aes-256-gcm' || !env.iv || !env.tag || !env.ct) return null;
  try {
    const iv = Buffer.from(env.iv, 'base64url');
    const tag = Buffer.from(env.tag, 'base64url');
    const ct = Buffer.from(env.ct, 'base64url');
    if (iv.length !== 12 || tag.length !== 16) return null;
    const decipher = crypto.createDecipheriv('aes-256-gcm', OIDC_SECRET_ENC_KEY, iv);
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
  } catch {
    return null;
  }
}

function encryptOidcClientSecret(aclId: string, plaintext: string): EncryptedSecretEnvelope {
  return encryptSecretEnvelope(`oidc-secret:${aclId}`, plaintext);
}

function decryptOidcClientSecret(aclId: string, env: EncryptedSecretEnvelope): string | null {
  const res = decryptSecretEnvelope(`oidc-secret:${aclId}`, env);
  if (res === null) {
    console.warn(
      `[FerroProxy] Konnte verschlüsseltes OIDC Client-Secret für ACL ${aclId} nicht entschlüsseln (FERROPROXY_JWT_SECRET geändert?).`
    );
  }
  return res;
}

function resolveStoredOidcClientSecret(aclId: string): string | null {
  const env = oidcClientSecretStore.get(aclId);
  if (!env) return null;
  return decryptOidcClientSecret(aclId, env);
}

function encryptAdminSsoClientSecret(plaintext: string): EncryptedSecretEnvelope {
  return encryptSecretEnvelope('admin-oidc-secret:v1', plaintext);
}

function resolveAdminSsoClientSecret(): string {
  if (adminSsoClientSecret) {
    const decrypted = decryptSecretEnvelope('admin-oidc-secret:v1', adminSsoClientSecret);
    if (decrypted) return decrypted.trim();
    console.warn(
      '[FerroProxy] Konnte verschlüsseltes Admin-SSO Client-Secret nicht entschlüsseln (FERROPROXY_JWT_SECRET geändert?).'
    );
  }
  const envName = (state.adminSecurity.sso?.clientSecretEnv || '').trim();
  if (/^[A-Z][A-Z0-9_]*$/.test(envName) && process.env[envName]) {
    return process.env[envName]!.trim();
  }
  return '';
}

function encryptCertSyncToken(sourceId: string, plaintext: string): EncryptedSecretEnvelope {
  return encryptSecretEnvelope(`cert-sync-token:${sourceId}`, plaintext);
}

function resolveCertSyncToken(sourceId: string): string {
  const env = certSyncTokenStore.get(sourceId);
  if (!env) return '';
  const decrypted = decryptSecretEnvelope(`cert-sync-token:${sourceId}`, env);
  if (!decrypted) {
    console.warn(
      `[FerroProxy] Konnte verschlüsseltes Cert-Sync API-Token für Quelle ${sourceId} nicht entschlüsseln (FERROPROXY_JWT_SECRET geändert?).`
    );
    return '';
  }
  return decrypted.trim();
}
const AUTH_WINDOW_MS = 5 * 60 * 1000;
const AUTH_MAX_ATTEMPTS = 15;
const CERT_EXPORT_WINDOW_MS = 60 * 1000;
const CERT_EXPORT_MAX_REQUESTS = 90;
let adminClaimed = false;

const persistence = new PersistenceManager();
const isProxyEnabled =
  process.env.FERROPROXY_PROXY_ENABLED === 'true' ||
  (process.env.NODE_ENV === 'production' && process.env.FERROPROXY_PROXY_ENABLED !== 'false');

function hydrateFromPersistence(): void {
  const stateResult = persistence.loadStateSafe();
  if (stateResult.status === 'ok') {
    state = {
      ...cloneInitialState(),
      ...stateResult.data,
    };
    if (state.users.length > 1) {
      const primary =
        state.users.find((u) => u.enabled && u.id.startsWith('usr-admin-')) ||
        state.users.find((u) => u.enabled) ||
        state.users[0];
      const removedIds = state.users.filter((u) => u.id !== primary.id).map((u) => u.id);
      state.users = [{ ...primary, enabled: true }];
      console.log(
        `[FerroProxy] Einzel-Admin-Modus aktiv: Behalte primäres Admin-Konto (${primary.email}), ${removedIds.length} zusätzliche Konten ignoriert.`
      );
    }
    console.log(
      `[FerroProxy] Konfiguration geladen (${state.proxyHosts.length} Proxy-Hosts, ${state.certificates.length} Zertifikate, ${state.users.length} Admin-Konto${stateResult.recoveredFromBackup ? ', aus .bak wiederhergestellt' : ''}).`
    );
  } else if (stateResult.status === 'corrupt') {
    persistence.lockWrites(stateResult.error);
  } else {
    const envHttp = Number(process.env.FERROPROXY_HTTP_PORT || '');
    const envHttps = Number(process.env.FERROPROXY_HTTPS_PORT || '');
    if (Number.isInteger(envHttp) && envHttp >= 1 && envHttp <= 65535) {
      state.httpPort = envHttp;
    }
    if (Number.isInteger(envHttps) && envHttps >= 1 && envHttps <= 65535) {
      state.httpsPort = envHttps;
    }
  }

  const authResult = persistence.loadAuthSafe();
  if (authResult.status === 'ok') {
    const loadedAuth = authResult.data;
    const allowedUserIds = new Set<string>(['usr-env-admin', ...state.users.map((u) => u.id)]);
    for (const [k, v] of loadedAuth.passwords || []) {
      if (allowedUserIds.has(k)) passwordStore.set(k, v);
    }
    adminClaimed =
      Boolean(loadedAuth.adminClaimed) || (state.users.length > 0 && passwordStore.size > 0);
    for (const [k, v] of loadedAuth.totp || []) {
      if (allowedUserIds.has(k)) totpStore.set(k, v);
    }
    for (const [k, v] of loadedAuth.webauthn || []) {
      if (allowedUserIds.has(k)) webauthnStore.set(k, v as StoredWebAuthnKey[]);
    }
    for (const [k, v] of loadedAuth.certPems || []) certPemStore.set(k, v);
    for (const [k, v] of loadedAuth.certSyncTokens || []) {
      if (typeof v === 'string' && v.trim()) {
        // Transparente Migration älterer Klartext-Einträge auf AES-256-GCM
        certSyncTokenStore.set(k, encryptCertSyncToken(k, v.trim()));
      } else if (v && typeof v === 'object' && v.alg === 'aes-256-gcm' && v.iv && v.tag && v.ct) {
        certSyncTokenStore.set(k, v);
      }
    }
    for (const [k, v] of loadedAuth.certDnsTokens || []) certDnsTokenStore.set(k, v);
    for (const [k, v] of loadedAuth.oidcClientSecrets || []) {
      if (v && v.alg === 'aes-256-gcm' && v.iv && v.tag && v.ct) {
        oidcClientSecretStore.set(k, v);
      }
    }
    if (
      loadedAuth.adminSsoClientSecret &&
      loadedAuth.adminSsoClientSecret.alg === 'aes-256-gcm' &&
      loadedAuth.adminSsoClientSecret.iv &&
      loadedAuth.adminSsoClientSecret.tag &&
      loadedAuth.adminSsoClientSecret.ct
    ) {
      adminSsoClientSecret = loadedAuth.adminSsoClientSecret;
    }
    if (loadedAuth.geoipMaxMind?.accountId && loadedAuth.geoipMaxMind?.licenseKey) {
      geoipMaxMindCreds = loadedAuth.geoipMaxMind;
    }
    if (typeof loadedAuth.crowdsecApiKey === 'string' && loadedAuth.crowdsecApiKey.trim()) {
      crowdsecStoredApiKey = loadedAuth.crowdsecApiKey.trim();
    }
    // Synchronisiere Status-Flags für gespeicherte Secrets (niemals Klartext im State)
    if (state.certSync?.sources) {
      state.certSync.sources = state.certSync.sources.map((src) => ({
        id: src.id,
        name: src.name,
        baseUrl: src.baseUrl,
        hasToken: certSyncTokenStore.has(src.id),
        domainFilter: Array.isArray(src.domainFilter) ? src.domainFilter : [],
        syncIntervalMins: Number(src.syncIntervalMins) || 60,
        allowSelfSignedTls: Boolean(src.allowSelfSignedTls),
        enabled: src.enabled !== false,
        lastSyncAt: src.lastSyncAt,
        lastSyncStatus: src.lastSyncStatus || 'idle',
        lastSyncMessage: src.lastSyncMessage,
        syncedCount: Number(src.syncedCount) || 0,
      }));
    }
    if (state.adminSecurity.sso) {
      state.adminSecurity.sso = {
        ...state.adminSecurity.sso,
        hasStoredClientSecret: Boolean(adminSsoClientSecret),
        clientSecret: undefined,
        clearClientSecret: undefined,
      };
    }
    state.accessLists = (state.accessLists || []).map((acl) =>
      acl.sso
        ? {
            ...acl,
            sso: {
              ...acl.sso,
              hasStoredClientSecret: oidcClientSecretStore.has(acl.id),
              clientSecret: undefined,
              clearClientSecret: undefined,
            },
          }
        : acl
    );
  } else if (authResult.status === 'corrupt') {
    persistence.lockWrites(authResult.error);
  } else if (stateResult.status === 'ok' && state.users.length > 0 && !hasEnvAdmin()) {
    persistence.lockWrites(
      'state.json enthält ein Admin-Konto, aber auth.json fehlt. Schreibschutz aktiviert, um bestehende Konfiguration nicht zu überschreiben.'
    );
  }
}

hydrateFromPersistence();

const geoIpService = new GeoIpService(persistence.dataDir);
geoIpService.loadFromDisk(state.geoIp);

const crowdSecService = new CrowdSecService(state.crowdsec, crowdsecStoredApiKey);
const botProtectionService = new BotProtectionService(JWT_SECRET.toString('hex'));
const ssoService = new SsoService(JWT_SECRET.toString('hex'), resolveStoredOidcClientSecret);

const proxyEngine = new LiveProxyEngine(state, certPemStore, {
  enabled: isProxyEnabled,
  dataDir: persistence.dataDir,
  geoIpService,
  crowdSecService,
  botProtectionService,
  ssoService,
});

function persistAll(): void {
  if (!persistence.isActive()) return;
  persistence.saveState(state);
  persistence.saveAuth({
    adminClaimed,
    passwords: [...passwordStore.entries()],
    totp: [...totpStore.entries()],
    webauthn: [...webauthnStore.entries()],
    certPems: [...certPemStore.entries()],
    certSyncTokens: [...certSyncTokenStore.entries()],
    certDnsTokens: [...certDnsTokenStore.entries()],
    geoipMaxMind: geoipMaxMindCreds,
    crowdsecApiKey: crowdsecStoredApiKey,
    oidcClientSecrets: [...oidcClientSecretStore.entries()],
    adminSsoClientSecret,
  });
  for (const [certId, pem] of certPemStore.entries()) {
    persistence.writeCertFiles(certId, pem.fullchainPem, pem.privkeyPem);
  }
}

function persistAndSyncProxy(): void {
  persistAll();
  void proxyEngine.syncFromState(state, certPemStore);
}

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

function checkCertExportRateLimit(ip: string): { allowed: boolean; retryAfterSecs: number } {
  const now = Date.now();
  if (certExportRateLimiter.size > 512) {
    for (const [k, v] of certExportRateLimiter) {
      if (v.resetAt <= now) certExportRateLimiter.delete(k);
    }
  }
  const existing = certExportRateLimiter.get(ip);
  if (!existing || existing.resetAt <= now) {
    certExportRateLimiter.set(ip, { count: 1, resetAt: now + CERT_EXPORT_WINDOW_MS });
    return { allowed: true, retryAfterSecs: 0 };
  }
  if (existing.count >= CERT_EXPORT_MAX_REQUESTS) {
    return { allowed: false, retryAfterSecs: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)) };
  }
  existing.count += 1;
  return { allowed: true, retryAfterSecs: 0 };
}

function sha256Hex(raw: string): string {
  return crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
  } catch {
    return false;
  }
}

function isBlockedMetadataOrLinkLocalIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (!ip) return true;
  if (ip.startsWith('::ffff:')) {
    return isBlockedMetadataOrLinkLocalIp(ip.slice(7));
  }
  if (ip === '0.0.0.0' || ip.startsWith('0.')) return true;
  if (ip === '::' || ip === '0:0:0:0:0:0:0:0') return true;
  if (ip.startsWith('169.254.')) return true;
  if (ip === 'fd00:ec2::254') return true;
  if (/^fe[89ab][0-9a-f]:/i.test(ip)) return true;
  return false;
}

function isSafeSyncBaseUrl(raw: string): { ok: true; normalized: string } | { ok: false; error: string } {
  const trimmed = String(raw || '').trim();
  if (!trimmed || trimmed.length > 512 || /[\r\n\0\s]/.test(trimmed)) {
    return { ok: false, error: 'Bitte eine gültige http(s):// Basis-URL angeben.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Die angegebene Basis-URL ist syntaktisch ungültig.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Nur http:// oder https:// URLs sind als Remote-FerroProxy erlaubt.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'URLs mit eingebetteten Zugangsdaten sind nicht zulässig.' };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, error: 'Die Basis-URL darf keine Query-Parameter oder Fragmente enthalten.' };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !host ||
    host === 'metadata' ||
    host === 'metadata.internal' ||
    host === 'metadata.google.internal' ||
    isBlockedMetadataOrLinkLocalIp(host)
  ) {
    return { ok: false, error: 'Diese Zieladresse (Link-Local / Metadaten-Dienst) ist aus Sicherheitsgründen gesperrt.' };
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  return { ok: true, normalized: `${parsed.origin}${cleanPath}` };
}

async function assertSafeResolvedSyncHost(normalizedUrl: string): Promise<void> {
  const parsed = new URL(normalizedUrl);
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIP(host) !== 0) {
    if (isBlockedMetadataOrLinkLocalIp(host)) {
      throw new Error('Ziel-IP ist gesperrt (Link-Local / Metadaten-Dienst).');
    }
    return;
  }
  try {
    const resolved = await dns.lookup(host, { all: true, verbatim: true });
    for (const entry of resolved) {
      if (isBlockedMetadataOrLinkLocalIp(entry.address)) {
        throw new Error('Ziel-Hostname löst auf eine gesperrte Link-Local- oder Metadaten-IP auf.');
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes('gesperrte')) {
      throw err;
    }
  }
}

// Minimaler ASN.1/DER X.509-v3 Generator (ECDSA P-256) für syntaktisch echte, durch OpenSSL/Postfix prüfbare PEMs
function derLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derSequence(items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInteger(buf: Buffer): Buffer {
  const padded = buf[0] & 0x80 ? Buffer.concat([Buffer.from([0x00]), buf]) : buf;
  return derTag(0x02, padded);
}

function derBitString(buf: Buffer): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function derOid(bytes: number[]): Buffer {
  return derTag(0x06, Buffer.from(bytes));
}

function derUtcTime(date: Date): Buffer {
  const yy = String(date.getUTCFullYear() % 100).padStart(2, '0');
  const mm = String(date.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(date.getUTCDate()).padStart(2, '0');
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const mi = String(date.getUTCMinutes()).padStart(2, '0');
  const ss = String(date.getUTCSeconds()).padStart(2, '0');
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function readPermittedPemFile(filePath: string): string | null {
  const trimmed = filePath.trim();
  if (!trimmed || trimmed.includes('\0') || trimmed.includes('..')) return null;
  const resolved = path.resolve(trimmed);
  const allowedDirs = ['/data/certs', '/etc/letsencrypt'];
  if (persistence.dataDir) {
    allowedDirs.push(path.resolve(persistence.dataDir, 'certs'));
  }
  const lexicalPermitted = allowedDirs.some(
    (dir) => resolved === dir || resolved.startsWith(dir + path.sep)
  );
  if (!lexicalPermitted) return null;
  try {
    if (!fs.existsSync(resolved)) return null;
    const realFile = fs.realpathSync(resolved);
    const realPermitted = allowedDirs.some((dir) => {
      let realDir = path.resolve(dir);
      try {
        realDir = fs.realpathSync(dir);
      } catch {
        // Directory may not exist
      }
      return realFile === realDir || realFile.startsWith(realDir + path.sep);
    });
    if (!realPermitted) return null;
    return fs.readFileSync(realFile, 'utf8');
  } catch {
    return null;
  }
}

function getCertPemMaterial(
  cert: TlsCertificate
): { fullchainPem: string; privkeyPem: string; etag: string } | null {
  const existing = certPemStore.get(cert.id);
  if (existing) return existing;

  const fullchainPem = readPermittedPemFile(cert.certPath);
  const privkeyPem = readPermittedPemFile(cert.keyPath);
  if (fullchainPem && privkeyPem) {
    const entry = {
      fullchainPem,
      privkeyPem,
      etag: sha256Hex(`${fullchainPem}\n${cert.expiresAt}`),
    };
    certPemStore.set(cert.id, entry);
    return entry;
  }
  return null;
}

function computePemFingerprint(fullchainPem: string): string {
  const match = fullchainPem.match(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/);
  if (match) {
    const der = Buffer.from(match[1].replace(/\s+/g, ''), 'base64');
    if (der.length > 0) {
      const hex = crypto.createHash('sha256').update(der).digest('hex').toUpperCase();
      return `SHA256:${(hex.slice(0, 24).match(/.{2}/g) || []).join(':')}`;
    }
  }
  const hex = sha256Hex(fullchainPem).toUpperCase();
  return `SHA256:${(hex.slice(0, 24).match(/.{2}/g) || []).join(':')}`;
}

function certMatchesAllowedDomains(cert: TlsCertificate, allowedDomains: string[]): boolean {
  if (!allowedDomains || allowedDomains.length === 0) return true;
  return cert.domainNames.some((certDomain) =>
    allowedDomains.some((allowed) => {
      const a = allowed.trim().toLowerCase();
      const c = certDomain.trim().toLowerCase();
      return a === c || matchDomainPattern(a, c) || matchDomainPattern(c, a);
    })
  );
}

function findCertBySelector(certs: TlsCertificate[], selector: string): TlsCertificate | undefined {
  const clean = selector.trim().toLowerCase();
  if (!clean) return undefined;
  const byId = certs.find((c) => c.id.toLowerCase() === clean);
  if (byId) return byId;
  const exactDomain = certs.find((c) => c.domainNames.some((d) => d.toLowerCase() === clean));
  if (exactDomain) return exactDomain;
  return certs.find((c) => c.domainNames.some((d) => matchDomainPattern(d, clean)));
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

// Konstanter Dummy-Hash für Timing-sichere Login-Prüfung (verhindert User-Enumeration über Antwortzeit)
const DUMMY_PASSWORD_RECORD: PasswordRecord = hashPasswordScrypt(crypto.randomBytes(24).toString('hex'));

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
  purpose: 'session' | '2fa_pending' | '2fa_setup_only' = 'session',
  authMethod: 'password' | 'sso' = 'password'
): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadObj: TokenPayload = {
    sub: user.id,
    email: user.email,
    jti: crypto.randomUUID(),
    purpose,
    authMethod,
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

function signSessionToken(
  user: AdminUser,
  ttlHours: number,
  authMethod: 'password' | 'sso' = 'password'
): string {
  return signToken(user, Math.max(1, ttlHours) * 3600, 'session', authMethod);
}

function resolveSessionTtlHours(rememberMe: boolean | undefined): number {
  const base = Math.max(1, Number(state.adminSecurity.sessionTtlHours) || 12);
  return rememberMe ? Math.max(base, REMEMBER_ME_TTL_HOURS) : base;
}

function isHttpsRequest(req: Request): boolean {
  if (req.secure) return true;
  const xfp = String(req.headers['x-forwarded-proto'] || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  if (xfp === 'https') return true;
  const origin = String(req.headers.origin || '').toLowerCase();
  if (origin.startsWith('https://')) return true;
  const appUrl = (process.env.APP_URL || '').trim().toLowerCase();
  return appUrl.startsWith('https://');
}

function setAdminSessionCookie(req: Request, res: Response, token: string, ttlSeconds: number): void {
  const maxAge = Math.max(60, Math.floor(ttlSeconds));
  const attrs = isHttpsRequest(req)
    ? `Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=None`
    : `Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax`;
  res.append('Set-Cookie', `${ADMIN_SESSION_COOKIE}=${token}; ${attrs}`);
}

function clearAdminSessionCookie(req: Request, res: Response): void {
  const attrs = isHttpsRequest(req)
    ? 'Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=None'
    : 'Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax';
  res.append('Set-Cookie', `${ADMIN_SESSION_COOKIE}=; ${attrs}`);
}

function setAdminSsoNonceCookie(req: Request, res: Response, nonce: string): void {
  const attrs = isHttpsRequest(req)
    ? 'Path=/api/v1/auth/sso/callback; Max-Age=600; HttpOnly; Secure; SameSite=None'
    : 'Path=/api/v1/auth/sso/callback; Max-Age=600; HttpOnly; SameSite=Lax';
  res.append('Set-Cookie', `${ADMIN_SSO_NONCE_COOKIE}=${nonce}; ${attrs}`);
}

function clearAdminSsoNonceCookie(req: Request, res: Response): void {
  const attrs = isHttpsRequest(req)
    ? 'Path=/api/v1/auth/sso/callback; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=None'
    : 'Path=/api/v1/auth/sso/callback; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Lax';
  res.append('Set-Cookie', `${ADMIN_SSO_NONCE_COOKIE}=; ${attrs}`);
}

function extractCookieByName(req: Request, cookieName: string): string {
  const raw = req.headers.cookie;
  if (!raw || typeof raw !== 'string') return '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    if (key === cookieName) {
      return part.slice(idx + 1).trim();
    }
  }
  return '';
}

function extractAdminSessionCookie(req: Request): string {
  return extractCookieByName(req, ADMIN_SESSION_COOKIE);
}

function isValidHttpHostHeader(candidate: string): boolean {
  if (!candidate || candidate.length > 255) return false;
  if (/[\s@/?#\\'"\r\n\0]/.test(candidate)) return false;
  const match = candidate.match(/^(\[[0-9a-f:]+\]|[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)(?::(\d{1,5}))?$/i);
  if (!match) return false;
  if (match[2]) {
    const portNum = Number(match[2]);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return false;
  }
  return true;
}

function resolveSafeRequestHost(req: Request): string {
  const peerIp = stripIpv4Mapped(req.socket.remoteAddress || '');
  const forwardedHost =
    isTrustedProxyHop(peerIp) && typeof req.headers['x-forwarded-host'] === 'string'
      ? req.headers['x-forwarded-host'].split(',')[0].trim()
      : '';
  if (forwardedHost && isValidHttpHostHeader(forwardedHost)) {
    return forwardedHost.toLowerCase();
  }
  const directHost = typeof req.headers.host === 'string' ? req.headers.host.split(',')[0].trim() : '';
  if (directHost && isValidHttpHostHeader(directHost)) {
    return directHost.toLowerCase();
  }
  return `localhost:${PORT}`;
}

function resolveAdminSsoRedirectUri(req: Request, sso: AdminSsoConfig): string {
  const explicitBase = (sso.publicBaseUrl || '').trim().replace(/\/+$/, '');
  if (explicitBase) {
    return `${explicitBase}/api/v1/auth/sso/callback`;
  }
  const appUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
  if (appUrl) {
    return `${appUrl}/api/v1/auth/sso/callback`;
  }
  const proto = isHttpsRequest(req) ? 'https' : 'http';
  const host = resolveSafeRequestHost(req);
  return `${proto}://${host}/api/v1/auth/sso/callback`;
}

function isSsoIdentityAuthorizedForAdmin(
  sso: AdminSsoConfig,
  identity: { email: string; user: string; sub: string; groups: string[] }
): boolean {
  if (sso.allowAllAuthenticated) return true;
  const allowedGroups = (sso.allowedGroups || []).map((g) => g.trim().toLowerCase()).filter(Boolean);
  const allowedEmails = (sso.allowedEmails || []).map((e) => e.trim().toLowerCase()).filter(Boolean);
  if (allowedGroups.length === 0 && allowedEmails.length === 0) {
    return false;
  }
  const userGroups = identity.groups.map((g) => g.trim().toLowerCase()).filter(Boolean);
  if (allowedGroups.some((g) => userGroups.includes(g))) {
    return true;
  }
  const candidates = [identity.email, identity.user, identity.sub]
    .map((v) => v.trim().toLowerCase())
    .filter(Boolean);
  for (const rule of allowedEmails) {
    if (rule.startsWith('*@')) {
      const suffix = rule.slice(1);
      if (candidates.some((c) => c.endsWith(suffix))) return true;
    } else if (candidates.includes(rule)) {
      return true;
    }
  }
  return false;
}

function renderAdminSsoCallbackHtml(success: boolean, nonce: string, errorMessage?: string): string {
  const payload = success
    ? { type: 'FERROPROXY_SSO_SUCCESS' }
    : { type: 'FERROPROXY_SSO_ERROR', error: errorMessage || 'SSO-Anmeldung fehlgeschlagen.' };
  const safeJson = JSON.stringify(payload).replace(/</g, '\\u003c');
  const redirectTarget = success
    ? '/'
    : `/?sso_error=${encodeURIComponent(errorMessage || 'SSO-Anmeldung fehlgeschlagen.')}`;
  const safeRedirectJson = JSON.stringify(redirectTarget).replace(/</g, '\\u003c');
  const statusText = success
    ? 'SSO-Anmeldung erfolgreich. Sie werden weitergeleitet…'
    : 'SSO-Anmeldung fehlgeschlagen. Sie werden zurück zur Anmeldung geleitet…';
  return `<!doctype html>
<html lang="de">
  <head><meta charset="utf-8" /><title>FerroProxy SSO</title></head>
  <body style="font-family:system-ui,sans-serif;padding:24px;color:#0f172a;">
    <script nonce="${nonce}">
      (function () {
        var msg = ${safeJson};
        if (window.opener) {
          try {
            window.opener.postMessage(msg, window.location.origin);
          } catch (e) {}
          window.close();
        } else {
          window.location.replace(${safeRedirectJson});
        }
      })();
    </script>
    <p>${statusText}</p>
  </body>
</html>`;
}

function sendAdminSsoCallbackHtml(
  res: Response,
  status: number,
  success: boolean,
  errorMessage?: string
): void {
  const nonce = crypto.randomBytes(16).toString('base64');
  res.setHeader(
    'Content-Security-Policy',
    `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'`
  );
  res.setHeader('X-Frame-Options', 'DENY');
  res.status(status).type('text/html; charset=utf-8').send(renderAdminSsoCallbackHtml(success, nonce, errorMessage));
}

function isValidCookieMutationOrigin(req: Request): boolean {
  if (String(req.headers['x-requested-with'] || '') === 'FerroProxy') {
    return true;
  }
  const origin = req.headers.origin;
  if (!origin || typeof origin !== 'string') return false;
  try {
    const originHost = new URL(origin).host.toLowerCase();
    const expectedHost = resolveSafeRequestHost(req);
    return Boolean(expectedHost && originHost === expectedHost);
  } catch {
    return false;
  }
}

function signPending2faToken(user: AdminUser): string {
  return signToken(user, 300, '2fa_pending');
}

function sign2faSetupOnlyToken(user: AdminUser): string {
  return signToken(user, 1800, '2fa_setup_only');
}

function verifyToken(
  token: string,
  expectedPurpose: 'session' | '2fa_pending' | '2fa_setup_only' | Array<'session' | '2fa_setup_only'> = 'session'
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
    const allowedPurposes = Array.isArray(expectedPurpose) ? expectedPurpose : [expectedPurpose];
    if (
      !parsed.sub ||
      !parsed.jti ||
      !parsed.exp ||
      parsed.exp < nowSec ||
      typeof parsed.iat !== 'number' ||
      parsed.iat > nowSec + 300 ||
      !allowedPurposes.includes(parsed.purpose as 'session' | '2fa_setup_only')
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
  const rawHost = resolveSafeRequestHost(req);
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

const TRUSTED_PROXY_CIDRS: string[] = [
  '127.0.0.1/32',
  '::1/128',
  ...(process.env.FERROPROXY_TRUSTED_PROXIES || '')
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean),
];

function stripIpv4Mapped(ip: string): string {
  const trimmed = ip.trim();
  return trimmed.startsWith('::ffff:') ? trimmed.slice(7) : trimmed;
}

function isTrustedProxyHop(ip: string): boolean {
  return ipAllowedByList(ip, TRUSTED_PROXY_CIDRS, false);
}

function normalizeClientIp(req: Request): string {
  const peerIp = stripIpv4Mapped(req.socket.remoteAddress || '127.0.0.1');
  if (!isTrustedProxyHop(peerIp)) {
    return peerIp;
  }

  // Hinter lokalem Reverse Proxy (z. B. FerroProxy selbst auf 127.0.0.1) oder explizit vertrauten Proxys:
  // X-Forwarded-For von rechts nach links auswerten (unverfälschbarer letzter Proxy-Hop)
  const rawXff = req.headers['x-forwarded-for'];
  const xffString = Array.isArray(rawXff)
    ? rawXff.join(',')
    : typeof rawXff === 'string'
      ? rawXff
      : '';
  if (xffString) {
    const hops = xffString
      .split(',')
      .map((h) => stripIpv4Mapped(h))
      .filter((h) => net.isIP(h) !== 0);
    for (let i = hops.length - 1; i >= 0; i -= 1) {
      if (!isTrustedProxyHop(hops[i])) {
        return hops[i];
      }
    }
    if (hops.length > 0) {
      return hops[0];
    }
  }

  const rawRealIp = req.headers['x-real-ip'];
  const realIp = stripIpv4Mapped(
    Array.isArray(rawRealIp) ? rawRealIp[0] || '' : typeof rawRealIp === 'string' ? rawRealIp : ''
  );
  if (realIp && net.isIP(realIp) !== 0) {
    return realIp;
  }

  return peerIp;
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

function ipv6ToBigInt(ip: string): bigint | null {
  const clean = ip.trim().toLowerCase().split('%')[0];
  if (net.isIPv6(clean) === false) return null;
  const halves = clean.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];

  const expandV4Tail = (parts: string[]): string[] | null => {
    if (parts.length === 0) return [];
    const last = parts[parts.length - 1];
    if (!last.includes('.')) return parts;
    const v4 = ipv4ToInt(last);
    if (v4 === null) return null;
    return [
      ...parts.slice(0, -1),
      ((v4 >>> 16) & 0xffff).toString(16),
      (v4 & 0xffff).toString(16),
    ];
  };

  const normLeft = expandV4Tail(left);
  const normRight = expandV4Tail(right);
  if (!normLeft || !normRight) return null;

  const missing = 8 - (normLeft.length + normRight.length);
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 0)) {
    return null;
  }
  const full =
    halves.length === 2
      ? [...normLeft, ...Array<string>(missing).fill('0'), ...normRight]
      : normLeft;
  if (full.length !== 8) return null;

  let value = 0n;
  for (const seg of full) {
    if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
    value = (value << 16n) | BigInt(parseInt(seg, 16));
  }
  return value;
}

function ipMatchesCidr(ip: string, rule: string): boolean {
  const cleanRule = rule.trim().toLowerCase();
  const cleanIp = stripIpv4Mapped(ip).toLowerCase();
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
  if (clientNum !== null && netNum !== null) {
    const prefix = prefixRaw === undefined ? 32 : Number(prefixRaw);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    return (clientNum & mask) === (netNum & mask);
  }

  const clientV6 = ipv6ToBigInt(cleanIp);
  const netV6 = ipv6ToBigInt(netIp);
  if (clientV6 !== null && netV6 !== null) {
    const prefix = prefixRaw === undefined ? 128 : Number(prefixRaw);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false;
    if (prefix === 0) return true;
    const shift = BigInt(128 - prefix);
    return (clientV6 >> shift) === (netV6 >> shift);
  }

  return cleanIp === netIp;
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
  if (hasEnvAdmin()) return false;
  if (persistence.hasStorageError()) return false;
  if (state.users.length > 0) return false;
  return !adminClaimed;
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
  persistAndSyncProxy();
}

function isAllowedDuring2faSetup(reqPath: string): boolean {
  return (
    reqPath === '/api/v1/auth/me' ||
    reqPath === '/api/v1/auth/logout' ||
    reqPath === '/api/v1/auth/2fa/totp/setup' ||
    reqPath === '/api/v1/auth/2fa/totp/confirm' ||
    reqPath === '/api/v1/auth/2fa/webauthn/register/options' ||
    reqPath === '/api/v1/auth/2fa/webauthn/register/verify'
  );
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
  const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const cookieToken = bearerToken ? '' : extractAdminSessionCookie(req);
  const token = bearerToken || cookieToken;
  const authenticatedViaCookie = !bearerToken && Boolean(cookieToken);

  if (!token) {
    res.status(401).json({ error: 'Anmeldung erforderlich.' });
    return;
  }

  if (
    authenticatedViaCookie &&
    ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method.toUpperCase()) &&
    !isValidCookieMutationOrigin(req)
  ) {
    res.status(403).json({ error: 'Ungültige Anfragequelle (CSRF-Schutz).' });
    return;
  }

  const payload = verifyToken(token, ['session', '2fa_setup_only']);
  if (!payload) {
    if (authenticatedViaCookie) clearAdminSessionCookie(req, res);
    res.status(401).json({ error: 'Sitzung ungültig oder abgelaufen. Bitte erneut anmelden.' });
    return;
  }

  let user: AdminUser | undefined;
  if (hasEnvAdmin()) {
    user = payload.sub === 'usr-env-admin' ? getEnvAdminUser() : undefined;
  } else {
    user = state.users[0]?.id === payload.sub ? state.users[0] : undefined;
  }

  if (!user || !user.enabled) {
    if (authenticatedViaCookie) clearAdminSessionCookie(req, res);
    res.status(403).json({ error: 'Admin-Konto ist deaktiviert oder existiert nicht mehr.' });
    return;
  }

  if (user.allowedIps.length > 0 && !ipAllowedByList(clientIp, user.allowedIps)) {
    res.status(403).json({
      error: `Admin-Konto „${user.email}“ ist für Client-IP ${clientIp} nicht freigegeben.`,
    });
    return;
  }

  // Enforce global mandatory 2FA on all non-2FA-setup routes (SSO sessions delegate MFA to IdP)
  const authMethod: 'password' | 'sso' = payload.authMethod === 'sso' ? 'sso' : 'password';
  const mustEnroll2fa =
    authMethod !== 'sso' &&
    Boolean(state.adminSecurity.require2fa) &&
    !userHas2faEnrolled(user.id) &&
    !is2faEmergencyDisabledFor(user.email);

  if ((payload.purpose === '2fa_setup_only' || mustEnroll2fa) && !isAllowedDuring2faSetup(req.path)) {
    res.status(403).json({
      error: '2FA-Pflicht aktiv: Bitte zuerst Authenticator-App (TOTP) oder Sicherheitsschlüssel einrichten.',
      requires2faSetup: true,
    });
    return;
  }

  req.authUser = user;
  req.authTokenJti = payload.jti;
  req.authTokenExp = payload.exp;
  req.authTokenPurpose = payload.purpose as 'session' | '2fa_setup_only';
  req.authMethod = authMethod;
  req.authRawToken = token;
  next();
}

async function executeCertSyncSource(
  source: CertSyncSource,
  actor: string,
  clientIp: string
): Promise<{
  ok: boolean;
  httpStatus: number;
  syncedCount: number;
  error?: string;
  message?: string;
}> {
  const urlCheck = isSafeSyncBaseUrl(source.baseUrl);
  if (!urlCheck.ok) {
    source.lastSyncAt = new Date().toISOString();
    source.lastSyncStatus = 'error';
    source.lastSyncMessage = urlCheck.error;
    return { ok: false, httpStatus: 400, syncedCount: 0, error: urlCheck.error };
  }

  const bearerToken = resolveCertSyncToken(source.id);
  if (!bearerToken) {
    const msg = 'Kein gültiges Zertifikats-API-Token für diesen Zertifikats-Hub hinterlegt.';
    source.lastSyncAt = new Date().toISOString();
    source.lastSyncStatus = 'error';
    source.lastSyncMessage = msg;
    return { ok: false, httpStatus: 400, syncedCount: 0, error: msg };
  }

  const syncUrl = new URL(`${urlCheck.normalized}/api/v1/cert-export/bundle/sync`);
  if (source.domainFilter.length > 0) {
    syncUrl.searchParams.set('domains', source.domainFilter.join(','));
  }

  try {
    await assertSafeResolvedSyncHost(urlCheck.normalized);
    const response = await fetch(syncUrl.toString(), {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${bearerToken}`,
        Accept: 'application/json',
        'User-Agent': 'FerroProxy-CertSync/1.0',
      },
      redirect: 'error',
      signal: AbortSignal.timeout(8000),
    });

    if (!response.ok) {
      let errDetail = `HTTP ${response.status}`;
      try {
        const errJson = (await response.json()) as { error?: string };
        if (errJson?.error) errDetail = `${errDetail}: ${errJson.error}`;
      } catch {
        // ignore non-JSON body
      }
      source.lastSyncAt = new Date().toISOString();
      source.lastSyncStatus = 'error';
      source.lastSyncMessage = errDetail;
      return {
        ok: false,
        httpStatus: 502,
        syncedCount: 0,
        error: `Remote-FerroProxy antwortete mit ${errDetail}`,
      };
    }

    const payload = (await response.json()) as {
      certificates?: Array<{
        id?: string;
        niceName?: string;
        domainNames?: string[];
        issuedAt?: string;
        expiresAt?: string;
        fingerprint?: string;
        etag?: string;
        fullchainPem?: string;
        privkeyPem?: string;
      }>;
    };

    const incomingCerts = Array.isArray(payload.certificates) ? payload.certificates : [];
    let syncedCount = 0;

    for (const item of incomingCerts) {
      const domains = Array.isArray(item.domainNames)
        ? item.domainNames.map((d) => String(d).trim().toLowerCase()).filter((d) => isSafeDomainPattern(d))
        : [];
      if (domains.length === 0) continue;

      const fullchainPem = typeof item.fullchainPem === 'string' ? item.fullchainPem.trim() : '';
      const privkeyPem = typeof item.privkeyPem === 'string' ? item.privkeyPem.trim() : '';
      if (!fullchainPem.includes('-----BEGIN CERTIFICATE-----')) continue;

      const slug = domains[0].replace(/[^a-z0-9.-]/gi, '_');
      const syncedId = `cert-sync-${source.id.slice(-6)}-${String(item.id || slug).replace(/[^a-z0-9_-]/gi, '')}`;
      const certsBaseDir = persistence.dataDir
        ? path.join(persistence.dataDir, 'certs')
        : '/data/certs';
      const certPath = path.join(certsBaseDir, `${syncedId}-fullchain.pem`);
      const keyPath = path.join(certsBaseDir, `${syncedId}-privkey.pem`);

      const nextCert: TlsCertificate = {
        id: syncedId,
        niceName: `${item.niceName || domains[0]} (Sync: ${source.name})`,
        provider: 'synced',
        domainNames: domains,
        autoRenew: false,
        issuedAt: String(item.issuedAt || new Date().toISOString().slice(0, 10)),
        expiresAt: String(item.expiresAt || new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10)),
        fingerprint: item.fingerprint ? String(item.fingerprint) : computePemFingerprint(fullchainPem),
        certPath,
        keyPath,
        syncedFromSourceId: source.id,
        syncedFromName: source.name,
        hasPemMaterial: Boolean(privkeyPem),
      };

      const fullchainNorm = `${fullchainPem}\n`;
      const privkeyNorm = privkeyPem ? `${privkeyPem}\n` : '';
      certPemStore.set(syncedId, {
        fullchainPem: fullchainNorm,
        privkeyPem: privkeyNorm,
        etag: String(item.etag || sha256Hex(`${fullchainNorm}\n${nextCert.expiresAt}`)),
      });

      const existingIdx = state.certificates.findIndex((c) => c.id === syncedId);
      if (existingIdx >= 0) {
        state.certificates[existingIdx] = nextCert;
      } else {
        state.certificates = [nextCert, ...state.certificates];
      }
      syncedCount += 1;
    }

    source.lastSyncAt = new Date().toISOString();
    source.lastSyncStatus = 'ok';
    source.syncedCount = syncedCount;
    source.lastSyncMessage =
      syncedCount > 0
        ? `${syncedCount} Zertifikat${syncedCount === 1 ? '' : 'e'} erfolgreich übernommen.`
        : 'Verbindung OK, aber keine passenden Zertifikate gefunden.';

    appendAudit(
      actor,
      clientIp,
      'FerroProxy-Zertifikate synchronisiert',
      'Zertifikat',
      `${source.name} (${syncedCount} Zertifikate)`
    );

    return {
      ok: true,
      httpStatus: 200,
      syncedCount,
      message: source.lastSyncMessage,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Verbindung zum Remote-FerroProxy fehlgeschlagen.';
    source.lastSyncAt = new Date().toISOString();
    source.lastSyncStatus = 'error';
    source.lastSyncMessage = msg;
    return { ok: false, httpStatus: 502, syncedCount: 0, error: `Sync fehlgeschlagen: ${msg}` };
  }
}

function buildApp(): express.Express {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use((req: Request, res: Response, next: NextFunction) => {
    // Blockiere Zugriff auf sensible Dotfiles (.git, .env, .svn, .hg, .htaccess) und Source Maps (.map)
    let decodedPath = req.path;
    try {
      decodedPath = decodeURIComponent(req.path);
      decodedPath = decodeURIComponent(decodedPath);
    } catch {
      // Keep last decoded value
    }
    const lowerPath = decodedPath.toLowerCase();
    const segments = lowerPath.split('/').filter(Boolean);
    const isBlockedDotfile = segments.some(
      (seg) =>
        seg === '.git' ||
        seg === '.svn' ||
        seg === '.hg' ||
        seg === '.htaccess' ||
        seg === '.htpasswd' ||
        seg === '.ds_store' ||
        seg === '.env' ||
        seg.startsWith('.env.')
    );
    if (isBlockedDotfile || lowerPath.endsWith('.map')) {
      res.status(404).type('text/plain; charset=utf-8').send('404 Not Found');
      return;
    }

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (process.env.NODE_ENV === 'production') {
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
      );
    } else {
      res.setHeader('Content-Security-Policy', "object-src 'none'; base-uri 'self'");
    }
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
      const targetRaw = String(matched.redirectUrl || '').trim();
      if (!targetRaw || /[\r\n\0]/.test(targetRaw)) {
        res.status(400).type('text/plain; charset=utf-8').send('Invalid redirect target');
        return;
      }
      try {
        const parsedTarget = new URL(targetRaw);
        if (parsedTarget.protocol !== 'http:' && parsedTarget.protocol !== 'https:') {
          res.status(400).type('text/plain; charset=utf-8').send('Invalid redirect scheme');
          return;
        }
        res.redirect(matched.redirectCode || 302, parsedTarget.toString());
      } catch {
        res.status(400).type('text/plain; charset=utf-8').send('Invalid redirect URL');
      }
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
    const sso = state.adminSecurity.sso;
    const storageError = persistence.hasStorageError()
      ? persistence.getError() ||
        'Datenverzeichnis (/data) ist derzeit nicht verfügbar oder schreibgeschützt.'
      : null;
    const ssoReady = Boolean(
      !storageError && !needsBootstrap() && sso?.enabled && sso.issuerUrl?.trim() && sso.clientId?.trim()
    );
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.json({
      needsBootstrap: needsBootstrap(),
      envAdminActive: hasEnvAdmin(),
      storageError,
      clientIp: normalizeClientIp(req),
      enforceIpAllowlist: state.adminSecurity.enforceIpAllowlist,
      sso: {
        enabled: ssoReady,
        providerName: (sso?.providerName || 'SSO').trim() || 'SSO',
      },
    });
  });

  app.get('/api/v1/auth/sso/url', async (req: Request, res: Response) => {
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
        error: `SSO-Anmeldung von IP ${clientIp} durch globale Admin-IP-Allowlist abgelehnt.`,
      });
      return;
    }

    const sso = state.adminSecurity.sso;
    if (needsBootstrap() || !sso?.enabled || !sso.issuerUrl?.trim() || !sso.clientId?.trim()) {
      res.status(400).json({ error: 'Admin-SSO ist derzeit nicht aktiviert oder unvollständig konfiguriert.' });
      return;
    }

    try {
      const discovery = await ssoService.discoverOidc(sso.issuerUrl.trim());
      const redirectUri = resolveAdminSsoRedirectUri(req, sso);

      // Prune expired flows and cap map size
      const now = Date.now();
      for (const [k, v] of pendingAdminSsoFlows.entries()) {
        if (v.expiresAt <= now) pendingAdminSsoFlows.delete(k);
      }
      while (pendingAdminSsoFlows.size >= 500) {
        const oldest = pendingAdminSsoFlows.keys().next().value;
        if (!oldest) break;
        pendingAdminSsoFlows.delete(oldest);
      }

      const oauthState = crypto.randomBytes(32).toString('hex');
      const stateNonce = crypto.randomBytes(32).toString('hex');
      const oidcNonce = crypto.randomBytes(24).toString('base64url');
      const codeVerifier = crypto.randomBytes(32).toString('base64url');
      const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
      const rememberMe = String(req.query.rememberMe || '1') !== '0';

      pendingAdminSsoFlows.set(oauthState, {
        nonceHash: crypto.createHash('sha256').update(stateNonce, 'utf8').digest('hex'),
        codeVerifier,
        oidcNonce,
        redirectUri,
        rememberMe,
        expiresAt: now + 10 * 60 * 1000,
      });

      const scopes = (sso.scopes && sso.scopes.length > 0 ? sso.scopes : ['openid', 'profile', 'email', 'groups']).join(' ');
      const authUrl = new URL(discovery.authorization_endpoint);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('client_id', sso.clientId.trim());
      authUrl.searchParams.set('redirect_uri', redirectUri);
      authUrl.searchParams.set('scope', scopes);
      authUrl.searchParams.set('state', oauthState);
      authUrl.searchParams.set('nonce', oidcNonce);
      authUrl.searchParams.set('code_challenge', codeChallenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');

      setAdminSsoNonceCookie(req, res, stateNonce);
      res.setHeader('Cache-Control', 'no-store');
      res.json({ url: authUrl.toString(), redirectUri });
    } catch (err) {
      res.status(400).json({
        error: `OIDC-Provider konnte nicht kontaktiert werden: ${err instanceof Error ? err.message : 'Unbekannter Fehler'}`,
      });
    }
  });

  const handleAdminSsoCallback = async (req: Request, res: Response) => {
    const clientIp = normalizeClientIp(req);
    clearAdminSsoNonceCookie(req, res);
    res.setHeader('Cache-Control', 'no-store');

    const fail = (status: 400 | 401 | 403 | 500, message: string) => {
      sendAdminSsoCallbackHtml(res, status, false, message);
    };

    if (
      state.adminSecurity.enforceIpAllowlist &&
      !ipAllowedByList(clientIp, state.adminSecurity.allowedCidrs, false)
    ) {
      fail(403, `Anmeldung von IP ${clientIp} durch globale Admin-IP-Allowlist abgelehnt.`);
      return;
    }

    const sso = state.adminSecurity.sso;
    if (needsBootstrap() || !sso?.enabled || !sso.issuerUrl?.trim() || !sso.clientId?.trim()) {
      fail(400, 'Admin-SSO ist nicht aktiviert.');
      return;
    }

    const oauthErr = typeof req.query.error === 'string' ? req.query.error.trim() : '';
    if (oauthErr) {
      fail(403, `Identity Provider meldete Fehler: ${oauthErr.slice(0, 80)}`);
      return;
    }

    const code = typeof req.query.code === 'string' ? req.query.code.trim() : '';
    const stateParam = typeof req.query.state === 'string' ? req.query.state.trim() : '';
    const cookieNonce = extractCookieByName(req, ADMIN_SSO_NONCE_COOKIE);
    const pending = stateParam ? pendingAdminSsoFlows.get(stateParam) : undefined;
    if (stateParam) pendingAdminSsoFlows.delete(stateParam); // Single-use

    if (!code || !pending || pending.expiresAt <= Date.now() || !cookieNonce) {
      fail(401, 'OIDC-Anmeldesitzung abgelaufen oder ungültig. Bitte erneut versuchen.');
      return;
    }

    const actualNonceHash = crypto.createHash('sha256').update(cookieNonce, 'utf8').digest('hex');
    if (!timingSafeStringEqual(actualNonceHash, pending.nonceHash)) {
      fail(401, 'OIDC CSRF-Statusprüfung fehlgeschlagen. Bitte erneut anmelden.');
      return;
    }

    try {
      const clientSecret = resolveAdminSsoClientSecret();
      const verified = await ssoService.exchangeAndVerifyOidcCode({
        issuerUrl: sso.issuerUrl.trim(),
        clientId: sso.clientId.trim(),
        clientSecret,
        code,
        redirectUri: pending.redirectUri,
        codeVerifier: pending.codeVerifier,
        expectedNonce: pending.oidcNonce,
        groupsClaim: sso.groupsClaim || 'groups',
      });

      if (!isSsoIdentityAuthorizedForAdmin(sso, verified)) {
        appendAudit(
          verified.email || verified.user || verified.sub || 'SSO',
          clientIp,
          `Admin-SSO abgelehnt (keine Berechtigung via ${sso.providerName || 'SSO'})`,
          'Sicherheit',
          verified.email || verified.user || verified.sub
        );
        fail(
          403,
          `Das SSO-Konto „${verified.email || verified.user}“ besitzt keine Admin-Berechtigung für FerroProxy.`
        );
        return;
      }

      const adminUser = hasEnvAdmin() ? getEnvAdminUser() : state.users[0];
      if (!adminUser || !adminUser.enabled) {
        fail(403, 'Das lokale Admin-Konto existiert nicht oder ist deaktiviert.');
        return;
      }

      if (adminUser.allowedIps.length > 0 && !ipAllowedByList(clientIp, adminUser.allowedIps, false)) {
        fail(403, `Admin-Konto darf sich von IP ${clientIp} nicht anmelden.`);
        return;
      }

      resetAuthRateLimit(clientIp);
      adminUser.lastLoginAt = nowStamp();
      const ssoIdentityLabel = verified.email || verified.user || verified.sub;
      appendAudit(
        adminUser.email,
        clientIp,
        `Admin per SSO angemeldet (${ssoIdentityLabel} via ${sso.providerName || 'SSO'})`,
        'Sicherheit',
        ssoIdentityLabel
      );

      const ttlHours = resolveSessionTtlHours(pending.rememberMe);
      const token = signSessionToken(adminUser, ttlHours, 'sso');
      setAdminSessionCookie(req, res, token, ttlHours * 3600);
      sendAdminSsoCallbackHtml(res, 200, true);
    } catch (err) {
      fail(
        400,
        `SSO-Verifizierung fehlgeschlagen: ${err instanceof Error ? err.message : 'Unbekannter Fehler'}`
      );
    }
  };

  app.get('/api/v1/auth/sso/callback', (req: Request, res: Response) => {
    void handleAdminSsoCallback(req, res);
  });
  app.get('/api/v1/auth/sso/callback/', (req: Request, res: Response) => {
    void handleAdminSsoCallback(req, res);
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

    if (persistence.hasStorageError()) {
      res.status(503).json({
        error:
          persistence.getError() ||
          'Datenverzeichnis (/data) ist derzeit nicht verfügbar. Ersteinrichtung zum Schutz bestehender Daten gesperrt.',
      });
      return;
    }

    if (!needsBootstrap()) {
      res.status(409).json({
        error: 'Ersteinrichtung wurde bereits abgeschlossen. Bitte regulär anmelden.',
      });
      return;
    }

    const { name, email, password, allowedIps, rememberMe } = req.body as {
      name?: string;
      email?: string;
      password?: string;
      allowedIps?: string[];
      rememberMe?: boolean;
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

    const ttlHours = resolveSessionTtlHours(rememberMe !== false);
    const token = signSessionToken(newAdmin, ttlHours);
    setAdminSessionCookie(req, res, token, ttlHours * 3600);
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

    const { email, password, rememberMe } = req.body as {
      email?: string;
      password?: string;
      rememberMe?: boolean;
    };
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

      const requires2faSetup =
        Boolean(state.adminSecurity.require2fa) && !twoFaEnrolled && !twoFaBypassed;

      resetAuthRateLimit(clientIp);
      authenticatedUser.lastLoginAt = nowStamp();
      appendAudit(
        authenticatedUser.email,
        clientIp,
        twoFaEnrolled && twoFaBypassed
          ? `${auditLabel} (2FA-Notfall-Bypass via Env)`
          : requires2faSetup
            ? `${auditLabel} (2FA-Ersteinrichtung erforderlich)`
            : auditLabel,
        'Sicherheit',
        authenticatedUser.email
      );
      const ttlHours = resolveSessionTtlHours(rememberMe !== false);
      const token = requires2faSetup
        ? sign2faSetupOnlyToken(authenticatedUser)
        : signSessionToken(authenticatedUser, ttlHours);
      setAdminSessionCookie(req, res, token, requires2faSetup ? 1800 : ttlHours * 3600);
      res.json({
        token,
        user: { ...authenticatedUser, ...getUser2faMeta(authenticatedUser.id) },
        clientIp,
        twoFaEmergencyDisabled: twoFaBypassed,
        requires2faSetup,
        state,
      });
    };

    if (hasEnvAdmin()) {
      const envAdmin = getEnvAdminUser();
      const envPassword = process.env.FERROPROXY_ADMIN_PASSWORD || '';
      const emailMatches = timingSafeStringEqual(cleanEmail, envAdmin.email);
      const passwordMatches = timingSafeStringEqual(cleanPassword, envPassword);
      if (emailMatches && passwordMatches) {
        respondLoginSuccess(envAdmin, 'Angemeldet (Env-Admin)');
        return;
      }
      res.status(401).json({ error: 'Ungültige E-Mail-Adresse oder falsches Passwort.' });
      return;
    }

    const primaryAdmin = state.users[0];
    const user =
      primaryAdmin && primaryAdmin.email.toLowerCase() === cleanEmail ? primaryAdmin : undefined;
    const pwdRec = user ? passwordStore.get(user.id) : undefined;
    const passwordValid = verifyPasswordScrypt(cleanPassword, pwdRec || DUMMY_PASSWORD_RECORD);
    if (!user || !pwdRec || !passwordValid) {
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

    const { challengeToken, code, rememberMe } = req.body as {
      challengeToken?: string;
      code?: string;
      rememberMe?: boolean;
    };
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

    const ttlHours = resolveSessionTtlHours(rememberMe !== false);
    const token = signSessionToken(user, ttlHours);
    setAdminSessionCookie(req, res, token, ttlHours * 3600);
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

    const { challengeToken, credential, rememberMe } = req.body as {
      challengeToken?: string;
      rememberMe?: boolean;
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

    const ttlHours = resolveSessionTtlHours(rememberMe !== false);
    const token = signSessionToken(user, ttlHours);
    setAdminSessionCookie(req, res, token, ttlHours * 3600);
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

    const upgradedTtlHours = resolveSessionTtlHours(true);
    const upgradedToken =
      req.authTokenPurpose === '2fa_setup_only'
        ? signSessionToken(user, upgradedTtlHours)
        : undefined;
    if (upgradedToken) {
      setAdminSessionCookie(req, res, upgradedToken, upgradedTtlHours * 3600);
    }

    res.json({
      backupCodes,
      ...(upgradedToken ? { token: upgradedToken } : {}),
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

        const upgradedTtlHours = resolveSessionTtlHours(true);
        const upgradedToken =
          req.authTokenPurpose === '2fa_setup_only'
            ? signSessionToken(user, upgradedTtlHours)
            : undefined;
        if (upgradedToken) {
          setAdminSessionCookie(req, res, upgradedToken, upgradedTtlHours * 3600);
        }

        res.status(201).json({
          key: newKey,
          ...(upgradedToken ? { token: upgradedToken } : {}),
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
    clearAdminSessionCookie(req, res);
    if (req.authUser) {
      appendAudit(req.authUser.email, req.clientIpNormalized || '127.0.0.1', 'Abgemeldet', 'Sicherheit', req.authUser.email);
    }
    res.json({ ok: true });
  });

  app.get('/api/v1/auth/me', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const freshUser = findAdminById(req.authUser!.id) || req.authUser!;
    const twoFaBypassed = is2faEmergencyDisabledFor(freshUser.email);
    const requires2faSetup =
      req.authMethod !== 'sso' &&
      Boolean(state.adminSecurity.require2fa) &&
      !userHas2faEnrolled(freshUser.id) &&
      !twoFaBypassed;
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      token: req.authRawToken,
      user: freshUser,
      clientIp: req.clientIpNormalized,
      twoFaEmergencyDisabled: twoFaBypassed,
      requires2faSetup,
      state,
    });
  });

  app.get('/api/v1/state', requireAdminAuth, (_req: AuthedRequest, res: Response) => {
    res.json(state);
  });

  app.get('/api/v1/proxy/status', requireAdminAuth, (_req: AuthedRequest, res: Response) => {
    res.json(proxyEngine.getStatus(persistence.isActive(), persistence.getError()));
  });

  app.post('/api/v1/proxy/reload', requireAdminAuth, async (req: AuthedRequest, res: Response) => {
    persistAll();
    await proxyEngine.syncFromState(state, certPemStore);
    res.json(proxyEngine.getStatus(persistence.isActive(), persistence.getError()));
  });

  app.put('/api/v1/ports', requireAdminAuth, async (req: AuthedRequest, res: Response) => {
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
    await proxyEngine.syncFromState(state, certPemStore);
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
    const rawForwardPath = typeof incoming.forwardPath === 'string' ? incoming.forwardPath.trim() : '';
    let cleanForwardPath: string | undefined;
    if (rawForwardPath && rawForwardPath !== '/') {
      const withLeadingSlash = rawForwardPath.startsWith('/') ? rawForwardPath : `/${rawForwardPath}`;
      const normalizedForwardPath = withLeadingSlash.replace(/\/+$/, '');
      if (
        normalizedForwardPath.length > 512 ||
        /[\r\n\0\s?#]/.test(normalizedForwardPath) ||
        normalizedForwardPath.includes('..') ||
        normalizedForwardPath.includes('//') ||
        !/^\/[A-Za-z0-9._~:@!$&'()*+,;=%/-]*$/.test(normalizedForwardPath)
      ) {
        res.status(400).json({
          error:
            'Ungültiger Ziel-Pfad (muss mit "/" beginnen, z. B. "/status", ohne Leerzeichen, "?" oder "..").',
        });
        return;
      }
      cleanForwardPath = normalizedForwardPath;
    }
    const cleanForwardPathMode: ProxyHost['forwardPathMode'] = cleanForwardPath
      ? incoming.forwardPathMode === 'root' || incoming.forwardPathMode === 'prefix'
        ? incoming.forwardPathMode
        : 'redirect'
      : undefined;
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
      forwardPath: cleanForwardPath,
      forwardPathMode: cleanForwardPathMode,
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
    persistAndSyncProxy();
    res.json(state);
  });

  app.delete('/api/v1/redirections/:id', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    state.redirectionHosts = state.redirectionHosts.filter((r) => r.id !== req.params.id);
    persistAndSyncProxy();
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
    persistAndSyncProxy();
    res.json(state);
  });

  app.delete('/api/v1/streams/:id', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    state.streams = state.streams.filter((s) => s.id !== req.params.id);
    persistAndSyncProxy();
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

  app.put('/api/v1/default-page', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const incoming = req.body as Partial<DefaultPageConfig>;
    const validModes = new Set(['html', 'redirect', 'not_found']);
    const mode =
      typeof incoming.mode === 'string' && validModes.has(incoming.mode)
        ? (incoming.mode as DefaultPageConfig['mode'])
        : 'not_found';

    const scope: DefaultPageConfig['scope'] =
      incoming.scope === 'known_zones_only' ? 'known_zones_only' : 'all_unmatched';

    const redirectUrl = String(incoming.redirectUrl || '').trim();
    if (mode === 'redirect') {
      if (!redirectUrl || redirectUrl.length > 1024 || /[\r\n\0\s]/.test(redirectUrl)) {
        res.status(400).json({ error: 'Bitte eine gültige Ziel-URL (http:// oder https://) angeben.' });
        return;
      }
      let parsed: URL;
      try {
        parsed = new URL(redirectUrl);
      } catch {
        res.status(400).json({ error: 'Die angegebene Weiterleitungs-URL ist syntaktisch ungültig.' });
        return;
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        res.status(400).json({ error: 'Als Weiterleitungsziel sind nur http:// und https:// URLs erlaubt.' });
        return;
      }
      if (parsed.username || parsed.password) {
        res.status(400).json({ error: 'Zugangsdaten in der Weiterleitungs-URL sind nicht zulässig.' });
        return;
      }
    } else if (redirectUrl) {
      if (redirectUrl.length > 1024 || /[\r\n\0\s]/.test(redirectUrl)) {
        res.status(400).json({ error: 'Ungültige Weiterleitungs-URL.' });
        return;
      }
      try {
        const parsed = new URL(redirectUrl);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          res.status(400).json({ error: 'Nur http:// oder https:// URLs sind als Ziel erlaubt.' });
          return;
        }
      } catch {
        res.status(400).json({ error: 'Die Weiterleitungs-URL ist ungültig.' });
        return;
      }
    }

    const validRedirectCodes = new Set([301, 302, 307, 308]);
    const redirectCode = (
      validRedirectCodes.has(Number(incoming.redirectCode)) ? Number(incoming.redirectCode) : 302
    ) as DefaultPageConfig['redirectCode'];

    const validHtmlStatuses = new Set<number>([200, 404, 410, 451, 503]);
    const htmlStatusCode = (
      validHtmlStatuses.has(Number(incoming.htmlStatusCode)) ? Number(incoming.htmlStatusCode) : 404
    ) as DefaultPageHtmlStatus;

    const htmlContent = String(incoming.htmlContent ?? '');
    if (Buffer.byteLength(htmlContent, 'utf8') > 256 * 1024) {
      res.status(400).json({ error: 'Der HTML-Inhalt darf maximal 256 KB groß sein.' });
      return;
    }
    if (mode === 'html' && htmlContent.trim().length === 0) {
      res.status(400).json({ error: 'Bitte HTML-Inhalt für die Default-Seite eingeben.' });
      return;
    }

    state.defaultPage = {
      mode,
      scope,
      redirectUrl,
      redirectCode,
      preservePath: Boolean(incoming.preservePath),
      htmlStatusCode,
      htmlContent,
    };

    const targetLabel =
      mode === 'redirect'
        ? `Weiterleitung (${redirectCode}) → ${redirectUrl}`
        : mode === 'html'
          ? `Eigenes HTML (HTTP ${htmlStatusCode})`
          : 'Standard 404';
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      'Default-Seite aktualisiert',
      'Default-Seite',
      `${targetLabel} · ${scope === 'known_zones_only' ? 'Bekannte Zonen' : 'Alle nicht vergebenen Hosts'}`
    );
    res.json(state);
  });

  app.post('/api/v1/certificates', requireAdminAuth, async (req: AuthedRequest, res: Response) => {
    const body = req.body as TlsCertificate & {
      fullchainPem?: string;
      privkeyPem?: string;
      dnsToken?: string;
    };
    if (!body || !Array.isArray(body.domainNames) || body.domainNames.length === 0) {
      res.status(400).json({ error: 'Mindestens eine Domain für das Zertifikat ist erforderlich.' });
      return;
    }
    const cleanDomains = [
      ...new Set(body.domainNames.map((d) => String(d).trim().toLowerCase()).filter(Boolean)),
    ];
    if (cleanDomains.length === 0 || cleanDomains.some((d) => !isSafeDomainPattern(d))) {
      res.status(400).json({ error: 'Ungültige Domain im Zertifikat.' });
      return;
    }

    const provider = body.provider === 'custom' ? 'custom' : 'letsencrypt';
    const certId = String(body.id || `cert-${Date.now()}`).replace(/[^A-Za-z0-9_-]/g, '_');
    const certsBaseDir = persistence.dataDir ? path.join(persistence.dataDir, 'certs') : '/data/certs';

    if (provider === 'letsencrypt') {
      const acmeChallenge: AcmeChallenge = body.acmeChallenge === 'dns-01' ? 'dns-01' : 'http-01';
      const acmeEmail = String(body.acmeEmail || '').trim();
      const acmeStaging = Boolean(body.acmeStaging);
      const dnsProvider: DnsProvider | undefined =
        acmeChallenge === 'dns-01' &&
        (body.dnsProvider === 'cloudflare' ||
          body.dnsProvider === 'hetzner' ||
          body.dnsProvider === 'duckdns')
          ? body.dnsProvider
          : undefined;
      const dnsToken = typeof body.dnsToken === 'string' ? body.dnsToken.trim() : '';

      try {
        const issued = await issueAcmeCertificate({
          domains: cleanDomains,
          email: acmeEmail,
          challenge: acmeChallenge,
          staging: acmeStaging,
          dnsProvider,
          dnsToken,
          proxyEngine,
          persistence,
        });

        const fullchainNorm = `${issued.fullchainPem.trim()}\n`;
        const privkeyNorm = `${issued.privkeyPem.trim()}\n`;
        const sanitizedCert: TlsCertificate = {
          id: certId,
          niceName: String(body.niceName || `Let’s Encrypt — ${cleanDomains[0]}`).trim(),
          provider: 'letsencrypt',
          domainNames: cleanDomains,
          acmeEmail,
          acmeChallenge,
          acmeStaging,
          dnsProvider,
          hasDnsToken: Boolean(acmeChallenge === 'dns-01' && dnsToken),
          issuer: issued.issuer,
          autoRenew: Boolean(body.autoRenew),
          issuedAt: issued.issuedAt,
          expiresAt: issued.expiresAt,
          fingerprint: issued.fingerprint,
          certPath: path.join(certsBaseDir, `${certId}-fullchain.pem`),
          keyPath: path.join(certsBaseDir, `${certId}-privkey.pem`),
          hasPemMaterial: true,
        };

        certPemStore.set(certId, {
          fullchainPem: fullchainNorm,
          privkeyPem: privkeyNorm,
          etag: sha256Hex(`${fullchainNorm}\n${sanitizedCert.expiresAt}`),
        });
        if (acmeChallenge === 'dns-01' && dnsToken) {
          certDnsTokenStore.set(certId, dnsToken);
        }

        state.certificates = [sanitizedCert, ...state.certificates];
        appendAudit(
          req.authUser!.email,
          req.clientIpNormalized || '127.0.0.1',
          `Let's Encrypt ${acmeStaging ? 'Staging ' : ''}Zertifikat ausgestellt (${acmeChallenge.toUpperCase()})`,
          'Zertifikat',
          sanitizedCert.domainNames.join(', ')
        );
        await proxyEngine.syncFromState(state, certPemStore);
        res.json(state);
        return;
      } catch (err) {
        res.status(422).json({ error: (err as Error).message });
        return;
      }
    }

    // provider === 'custom'
    const rawFullchain = typeof body.fullchainPem === 'string' ? body.fullchainPem.trim() : '';
    const rawPrivkey = typeof body.privkeyPem === 'string' ? body.privkeyPem.trim() : '';
    let certPathInput = String(body.certPath || '').trim();
    let keyPathInput = String(body.keyPath || '').trim();

    let resolvedFullchain = rawFullchain;
    let resolvedPrivkey = rawPrivkey;

    if (!resolvedFullchain || !resolvedPrivkey) {
      if (!isSafePemPath(certPathInput) || !isSafePemPath(keyPathInput)) {
        res.status(400).json({
          error:
            'Bitte Fullchain-PEM und Private-Key-PEM einfügen oder gültige Dateipfade unter /data/certs bzw. /etc/letsencrypt angeben.',
        });
        return;
      }
      const diskCert = readPermittedPemFile(certPathInput);
      const diskKey = readPermittedPemFile(keyPathInput);
      if (!diskCert || !diskKey) {
        res.status(400).json({
          error:
            'Die angegebenen PEM-Dateien konnten unter /data/certs bzw. /etc/letsencrypt nicht gelesen werden. Bitte PEM-Inhalt direkt einfügen oder Pfade prüfen.',
        });
        return;
      }
      resolvedFullchain = diskCert.trim();
      resolvedPrivkey = diskKey.trim();
    } else {
      certPathInput = path.join(certsBaseDir, `${certId}-fullchain.pem`);
      keyPathInput = path.join(certsBaseDir, `${certId}-privkey.pem`);
    }

    let meta;
    try {
      meta = validatePemPair(resolvedFullchain, resolvedPrivkey);
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
      return;
    }

    const fullchainNorm = `${resolvedFullchain}\n`;
    const privkeyNorm = `${resolvedPrivkey}\n`;
    const sanitizedCert: TlsCertificate = {
      id: certId,
      niceName: String(body.niceName || `Eigenes TLS — ${cleanDomains[0]}`).trim(),
      provider: 'custom',
      domainNames: cleanDomains,
      issuer: meta.issuer,
      autoRenew: false,
      issuedAt: meta.issuedAt,
      expiresAt: meta.expiresAt,
      fingerprint: meta.fingerprint,
      certPath: certPathInput,
      keyPath: keyPathInput,
      hasPemMaterial: true,
    };

    certPemStore.set(certId, {
      fullchainPem: fullchainNorm,
      privkeyPem: privkeyNorm,
      etag: sha256Hex(`${fullchainNorm}\n${sanitizedCert.expiresAt}`),
    });
    state.certificates = [sanitizedCert, ...state.certificates];
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      'Eigenes TLS-Zertifikat hinterlegt',
      'Zertifikat',
      sanitizedCert.domainNames.join(', ')
    );
    await proxyEngine.syncFromState(state, certPemStore);
    res.json(state);
  });

  app.post('/api/v1/certificates/:id/renew', requireAdminAuth, async (req: AuthedRequest, res: Response) => {
    const target = state.certificates.find((c) => c.id === req.params.id);
    if (!target) {
      res.status(404).json({ error: 'Zertifikat nicht gefunden.' });
      return;
    }
    if (target.provider !== 'letsencrypt') {
      res.status(400).json({ error: 'Nur Let’s Encrypt Zertifikate können über ACME verlängert werden.' });
      return;
    }

    const body = (req.body || {}) as { dnsToken?: string };
    const overrideToken = typeof body.dnsToken === 'string' ? body.dnsToken.trim() : '';
    const dnsToken = overrideToken || certDnsTokenStore.get(target.id) || '';
    const challenge: AcmeChallenge = target.acmeChallenge === 'dns-01' ? 'dns-01' : 'http-01';

    try {
      const issued = await issueAcmeCertificate({
        domains: target.domainNames,
        email: target.acmeEmail || '',
        challenge,
        staging: Boolean(target.acmeStaging),
        dnsProvider: target.dnsProvider,
        dnsToken,
        proxyEngine,
        persistence,
      });

      const certsBaseDir = persistence.dataDir ? path.join(persistence.dataDir, 'certs') : '/data/certs';
      const fullchainNorm = `${issued.fullchainPem.trim()}\n`;
      const privkeyNorm = `${issued.privkeyPem.trim()}\n`;

      target.issuedAt = issued.issuedAt;
      target.expiresAt = issued.expiresAt;
      target.fingerprint = issued.fingerprint;
      target.issuer = issued.issuer;
      target.hasPemMaterial = true;
      target.certPath = path.join(certsBaseDir, `${target.id}-fullchain.pem`);
      target.keyPath = path.join(certsBaseDir, `${target.id}-privkey.pem`);
      if (challenge === 'dns-01' && overrideToken) {
        certDnsTokenStore.set(target.id, overrideToken);
        target.hasDnsToken = true;
      }

      certPemStore.set(target.id, {
        fullchainPem: fullchainNorm,
        privkeyPem: privkeyNorm,
        etag: sha256Hex(`${fullchainNorm}\n${target.expiresAt}`),
      });
      appendAudit(
        req.authUser!.email,
        req.clientIpNormalized || '127.0.0.1',
        `Let's Encrypt Zertifikat verlängert (${issued.issuer})`,
        'Zertifikat',
        target.domainNames.join(', ')
      );
      await proxyEngine.syncFromState(state, certPemStore);
      res.json(state);
    } catch (err) {
      res.status(422).json({ error: (err as Error).message });
    }
  });

  app.delete('/api/v1/certificates/:id', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const { id } = req.params;
    state.certificates = state.certificates.filter((c) => c.id !== id);
    certPemStore.delete(id);
    certDnsTokenStore.delete(id);
    state.proxyHosts = state.proxyHosts.map((h) => (h.certificateId === id ? { ...h, certificateId: null } : h));
    state.redirectionHosts = state.redirectionHosts.map((r) =>
      r.certificateId === id ? { ...r, certificateId: null } : r
    );
    res.json(state);
  });

  // ===========================================================================
  // Zertifikats-Verteilungs-API (Pull-API für externe Tools & Sekundär-FerroProxy)
  // ===========================================================================
  const authenticateCertExportRequest = (req: Request, res: Response): CertApiToken | null => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('X-Content-Type-Options', 'nosniff');

    const clientIp = normalizeClientIp(req);
    const rl = checkCertExportRateLimit(clientIp);
    if (!rl.allowed) {
      res.setHeader('Retry-After', String(rl.retryAfterSecs));
      res.status(429).json({ error: 'Zu viele Abrufe der Zertifikats-API. Bitte kurz warten.' });
      return null;
    }

    if (!state.certApi?.enabled) {
      res.status(403).json({ error: 'Die Zertifikats-API ist auf dieser FerroProxy-Instanz deaktiviert.' });
      return null;
    }

    if (
      state.certApi.allowedCidrs.length > 0 &&
      !ipAllowedByList(clientIp, state.certApi.allowedCidrs, false)
    ) {
      res.status(403).json({ error: `Zugriff von ${clientIp} ist für die Zertifikats-API nicht freigegeben.` });
      return null;
    }

    const authHeader = String(req.headers.authorization || '').trim();
    const apiKeyHeader = String(req.headers['x-cert-api-key'] || '').trim();
    const rawToken = authHeader.toLowerCase().startsWith('bearer ')
      ? authHeader.slice(7).trim()
      : apiKeyHeader;

    if (!rawToken || rawToken.length < 16) {
      res.status(401).json({ error: 'API-Token fehlt (Authorization: Bearer <token> oder X-Cert-API-Key).' });
      return null;
    }

    const candidateHash = sha256Hex(rawToken);
    const matched = state.certApi.tokens.find((t) => timingSafeHexEqual(t.tokenHash, candidateHash));
    if (!matched) {
      res.status(401).json({ error: 'Ungültiges Zertifikats-API-Token.' });
      return null;
    }
    if (!matched.enabled) {
      res.status(403).json({ error: 'Dieses Zertifikats-API-Token wurde deaktiviert.' });
      return null;
    }
    if (matched.expiresAt && new Date(matched.expiresAt).getTime() < Date.now()) {
      res.status(403).json({ error: 'Dieses Zertifikats-API-Token ist abgelaufen.' });
      return null;
    }
    if (matched.allowedIps.length > 0 && !ipAllowedByList(clientIp, matched.allowedIps, false)) {
      res.status(403).json({ error: `Dieses Token ist für Ihre IP-Adresse (${clientIp}) nicht berechtigt.` });
      return null;
    }

    matched.lastUsedAt = new Date().toISOString();
    return matched;
  };

  app.get('/api/v1/cert-export', (req: Request, res: Response) => {
    const token = authenticateCertExportRequest(req, res);
    if (!token) return;

    const privateKeyAllowed = Boolean(state.certApi.allowPrivateKeyExport && token.includePrivateKey);
    const accessible = state.certificates.filter((c) => certMatchesAllowedDomains(c, token.allowedDomains));
    const items = accessible
      .map((c) => {
        const pem = getCertPemMaterial(c);
        if (!pem) return null;
        return {
          id: c.id,
          niceName: c.niceName,
          provider: c.provider,
          domainNames: c.domainNames,
          issuedAt: c.issuedAt,
          expiresAt: c.expiresAt,
          fingerprint: c.fingerprint,
          etag: pem.etag,
          privateKeyAllowed,
          endpoints: {
            json: `/api/v1/cert-export/${encodeURIComponent(c.domainNames[0] || c.id)}?format=json`,
            fullchain: `/api/v1/cert-export/${encodeURIComponent(c.domainNames[0] || c.id)}?format=fullchain`,
            ...(privateKeyAllowed
              ? {
                  privkey: `/api/v1/cert-export/${encodeURIComponent(c.domainNames[0] || c.id)}?format=privkey`,
                  bundle: `/api/v1/cert-export/${encodeURIComponent(c.domainNames[0] || c.id)}?format=bundle`,
                }
              : {}),
          },
        };
      })
      .filter((item): item is NonNullable<typeof item> => item !== null);

    res.json({
      apiVersion: 'v1',
      tokenName: token.name,
      privateKeyAllowed,
      count: items.length,
      certificates: items,
    });
  });

  app.get('/api/v1/cert-export/bundle/sync', (req: Request, res: Response) => {
    const token = authenticateCertExportRequest(req, res);
    if (!token) return;

    const privateKeyAllowed = Boolean(state.certApi.allowPrivateKeyExport && token.includePrivateKey);
    const queryDomainsRaw = typeof req.query.domains === 'string' ? req.query.domains : '';
    const requestedFilter = queryDomainsRaw
      .split(/[\s,;]+/)
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean);

    const accessible = state.certificates.filter(
      (c) =>
        certMatchesAllowedDomains(c, token.allowedDomains) &&
        (requestedFilter.length === 0 || certMatchesAllowedDomains(c, requestedFilter))
    );

    const payloadCerts = accessible
      .map((c) => {
        const pem = getCertPemMaterial(c);
        if (!pem) return null;
        return {
          id: c.id,
          niceName: c.niceName,
          provider: c.provider,
          domainNames: c.domainNames,
          issuedAt: c.issuedAt,
          expiresAt: c.expiresAt,
          fingerprint: c.fingerprint,
          etag: pem.etag,
          fullchainPem: pem.fullchainPem,
          ...(privateKeyAllowed ? { privkeyPem: pem.privkeyPem } : {}),
        };
      })
      .filter((item): item is NonNullable<typeof item> => item !== null);

    const bundleEtag = `"${sha256Hex(payloadCerts.map((c) => c.etag).join('|'))}"`;
    res.setHeader('ETag', bundleEtag);
    if (String(req.headers['if-none-match'] || '').trim() === bundleEtag) {
      res.status(304).end();
      return;
    }

    res.json({
      apiVersion: 'v1',
      syncedAt: new Date().toISOString(),
      privateKeyIncluded: privateKeyAllowed,
      count: payloadCerts.length,
      certificates: payloadCerts,
    });
  });

  app.get('/api/v1/cert-export/:selector', (req: Request, res: Response) => {
    const token = authenticateCertExportRequest(req, res);
    if (!token) return;

    const accessible = state.certificates.filter((c) => certMatchesAllowedDomains(c, token.allowedDomains));
    const cert = findCertBySelector(accessible, String(req.params.selector || ''));
    if (!cert) {
      res.status(404).json({ error: 'Zertifikat nicht gefunden oder nicht für dieses Token freigegeben.' });
      return;
    }

    const pem = getCertPemMaterial(cert);
    if (!pem) {
      res.status(404).json({ error: 'Für dieses Zertifikat ist noch kein echtes PEM-Material vorhanden.' });
      return;
    }
    const privateKeyAllowed = Boolean(state.certApi.allowPrivateKeyExport && token.includePrivateKey);
    const format = String(req.query.format || 'json').trim().toLowerCase();
    const etagHeader = `"${pem.etag}-${format}"`;

    res.setHeader('ETag', etagHeader);
    if (String(req.headers['if-none-match'] || '').trim() === etagHeader) {
      res.status(304).end();
      return;
    }

    const safeSlug = (cert.domainNames[0] || cert.id).replace(/[^a-z0-9.-]/gi, '_');

    if (format === 'fullchain' || format === 'cert') {
      res.setHeader('Content-Type', 'application/x-pem-file; charset=utf-8');
      res.setHeader('Content-Disposition', `inline; filename="${safeSlug}-fullchain.pem"`);
      res.send(pem.fullchainPem);
      return;
    }

    if (format === 'privkey' || format === 'key') {
      if (!privateKeyAllowed) {
        res.status(403).json({ error: 'Der Abruf privater Schlüssel ist für dieses Token oder global deaktiviert.' });
        return;
      }
      res.setHeader('Content-Type', 'application/x-pem-file; charset=utf-8');
      res.setHeader('Content-Disposition', `inline; filename="${safeSlug}-privkey.pem"`);
      res.send(pem.privkeyPem);
      return;
    }

    if (format === 'bundle' || format === 'combined') {
      if (!privateKeyAllowed) {
        res.status(403).json({ error: 'Combined-Bundle enthält den privaten Schlüssel und ist für dieses Token gesperrt.' });
        return;
      }
      res.setHeader('Content-Type', 'application/x-pem-file; charset=utf-8');
      res.setHeader('Content-Disposition', `inline; filename="${safeSlug}-bundle.pem"`);
      res.send(`${pem.fullchainPem}\n${pem.privkeyPem}`);
      return;
    }

    if (format !== 'json') {
      res.status(400).json({ error: 'Unbekanntes Format. Erlaubt: json, fullchain, privkey, bundle.' });
      return;
    }

    res.json({
      id: cert.id,
      niceName: cert.niceName,
      provider: cert.provider,
      domainNames: cert.domainNames,
      issuedAt: cert.issuedAt,
      expiresAt: cert.expiresAt,
      fingerprint: cert.fingerprint,
      etag: pem.etag,
      fullchainPem: pem.fullchainPem,
      ...(privateKeyAllowed ? { privkeyPem: pem.privkeyPem } : {}),
    });
  });

  // ===========================================================================
  // Admin-Verwaltung für Zertifikats-API (Tokens & Einstellungen)
  // ===========================================================================
  app.put('/api/v1/cert-api/config', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const incoming = req.body as Partial<CertApiConfig>;
    const cleanCidrs = Array.isArray(incoming.allowedCidrs)
      ? incoming.allowedCidrs.map((c) => String(c).trim()).filter(Boolean)
      : state.certApi.allowedCidrs;
    state.certApi = {
      ...state.certApi,
      enabled: Boolean(incoming.enabled),
      allowPrivateKeyExport: incoming.allowPrivateKeyExport !== false,
      allowedCidrs: cleanCidrs,
    };
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      state.certApi.enabled ? 'Zertifikats-API aktualisiert' : 'Zertifikats-API deaktiviert',
      'Zertifikat',
      `PrivKey-Export: ${state.certApi.allowPrivateKeyExport ? 'Ja' : 'Nein'}`
    );
    res.json(state);
  });

  app.post('/api/v1/cert-api/tokens', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const body = req.body as {
      name?: string;
      allowedDomains?: string[];
      allowedIps?: string[];
      includePrivateKey?: boolean;
      expiresInDays?: number;
    };
    const name = String(body.name || '').trim();
    if (!name || name.length > 80) {
      res.status(400).json({ error: 'Bitte einen gültigen Namen für das API-Token angeben (1–80 Zeichen).' });
      return;
    }
    const allowedDomains = Array.isArray(body.allowedDomains)
      ? body.allowedDomains.map((d) => String(d).trim().toLowerCase()).filter(Boolean)
      : [];
    if (allowedDomains.some((d) => !isSafeDomainPattern(d))) {
      res.status(400).json({ error: 'Ungültiges Domain-Muster in der Token-Freigabe.' });
      return;
    }
    const allowedIps = Array.isArray(body.allowedIps)
      ? body.allowedIps.map((ip) => String(ip).trim()).filter(Boolean)
      : [];

    const plaintextToken = `fp_cert_${crypto.randomBytes(32).toString('base64url')}`;
    const tokenHash = sha256Hex(plaintextToken);
    const tokenPrefix = `${plaintextToken.slice(0, 14)}…`;
    const now = new Date();
    const days = Number(body.expiresInDays);
    const expiresAt =
      Number.isFinite(days) && days > 0
        ? new Date(now.getTime() + Math.min(3650, days) * 86400_000).toISOString().slice(0, 10)
        : undefined;

    const newToken: CertApiToken = {
      id: `ctok-${crypto.randomBytes(6).toString('hex')}`,
      name,
      tokenPrefix,
      tokenHash,
      allowedDomains,
      allowedIps,
      includePrivateKey: body.includePrivateKey !== false,
      enabled: true,
      createdAt: now.toISOString().slice(0, 10),
      expiresAt,
    };

    state.certApi.tokens = [newToken, ...state.certApi.tokens];
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      'Zertifikats-API-Token erstellt',
      'Zertifikat',
      `${name} (${allowedDomains.length > 0 ? allowedDomains.join(', ') : 'Alle Domains'})`
    );
    res.json({ state, token: newToken, plaintextToken });
  });

  app.post('/api/v1/cert-api/tokens/:id/toggle', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const target = state.certApi.tokens.find((t) => t.id === req.params.id);
    if (target) {
      target.enabled = !target.enabled;
      appendAudit(
        req.authUser!.email,
        req.clientIpNormalized || '127.0.0.1',
        target.enabled ? 'Zertifikats-API-Token aktiviert' : 'Zertifikats-API-Token deaktiviert',
        'Zertifikat',
        target.name
      );
    }
    res.json(state);
  });

  app.delete('/api/v1/cert-api/tokens/:id', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const target = state.certApi.tokens.find((t) => t.id === req.params.id);
    state.certApi.tokens = state.certApi.tokens.filter((t) => t.id !== req.params.id);
    if (target) {
      appendAudit(
        req.authUser!.email,
        req.clientIpNormalized || '127.0.0.1',
        'Zertifikats-API-Token widerrufen',
        'Zertifikat',
        target.name
      );
    }
    res.json(state);
  });

  // ===========================================================================
  // FerroProxy-zu-FerroProxy Zertifikats-Sync (Client / Sekundär-Knoten)
  // ===========================================================================
  app.put('/api/v1/cert-sync/config', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const incoming = req.body as { enabled?: boolean };
    state.certSync.enabled = Boolean(incoming.enabled);
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      state.certSync.enabled ? 'FerroProxy-Cert-Sync aktiviert' : 'FerroProxy-Cert-Sync deaktiviert',
      'Zertifikat',
      `${state.certSync.sources.length} Remote-Hub(s)`
    );
    res.json(state);
  });

  app.post('/api/v1/cert-sync/sources', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const body = req.body as Partial<CertSyncSource> & { token?: string };
    const name = String(body.name || '').trim();
    if (!name || name.length > 80) {
      res.status(400).json({ error: 'Bitte einen Namen für die Remote-FerroProxy-Quelle angeben.' });
      return;
    }

    const urlCheck = isSafeSyncBaseUrl(String(body.baseUrl || ''));
    if (!urlCheck.ok) {
      res.status(400).json({ error: urlCheck.error });
      return;
    }

    const domainFilter = Array.isArray(body.domainFilter)
      ? body.domainFilter.map((d) => String(d).trim().toLowerCase()).filter(Boolean)
      : [];
    if (domainFilter.some((d) => !isSafeDomainPattern(d))) {
      res.status(400).json({ error: 'Ungültige Domain im Synchronisations-Filter.' });
      return;
    }

    const syncIntervalMins = Math.min(1440, Math.max(5, Number(body.syncIntervalMins) || 60));
    const existing = body.id ? state.certSync.sources.find((s) => s.id === body.id) : undefined;
    const sourceId = existing ? existing.id : `csync-${crypto.randomBytes(6).toString('hex')}`;

    const rawToken = typeof body.token === 'string' ? body.token.trim() : '';
    if (rawToken.length > 512) {
      res.status(400).json({ error: 'Das angegebene Zertifikats-API-Token ist ungültig lang.' });
      return;
    }
    if (!rawToken && !certSyncTokenStore.has(sourceId)) {
      res.status(400).json({
        error: 'Bitte das Zertifikats-API-Token der Remote-FerroProxy-Instanz angeben.',
      });
      return;
    }
    if (rawToken) {
      certSyncTokenStore.set(sourceId, encryptCertSyncToken(sourceId, rawToken));
    }
    const hasToken = certSyncTokenStore.has(sourceId);

    const nextSource: CertSyncSource = {
      id: sourceId,
      name,
      baseUrl: urlCheck.normalized,
      hasToken,
      domainFilter,
      syncIntervalMins,
      allowSelfSignedTls: Boolean(body.allowSelfSignedTls),
      enabled: body.enabled !== false,
      lastSyncAt: existing?.lastSyncAt,
      lastSyncStatus: existing?.lastSyncStatus || 'idle',
      lastSyncMessage: existing?.lastSyncMessage,
      syncedCount: existing?.syncedCount || 0,
    };

    if (existing) {
      state.certSync.sources = state.certSync.sources.map((s) => (s.id === sourceId ? nextSource : s));
    } else {
      state.certSync.sources = [nextSource, ...state.certSync.sources];
      state.certSync.enabled = true;
    }

    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      existing ? 'FerroProxy-Sync-Quelle aktualisiert' : 'FerroProxy-Sync-Quelle hinzugefügt',
      'Zertifikat',
      `${name} (${urlCheck.normalized})`
    );
    res.json(state);
  });

  app.post('/api/v1/cert-sync/sources/:id/toggle', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const target = state.certSync.sources.find((s) => s.id === req.params.id);
    if (target) {
      target.enabled = !target.enabled;
      appendAudit(
        req.authUser!.email,
        req.clientIpNormalized || '127.0.0.1',
        target.enabled ? 'FerroProxy-Sync-Quelle aktiviert' : 'FerroProxy-Sync-Quelle deaktiviert',
        'Zertifikat',
        target.name
      );
    }
    res.json(state);
  });

  app.delete('/api/v1/cert-sync/sources/:id', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const target = state.certSync.sources.find((s) => s.id === req.params.id);
    state.certSync.sources = state.certSync.sources.filter((s) => s.id !== req.params.id);
    certSyncTokenStore.delete(req.params.id);
    if (target) {
      appendAudit(
        req.authUser!.email,
        req.clientIpNormalized || '127.0.0.1',
        'FerroProxy-Sync-Quelle gelöscht',
        'Zertifikat',
        target.name
      );
    }
    res.json(state);
  });

  app.post('/api/v1/cert-sync/sources/:id/run', requireAdminAuth, async (req: AuthedRequest, res: Response) => {
    const source = state.certSync.sources.find((s) => s.id === req.params.id);
    if (!source) {
      res.status(404).json({ error: 'Sync-Quelle nicht gefunden.' });
      return;
    }

    const result = await executeCertSyncSource(
      source,
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1'
    );
    if (!result.ok) {
      res.status(result.httpStatus).json({ error: result.error, state });
      return;
    }
    res.json({
      state,
      syncedCount: result.syncedCount,
      status: source.lastSyncStatus,
      message: result.message,
    });
  });

  app.post('/api/v1/access-lists', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const incoming = req.body as AccessList;
    const aclId =
      typeof incoming.id === 'string' && incoming.id.trim().length > 0
        ? incoming.id.trim()
        : `acl-${Date.now()}`;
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
        const clientSecretEnv = (sso.clientSecretEnv || '').trim();
        const rawClientSecret = typeof sso.clientSecret === 'string' ? sso.clientSecret.trim() : '';
        const clearClientSecret = Boolean(sso.clearClientSecret);
        const callbackPath = (sso.callbackPath || '/_ferroproxy/oidc/callback').trim();
        if (!isHttpUrl(issuerUrl)) {
          res.status(400).json({ error: 'Bitte eine gültige OIDC Issuer-URL (https://…) angeben.' });
          return;
        }
        if (!clientId) {
          res.status(400).json({ error: 'Bitte eine OIDC Client-ID angeben.' });
          return;
        }
        if (clientSecretEnv && !/^[A-Z][A-Z0-9_]*$/.test(clientSecretEnv)) {
          res.status(400).json({
            error:
              'Die optionale Umgebungsvariable darf nur Großbuchstaben, Ziffern und Unterstriche enthalten (z. B. FERROPROXY_OIDC_SECRET).',
          });
          return;
        }
        if (!callbackPath.startsWith('/')) {
          res.status(400).json({ error: 'Der OIDC Callback-Pfad muss mit / beginnen.' });
          return;
        }
        if (rawClientSecret.length > 4096) {
          res.status(400).json({ error: 'Das OIDC Client-Secret überschreitet die maximale Länge.' });
          return;
        }
        if (rawClientSecret.length > 0) {
          oidcClientSecretStore.set(aclId, encryptOidcClientSecret(aclId, rawClientSecret));
        } else if (clearClientSecret) {
          oidcClientSecretStore.delete(aclId);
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
          clientSecretEnv: clientSecretEnv || undefined,
          hasStoredClientSecret: oidcClientSecretStore.has(aclId),
          scopes: scopes.length > 0 ? scopes : ['openid', 'profile', 'email'],
          callbackPath,
          allowedUsers,
          stripIncomingHeaders: sso.stripIncomingHeaders !== false,
        };
      }
    }

    if (authMode !== 'oidc') {
      oidcClientSecretStore.delete(aclId);
    }

    const sanitizedAcl: AccessList = {
      ...incoming,
      id: aclId,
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
    const removed = state.accessLists.find((a) => a.id === id);
    oidcClientSecretStore.delete(id);
    state.accessLists = state.accessLists.filter((a) => a.id !== id);
    state.proxyHosts = state.proxyHosts.map((h) => (h.accessListId === id ? { ...h, accessListId: null } : h));
    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      'Zugriffsliste gelöscht',
      'Zugriffsliste',
      removed?.name || id
    );
    res.json(state);
  });

  app.get('/api/v1/crowdsec/status', requireAdminAuth, (_req: AuthedRequest, res: Response) => {
    res.json({
      status: crowdSecService.getStatus(),
      liveDecisions: crowdSecService.getLiveDecisionsSnapshot(100),
    });
  });

  app.post('/api/v1/crowdsec/sync', requireAdminAuth, async (req: AuthedRequest, res: Response) => {
    const result = await crowdSecService.syncStreamNow(true);
    if (result.ok) {
      appendAudit(
        req.authUser!.email,
        req.clientIpNormalized || '127.0.0.1',
        'CrowdSec LAPI manuell synchronisiert',
        'CrowdSec',
        result.message
      );
    }
    res.status(result.ok ? 200 : 502).json({
      ...result,
      status: crowdSecService.getStatus(),
      liveDecisions: crowdSecService.getLiveDecisionsSnapshot(100),
    });
  });

  app.put('/api/v1/crowdsec', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const incoming = req.body as Partial<CrowdSecConfig> & { apiKey?: string };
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
          'Bitte einen gültigen Namen für die Umgebungsvariable (z. B. CROWDSEC_LAPI_KEY) angeben.',
      });
      return;
    }
    if (enabled && appsecEnabled && !isHttpUrl(appsecUrl)) {
      res.status(400).json({ error: 'Bitte eine gültige CrowdSec AppSec-URL (http:// oder https://) angeben.' });
      return;
    }

    // Optional server-side LAPI key saved only in auth.json (mode 0o600), never returned to client
    if (typeof incoming.apiKey === 'string') {
      const trimmedKey = incoming.apiKey.trim();
      if (trimmedKey.length > 0) {
        crowdsecStoredApiKey = trimmedKey;
        crowdSecService.setStoredApiKey(trimmedKey);
      }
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

    crowdSecService.updateConfig(state.crowdsec);

    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      enabled ? 'CrowdSec Bouncer aktualisiert' : 'CrowdSec Bouncer deaktiviert',
      'CrowdSec',
      `${lapiUrl} (${mode}, ${decisions.length} Decisions)`
    );
    res.json(state);
  });

  app.get('/api/v1/geoip/status', requireAdminAuth, (_req: AuthedRequest, res: Response) => {
    res.json(geoIpService.getStatus());
  });

  app.post('/api/v1/geoip/update', requireAdminAuth, async (req: AuthedRequest, res: Response) => {
    try {
      const status = await geoIpService.updateDatabases(state.geoIp, geoipMaxMindCreds);
      appendAudit(
        req.authUser!.email,
        req.clientIpNormalized || '127.0.0.1',
        'GeoIP-Datenbank aktualisiert',
        'GeoIP',
        `${status.countryDbType || state.geoIp.provider} (Stand: ${status.countryDbBuildDate || 'aktuell'})`
      );
      res.json({ ok: true, status });
    } catch (err) {
      res.status(422).json({
        ok: false,
        error: (err as Error).message,
        status: geoIpService.getStatus(),
      });
    }
  });

  app.get('/api/v1/geoip/lookup', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const ip = String(req.query.ip || '').trim();
    if (!ip || ip.length > 64) {
      res.status(400).json({ error: 'Bitte eine gültige IPv4- oder IPv6-Adresse angeben.' });
      return;
    }
    const lookup = geoIpService.lookupIp(ip);
    const decision = geoIpService.evaluateRequest(ip, state.geoIp);
    res.json({
      ...lookup,
      blocked: decision.blocked,
      reason: decision.reason,
    });
  });

  app.put('/api/v1/geoip', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const incoming = req.body as Partial<GeoIpConfig> & { maxmindLicenseKey?: string };
    const isSafeMmdbPath = (val: string): boolean => {
      if (!val || val.includes('..') || val.includes('\0')) return false;
      return /^[A-Za-z0-9_./-]+\.mmdb$/.test(val);
    };

    const enabled = Boolean(incoming.enabled);
    const dbPath = (incoming.dbPath || '/data/geoip/dbip-country-lite.mmdb').trim();
    const asnDbPath = (incoming.asnDbPath || '').trim();
    const countryHeaderName = (incoming.countryHeaderName || 'X-GeoIP-Country').trim();

    if (enabled && !isSafeMmdbPath(dbPath)) {
      res.status(400).json({
        error:
          'Ungültiger Datenbankpfad: Bitte einen sicheren Pfad ohne ".." angeben, der auf ".mmdb" endet (z. B. /data/geoip/dbip-country-lite.mmdb).',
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
      validProviders.has(String(incoming.provider)) ? incoming.provider : 'dbip_lite'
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

    const incomingAccountId =
      typeof incoming.maxmindAccountId === 'string'
        ? incoming.maxmindAccountId.trim().slice(0, 64)
        : state.geoIp.maxmindAccountId || '';
    const incomingLicenseKey =
      typeof incoming.maxmindLicenseKey === 'string' ? incoming.maxmindLicenseKey.trim() : '';
    if (incomingAccountId || incomingLicenseKey) {
      geoipMaxMindCreds = {
        accountId: incomingAccountId || geoipMaxMindCreds?.accountId || '',
        licenseKey: incomingLicenseKey || geoipMaxMindCreds?.licenseKey || '',
      };
    }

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
      maxmindAccountId: geoipMaxMindCreds?.accountId || incomingAccountId || undefined,
      hasMaxMindLicenseKey: Boolean(
        geoipMaxMindCreds?.licenseKey || process.env.FERROPROXY_MAXMIND_LICENSE_KEY
      ),
    };

    geoIpService.loadFromDisk(state.geoIp);

    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      enabled ? 'GeoIP-Blocker aktualisiert' : 'GeoIP-Blocker deaktiviert',
      'GeoIP',
      `${mode === 'allowlist' ? 'Allowlist' : 'Blocklist'} (${countries.length} Länder${blockedAsns.length > 0 ? `, ${blockedAsns.length} ASNs` : ''})`
    );
    res.json(state);
  });

  // Einzel-Admin-Konto (nur ein Administrator-Zugang zulässig)
  app.post('/api/v1/users', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    if (req.authUser?.id === 'usr-env-admin' || hasEnvAdmin()) {
      res.status(400).json({
        error:
          'Das Admin-Konto wird über die Umgebungsvariablen FERROPROXY_ADMIN_EMAIL / FERROPROXY_ADMIN_PASSWORD verwaltet und kann nicht über die Oberfläche geändert werden.',
      });
      return;
    }

    const body = req.body as AdminUser & { password?: string };
    const existing = state.users.find((u) => u.id === req.authUser?.id) || state.users[0];
    if (!existing) {
      res.status(404).json({ error: 'Admin-Konto nicht gefunden.' });
      return;
    }
    if (body.id && body.id !== existing.id) {
      res.status(403).json({ error: 'Es ist nur ein einzelnes Admin-Konto zulässig.' });
      return;
    }

    const cleanEmail = (body.email || '').trim().toLowerCase();
    const cleanName = (body.name || '').trim();
    if (!cleanName || !cleanEmail.includes('@')) {
      res.status(400).json({ error: 'Name und gültige E-Mail-Adresse sind erforderlich.' });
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
    if (cleanAllowedIps.length > 0 && !ipAllowedByList(clientIp, cleanAllowedIps, false)) {
      res.status(400).json({
        error: `Schutz vor Aussperrung: Ihre aktuelle IP (${clientIp}) fehlt in den erlaubten IPs Ihres Admin-Kontos.`,
      });
      return;
    }

    const existing2fa = getUser2faMeta(existing.id);
    const nextUser: AdminUser = {
      id: existing.id,
      name: cleanName,
      email: cleanEmail,
      enabled: true,
      allowedIps: cleanAllowedIps,
      createdAt: existing.createdAt,
      lastLoginAt: existing.lastLoginAt,
      ...existing2fa,
    };

    if (body.password && body.password.length >= 8) {
      passwordStore.set(nextUser.id, hashPasswordScrypt(body.password));
    }

    state.users = [nextUser];

    appendAudit(
      nextUser.email,
      req.clientIpNormalized || '127.0.0.1',
      'Admin-Konto aktualisiert',
      'Benutzer',
      nextUser.email
    );
    res.json(state);
  });

  app.post('/api/v1/users/:id/reset-2fa', requireAdminAuth, (_req: AuthedRequest, res: Response) => {
    res.status(400).json({
      error:
        'Im Einzel-Admin-Modus wird 2FA direkt im Tab „2FA (App & USB-Key)“ oder im Notfall per FERROPROXY_DISABLE_2FA verwaltet.',
    });
  });

  app.delete('/api/v1/users/:id', requireAdminAuth, (_req: AuthedRequest, res: Response) => {
    res.status(400).json({ error: 'Das einzige Admin-Konto kann nicht gelöscht werden.' });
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
      ...state.adminSecurity,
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

  app.put('/api/v1/admin-sso', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const body = (req.body || {}) as Partial<AdminSsoConfig>;
    const enabled = Boolean(body.enabled);
    const providerName = (body.providerName || 'SSO').trim().slice(0, 60) || 'SSO';
    const issuerUrl = (body.issuerUrl || '').trim();
    const clientId = (body.clientId || '').trim();
    const clientSecretEnv = (body.clientSecretEnv || '').trim();
    const rawClientSecret = typeof body.clientSecret === 'string' ? body.clientSecret.trim() : '';
    const clearClientSecret = Boolean(body.clearClientSecret);
    const groupsClaim = (body.groupsClaim || 'groups').trim() || 'groups';
    const publicBaseUrl = (body.publicBaseUrl || '').trim().replace(/\/+$/, '');
    const scopes = Array.isArray(body.scopes)
      ? body.scopes.map((s) => String(s).trim()).filter(Boolean)
      : ['openid', 'profile', 'email', 'groups'];
    const allowedGroups = Array.isArray(body.allowedGroups)
      ? body.allowedGroups.map((g) => String(g).trim()).filter(Boolean)
      : [];
    const allowedEmails = Array.isArray(body.allowedEmails)
      ? body.allowedEmails.map((e) => String(e).trim().toLowerCase()).filter(Boolean)
      : [];
    const allowAllAuthenticated = Boolean(body.allowAllAuthenticated);

    const isHttpUrl = (val: string): boolean => {
      try {
        const parsed = new URL(val);
        return parsed.protocol === 'http:' || parsed.protocol === 'https:';
      } catch {
        return false;
      }
    };

    if (enabled && !isHttpUrl(issuerUrl)) {
      res.status(400).json({ error: 'Bitte eine gültige OIDC Issuer-URL (https://…) angeben.' });
      return;
    }
    if (issuerUrl && !isHttpUrl(issuerUrl)) {
      res.status(400).json({ error: 'Die OIDC Issuer-URL muss mit http:// oder https:// beginnen.' });
      return;
    }
    if (enabled && !clientId) {
      res.status(400).json({ error: 'Bitte eine OIDC Client-ID angeben.' });
      return;
    }
    if (publicBaseUrl && !isHttpUrl(publicBaseUrl)) {
      res.status(400).json({
        error: 'Die optionale öffentliche Admin-URL muss mit http:// oder https:// beginnen.',
      });
      return;
    }
    if (clientSecretEnv && !/^[A-Z][A-Z0-9_]*$/.test(clientSecretEnv)) {
      res.status(400).json({
        error:
          'Die optionale Fallback-Umgebungsvariable darf nur Großbuchstaben, Ziffern und Unterstriche enthalten (z. B. FERROPROXY_ADMIN_OIDC_SECRET).',
      });
      return;
    }
    if (rawClientSecret.length > 4096) {
      res.status(400).json({ error: 'Das OIDC Client-Secret überschreitet die maximale Länge.' });
      return;
    }
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(groupsClaim)) {
      res.status(400).json({
        error: 'Ungültiger Gruppen-Claim (erlaubt sind Buchstaben, Ziffern, Punkt, Bindestrich und Unterstrich).',
      });
      return;
    }
    if (enabled && !allowAllAuthenticated && allowedGroups.length === 0 && allowedEmails.length === 0) {
      res.status(400).json({
        error:
          'Bitte mindestens eine berechtigte SSO-Gruppe oder E-Mail angeben — oder explizit „Alle authentifizierten Benutzer dieses Clients erlauben“ aktivieren.',
      });
      return;
    }

    if (rawClientSecret.length > 0) {
      adminSsoClientSecret = encryptAdminSsoClientSecret(rawClientSecret);
    } else if (clearClientSecret) {
      adminSsoClientSecret = null;
    }

    state.adminSecurity = {
      ...state.adminSecurity,
      sso: {
        enabled,
        providerName,
        issuerUrl,
        clientId,
        hasStoredClientSecret: Boolean(adminSsoClientSecret),
        clientSecretEnv: clientSecretEnv || undefined,
        scopes: scopes.length > 0 ? scopes : ['openid', 'profile', 'email', 'groups'],
        groupsClaim,
        allowedGroups,
        allowedEmails,
        allowAllAuthenticated,
        publicBaseUrl: publicBaseUrl || undefined,
      },
    };

    appendAudit(
      req.authUser!.email,
      req.clientIpNormalized || '127.0.0.1',
      enabled ? `Admin-SSO aktiviert (${providerName})` : 'Admin-SSO aktualisiert (deaktiviert)',
      'Sicherheit',
      issuerUrl || providerName
    );
    res.json(state);
  });

  app.post('/api/v1/admin-sso/test', requireAdminAuth, async (req: AuthedRequest, res: Response) => {
    const issuerUrl = String((req.body as { issuerUrl?: string })?.issuerUrl || '').trim();
    if (!issuerUrl) {
      res.status(400).json({ error: 'Bitte zuerst eine OIDC Issuer-URL eingeben.' });
      return;
    }
    try {
      const discovery = await ssoService.discoverOidc(issuerUrl);
      res.json({
        ok: true,
        issuer: discovery.issuer,
        authorizationEndpoint: discovery.authorization_endpoint,
        tokenEndpoint: discovery.token_endpoint,
        jwksUri: discovery.jwks_uri,
        userinfoEndpoint: discovery.userinfo_endpoint || null,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'OIDC Discovery fehlgeschlagen.',
      });
    }
  });

  app.post('/api/v1/reset', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const body = (req.body || {}) as { confirm?: string };
    if (body.confirm !== 'RESET_PROXY_CONFIG') {
      res.status(400).json({
        error: 'Zurücksetzen abgebrochen: Explizite Bestätigung (confirm: "RESET_PROXY_CONFIG") erforderlich.',
      });
      return;
    }
    persistence.backupBeforeReset();
    const fresh = cloneInitialState();
    certPemStore.clear();
    certSyncTokenStore.clear();
    certDnsTokenStore.clear();
    oidcClientSecretStore.clear();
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
  const httpServer = http.createServer({ maxHeaderSize: 65536 }, app);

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
        dotfiles: 'deny',
        maxAge: '365d',
        immutable: true,
        setHeaders(res, filePath) {
          const base = path.basename(filePath);
          if (base === 'sw.js' || base === 'registerSW.js' || base === 'manifest.webmanifest') {
            res.setHeader('Cache-Control', 'no-cache');
          }
          if (base === 'manifest.webmanifest') {
            res.setHeader('Content-Type', 'application/manifest+json; charset=utf-8');
          }
        },
      })
    );
    app.get('*', (_req, res) => {
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  await proxyEngine.syncFromState(state, certPemStore);

  let httpServerV6: http.Server | null = null;
  const isBindV6Only = (() => {
    try {
      return fs.readFileSync('/proc/sys/net/ipv6/bindv6only', 'utf8').trim() === '1';
    } catch {
      return false;
    }
  })();

  const listenServer = (srv: http.Server, opts: { port: number; host: string; ipv6Only?: boolean }) =>
    new Promise<NodeJS.ErrnoException | null>((resolve) => {
      const onError = (err: NodeJS.ErrnoException) => resolve(err);
      srv.once('error', onError);
      srv.listen(opts, () => {
        srv.removeListener('error', onError);
        resolve(null);
      });
    });

  const isIpv6Unsupported = (err: NodeJS.ErrnoException | null) => {
    const code = err?.code;
    return (
      code === 'EAFNOSUPPORT' ||
      code === 'EADDRNOTAVAIL' ||
      code === 'EINVAL' ||
      code === 'EPROTONOSUPPORT'
    );
  };

  let adminListenLabel = `http://0.0.0.0:${PORT} (IPv4)`;
  if (!isBindV6Only) {
    const dualErr = await listenServer(httpServer, { port: PORT, host: '::', ipv6Only: false });
    if (!dualErr) {
      adminListenLabel = `http://[::]:${PORT} (IPv4 + IPv6 Dual-Stack)`;
    } else if (isIpv6Unsupported(dualErr)) {
      const v4Err = await listenServer(httpServer, { port: PORT, host: '0.0.0.0' });
      if (v4Err) throw v4Err;
    } else {
      throw dualErr;
    }
  } else {
    const v4Err = await listenServer(httpServer, { port: PORT, host: '0.0.0.0' });
    if (v4Err) throw v4Err;
    const companionV6 = http.createServer({ maxHeaderSize: 65536 }, app);
    const v6Err = await listenServer(companionV6, { port: PORT, host: '::', ipv6Only: true });
    if (!v6Err) {
      httpServerV6 = companionV6;
      adminListenLabel = `http://0.0.0.0:${PORT} + http://[::]:${PORT} (IPv4 + IPv6)`;
    } else if (!isIpv6Unsupported(v6Err)) {
      console.warn(`[FerroProxy] Admin-UI IPv6-Bind (:::${PORT}) fehlgeschlagen: ${v6Err.message}`);
    }
  }

  console.log(`FerroProxy Admin-UI & API läuft auf ${adminListenLabel}`);
  if (persistence.isActive()) {
    console.log(`[FerroProxy] Persistente Speicherung aktiv: ${persistence.dataDir}/config`);
  }
  if (is2faEmergencyBypassActive()) {
    const scoped = (process.env.FERROPROXY_DISABLE_2FA_EMAIL || '').trim();
    console.warn(
      `[SICHERHEITSHINWEIS] FERROPROXY_DISABLE_2FA ist aktiv (${scoped ? `Konto: ${scoped}` : 'alle Admin-Konten'}). Nach der 2FA-Wiederherstellung Variable sofort entfernen und Server neu starten!`
    );
  }

  let autoRenewTimer: NodeJS.Timeout | null = null;
  let initialRenewTimer: NodeJS.Timeout | null = null;
  let initialGeoIpTimer: NodeJS.Timeout | null = null;
  let dailyGeoIpTimer: NodeJS.Timeout | null = null;
  let certSyncTimer: NodeJS.Timeout | null = null;

  const runAutoRenewalCheck = async () => {
    if (!isProxyEnabled) return;
    const nowMs = Date.now();
    const renewThresholdMs = 30 * 86400_000;
    for (const cert of state.certificates) {
      if (cert.provider !== 'letsencrypt' || !cert.autoRenew) continue;
      if (cert.issuer && cert.issuer.includes('Demo')) continue;
      if (!certPemStore.has(cert.id)) continue;
      const expMs = new Date(`${cert.expiresAt}T00:00:00Z`).getTime();
      if (Number.isNaN(expMs) || expMs - nowMs > renewThresholdMs) continue;

      const challenge: AcmeChallenge = cert.acmeChallenge === 'dns-01' ? 'dns-01' : 'http-01';
      try {
        const issued = await issueAcmeCertificate({
          domains: cert.domainNames,
          email: cert.acmeEmail || '',
          challenge,
          staging: Boolean(cert.acmeStaging),
          dnsProvider: cert.dnsProvider,
          dnsToken: certDnsTokenStore.get(cert.id),
          proxyEngine,
          persistence,
        });
        const fullchainNorm = `${issued.fullchainPem.trim()}\n`;
        const privkeyNorm = `${issued.privkeyPem.trim()}\n`;
        cert.issuedAt = issued.issuedAt;
        cert.expiresAt = issued.expiresAt;
        cert.fingerprint = issued.fingerprint;
        cert.issuer = issued.issuer;
        certPemStore.set(cert.id, {
          fullchainPem: fullchainNorm,
          privkeyPem: privkeyNorm,
          etag: sha256Hex(`${fullchainNorm}\n${cert.expiresAt}`),
        });
        appendAudit(
          'ACME Auto-Renew',
          '127.0.0.1',
          `Zertifikat automatisch verlängert (${issued.issuer})`,
          'Zertifikat',
          cert.domainNames.join(', ')
        );
        await proxyEngine.syncFromState(state, certPemStore);
      } catch (err) {
        console.warn(
          `[FerroProxy] Auto-Renew für ${cert.domainNames.join(', ')} fehlgeschlagen:`,
          (err as Error).message
        );
      }
    }
  };

  const runGeoIpAutoUpdate = async () => {
    if (!state.geoIp.enabled || !state.geoIp.autoUpdateContainer) return;
    if (state.geoIp.provider === 'custom_mmdb') return;
    if (!geoIpService.needsPeriodicRefresh()) return;
    if (
      state.geoIp.provider === 'maxmind_geolite2' &&
      !(geoipMaxMindCreds?.accountId && geoipMaxMindCreds?.licenseKey) &&
      !(process.env.FERROPROXY_MAXMIND_ACCOUNT_ID && process.env.FERROPROXY_MAXMIND_LICENSE_KEY)
    ) {
      return;
    }
    try {
      const status = await geoIpService.updateDatabases(state.geoIp, geoipMaxMindCreds);
      appendAudit(
        'GeoIP Auto-Update',
        '127.0.0.1',
        'GeoIP-Datenbank automatisch aktualisiert',
        'GeoIP',
        `${status.countryDbType || state.geoIp.provider} (Stand: ${status.countryDbBuildDate || 'aktuell'})`
      );
    } catch (err) {
      console.warn('[FerroProxy] Automatisches GeoIP-Update fehlgeschlagen:', (err as Error).message);
    }
  };

  const runScheduledCertSync = async () => {
    if (!state.certSync?.enabled) return;
    const nowMs = Date.now();
    for (const source of state.certSync.sources || []) {
      if (!source.enabled) continue;
      const intervalMs = Math.max(5, source.syncIntervalMins || 60) * 60_000;
      const lastMs = source.lastSyncAt ? new Date(source.lastSyncAt).getTime() : 0;
      if (lastMs > 0 && nowMs - lastMs < intervalMs) continue;
      await executeCertSyncSource(source, 'Cert-Sync Timer', '127.0.0.1');
    }
  };

  if (isProxyEnabled) {
    crowdSecService.start();

    initialRenewTimer = setTimeout(() => void runAutoRenewalCheck(), 2 * 60 * 1000);
    initialRenewTimer.unref?.();
    autoRenewTimer = setInterval(() => void runAutoRenewalCheck(), 12 * 60 * 60 * 1000);
    autoRenewTimer.unref?.();

    initialGeoIpTimer = setTimeout(() => void runGeoIpAutoUpdate(), 10 * 1000);
    initialGeoIpTimer.unref?.();
    dailyGeoIpTimer = setInterval(() => void runGeoIpAutoUpdate(), 24 * 60 * 60 * 1000);
    dailyGeoIpTimer.unref?.();

    certSyncTimer = setInterval(() => void runScheduledCertSync(), 60 * 1000);
    certSyncTimer.unref?.();
  }

  const shutdown = async () => {
    crowdSecService.stop();
    if (initialRenewTimer) clearTimeout(initialRenewTimer);
    if (autoRenewTimer) clearInterval(autoRenewTimer);
    if (initialGeoIpTimer) clearTimeout(initialGeoIpTimer);
    if (dailyGeoIpTimer) clearInterval(dailyGeoIpTimer);
    if (certSyncTimer) clearInterval(certSyncTimer);
    await proxyEngine.stop();
    if (httpServerV6) {
      await new Promise<void>((resolve) => httpServerV6!.close(() => resolve()));
    }
    httpServer.close(() => process.exit(0));
  };
  process.once('SIGTERM', () => void shutdown());
  process.once('SIGINT', () => void shutdown());
}

process.on('unhandledRejection', (reason) => {
  console.error(
    '[FerroProxy] Unbehandelte Promise-Ablehnung (abgefangen):',
    reason instanceof Error ? reason.stack || reason.message : reason
  );
});

process.on('uncaughtException', (err) => {
  console.error('[FerroProxy] Unerwarteter Laufzeitfehler (abgefangen):', err.stack || err.message);
});

startServer().catch((err) => {
  console.error('Fehler beim Starten des Servers:', err);
  process.exit(1);
});

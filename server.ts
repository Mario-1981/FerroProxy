import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import 'dotenv/config';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import { INITIAL_PROXY_STATE } from './src/data/initialState.ts';
import type {
  AccessList,
  AdminSecurityConfig,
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
  iat: number;
  exp: number;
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

function signToken(user: AdminUser, ttlHours: number): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadObj: TokenPayload = {
    sub: user.id,
    email: user.email,
    jti: crypto.randomUUID(),
    iat: nowSec,
    exp: nowSec + Math.max(1, ttlHours) * 3600,
  };
  const payload = base64UrlEncode(JSON.stringify(payloadObj));
  const signature = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${payload}`)
    .digest();
  return `${header}.${payload}.${base64UrlEncode(signature)}`;
}

function verifyToken(token: string): TokenPayload | null {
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
    if (!parsed.sub || !parsed.jti || !parsed.exp || parsed.exp < nowSec) {
      return null;
    }
    if (revokedTokens.has(parsed.jti)) return null;
    return parsed;
  } catch {
    return null;
  }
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

function hasEnvAdmin(): boolean {
  return Boolean(process.env.FERROPROXY_ADMIN_PASSWORD && process.env.FERROPROXY_ADMIN_PASSWORD.trim().length > 0);
}

function getEnvAdminUser(): AdminUser {
  const email = (process.env.FERROPROXY_ADMIN_EMAIL || 'admin@ferroproxy.local').trim().toLowerCase();
  const existing = state.users.find((u) => u.id === 'usr-env-admin');
  if (existing) return existing;
  return {
    id: 'usr-env-admin',
    name: 'Administrator (Env)',
    email,
    enabled: true,
    allowedIps: [],
    createdAt: new Date().toISOString().slice(0, 10),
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
    };

    passwordStore.set(adminId, hashPasswordScrypt(cleanPassword));
    state.users = [newAdmin];
    adminClaimed = true;

    appendAudit(newAdmin.email, clientIp, 'Erstes Admin-Konto eingerichtet', 'Benutzer', newAdmin.email);

    const token = signToken(newAdmin, state.adminSecurity.sessionTtlHours);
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

    if (hasEnvAdmin()) {
      const envAdmin = getEnvAdminUser();
      const envPassword = process.env.FERROPROXY_ADMIN_PASSWORD || '';
      if (cleanEmail === envAdmin.email && timingSafeStringEqual(cleanPassword, envPassword)) {
        resetAuthRateLimit(clientIp);
        envAdmin.lastLoginAt = nowStamp();
        appendAudit(envAdmin.email, clientIp, 'Angemeldet (Env-Admin)', 'Sicherheit', envAdmin.email);
        const token = signToken(envAdmin, state.adminSecurity.sessionTtlHours);
        res.json({ token, user: envAdmin, clientIp, state });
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

    resetAuthRateLimit(clientIp);
    user.lastLoginAt = nowStamp();
    appendAudit(user.email, clientIp, 'Admin angemeldet', 'Sicherheit', user.email);
    const token = signToken(user, state.adminSecurity.sessionTtlHours);
    res.json({ token, user, clientIp, state });
  });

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
    res.json({ user: req.authUser, clientIp: req.clientIpNormalized, state });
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

    const nextUser: AdminUser = {
      id: exists ? exists.id : body.id || `usr-${Date.now()}`,
      name: cleanName,
      email: cleanEmail,
      enabled: body.enabled !== false,
      allowedIps: cleanAllowedIps,
      createdAt: exists ? exists.createdAt : new Date().toISOString().slice(0, 10),
      lastLoginAt: exists?.lastLoginAt,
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

  app.delete('/api/v1/users/:id', requireAdminAuth, (req: AuthedRequest, res: Response) => {
    const { id } = req.params;
    if (req.authUser?.id === id) {
      res.status(400).json({ error: 'Das aktuell angemeldete Admin-Konto kann nicht selbst gelöscht werden.' });
      return;
    }
    const target = state.users.find((u) => u.id === id);
    state.users = state.users.filter((u) => u.id !== id);
    passwordStore.delete(id);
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
    };
    appendAudit(
      req.authUser!.email,
      clientIp,
      'Admin-IP-Sicherheit aktualisiert',
      'Sicherheit',
      state.adminSecurity.enforceIpAllowlist
        ? `Aktiv (${cleanCidrs.length} CIDR-Regeln)`
        : 'Allowlist deaktiviert'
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

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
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

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`FerroProxy Server läuft auf http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fehler beim Starten des Servers:', err);
  process.exit(1);
});

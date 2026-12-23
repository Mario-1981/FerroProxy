import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import type { AccessList, AccessSsoConfig } from '../src/types/proxy.ts';

interface OidcDiscoveryDoc {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint?: string;
  jwks_uri: string;
  fetchedAt: number;
}

interface JwkEntry {
  kid?: string;
  kty: string;
  alg?: string;
  use?: string;
  n?: string;
  e?: string;
  crv?: string;
  x?: string;
  y?: string;
  pub?: string; // RFC 9964 AKP (Algorithm Key Pair) raw public key for ML-DSA-44/65/87
}

interface PendingOidcFlow {
  aclId: string;
  host: string;
  codeVerifier: string;
  nonce: string;
  returnTo: string;
  expiresAt: number;
}

interface OidcSessionPayload {
  aclId: string;
  host: string;
  sub: string;
  user: string;
  email: string;
  name: string;
  groups: string[];
  exp: number;
}

export type SsoEvalOutcome =
  | {
      action: 'allow';
      injectHeaders: Record<string, string>;
      stripHeaders: string[];
    }
  | {
      action: 'redirect';
      location: string;
      setCookie?: string;
    }
  | {
      action: 'deny';
      statusCode: 401 | 403 | 502;
      body: string;
    };

const DEFAULT_STRIP_HEADERS = [
  'remote-user',
  'remote-email',
  'remote-name',
  'remote-groups',
  'x-forwarded-user',
  'x-forwarded-email',
  'x-forwarded-groups',
  'x-auth-request-user',
  'x-auth-request-email',
  'x-auth-request-groups',
  'x-authentik-username',
  'x-authentik-email',
  'x-authentik-groups',
];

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
  // IPv6 link-local fe80::/10 (fe80..febf)
  if (/^fe[89ab][0-9a-f]:/i.test(ip)) return true;
  return false;
}

function isSafeEndpointUrl(rawUrl: string): boolean {
  try {
    const trimmed = rawUrl.trim();
    if (!trimmed || /[\r\n\0]/.test(trimmed)) return false;
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    if (parsed.username || parsed.password) return false;
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    // Block cloud metadata & link-local addresses while allowing Docker/LAN SSO containers (authelia, authentik, keycloak, pocket-id)
    if (
      !host ||
      host === 'metadata' ||
      host === 'metadata.internal' ||
      host === 'metadata.google.internal' ||
      isBlockedMetadataOrLinkLocalIp(host)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

async function assertSafeResolvedEndpoint(rawUrl: string): Promise<void> {
  if (!isSafeEndpointUrl(rawUrl)) {
    throw new Error('Endpunkt-URL ist nicht zulässig (Link-Local / Metadaten-Adresse blockiert).');
  }
  const parsed = new URL(rawUrl.trim());
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIP(host) !== 0) {
    if (isBlockedMetadataOrLinkLocalIp(host)) {
      throw new Error('Endpunkt-IP ist nicht zulässig (Link-Local / Metadaten-Adresse blockiert).');
    }
    return;
  }
  try {
    const resolved = await dns.lookup(host, { all: true, verbatim: true });
    for (const entry of resolved) {
      if (isBlockedMetadataOrLinkLocalIp(entry.address)) {
        throw new Error('Endpunkt-Hostname löst auf eine gesperrte Link-Local- oder Metadaten-IP auf.');
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes('gesperrte')) {
      throw err;
    }
    // Let fetch report DNS/network errors cleanly if host cannot be resolved
  }
}

function isValidHeaderName(name: string): boolean {
  return /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/.test(name);
}

function isValidHeaderValue(value: string): boolean {
  return !/[\r\n\0]/.test(value) && value.length <= 32768;
}

function parseCookies(cookieHeader: string | undefined): Map<string, string> {
  const out = new Map<string, string>();
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out.set(k, v);
  }
  return out;
}

function sanitizeRelativeReturnTo(raw: string | null | undefined): string {
  if (!raw) return '/';
  const cleaned = raw.replace(/[\r\n\0]/g, '');
  if (!cleaned.startsWith('/') || cleaned.startsWith('//') || cleaned.startsWith('/\\')) {
    return '/';
  }
  return cleaned;
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function matchesAllowedUsers(allowedUsers: string[], identities: string[]): boolean {
  if (allowedUsers.length === 0) return true;
  const normalizedIds = identities
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  for (const rawRule of allowedUsers) {
    const rule = rawRule.trim().toLowerCase();
    if (!rule) continue;
    if (rule.startsWith('group:')) {
      const grp = rule.slice(6).trim();
      if (grp && normalizedIds.includes(`group:${grp}`)) return true;
    } else if (rule.startsWith('*@')) {
      const suffix = rule.slice(1);
      if (normalizedIds.some((id) => id.endsWith(suffix))) return true;
    } else if (normalizedIds.includes(rule)) {
      return true;
    }
  }
  return false;
}

const ML_DSA_SPECS = {
  'ML-DSA-44': { verifier: ml_dsa44, pubBytes: 1312, sigBytes: 2420 },
  'ML-DSA-65': { verifier: ml_dsa65, pubBytes: 1952, sigBytes: 3309 },
  'ML-DSA-87': { verifier: ml_dsa87, pubBytes: 2592, sigBytes: 4627 },
} as const;

type MlDsaAlg = keyof typeof ML_DSA_SPECS;

function isMlDsaAlg(alg: string): alg is MlDsaAlg {
  return alg === 'ML-DSA-44' || alg === 'ML-DSA-65' || alg === 'ML-DSA-87';
}

function verifyMlDsaWithJwk(
  alg: MlDsaAlg,
  jwk: JwkEntry,
  signingInput: Uint8Array,
  signature: Uint8Array
): boolean {
  const spec = ML_DSA_SPECS[alg];
  if (signature.length !== spec.sigBytes) return false;
  // RFC 9964 uses kty: "AKP" + "pub"; allow "OKP" + "x" only when jwk.alg explicitly matches
  const isAkp = jwk.kty === 'AKP';
  const isTaggedOkp = jwk.kty === 'OKP' && jwk.alg === alg;
  if (!isAkp && !isTaggedOkp) return false;
  const rawPubB64 = typeof jwk.pub === 'string' && jwk.pub ? jwk.pub : isTaggedOkp ? jwk.x : undefined;
  if (!rawPubB64) return false;
  const pubKeyBytes = new Uint8Array(Buffer.from(rawPubB64, 'base64url'));
  if (pubKeyBytes.length !== spec.pubBytes) return false;
  return spec.verifier.verify(signature, signingInput, pubKeyBytes);
}

function verifyJwtWithJwk(
  jwtToken: string,
  jwks: JwkEntry[]
): { header: Record<string, unknown>; payload: Record<string, unknown> } {
  const parts = jwtToken.split('.');
  if (parts.length !== 3) {
    throw new Error('Ungültiges OIDC ID-Token-Format.');
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')) as Record<string, unknown>;
  const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as Record<string, unknown>;
  const alg = String(header.alg || '').trim();
  if (!alg || alg.toLowerCase() === 'none') {
    throw new Error('Unsignierte oder ungültige OIDC ID-Tokens werden nicht akzeptiert.');
  }
  const kid = typeof header.kid === 'string' ? header.kid : undefined;

  const candidates = kid ? jwks.filter((k) => k.kid === kid) : jwks;
  const keysToTry = candidates.length > 0 ? candidates : jwks;
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
  const signature = Buffer.from(sigB64, 'base64url');

  for (const jwk of keysToTry) {
    try {
      // Never accept encryption keys or mismatched JWK algorithm bindings
      if (jwk.use && jwk.use !== 'sig') continue;
      if (jwk.alg && jwk.alg !== alg) continue;

      let verified = false;
      if (isMlDsaAlg(alg)) {
        verified = verifyMlDsaWithJwk(
          alg,
          jwk,
          new Uint8Array(signingInput.buffer, signingInput.byteOffset, signingInput.byteLength),
          new Uint8Array(signature.buffer, signature.byteOffset, signature.byteLength)
        );
      } else {
        const keyObj = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
        if (alg === 'RS256' || alg === 'RS384' || alg === 'RS512') {
          const hashAlg = alg === 'RS256' ? 'sha256' : alg === 'RS384' ? 'sha384' : 'sha512';
          verified = crypto.verify(hashAlg, signingInput, keyObj, signature);
        } else if (alg === 'PS256' || alg === 'PS384' || alg === 'PS512') {
          const hashAlg = alg === 'PS256' ? 'sha256' : alg === 'PS384' ? 'sha384' : 'sha512';
          verified = crypto.verify(
            hashAlg,
            signingInput,
            { key: keyObj, padding: crypto.constants.RSA_PKCS1_PSS_PADDING },
            signature
          );
        } else if (alg === 'ES256' || alg === 'ES384' || alg === 'ES512') {
          const hashAlg = alg === 'ES256' ? 'sha256' : alg === 'ES384' ? 'sha384' : 'sha512';
          verified = crypto.verify(
            hashAlg,
            signingInput,
            { key: keyObj, dsaEncoding: 'ieee-p1363' },
            signature
          );
        } else if (alg === 'EdDSA') {
          verified = crypto.verify(null, signingInput, keyObj, signature);
        }
      }
      if (verified) {
        return { header, payload };
      }
    } catch {
      // Try next key in JWKS
    }
  }
  throw new Error('Kryptografische Signaturprüfung des OIDC ID-Tokens fehlgeschlagen.');
}

export class SsoService {
  private readonly sessionSecret: Buffer;
  private readonly resolveOidcClientSecret?: (aclId: string) => string | null;
  private discoveryCache = new Map<string, OidcDiscoveryDoc>();
  private jwksCache = new Map<string, { keys: JwkEntry[]; fetchedAt: number }>();
  private pendingFlows = new Map<string, PendingOidcFlow>();

  constructor(secretSeed?: string, resolveOidcClientSecret?: (aclId: string) => string | null) {
    this.sessionSecret = secretSeed
      ? crypto.createHash('sha256').update(`ferroproxy-sso:${secretSeed}`).digest()
      : crypto.randomBytes(32);
    this.resolveOidcClientSecret = resolveOidcClientSecret;
  }

  private sign(data: string): string {
    return crypto.createHmac('sha256', this.sessionSecret).update(data).digest('base64url');
  }

  private cookieNameForAcl(aclId: string): string {
    const hash = crypto.createHash('sha256').update(aclId).digest('hex').slice(0, 10);
    return `__ferroproxy_oidc_${hash}`;
  }

  private createSessionCookie(payload: OidcSessionPayload, isTls: boolean): string {
    const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const token = `${encoded}.${this.sign(`oidc:${encoded}`)}`;
    const maxAge = Math.max(60, Math.floor((payload.exp - Date.now()) / 1000));
    const secureFlag = isTls ? '; Secure' : '';
    return `${this.cookieNameForAcl(payload.aclId)}=${token}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secureFlag}`;
  }

  private readSessionCookie(
    cookieHeader: string | undefined,
    aclId: string,
    host: string
  ): OidcSessionPayload | null {
    const cookies = parseCookies(cookieHeader);
    const raw = cookies.get(this.cookieNameForAcl(aclId));
    if (!raw) return null;
    const parts = raw.split('.');
    if (parts.length !== 2) return null;
    const [encoded, sig] = parts;
    if (!timingSafeEqualStr(sig, this.sign(`oidc:${encoded}`))) return null;
    try {
      const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as OidcSessionPayload;
      if (parsed.aclId !== aclId || parsed.host !== host.toLowerCase()) return null;
      if (!parsed.exp || parsed.exp <= Date.now()) return null;
      return parsed;
    } catch {
      return null;
    }
  }

  private getStripHeaderList(sso: AccessSsoConfig): string[] {
    if (!sso.stripIncomingHeaders) return [];
    const set = new Set<string>(DEFAULT_STRIP_HEADERS);
    for (const h of sso.copyHeaders || []) {
      const lower = h.trim().toLowerCase();
      if (lower) set.add(lower);
    }
    return [...set];
  }

  // =========================================================================
  // 1. Live Forward-Auth (Authelia / Authentik / OAuth2-Proxy / Custom)
  // =========================================================================
  public async evaluateForwardAuth(params: {
    acl: AccessList;
    clientIp: string;
    host: string;
    hostHeader: string;
    method: string;
    rawUrl: string;
    isTls: boolean;
    cookieHeader: string | undefined;
    authorizationHeader: string | undefined;
    acceptHeader: string | undefined;
  }): Promise<SsoEvalOutcome> {
    const sso = params.acl.sso;
    if (!sso || !isSafeEndpointUrl(sso.verifyUrl)) {
      return {
        action: 'deny',
        statusCode: 502,
        body: '502 Bad Gateway — Forward-Auth Verify-URL ist nicht gültig konfiguriert.',
      };
    }

    const proto = params.isTls ? 'https' : 'http';
    const originalUrl = `${proto}://${params.hostHeader || params.host}${params.rawUrl}`;
    const stripHeaders = this.getStripHeaderList(sso);

    const reqHeaders: Record<string, string> = {
      'X-Forwarded-Method': params.method,
      'X-Forwarded-Proto': proto,
      'X-Forwarded-Host': params.hostHeader || params.host,
      'X-Forwarded-Uri': params.rawUrl,
      'X-Forwarded-For': params.clientIp,
      'X-Real-IP': params.clientIp,
      'User-Agent': 'FerroProxy-ForwardAuth/1.0',
    };
    if (params.cookieHeader) reqHeaders.Cookie = params.cookieHeader;
    if (params.authorizationHeader) reqHeaders.Authorization = params.authorizationHeader;

    try {
      await assertSafeResolvedEndpoint(sso.verifyUrl);
      const authRes = await fetch(sso.verifyUrl, {
        method: 'GET',
        headers: reqHeaders,
        redirect: 'manual',
        signal: AbortSignal.timeout(5000),
      });

      if (authRes.status >= 200 && authRes.status < 300) {
        const injectHeaders: Record<string, string> = {};
        const identities: string[] = [];

        const headersToCopy =
          sso.copyHeaders && sso.copyHeaders.length > 0
            ? sso.copyHeaders
            : ['Remote-User', 'Remote-Email', 'Remote-Groups', 'Remote-Name'];

        for (const hName of headersToCopy) {
          const cleanName = hName.trim();
          if (!isValidHeaderName(cleanName)) continue;
          const val = authRes.headers.get(cleanName);
          if (val !== null && isValidHeaderValue(val)) {
            injectHeaders[cleanName] = val;
          }
        }

        // Collect identity claims for allowedUsers filtering
        for (const key of [
          'remote-user',
          'remote-email',
          'x-forwarded-user',
          'x-auth-request-user',
          'x-auth-request-email',
          'x-authentik-username',
          'x-authentik-email',
        ]) {
          const val = authRes.headers.get(key);
          if (val) identities.push(val.trim());
        }
        for (const key of ['remote-groups', 'x-auth-request-groups', 'x-authentik-groups', 'x-forwarded-groups']) {
          const val = authRes.headers.get(key);
          if (val) {
            for (const grp of val.split(/[,;|]+/)) {
              if (grp.trim()) identities.push(`group:${grp.trim()}`);
            }
          }
        }

        if (!matchesAllowedUsers(sso.allowedUsers || [], identities)) {
          return {
            action: 'deny',
            statusCode: 403,
            body: '403 Forbidden — Authentifiziertes Konto ist in dieser Zugriffsliste nicht freigegeben.',
          };
        }

        return { action: 'allow', injectHeaders, stripHeaders };
      }

      // Redirect browser clients to sign-in portal on 401/302
      const acceptsHtml = (params.acceptHeader || '').includes('text/html');
      const upstreamLocation = authRes.headers.get('location');
      if (authRes.status >= 300 && authRes.status < 400 && upstreamLocation && !/[\r\n\0]/.test(upstreamLocation)) {
        try {
          const parsedLoc = new URL(upstreamLocation);
          if (parsedLoc.protocol === 'http:' || parsedLoc.protocol === 'https:') {
            return { action: 'redirect', location: parsedLoc.toString() };
          }
        } catch {
          // ignore malformed location
        }
      }

      if (acceptsHtml && sso.signInUrl && isSafeEndpointUrl(sso.signInUrl)) {
        const encodedOriginal = encodeURIComponent(originalUrl);
        let signInTarget = sso.signInUrl.trim();
        if (signInTarget.includes('{url}') || signInTarget.includes('{rd}')) {
          signInTarget = signInTarget
            .replace(/\{url\}/g, encodedOriginal)
            .replace(/\{rd\}/g, encodedOriginal);
        } else {
          const sep = signInTarget.includes('?') ? '&' : '?';
          signInTarget = `${signInTarget}${sep}rd=${encodedOriginal}`;
        }
        return { action: 'redirect', location: signInTarget };
      }

      return {
        action: 'deny',
        statusCode: authRes.status === 403 ? 403 : 401,
        body: authRes.status === 403 ? '403 Forbidden — Forward-Auth denied' : '401 Unauthorized — SSO required',
      };
    } catch {
      return {
        action: 'deny',
        statusCode: 502,
        body: '502 Bad Gateway — Forward-Auth-Dienst nicht erreichbar.',
      };
    }
  }

  // =========================================================================
  // 2. Live OpenID Connect (OIDC) Authorization Code + PKCE + JWKS Flow
  // =========================================================================
  private async getDiscovery(issuerUrl: string): Promise<OidcDiscoveryDoc> {
    const cleanIssuer = issuerUrl.trim().replace(/\/+$/, '');
    if (!isSafeEndpointUrl(cleanIssuer)) {
      throw new Error('Ungültige OIDC Issuer-URL.');
    }
    const cached = this.discoveryCache.get(cleanIssuer);
    if (cached && Date.now() - cached.fetchedAt < 15 * 60 * 1000) {
      return cached;
    }
    const url = `${cleanIssuer}/.well-known/openid-configuration`;
    await assertSafeResolvedEndpoint(url);
    const res = await fetch(url, {
      headers: { Accept: 'application/json', 'User-Agent': 'FerroProxy-OIDC/1.0' },
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      throw new Error(`OIDC Discovery fehlgeschlagen (HTTP ${res.status}).`);
    }
    const json = (await res.json()) as Partial<OidcDiscoveryDoc>;
    if (!json.authorization_endpoint || !json.token_endpoint || !json.jwks_uri) {
      throw new Error('OIDC Discovery-Dokument unvollständig.');
    }
    if (
      !isSafeEndpointUrl(json.authorization_endpoint) ||
      !isSafeEndpointUrl(json.token_endpoint) ||
      !isSafeEndpointUrl(json.jwks_uri) ||
      (json.userinfo_endpoint && !isSafeEndpointUrl(json.userinfo_endpoint))
    ) {
      throw new Error('OIDC Endpunkte sind nicht zulässig.');
    }
    const doc: OidcDiscoveryDoc = {
      issuer: json.issuer || cleanIssuer,
      authorization_endpoint: json.authorization_endpoint,
      token_endpoint: json.token_endpoint,
      userinfo_endpoint: json.userinfo_endpoint,
      jwks_uri: json.jwks_uri,
      fetchedAt: Date.now(),
    };
    this.discoveryCache.set(cleanIssuer, doc);
    return doc;
  }

  private async getJwks(jwksUri: string, forceRefresh = false): Promise<JwkEntry[]> {
    const cached = this.jwksCache.get(jwksUri);
    if (!forceRefresh && cached && Date.now() - cached.fetchedAt < 15 * 60 * 1000) {
      return cached.keys;
    }
    await assertSafeResolvedEndpoint(jwksUri);
    const res = await fetch(jwksUri, {
      headers: { Accept: 'application/json', 'User-Agent': 'FerroProxy-OIDC/1.0' },
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      throw new Error(`OIDC JWKS Abruf fehlgeschlagen (HTTP ${res.status}).`);
    }
    const json = (await res.json()) as { keys?: JwkEntry[] };
    const keys = Array.isArray(json.keys) ? json.keys : [];
    this.jwksCache.set(jwksUri, { keys, fetchedAt: Date.now() });
    return keys;
  }

  private prunePendingFlows(): void {
    const now = Date.now();
    for (const [k, v] of this.pendingFlows.entries()) {
      if (v.expiresAt <= now) this.pendingFlows.delete(k);
    }
  }

  public async evaluateOidc(params: {
    acl: AccessList;
    host: string;
    hostHeader: string;
    pathname: string;
    rawUrl: string;
    isTls: boolean;
    cookieHeader: string | undefined;
    acceptHeader: string | undefined;
  }): Promise<SsoEvalOutcome> {
    const sso = params.acl.sso;
    if (!sso || !sso.issuerUrl || !sso.clientId) {
      return {
        action: 'deny',
        statusCode: 502,
        body: '502 Bad Gateway — OIDC Issuer-URL oder Client-ID fehlt.',
      };
    }

    const callbackPath = (sso.callbackPath || '/_ferroproxy/oidc/callback').trim();
    const stripHeaders = this.getStripHeaderList(sso);
    const proto = params.isTls ? 'https' : 'http';
    const redirectUri = `${proto}://${params.hostHeader || params.host}${callbackPath}`;

    // Logout route
    if (params.pathname === `${callbackPath}/logout`) {
      const secureFlag = params.isTls ? '; Secure' : '';
      return {
        action: 'redirect',
        location: '/',
        setCookie: `${this.cookieNameForAcl(params.acl.id)}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${secureFlag}`,
      };
    }

    // OIDC Callback handling
    if (params.pathname === callbackPath) {
      return this.handleOidcCallback({
        acl: params.acl,
        sso,
        host: params.host,
        rawUrl: params.rawUrl,
        redirectUri,
        isTls: params.isTls,
      });
    }

    // Check existing signed OIDC session cookie
    const session = this.readSessionCookie(params.cookieHeader, params.acl.id, params.host);
    if (session) {
      const identities = [
        session.user,
        session.email,
        session.sub,
        ...session.groups.map((g) => `group:${g}`),
      ];
      if (!matchesAllowedUsers(sso.allowedUsers || [], identities)) {
        return {
          action: 'deny',
          statusCode: 403,
          body: '403 Forbidden — OIDC-Konto nicht in der Zugriffsliste berechtigt.',
        };
      }

      const injectHeaders: Record<string, string> = {};
      const mapDefaults: Record<string, string> = {
        'remote-user': session.user,
        'remote-email': session.email,
        'remote-name': session.name,
        'remote-groups': session.groups.join(','),
        'x-forwarded-user': session.user,
        'x-forwarded-email': session.email,
        'x-forwarded-groups': session.groups.join(','),
      };
      const headersToCopy =
        sso.copyHeaders && sso.copyHeaders.length > 0
          ? sso.copyHeaders
          : ['Remote-User', 'Remote-Email', 'Remote-Groups'];
      for (const hName of headersToCopy) {
        const clean = hName.trim();
        const val = mapDefaults[clean.toLowerCase()];
        if (clean && val && isValidHeaderName(clean) && isValidHeaderValue(val)) {
          injectHeaders[clean] = val;
        }
      }
      return { action: 'allow', injectHeaders, stripHeaders };
    }

    // Non-browser API requests without session get 401
    const acceptsHtml = (params.acceptHeader || '').includes('text/html');
    if (!acceptsHtml) {
      return { action: 'deny', statusCode: 401, body: '401 Unauthorized — OIDC session required' };
    }

    // Initiate Authorization Code + PKCE redirect
    try {
      this.prunePendingFlows();
      const discovery = await this.getDiscovery(sso.issuerUrl);
      const state = crypto.randomBytes(24).toString('base64url');
      const nonce = crypto.randomBytes(24).toString('base64url');
      const codeVerifier = crypto.randomBytes(32).toString('base64url');
      const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');

      this.pendingFlows.set(state, {
        aclId: params.acl.id,
        host: params.host.toLowerCase(),
        codeVerifier,
        nonce,
        returnTo: sanitizeRelativeReturnTo(params.rawUrl),
        expiresAt: Date.now() + 10 * 60 * 1000,
      });

      const scopes = (sso.scopes && sso.scopes.length > 0 ? sso.scopes : ['openid', 'profile', 'email']).join(' ');
      const authUrl = new URL(discovery.authorization_endpoint);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('client_id', sso.clientId);
      authUrl.searchParams.set('redirect_uri', redirectUri);
      authUrl.searchParams.set('scope', scopes);
      authUrl.searchParams.set('state', state);
      authUrl.searchParams.set('nonce', nonce);
      authUrl.searchParams.set('code_challenge', codeChallenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');

      return { action: 'redirect', location: authUrl.toString() };
    } catch (err) {
      return {
        action: 'deny',
        statusCode: 502,
        body: `502 Bad Gateway — OIDC-Anmeldung konnte nicht gestartet werden: ${
          err instanceof Error ? err.message : 'Unbekannter Fehler'
        }`,
      };
    }
  }

  private async handleOidcCallback(params: {
    acl: AccessList;
    sso: AccessSsoConfig;
    host: string;
    rawUrl: string;
    redirectUri: string;
    isTls: boolean;
  }): Promise<SsoEvalOutcome> {
    let sp: URLSearchParams;
    try {
      sp = new URL(params.rawUrl, 'http://ferroproxy.local').searchParams;
    } catch {
      return { action: 'deny', statusCode: 401, body: '401 Unauthorized — Ungültiger OIDC Callback.' };
    }

    const oauthErr = sp.get('error');
    if (oauthErr) {
      return {
        action: 'deny',
        statusCode: 403,
        body: `403 Forbidden — OIDC-Provider meldete Fehler: ${oauthErr.slice(0, 64)}`,
      };
    }

    const code = sp.get('code') || '';
    const stateParam = sp.get('state') || '';
    const pending = this.pendingFlows.get(stateParam);
    this.pendingFlows.delete(stateParam);

    if (
      !code ||
      !pending ||
      pending.expiresAt <= Date.now() ||
      pending.aclId !== params.acl.id ||
      pending.host !== params.host.toLowerCase()
    ) {
      return { action: 'deny', statusCode: 401, body: '401 Unauthorized — OIDC State ungültig oder abgelaufen.' };
    }

    try {
      const discovery = await this.getDiscovery(params.sso.issuerUrl!);
      const storedSecret = this.resolveOidcClientSecret?.(params.acl.id)?.trim() || '';
      const secretEnv = (params.sso.clientSecretEnv || '').trim();
      const envSecret =
        /^[A-Z][A-Z0-9_]*$/.test(secretEnv) && process.env[secretEnv] ? process.env[secretEnv]!.trim() : '';
      const clientSecret = storedSecret || envSecret;

      const form = new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: params.redirectUri,
        client_id: params.sso.clientId!,
        code_verifier: pending.codeVerifier,
      });
      if (clientSecret) {
        form.set('client_secret', clientSecret);
      }

      await assertSafeResolvedEndpoint(discovery.token_endpoint);
      const tokenRes = await fetch(discovery.token_endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          'User-Agent': 'FerroProxy-OIDC/1.0',
        },
        body: form.toString(),
        redirect: 'error',
        signal: AbortSignal.timeout(8000),
      });

      if (!tokenRes.ok) {
        return {
          action: 'deny',
          statusCode: 401,
          body: `401 Unauthorized — OIDC Token-Austausch fehlgeschlagen (HTTP ${tokenRes.status}).`,
        };
      }

      const tokenJson = (await tokenRes.json()) as {
        id_token?: string;
        access_token?: string;
      };
      if (!tokenJson.id_token) {
        return { action: 'deny', statusCode: 401, body: '401 Unauthorized — Kein OIDC ID-Token erhalten.' };
      }

      let jwks = await this.getJwks(discovery.jwks_uri, false);
      let verified: { header: Record<string, unknown>; payload: Record<string, unknown> };
      try {
        verified = verifyJwtWithJwk(tokenJson.id_token, jwks);
      } catch {
        // Retry once after refreshing JWKS (in case of provider key rotation)
        jwks = await this.getJwks(discovery.jwks_uri, true);
        verified = verifyJwtWithJwk(tokenJson.id_token, jwks);
      }

      const claims = verified.payload;
      const nowSec = Math.floor(Date.now() / 1000);
      if (typeof claims.exp !== 'number' || claims.exp < nowSec - 30) {
        return { action: 'deny', statusCode: 401, body: '401 Unauthorized — OIDC ID-Token abgelaufen.' };
      }
      if (typeof claims.nbf === 'number' && claims.nbf > nowSec + 60) {
        return { action: 'deny', statusCode: 401, body: '401 Unauthorized — OIDC ID-Token noch nicht gültig.' };
      }
      const issNorm = String(claims.iss || '').replace(/\/+$/, '');
      const expectedIss = discovery.issuer.replace(/\/+$/, '');
      if (issNorm !== expectedIss) {
        return { action: 'deny', statusCode: 401, body: '401 Unauthorized — OIDC Issuer stimmt nicht überein.' };
      }
      const aud = claims.aud;
      const audOk = Array.isArray(aud) ? aud.includes(params.sso.clientId!) : aud === params.sso.clientId!;
      if (!audOk) {
        return { action: 'deny', statusCode: 401, body: '401 Unauthorized — OIDC Audience stimmt nicht überein.' };
      }
      if (!claims.nonce || !timingSafeEqualStr(String(claims.nonce), pending.nonce)) {
        return { action: 'deny', statusCode: 401, body: '401 Unauthorized — OIDC Nonce stimmt nicht überein.' };
      }

      // Optionally enrich claims from userinfo_endpoint if email/groups missing
      let mergedClaims: Record<string, unknown> = { ...claims };
      if (
        tokenJson.access_token &&
        discovery.userinfo_endpoint &&
        isSafeEndpointUrl(discovery.userinfo_endpoint) &&
        (!claims.email || !claims.groups)
      ) {
        try {
          await assertSafeResolvedEndpoint(discovery.userinfo_endpoint);
          const uiRes = await fetch(discovery.userinfo_endpoint, {
            headers: {
              Authorization: `Bearer ${tokenJson.access_token}`,
              Accept: 'application/json',
            },
            redirect: 'error',
            signal: AbortSignal.timeout(4000),
          });
          if (uiRes.ok) {
            const uiJson = (await uiRes.json()) as Record<string, unknown>;
            mergedClaims = { ...uiJson, ...claims };
          }
        } catch {
          // Proceed with verified ID token claims
        }
      }

      const sub = String(mergedClaims.sub || '');
      const email = String(mergedClaims.email || '');
      const user = String(mergedClaims.preferred_username || email || sub);
      const name = String(mergedClaims.name || user);
      const rawGroups = mergedClaims.groups;
      const groups = Array.isArray(rawGroups)
        ? rawGroups.map((g) => String(g).trim()).filter(Boolean)
        : typeof rawGroups === 'string'
          ? rawGroups.split(/[,;\s]+/).filter(Boolean)
          : [];

      const identities = [user, email, sub, ...groups.map((g) => `group:${g}`)];
      if (!matchesAllowedUsers(params.sso.allowedUsers || [], identities)) {
        return {
          action: 'deny',
          statusCode: 403,
          body: '403 Forbidden — OIDC-Konto ist in dieser Zugriffsliste nicht zugelassen.',
        };
      }

      const setCookie = this.createSessionCookie(
        {
          aclId: params.acl.id,
          host: params.host.toLowerCase(),
          sub,
          user,
          email,
          name,
          groups,
          exp: Date.now() + 8 * 3600_000,
        },
        params.isTls
      );

      return {
        action: 'redirect',
        location: pending.returnTo,
        setCookie,
      };
    } catch (err) {
      return {
        action: 'deny',
        statusCode: 502,
        body: `502 Bad Gateway — OIDC-Verifizierung fehlgeschlagen: ${
          err instanceof Error ? err.message : 'Unbekannter Fehler'
        }`,
      };
    }
  }

  public async discoverOidc(issuerUrl: string): Promise<{
    issuer: string;
    authorization_endpoint: string;
    token_endpoint: string;
    userinfo_endpoint?: string;
    jwks_uri: string;
  }> {
    const doc = await this.getDiscovery(issuerUrl);
    return {
      issuer: doc.issuer,
      authorization_endpoint: doc.authorization_endpoint,
      token_endpoint: doc.token_endpoint,
      userinfo_endpoint: doc.userinfo_endpoint,
      jwks_uri: doc.jwks_uri,
    };
  }

  public async exchangeAndVerifyOidcCode(params: {
    issuerUrl: string;
    clientId: string;
    clientSecret?: string;
    code: string;
    redirectUri: string;
    codeVerifier: string;
    expectedNonce: string;
    groupsClaim?: string;
  }): Promise<{
    sub: string;
    email: string;
    user: string;
    name: string;
    groups: string[];
    claims: Record<string, unknown>;
  }> {
    const discovery = await this.getDiscovery(params.issuerUrl);
    const form = new URLSearchParams({
      grant_type: 'authorization_code',
      code: params.code,
      redirect_uri: params.redirectUri,
      client_id: params.clientId,
      code_verifier: params.codeVerifier,
    });
    if (params.clientSecret && params.clientSecret.trim()) {
      form.set('client_secret', params.clientSecret.trim());
    }

    await assertSafeResolvedEndpoint(discovery.token_endpoint);
    const tokenRes = await fetch(discovery.token_endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
        'User-Agent': 'FerroProxy-Admin-OIDC/1.0',
      },
      body: form.toString(),
      redirect: 'error',
      signal: AbortSignal.timeout(8000),
    });

    if (!tokenRes.ok) {
      throw new Error(`OIDC Token-Austausch fehlgeschlagen (HTTP ${tokenRes.status}).`);
    }

    const tokenJson = (await tokenRes.json()) as {
      id_token?: string;
      access_token?: string;
    };
    if (!tokenJson.id_token) {
      throw new Error('Kein OIDC ID-Token vom Identity Provider erhalten.');
    }

    let jwks = await this.getJwks(discovery.jwks_uri, false);
    let verified: { header: Record<string, unknown>; payload: Record<string, unknown> };
    try {
      verified = verifyJwtWithJwk(tokenJson.id_token, jwks);
    } catch {
      jwks = await this.getJwks(discovery.jwks_uri, true);
      verified = verifyJwtWithJwk(tokenJson.id_token, jwks);
    }

    const claims = verified.payload;
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof claims.exp !== 'number' || claims.exp < nowSec - 30) {
      throw new Error('OIDC ID-Token ist abgelaufen.');
    }
    if (typeof claims.nbf === 'number' && claims.nbf > nowSec + 60) {
      throw new Error('OIDC ID-Token ist noch nicht gültig.');
    }
    const issNorm = String(claims.iss || '').replace(/\/+$/, '');
    const expectedIss = discovery.issuer.replace(/\/+$/, '');
    if (issNorm !== expectedIss) {
      throw new Error('OIDC Issuer stimmt nicht überein.');
    }
    const aud = claims.aud;
    const audOk = Array.isArray(aud) ? aud.includes(params.clientId) : aud === params.clientId;
    if (!audOk) {
      throw new Error('OIDC Audience stimmt nicht mit der Client-ID überein.');
    }
    if (!claims.nonce || !timingSafeEqualStr(String(claims.nonce), params.expectedNonce)) {
      throw new Error('OIDC Nonce stimmt nicht überein.');
    }

    const readClaimPath = (obj: Record<string, unknown>, pathStr: string): unknown => {
      const parts = pathStr.split('.').map((p) => p.trim()).filter(Boolean);
      let curr: unknown = obj;
      for (const p of parts) {
        if (!curr || typeof curr !== 'object' || !(p in (curr as Record<string, unknown>))) {
          return undefined;
        }
        curr = (curr as Record<string, unknown>)[p];
      }
      return curr;
    };

    const claimName = (params.groupsClaim || 'groups').trim() || 'groups';
    let mergedClaims: Record<string, unknown> = { ...claims };
    const hasGroupsInIdToken =
      readClaimPath(claims, claimName) !== undefined || claims.groups !== undefined;

    if (
      tokenJson.access_token &&
      discovery.userinfo_endpoint &&
      isSafeEndpointUrl(discovery.userinfo_endpoint) &&
      (!claims.email || !hasGroupsInIdToken)
    ) {
      try {
        await assertSafeResolvedEndpoint(discovery.userinfo_endpoint);
        const uiRes = await fetch(discovery.userinfo_endpoint, {
          headers: {
            Authorization: `Bearer ${tokenJson.access_token}`,
            Accept: 'application/json',
          },
          redirect: 'error',
          signal: AbortSignal.timeout(4000),
        });
        if (uiRes.ok) {
          const uiJson = (await uiRes.json()) as Record<string, unknown>;
          mergedClaims = { ...uiJson, ...claims };
          if (readClaimPath(claims, claimName) === undefined && readClaimPath(uiJson, claimName) !== undefined) {
            mergedClaims[claimName] = readClaimPath(uiJson, claimName);
          }
        }
      } catch {
        // Proceed with verified ID token claims
      }
    }

    const extractGroupsFrom = (val: unknown): string[] => {
      if (Array.isArray(val)) {
        return val.map((g) => String(g).trim()).filter(Boolean);
      }
      if (typeof val === 'string') {
        return val.split(/[,;\s]+/).map((g) => g.trim()).filter(Boolean);
      }
      return [];
    };

    const groupSet = new Set<string>([
      ...extractGroupsFrom(readClaimPath(mergedClaims, claimName)),
      ...extractGroupsFrom(mergedClaims[claimName]),
      ...extractGroupsFrom(mergedClaims.groups),
    ]);

    const sub = String(mergedClaims.sub || '');
    const email = String(mergedClaims.email || '');
    const user = String(mergedClaims.preferred_username || email || sub);
    const name = String(mergedClaims.name || user);

    return {
      sub,
      email,
      user,
      name,
      groups: [...groupSet],
      claims: mergedClaims,
    };
  }
}

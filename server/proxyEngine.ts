import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import http2 from 'node:http2';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import type {
  AccessList,
  ProxyHost,
  ProxyListenerStatus,
  ProxyRuntimeStatus,
  ProxyState,
  RedirectionHost,
  StreamListenerStatus,
  StreamRule,
  WellKnownEntry,
} from '../src/types/proxy.ts';
import type { BotProtectionService } from './botProtectionService.ts';
import type { CrowdSecService } from './crowdsecService.ts';
import type { GeoIpService } from './geoipService.ts';
import type { SsoService } from './ssoService.ts';

export interface CertPemRecord {
  fullchainPem: string;
  privkeyPem: string;
  etag: string;
}

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
]);

const STATIC_ASSET_EXT_RE = /\.(?:js|mjs|css|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|map|json)$/i;
const MAX_CACHE_TOTAL_BYTES = 24 * 1024 * 1024; // 24 MB
const MAX_CACHE_ENTRY_BYTES = 1 * 1024 * 1024; // 1 MB
const MAX_CACHE_ENTRIES = 250;

interface CachedAssetEntry {
  statusCode: number;
  headers: Record<string, string | string[]>;
  body: Buffer;
  expiresAt: number;
  sizeBytes: number;
}

type ProxyRequest = http.IncomingMessage | http2.Http2ServerRequest;
type ProxyResponse = http.ServerResponse | http2.Http2ServerResponse;

const EXPLOIT_PATTERNS = [
  /\.\.[/\\]/,
  /\/etc\/passwd/i,
  /\/proc\/self/i,
  /<script[\s>]/i,
  /union\s+(?:all\s+)?select/i,
  /\/\.(?:env(?:\.[^/?#]*)?|git|svn|hg|htaccess|htpasswd|ds_store)(?:\/|$|\?)/i,
  /\0/,
];

function normalizeIp(raw: string | undefined): string {
  const s = (raw || '127.0.0.1').trim();
  if (s.startsWith('::ffff:')) return s.slice(7);
  return s;
}

function stripIpv6Brackets(host: string): string {
  return host.trim().replace(/^\[|\]$/g, '');
}

function isIpv6UnsupportedError(err: NodeJS.ErrnoException | null | undefined): boolean {
  const code = err?.code;
  return (
    code === 'EAFNOSUPPORT' ||
    code === 'EADDRNOTAVAIL' ||
    code === 'EINVAL' ||
    code === 'EPROTONOSUPPORT'
  );
}

function isSystemBindV6Only(): boolean {
  try {
    return fs.readFileSync('/proc/sys/net/ipv6/bindv6only', 'utf8').trim() === '1';
  } catch {
    return false;
  }
}

function listenNetServerOnce(
  srv: net.Server,
  opts: net.ListenOptions
): Promise<NodeJS.ErrnoException | null> {
  return new Promise((resolve) => {
    const onError = (err: NodeJS.ErrnoException) => {
      resolve(err);
    };
    srv.once('error', onError);
    srv.listen(opts, () => {
      srv.removeListener('error', onError);
      resolve(null);
    });
  });
}

async function bindDualStackServers<T extends net.Server>(
  createServer: () => T,
  port: number,
  label: string
): Promise<{ servers: T[]; mode: 'dual-stack' | 'v4+v6' | 'ipv4-only'; error: string | null }> {
  const attachRuntimeErrorLogger = (srv: T) => {
    srv.on('error', (err) => {
      console.warn(`[FerroProxy] ${label} Fehler:`, err.message);
    });
  };

  if (!isSystemBindV6Only()) {
    const dual = createServer();
    const errDual = await listenNetServerOnce(dual, { port, host: '::', ipv6Only: false });
    if (!errDual) {
      attachRuntimeErrorLogger(dual);
      return { servers: [dual], mode: 'dual-stack', error: null };
    }
    if (!isIpv6UnsupportedError(errDual)) {
      return { servers: [], mode: 'dual-stack', error: formatBindError(port, errDual) };
    }

    // Kernel/Container ohne IPv6 — sauberer Fallback auf IPv4
    const v4 = createServer();
    const errV4 = await listenNetServerOnce(v4, { port, host: '0.0.0.0' });
    if (!errV4) {
      attachRuntimeErrorLogger(v4);
      return { servers: [v4], mode: 'ipv4-only', error: null };
    }
    return { servers: [], mode: 'ipv4-only', error: formatBindError(port, errV4) };
  }

  // Host mit sysctl net.ipv6.bindv6only=1: separate IPv4- und IPv6-Sockets binden
  const v4 = createServer();
  const errV4 = await listenNetServerOnce(v4, { port, host: '0.0.0.0' });
  if (errV4) {
    return { servers: [], mode: 'v4+v6', error: formatBindError(port, errV4) };
  }
  attachRuntimeErrorLogger(v4);

  const v6 = createServer();
  const errV6 = await listenNetServerOnce(v6, { port, host: '::', ipv6Only: true });
  if (!errV6) {
    attachRuntimeErrorLogger(v6);
    return { servers: [v4, v6], mode: 'v4+v6', error: null };
  }
  if (!isIpv6UnsupportedError(errV6)) {
    console.warn(`[FerroProxy] ${label} IPv6-Bind (:::${port}) fehlgeschlagen: ${errV6.message} — laufe weiter auf IPv4`);
  }
  return { servers: [v4], mode: 'ipv4-only', error: null };
}

function parseIpv4(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let out = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    out = ((out << 8) | n) >>> 0;
  }
  return out;
}

function expandIpv6(ip: string): bigint | null {
  const clean = ip.toLowerCase().split('%')[0];
  if (!clean.includes(':')) return null;
  const halves = clean.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return null;
  const groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;
  let result = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    result = (result << 16n) | BigInt(parseInt(g, 16));
  }
  return result;
}

function ipMatchesCidr(ip: string, cidrRaw: string): boolean {
  const trimmed = cidrRaw.trim();
  if (!trimmed) return false;
  if (trimmed === 'all' || trimmed === '*' || trimmed === '0.0.0.0/0' || trimmed === '::/0') {
    return true;
  }
  const [netPart, prefixStr] = trimmed.split('/');
  const v4Ip = parseIpv4(ip);
  const v4Net = parseIpv4(netPart);
  if (v4Ip !== null && v4Net !== null) {
    const prefix = prefixStr === undefined ? 32 : Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
    if (prefix === 0) return true;
    const mask = (0xffffffff << (32 - prefix)) >>> 0;
    return (v4Ip & mask) === (v4Net & mask);
  }
  const v6Ip = expandIpv6(ip);
  const v6Net = expandIpv6(netPart);
  if (v6Ip !== null && v6Net !== null) {
    const prefix = prefixStr === undefined ? 128 : Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false;
    if (prefix === 0) return true;
    const shift = BigInt(128 - prefix);
    return (v6Ip >> shift) === (v6Net >> shift);
  }
  return ip.toLowerCase() === netPart.toLowerCase();
}

function matchDomain(patternRaw: string, hostRaw: string): boolean {
  const pattern = patternRaw.trim().toLowerCase();
  const host = hostRaw.trim().toLowerCase();
  if (!pattern || !host) return false;
  if (pattern === host) return true;
  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(1); // ".example.de"
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return false;
}

function extractApexZone(domainRaw: string): string | null {
  let d = domainRaw.trim().toLowerCase().replace(/\.$/, '');
  if (d.startsWith('*.')) d = d.slice(2);
  if (!d || d === 'localhost' || net.isIP(d)) return null;
  const labels = d.split('.').filter(Boolean);
  if (labels.length < 2) return null;
  return labels.slice(-2).join('.');
}

function hostInKnownZones(state: ProxyState, host: string): boolean {
  const hostLower = host.trim().toLowerCase().replace(/\.$/, '');
  if (!hostLower) return false;
  const zones = new Set<string>();
  const add = (d: string) => {
    const z = extractApexZone(d);
    if (z) zones.add(z);
  };
  for (const h of state.proxyHosts) {
    for (const d of h.domainNames) add(d);
  }
  for (const r of state.redirectionHosts) {
    for (const d of r.domainNames) add(d);
  }
  for (const c of state.certificates) {
    for (const d of c.domainNames) add(d);
  }
  for (const zone of zones) {
    if (hostLower === zone || hostLower.endsWith(`.${zone}`)) {
      return true;
    }
  }
  return false;
}

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const PROXY_MAX_HEADER_SIZE = 65536; // 64 KB Header-Buffer (verhindert 431 / 502 bei großen Post-Quantum ML-DSA-65/87 Bearer-Tokens)

function isValidHeaderName(name: string): boolean {
  return /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}$/.test(name);
}

function isValidHeaderValue(value: string): boolean {
  return !/[\r\n\0]/.test(value) && value.length <= 32768;
}

function sanitizePreservePath(rawUrl: string): string {
  const clean = rawUrl.replace(/[\r\n\0]/g, '');
  const stripped = clean.replace(/^\/+/, '');
  return stripped ? `/${stripped}` : '';
}

function normalizeForwardPathBase(forwardPath: string | undefined): string {
  const cleanBase = (forwardPath || '').trim().replace(/\/+$/, '');
  if (!cleanBase || cleanBase === '/') return '';
  return cleanBase.startsWith('/') ? cleanBase : `/${cleanBase}`;
}

function applyForwardPath(
  forwardPath: string | undefined,
  rawUrl: string,
  mode: ProxyHost['forwardPathMode'] = 'redirect'
): string {
  const safeBase = normalizeForwardPathBase(forwardPath);
  if (!safeBase) return rawUrl || '/';
  const safeRaw = rawUrl.replace(/[\r\n\0]/g, '') || '/';
  const qIdx = safeRaw.indexOf('?');
  const reqPath = qIdx >= 0 ? safeRaw.slice(0, qIdx) : safeRaw;
  const query = qIdx >= 0 ? safeRaw.slice(qIdx) : '';

  if (mode === 'redirect') {
    return safeRaw;
  }

  if (mode === 'root') {
    if (!reqPath || reqPath === '/') {
      return `${safeBase}${query}`;
    }
    return safeRaw;
  }

  // mode === 'prefix': prepend safeBase unless the incoming path already begins with safeBase (prevents /status/status/...)
  if (!reqPath || reqPath === '/') {
    return `${safeBase}${query}`;
  }
  const suffix = reqPath.startsWith('/') ? reqPath : `/${reqPath}`;
  if (suffix === safeBase || suffix.startsWith(`${safeBase}/`)) {
    return `${suffix}${query}`;
  }
  return `${safeBase}${suffix}${query}`;
}

function rewriteUpstreamLocation(
  locationValue: string,
  targetScheme: 'http' | 'https',
  targetHost: string,
  targetPort: number,
  isTls: boolean,
  externalHostHeader: string
): string {
  const trimmed = locationValue.trim();
  if (!trimmed || !externalHostHeader || !/^[a-z0-9._\-\[\]:]+$/i.test(externalHostHeader)) {
    return locationValue;
  }
  if (!/^https?:\/\//i.test(trimmed)) {
    return locationValue;
  }
  try {
    const parsed = new URL(trimmed);
    const parsedScheme = parsed.protocol === 'https:' ? 'https' : 'http';
    const parsedPort = parsed.port ? Number(parsed.port) : parsedScheme === 'https' ? 443 : 80;
    const cleanTargetHost = targetHost.replace(/^\[|\]$/g, '').toLowerCase();
    const parsedHost = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (parsedScheme === targetScheme && parsedHost === cleanTargetHost && parsedPort === targetPort) {
      const extScheme = isTls ? 'https' : 'http';
      const rewritten = `${extScheme}://${externalHostHeader}${parsed.pathname}${parsed.search}${parsed.hash}`;
      if (isValidHeaderValue(rewritten)) {
        return rewritten;
      }
    }
  } catch {
    // Keep original Location header if unparseable
  }
  return locationValue;
}

function extractRawHostHeader(req: ProxyRequest): string {
  const auth = req.headers[':authority'];
  const host = req.headers.host;
  const val = Array.isArray(auth) ? auth[0] : auth || (Array.isArray(host) ? host[0] : host) || '';
  return String(val).trim();
}

function extractHostHeader(req: ProxyRequest): string {
  const raw = extractRawHostHeader(req).toLowerCase();
  if (!raw) return '';
  if (raw.startsWith('[')) {
    const end = raw.indexOf(']');
    return end !== -1 ? raw.slice(0, end + 1) : raw;
  }
  return raw.split(':')[0] || '';
}

function timingSafeTextEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function evaluateAccessListIp(acl: AccessList, clientIp: string): boolean {
  if (acl.clients.length === 0) return true;
  let matched: 'allow' | 'deny' | null = null;
  for (const rule of acl.clients) {
    if (ipMatchesCidr(clientIp, rule.address)) {
      matched = rule.directive;
      if (matched === 'deny') break;
    }
  }
  const hasAllowRules = acl.clients.some((r) => r.directive === 'allow');
  if (matched === 'deny') return false;
  if (matched === 'allow') return true;
  return !hasAllowRules;
}

function checkAccessList(
  acl: AccessList,
  clientIp: string,
  authHeader: string | undefined
): { allowed: boolean; requireBasicAuth: boolean } {
  const ipAllowed = evaluateAccessListIp(acl, clientIp);

  // Evaluate Basic Auth credentials (acl.authUsers)
  const enabledAuthUsers = acl.authMode === 'basic' ? acl.authUsers.filter((u) => u.enabled) : [];
  const hasBasicUsers = enabledAuthUsers.length > 0;
  let basicValid = !hasBasicUsers;
  if (hasBasicUsers && authHeader && authHeader.toLowerCase().startsWith('basic ')) {
    try {
      const decoded = Buffer.from(authHeader.slice(6).trim(), 'base64').toString('utf8');
      const sep = decoded.indexOf(':');
      if (sep !== -1) {
        const user = decoded.slice(0, sep);
        const pass = decoded.slice(sep + 1);
        basicValid = enabledAuthUsers.some((u) => {
          if (!timingSafeTextEqual(u.username, user)) return false;
          if (u.allowedIps.length > 0 && !u.allowedIps.some((cidr) => ipMatchesCidr(clientIp, cidr))) {
            return false;
          }
          const secret = u.password || u.passwordHash;
          return secret ? timingSafeTextEqual(secret, pass) : false;
        });
      }
    } catch {
      basicValid = false;
    }
  }

  if (acl.satisfyAny) {
    if ((acl.clients.length > 0 && ipAllowed) || (hasBasicUsers && basicValid)) {
      return { allowed: true, requireBasicAuth: false };
    }
    return { allowed: false, requireBasicAuth: hasBasicUsers };
  }

  if (!ipAllowed) {
    return { allowed: false, requireBasicAuth: false };
  }
  if (hasBasicUsers && !basicValid) {
    return { allowed: false, requireBasicAuth: true };
  }
  return { allowed: true, requireBasicAuth: false };
}

function matchWellKnown(
  entries: WellKnownEntry[],
  host: string,
  pathname: string,
  bypassOnly: boolean
): WellKnownEntry | null {
  if (!pathname.startsWith('/.well-known/')) return null;
  const subpath = pathname.slice('/.well-known/'.length);
  if (!subpath) return null;

  const matching = entries.filter(
    (e) =>
      e.enabled &&
      e.path === subpath &&
      (!bypassOnly || e.bypassSecurity)
  );
  if (matching.length === 0) return null;

  // Prefer domain-specific match over global (empty domains array)
  const domainSpecific = matching.find(
    (e) => e.domains.length > 0 && e.domains.some((d) => matchDomain(d, host))
  );
  if (domainSpecific) return domainSpecific;
  return matching.find((e) => e.domains.length === 0) || null;
}

function findProxyHost(hosts: ProxyHost[], host: string): ProxyHost | null {
  const enabled = hosts.filter((h) => h.enabled);
  const exact = enabled.find((h) =>
    h.domainNames.some((d) => d.trim().toLowerCase() === host)
  );
  if (exact) return exact;
  return enabled.find((h) => h.domainNames.some((d) => matchDomain(d, host))) || null;
}

function findRedirectionHost(
  redirs: RedirectionHost[],
  host: string
): RedirectionHost | null {
  const enabled = redirs.filter((r) => r.enabled);
  const exact = enabled.find((r) =>
    r.domainNames.some((d) => d.trim().toLowerCase() === host)
  );
  if (exact) return exact;
  return enabled.find((r) => r.domainNames.some((d) => matchDomain(d, host))) || null;
}

function formatBindError(port: number, err: NodeJS.ErrnoException): string {
  if (err.code === 'EADDRINUSE') {
    return `Port ${port} ist bereits durch einen anderen Dienst belegt (z. B. Nginx Proxy Manager).`;
  }
  if (err.code === 'EACCES') {
    return `Keine Berechtigung für Port ${port} (NET_BIND_SERVICE erforderlich oder Port > 1024 wählen).`;
  }
  return `Bind-Fehler auf Port ${port}: ${err.message}`;
}

function safeReadPemIfAllowed(filePath: string, allowedDirs: string[]): string | null {
  const trimmed = filePath.trim();
  if (!trimmed || trimmed.includes('\0') || trimmed.includes('..')) return null;
  const resolved = path.resolve(trimmed);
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

interface ManagedStream {
  key: string;
  status: StreamListenerStatus;
  close: () => Promise<void>;
}

export class LiveProxyEngine {
  private readonly enabled: boolean;
  private readonly dataDir: string | null;
  private readonly geoIpService: GeoIpService | null;
  private readonly crowdSecService: CrowdSecService | null;
  private readonly botProtectionService: BotProtectionService | null;
  private readonly ssoService: SsoService | null;
  private state: ProxyState;
  private certPems: Map<string, CertPemRecord>;

  private httpServers: http.Server[] = [];
  private httpsServers: Array<http2.Http2SecureServer | https.Server> = [];
  private httpStatus: ProxyListenerStatus = { port: 80, listening: false, error: null };
  private httpsStatus: ProxyListenerStatus = { port: 443, listening: false, error: null };
  private activeHttpPort: number | null = null;
  private activeHttpsPort: number | null = null;

  private fallbackCert: { cert: string; key: string } | null = null;
  private fallbackContext: tls.SecureContext | null = null;
  private sniContexts = new Map<string, tls.SecureContext>();

  private managedStreams = new Map<string, ManagedStream>();
  private acmeChallenges = new Map<string, string>();
  private assetCache = new Map<string, CachedAssetEntry>();
  private assetCacheBytes = 0;
  private totalProxiedRequests = 0;
  private syncQueue: Promise<void> = Promise.resolve();

  public setAcmeChallenge(token: string, keyAuthorization: string): void {
    const cleanToken = token.trim();
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(cleanToken)) {
      throw new Error('Ungültiges ACME-Challenge-Token');
    }
    this.acmeChallenges.set(cleanToken, keyAuthorization);
  }

  public deleteAcmeChallenge(token: string): void {
    this.acmeChallenges.delete(token.trim());
  }

  public purgeAssetCache(): void {
    this.assetCache.clear();
    this.assetCacheBytes = 0;
  }

  constructor(
    initialState: ProxyState,
    certPems: Map<string, CertPemRecord>,
    options: {
      enabled: boolean;
      dataDir: string | null;
      geoIpService?: GeoIpService | null;
      crowdSecService?: CrowdSecService | null;
      botProtectionService?: BotProtectionService | null;
      ssoService?: SsoService | null;
    }
  ) {
    this.state = initialState;
    this.certPems = certPems;
    this.enabled = options.enabled;
    this.dataDir = options.dataDir;
    this.geoIpService = options.geoIpService ?? null;
    this.crowdSecService = options.crowdSecService ?? null;
    this.botProtectionService = options.botProtectionService ?? null;
    this.ssoService = options.ssoService ?? null;
    this.httpStatus.port = initialState.httpPort;
    this.httpsStatus.port = initialState.httpsPort;
  }

  private ensureFallbackCertificate(): { cert: string; key: string } | null {
    if (this.fallbackCert) return this.fallbackCert;
    const tmpDir = os.tmpdir();
    const certPath = path.join(tmpDir, 'ferroproxy-fallback.crt');
    const keyPath = path.join(tmpDir, 'ferroproxy-fallback.key');

    try {
      if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
        execFileSync(
          'openssl',
          [
            'req',
            '-x509',
            '-newkey',
            'rsa:2048',
            '-nodes',
            '-keyout',
            keyPath,
            '-out',
            certPath,
            '-days',
            '3650',
            '-subj',
            '/CN=ferroproxy.local',
          ],
          { stdio: 'ignore', timeout: 10000 }
        );
      }
      const cert = fs.readFileSync(certPath, 'utf8');
      const key = fs.readFileSync(keyPath, 'utf8');
      this.fallbackCert = { cert, key };
      this.fallbackContext = tls.createSecureContext({ cert, key });
      return this.fallbackCert;
    } catch (err) {
      console.warn(
        '[FerroProxy] Konnte Fallback-TLS-Zertifikat nicht via openssl erzeugen:',
        (err as Error).message
      );
      return null;
    }
  }

  public rebuildTlsContexts(): void {
    const nextMap = new Map<string, tls.SecureContext>();
    const allowedDirs = ['/data/certs', '/etc/letsencrypt'];
    if (this.dataDir) {
      allowedDirs.push(path.resolve(this.dataDir, 'certs'));
    }

    for (const cert of this.state.certificates) {
      let fullchainPem: string | null = null;
      let privkeyPem: string | null = null;

      const mem = this.certPems.get(cert.id);
      if (mem && mem.fullchainPem && mem.privkeyPem) {
        fullchainPem = mem.fullchainPem;
        privkeyPem = mem.privkeyPem;
      } else {
        fullchainPem = safeReadPemIfAllowed(cert.certPath, allowedDirs);
        privkeyPem = safeReadPemIfAllowed(cert.keyPath, allowedDirs);
      }

      if (!fullchainPem || !privkeyPem) continue;
      if (
        !fullchainPem.includes('-----BEGIN CERTIFICATE-----') ||
        !privkeyPem.includes('-----BEGIN')
      ) {
        continue;
      }

      try {
        const ctx = tls.createSecureContext({ cert: fullchainPem, key: privkeyPem });
        for (const domain of cert.domainNames) {
          const clean = domain.trim().toLowerCase();
          if (clean) nextMap.set(clean, ctx);
        }
      } catch {
        // Skip invalid/placeholder PEMs cleanly (SNI falls back safely)
      }
    }

    this.sniContexts = nextMap;
  }

  private resolveSniContext(servername: string): tls.SecureContext | null {
    const host = (servername || '').trim().toLowerCase();
    if (host) {
      const exact = this.sniContexts.get(host);
      if (exact) return exact;
      const dot = host.indexOf('.');
      if (dot > 0) {
        const wildcard = `*${host.slice(dot)}`;
        const wc = this.sniContexts.get(wildcard);
        if (wc) return wc;
      }
    }
    return this.fallbackContext;
  }

  public syncFromState(
    nextState: ProxyState,
    certPems: Map<string, CertPemRecord>
  ): Promise<void> {
    this.state = nextState;
    this.certPems = certPems;
    this.syncQueue = this.syncQueue
      .then(() => this.applyConfiguration())
      .catch((err) => {
        console.warn('[FerroProxy] Fehler beim Proxy-Sync:', (err as Error).message);
      });
    return this.syncQueue;
  }

  private async applyConfiguration(): Promise<void> {
    this.rebuildTlsContexts();

    if (!this.enabled) {
      this.httpStatus = { port: this.state.httpPort, listening: false, error: null };
      this.httpsStatus = { port: this.state.httpsPort, listening: false, error: null };
      return;
    }

    this.purgeAssetCache();
    await this.reconcileHttpListener(this.state.httpPort);
    await this.reconcileHttpsListener(this.state.httpsPort);
    await this.reconcileStreams(this.state.streams);
  }

  private async closeHttpServer(
    srv: http.Server | https.Server | http2.Http2SecureServer | null
  ): Promise<void> {
    if (!srv) return;
    await new Promise<void>((resolve) => {
      try {
        srv.close(() => resolve());
        if ('closeAllConnections' in srv && typeof srv.closeAllConnections === 'function') {
          srv.closeAllConnections();
        }
      } catch {
        resolve();
      }
    });
  }

  private async closeHttpServers(
    servers: Array<http.Server | https.Server | http2.Http2SecureServer>
  ): Promise<void> {
    for (const srv of servers) {
      await this.closeHttpServer(srv);
    }
  }

  private async reconcileHttpListener(port: number): Promise<void> {
    if (this.httpServers.length > 0 && this.httpStatus.listening && this.activeHttpPort === port) {
      return;
    }
    await this.closeHttpServers(this.httpServers);
    this.httpServers = [];
    this.activeHttpPort = null;

    const createHttpSrv = () => {
      const srv = http.createServer({ maxHeaderSize: PROXY_MAX_HEADER_SIZE }, (req, res) => {
        void this.handleHttpRequest(req, res, false).catch((err: unknown) => {
          console.error('[FerroProxy] HTTP-Proxy Fehler:', err instanceof Error ? err.stack || err.message : err);
          if (!res.headersSent) {
            res.statusCode = 500;
            res.end('500 Internal Proxy Error');
          }
        });
      });
      srv.on('upgrade', (req, socket, head) => {
        void this.handleUpgrade(req, socket as net.Socket, head, false);
      });
      return srv;
    };

    const result = await bindDualStackServers(createHttpSrv, port, 'HTTP-Listener');
    if (result.error) {
      console.warn(`[FerroProxy] HTTP-Proxy: ${result.error}`);
      this.httpStatus = { port, listening: false, error: result.error };
      this.httpServers = [];
      return;
    }

    this.httpServers = result.servers;
    this.activeHttpPort = port;
    this.httpStatus = { port, listening: true, error: null };
    const stackLabel = result.mode === 'ipv4-only' ? 'IPv4' : 'IPv4 + IPv6 Dual-Stack';
    console.log(`[FerroProxy] Live HTTP-Proxy aktiv auf Port :${port} (${stackLabel})`);
  }

  private async reconcileHttpsListener(port: number): Promise<void> {
    if (this.httpsServers.length > 0 && this.httpsStatus.listening && this.activeHttpsPort === port) {
      return;
    }
    await this.closeHttpServers(this.httpsServers);
    this.httpsServers = [];
    this.activeHttpsPort = null;

    const fallback = this.ensureFallbackCertificate();
    if (!fallback) {
      this.httpsStatus = {
        port,
        listening: false,
        error: 'OpenSSL nicht verfügbar — HTTPS-Fallback-Zertifikat konnte nicht erzeugt werden.',
      };
      return;
    }

    // Native HTTP/2 (ALPN h2) + HTTP/1.1 fallback + WebSocket upgrade support on the same TLS port
    const createHttpsSrv = () => {
      const tlsServerOptions: http2.SecureServerOptions & { maxHeaderSize?: number } = {
        cert: fallback.cert,
        key: fallback.key,
        minVersion: 'TLSv1.2',
        allowHTTP1: true,
        maxHeaderSize: PROXY_MAX_HEADER_SIZE,
        settings: {
          maxHeaderListSize: PROXY_MAX_HEADER_SIZE,
        },
        SNICallback: (servername, cb) => {
          const ctx = this.resolveSniContext(servername);
          if (ctx) cb(null, ctx);
          else cb(null, undefined);
        },
      };
      const srv = http2.createSecureServer(
        tlsServerOptions,
        (req, res) => {
          void this.handleHttpRequest(req, res, true).catch((err: unknown) => {
            console.error('[FerroProxy] HTTPS-Proxy Fehler:', err instanceof Error ? err.stack || err.message : err);
            if (!res.headersSent) {
              res.statusCode = 500;
              res.end('500 Internal Proxy Error');
            }
          });
        }
      );
      srv.on('upgrade', (req, socket, head) => {
        void this.handleUpgrade(req as http.IncomingMessage, socket as net.Socket, head, true);
      });
      return srv;
    };

    const result = await bindDualStackServers(createHttpsSrv, port, 'HTTPS-Listener');
    if (result.error) {
      console.warn(`[FerroProxy] HTTPS-Proxy: ${result.error}`);
      this.httpsStatus = { port, listening: false, error: result.error };
      this.httpsServers = [];
      return;
    }

    this.httpsServers = result.servers;
    this.activeHttpsPort = port;
    this.httpsStatus = { port, listening: true, error: null };
    const stackLabel = result.mode === 'ipv4-only' ? 'IPv4' : 'IPv4 + IPv6 Dual-Stack';
    console.log(
      `[FerroProxy] Live HTTPS-Proxy (TLS/SNI + HTTP/2) aktiv auf Port :${port} (${stackLabel}, ${this.sniContexts.size} SNI-Domains)`
    );
  }

  private async reconcileStreams(streams: StreamRule[]): Promise<void> {
    const desired = new Map<string, { rule: StreamRule; protocol: 'tcp' | 'udp'; key: string }>();

    for (const rule of streams) {
      if (!rule.enabled) continue;
      if (rule.tcpForwarding) {
        const id = `${rule.id}:tcp`;
        desired.set(id, {
          rule,
          protocol: 'tcp',
          key: `tcp:${rule.incomingPort}->${rule.forwardingHost}:${rule.forwardingPort}`,
        });
      }
      if (rule.udpForwarding) {
        const id = `${rule.id}:udp`;
        desired.set(id, {
          rule,
          protocol: 'udp',
          key: `udp:${rule.incomingPort}->${rule.forwardingHost}:${rule.forwardingPort}`,
        });
      }
    }

    // Close removed or changed stream listeners
    for (const [id, managed] of [...this.managedStreams.entries()]) {
      const want = desired.get(id);
      if (!want || want.key !== managed.key) {
        await managed.close();
        this.managedStreams.delete(id);
      }
    }

    // Start new or changed stream listeners
    for (const [id, want] of desired.entries()) {
      if (this.managedStreams.has(id)) continue;
      if (want.protocol === 'tcp') {
        const managed = await this.startTcpStream(id, want.rule, want.key);
        this.managedStreams.set(id, managed);
      } else {
        const managed = await this.startUdpStream(id, want.rule, want.key);
        this.managedStreams.set(id, managed);
      }
    }
  }

  private async startTcpStream(id: string, rule: StreamRule, key: string): Promise<ManagedStream> {
    const cleanUpstreamHost = stripIpv6Brackets(rule.forwardingHost);
    const target = `${rule.forwardingHost}:${rule.forwardingPort}`;
    const createTcpSrv = () =>
      net.createServer((clientSock) => {
        const upstreamSock = net.connect({
          host: cleanUpstreamHost,
          port: rule.forwardingPort,
        });
        clientSock.setTimeout(120_000, () => clientSock.destroy());
        upstreamSock.setTimeout(120_000, () => upstreamSock.destroy());

        clientSock.pipe(upstreamSock);
        upstreamSock.pipe(clientSock);

        const teardown = () => {
          if (!clientSock.destroyed) clientSock.destroy();
          if (!upstreamSock.destroyed) upstreamSock.destroy();
        };
        clientSock.on('error', teardown);
        upstreamSock.on('error', teardown);
        clientSock.on('close', teardown);
        upstreamSock.on('close', teardown);
      });

    const result = await bindDualStackServers(
      createTcpSrv,
      rule.incomingPort,
      `TCP-Stream :${rule.incomingPort}`
    );
    if (result.error) {
      console.warn(`[FerroProxy] TCP-Stream :${rule.incomingPort}: ${result.error}`);
      return {
        key,
        status: {
          id,
          incomingPort: rule.incomingPort,
          protocol: 'tcp',
          target,
          listening: false,
          error: result.error,
        },
        close: async () => {},
      };
    }

    const stackLabel = result.mode === 'ipv4-only' ? 'IPv4' : 'IPv4 + IPv6';
    console.log(`[FerroProxy] TCP-Stream aktiv: :${rule.incomingPort} (${stackLabel}) -> ${target}`);
    return {
      key,
      status: {
        id,
        incomingPort: rule.incomingPort,
        protocol: 'tcp',
        target,
        listening: true,
        error: null,
      },
      close: async () => {
        for (const srv of result.servers) {
          await new Promise<void>((res) => {
            try {
              srv.close(() => res());
            } catch {
              res();
            }
          });
        }
      },
    };
  }

  private async startUdpStream(id: string, rule: StreamRule, key: string): Promise<ManagedStream> {
    const cleanUpstreamHost = stripIpv6Brackets(rule.forwardingHost);
    const upstreamUdpType: dgram.SocketType = net.isIPv6(cleanUpstreamHost) ? 'udp6' : 'udp4';
    const target = `${rule.forwardingHost}:${rule.forwardingPort}`;
    const sessions = new Map<string, { sock: dgram.Socket; timer: NodeJS.Timeout }>();

    const cleanupSession = (clientKey: string) => {
      const entry = sessions.get(clientKey);
      if (!entry) return;
      clearTimeout(entry.timer);
      sessions.delete(clientKey);
      try {
        entry.sock.close();
      } catch {
        // Ignore
      }
    };

    const attachUdpHandlers = (socket: dgram.Socket, tag: string) => {
      socket.on('message', (msg, rinfo) => {
        const clientKey = `${tag}|${rinfo.address}:${rinfo.port}`;
        let entry = sessions.get(clientKey);
        if (!entry) {
          if (sessions.size >= 512) {
            const oldest = sessions.keys().next().value;
            if (oldest) cleanupSession(oldest);
          }
          const upstreamSock = dgram.createSocket(upstreamUdpType);
          upstreamSock.on('message', (reply) => {
            socket.send(reply, rinfo.port, rinfo.address);
          });
          upstreamSock.on('error', () => cleanupSession(clientKey));
          const timer = setTimeout(() => cleanupSession(clientKey), 60_000);
          entry = { sock: upstreamSock, timer };
          sessions.set(clientKey, entry);
        } else {
          entry.timer.refresh();
        }
        entry.sock.send(msg, rule.forwardingPort, cleanUpstreamHost);
      });
    };

    const bindUdpOnce = (
      opts: dgram.SocketOptions,
      address: string
    ): Promise<{ socket: dgram.Socket | null; error: NodeJS.ErrnoException | null }> =>
      new Promise((resolve) => {
        const sock = dgram.createSocket(opts);
        const onError = (err: NodeJS.ErrnoException) => {
          try {
            sock.close();
          } catch {
            // Ignore
          }
          resolve({ socket: null, error: err });
        };
        sock.once('error', onError);
        sock.bind(rule.incomingPort, address, () => {
          sock.removeListener('error', onError);
          sock.on('error', (err) => {
            console.warn(`[FerroProxy] UDP-Stream :${rule.incomingPort} Fehler:`, err.message);
          });
          resolve({ socket: sock, error: null });
        });
      });

    const boundSockets: dgram.Socket[] = [];
    let stackLabel = 'IPv4 + IPv6';
    let bindError: string | null = null;

    if (!isSystemBindV6Only()) {
      const dual = await bindUdpOnce({ type: 'udp6', ipv6Only: false }, '::');
      if (dual.socket) {
        attachUdpHandlers(dual.socket, 'dual');
        boundSockets.push(dual.socket);
      } else if (isIpv6UnsupportedError(dual.error)) {
        const v4 = await bindUdpOnce({ type: 'udp4' }, '0.0.0.0');
        if (v4.socket) {
          attachUdpHandlers(v4.socket, 'v4');
          boundSockets.push(v4.socket);
          stackLabel = 'IPv4';
        } else if (v4.error) {
          bindError = formatBindError(rule.incomingPort, v4.error);
        }
      } else if (dual.error) {
        bindError = formatBindError(rule.incomingPort, dual.error);
      }
    } else {
      const v4 = await bindUdpOnce({ type: 'udp4' }, '0.0.0.0');
      if (!v4.socket) {
        bindError = v4.error ? formatBindError(rule.incomingPort, v4.error) : 'UDP-Bind fehlgeschlagen';
      } else {
        attachUdpHandlers(v4.socket, 'v4');
        boundSockets.push(v4.socket);
        const v6 = await bindUdpOnce({ type: 'udp6', ipv6Only: true }, '::');
        if (v6.socket) {
          attachUdpHandlers(v6.socket, 'v6');
          boundSockets.push(v6.socket);
        } else {
          stackLabel = 'IPv4';
        }
      }
    }

    if (bindError || boundSockets.length === 0) {
      const msg = bindError || `UDP-Port ${rule.incomingPort} konnte nicht gebunden werden.`;
      console.warn(`[FerroProxy] UDP-Stream :${rule.incomingPort}: ${msg}`);
      return {
        key,
        status: {
          id,
          incomingPort: rule.incomingPort,
          protocol: 'udp',
          target,
          listening: false,
          error: msg,
        },
        close: async () => {},
      };
    }

    console.log(`[FerroProxy] UDP-Stream aktiv: :${rule.incomingPort} (${stackLabel}) -> ${target}`);
    return {
      key,
      status: {
        id,
        incomingPort: rule.incomingPort,
        protocol: 'udp',
        target,
        listening: true,
        error: null,
      },
      close: async () => {
        for (const k of [...sessions.keys()]) cleanupSession(k);
        for (const sock of boundSockets) {
          await new Promise<void>((res) => {
            try {
              sock.close(() => res());
            } catch {
              res();
            }
          });
        }
      },
    };
  }

  private getCachedAsset(key: string): CachedAssetEntry | null {
    const entry = this.assetCache.get(key);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
      this.assetCache.delete(key);
      this.assetCacheBytes = Math.max(0, this.assetCacheBytes - entry.sizeBytes);
      return null;
    }
    // LRU touch
    this.assetCache.delete(key);
    this.assetCache.set(key, entry);
    return entry;
  }

  private setCachedAsset(key: string, entry: CachedAssetEntry): void {
    if (entry.sizeBytes > MAX_CACHE_ENTRY_BYTES) return;
    const existing = this.assetCache.get(key);
    if (existing) {
      this.assetCache.delete(key);
      this.assetCacheBytes = Math.max(0, this.assetCacheBytes - existing.sizeBytes);
    }
    while (
      this.assetCache.size >= MAX_CACHE_ENTRIES ||
      this.assetCacheBytes + entry.sizeBytes > MAX_CACHE_TOTAL_BYTES
    ) {
      const oldestKey = this.assetCache.keys().next().value;
      if (!oldestKey) break;
      const oldest = this.assetCache.get(oldestKey);
      this.assetCache.delete(oldestKey);
      if (oldest) {
        this.assetCacheBytes = Math.max(0, this.assetCacheBytes - oldest.sizeBytes);
      }
    }
    this.assetCache.set(key, entry);
    this.assetCacheBytes += entry.sizeBytes;
  }

  private parseCacheTtlMs(cacheControl: string | undefined, pathname: string): number {
    const cc = (cacheControl || '').toLowerCase();
    if (cc.includes('no-store') || cc.includes('no-cache') || cc.includes('private')) {
      return 0;
    }
    const maxAgeMatch = cc.match(/max-age=(\d+)/);
    if (maxAgeMatch) {
      const secs = Number(maxAgeMatch[1]);
      if (secs <= 0) return 0;
      return Math.min(3600, Math.max(30, secs)) * 1000;
    }
    if (STATIC_ASSET_EXT_RE.test(pathname)) {
      return 300_000; // Default 5 min for static assets when cacheAssets is enabled
    }
    return 0;
  }

  private sendWellKnown(res: ProxyResponse, entry: WellKnownEntry): void {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (entry.corsEnabled) {
      res.setHeader('Access-Control-Allow-Origin', '*');
    }
    if (entry.customHeaders) {
      for (const [k, v] of Object.entries(entry.customHeaders)) {
        if (isValidHeaderName(k) && isValidHeaderValue(v)) {
          res.setHeader(k, v);
        }
      }
    }
    if (entry.responseMode === 'redirect' && entry.redirectUrl) {
      try {
        const parsed = new URL(entry.redirectUrl);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
          res.statusCode = entry.redirectCode || 302;
          res.setHeader('Location', entry.redirectUrl);
          res.end();
          return;
        }
      } catch {
        // Fall through to 404
      }
      res.statusCode = 404;
      res.end('404 Not Found');
      return;
    }
    res.statusCode = 200;
    res.setHeader('Content-Type', entry.contentType || 'text/plain; charset=utf-8');
    res.setHeader(
      'Cache-Control',
      entry.cacheControlSecs > 0 ? `public, max-age=${entry.cacheControlSecs}` : 'no-cache'
    );
    res.end(entry.body);
  }

  private sendDefaultPage(
    res: ProxyResponse,
    host: string,
    rawUrl: string,
    pathname: string
  ): void {
    const dp = this.state.defaultPage;
    const scopeMatches =
      dp.scope === 'all_unmatched' || hostInKnownZones(this.state, host);

    if (!scopeMatches || dp.mode === 'not_found') {
      res.statusCode = 404;
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.end('404 Not Found');
      return;
    }

    if (dp.mode === 'redirect') {
      const targetBase = (dp.redirectUrl || '').trim();
      let validTarget = false;
      try {
        const parsed = new URL(targetBase);
        validTarget =
          (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
          !parsed.username &&
          !parsed.password &&
          !/[\r\n\0\s]/.test(targetBase);
      } catch {
        validTarget = false;
      }

      if (!validTarget) {
        res.statusCode = 404;
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.end('404 Not Found');
        return;
      }

      const location = dp.preservePath
        ? `${targetBase.replace(/\/+$/, '')}${sanitizePreservePath(rawUrl)}`
        : targetBase;
      res.statusCode = dp.redirectCode || 302;
      res.setHeader('Location', location);
      res.setHeader('Cache-Control', 'no-store');
      res.end();
      return;
    }

    // HTML mode
    const safeHost = escapeHtml(host || 'unbekannt');
    const safePath = escapeHtml(pathname || '/');
    const html = (dp.htmlContent || '')
      .replace(/\{\{host\}\}/g, safeHost)
      .replace(/\{\{path\}\}/g, safePath);

    res.statusCode = dp.htmlStatusCode || 404;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Cache-Control', 'no-store');
    res.end(html);
  }

  private async handleHttpRequest(
    req: ProxyRequest,
    res: ProxyResponse,
    isTls: boolean
  ): Promise<void> {
    this.totalProxiedRequests += 1;
    const clientIp = normalizeIp(req.socket?.remoteAddress);
    const rawHostHeader = extractRawHostHeader(req);
    const host = extractHostHeader(req);
    const rawUrl = req.url || '/';
    const method = (req.method || 'GET').toUpperCase();
    const userAgent = String(req.headers['user-agent'] || '');
    const cookieHeader = typeof req.headers.cookie === 'string' ? req.headers.cookie : undefined;
    const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined;
    const acceptHeader = typeof req.headers.accept === 'string' ? req.headers.accept : undefined;

    let pathname = '/';
    try {
      pathname = new URL(rawUrl, 'http://ferroproxy.local').pathname;
    } catch {
      pathname = rawUrl.split('?')[0] || '/';
    }

    // 0. Live ACME HTTP-01 Challenge (RFC 8555) — always served first on HTTP & HTTPS before Force-SSL/Auth
    const acmePrefix = '/.well-known/acme-challenge/';
    if (pathname.startsWith(acmePrefix)) {
      const token = pathname.slice(acmePrefix.length);
      if (/^[A-Za-z0-9_-]{16,128}$/.test(token)) {
        const keyAuth = this.acmeChallenges.get(token);
        if (keyAuth !== undefined) {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'text/plain; charset=utf-8');
          res.setHeader('Cache-Control', 'no-store');
          res.setHeader('X-Content-Type-Options', 'nosniff');
          res.end(keyAuth);
          return;
        }
      }
    }

    // 1. Custom /.well-known/* with security bypass (e.g. ACME HTTP-01)
    const wkBypass = matchWellKnown(this.state.wellKnownEntries, host, pathname, true);
    if (wkBypass) {
      this.sendWellKnown(res, wkBypass);
      return;
    }

    // 2. Match ProxyHost or RedirectionHost
    const proxyHost = findProxyHost(this.state.proxyHosts, host);
    const redirHost = proxyHost ? null : findRedirectionHost(this.state.redirectionHosts, host);

    // 3. Force SSL (HTTP -> HTTPS 301)
    if (!isTls && (proxyHost?.forceSsl || redirHost?.forceSsl) && /^[a-z0-9._\-:\[\]]+$/i.test(host)) {
      const httpsPort = this.state.httpsPort || 443;
      const portSuffix = httpsPort === 443 ? '' : `:${httpsPort}`;
      const safePath = rawUrl.startsWith('/')
        ? rawUrl.replace(/[\r\n\0]/g, '').replace(/^\/+/, '/')
        : '/';
      res.statusCode = 301;
      res.setHeader('Location', `https://${host}${portSuffix}${safePath}`);
      res.end();
      return;
    }

    // 4. Custom /.well-known/* (standard, after optional SSL upgrade)
    const wkNormal = matchWellKnown(this.state.wellKnownEntries, host, pathname, false);
    if (wkNormal) {
      this.sendWellKnown(res, wkNormal);
      return;
    }

    // 5. Redirection Host
    if (redirHost) {
      const targetScheme =
        redirHost.forwardScheme === '$scheme' ? (isTls ? 'https' : 'http') : redirHost.forwardScheme;
      const base = `${targetScheme}://${redirHost.forwardDomainName}`;
      const location = redirHost.preservePath
        ? `${base.replace(/\/+$/, '')}${sanitizePreservePath(rawUrl)}`
        : base;
      res.statusCode = redirHost.httpCode || 301;
      res.setHeader('Location', location);
      res.end();
      return;
    }

    // 6. Default-Seite (Fallback) when no host matches
    if (!proxyHost) {
      this.sendDefaultPage(res, host, rawUrl, pathname);
      return;
    }

    // 7. Live CrowdSec LAPI / AppSec Bouncer (per-host toggle supported)
    let forcePowFromCrowdSec = false;
    if (this.crowdSecService && this.state.crowdsec.enabled && proxyHost.crowdsecEnabled !== false) {
      const csDecision = await this.crowdSecService.evaluateRequest({
        clientIp,
        host,
        method,
        uri: rawUrl,
        userAgent,
      });
      if (csDecision.action === 'ban') {
        res.statusCode = csDecision.statusCode;
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        res.end(`${csDecision.statusCode} ${csDecision.reason || 'Blocked by CrowdSec'}`);
        return;
      }
      if (csDecision.action === 'captcha') {
        forcePowFromCrowdSec = true;
      }
    }

    // 7b. Live GeoIP Country / ASN Blocker (runs after ACME HTTP-01 so Let's Encrypt is never blocked)
    let resolvedGeoCountry: string | null = null;
    if (this.geoIpService && this.state.geoIp?.enabled) {
      const geoDecision = this.geoIpService.evaluateRequest(
        clientIp,
        this.state.geoIp,
        proxyHost.geoIp
      );
      resolvedGeoCountry = geoDecision.countryCode;
      if (geoDecision.blocked) {
        res.statusCode = geoDecision.statusCode;
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        res.end(`${geoDecision.statusCode} Blocked by GeoIP`);
        return;
      }
    }

    // 7c. Live Proof-of-Work Bot Protection (Anubis-style SHA-256 PoW + CrowdSec captchaAction)
    if (this.botProtectionService && (proxyHost.botProtection?.enabled || forcePowFromCrowdSec)) {
      const botOutcome = this.botProtectionService.evaluateRequest({
        config: proxyHost.botProtection,
        forceChallengeFromCrowdSec: forcePowFromCrowdSec,
        host,
        clientIp,
        pathname,
        rawUrl,
        userAgent,
        cookieHeader,
        isTls,
      });
      if (botOutcome.action === 'block') {
        res.statusCode = botOutcome.statusCode;
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        res.end(botOutcome.body);
        return;
      }
      if (botOutcome.action === 'redirect') {
        res.statusCode = 302;
        res.setHeader('Set-Cookie', botOutcome.setCookie);
        res.setHeader('Location', botOutcome.location);
        res.setHeader('Cache-Control', 'no-store');
        res.end();
        return;
      }
      if (botOutcome.action === 'challenge') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store, max-age=0');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.end(botOutcome.html);
        return;
      }
    }

    // 8. Access List (IP CIDR + Basic Auth + Live Forward-Auth + Live OIDC/SSO)
    let ssoInjectHeaders: Record<string, string> = {};
    const ssoStripHeaders = new Set<string>();
    let stripBasicAuthHeader = false;

    if (proxyHost.accessListId) {
      const acl = this.state.accessLists.find((a) => a.id === proxyHost.accessListId);
      if (acl) {
        if (acl.authMode === 'forward_auth' || acl.authMode === 'oidc') {
          const ipAllowed = evaluateAccessListIp(acl, clientIp);
          const hasIpRules = acl.clients.length > 0;
          const bypassedBySatisfyAny = acl.satisfyAny && hasIpRules && ipAllowed;

          if (!acl.satisfyAny && !ipAllowed) {
            res.statusCode = 403;
            res.setHeader('Content-Type', 'text/plain; charset=utf-8');
            res.end('403 Forbidden — Access List (IP)');
            return;
          }

          if (!bypassedBySatisfyAny && this.ssoService) {
            const ssoOutcome =
              acl.authMode === 'forward_auth'
                ? await this.ssoService.evaluateForwardAuth({
                    acl,
                    clientIp,
                    host,
                    hostHeader: rawHostHeader || host,
                    method,
                    rawUrl,
                    isTls,
                    cookieHeader,
                    authorizationHeader: authHeader,
                    acceptHeader,
                  })
                : await this.ssoService.evaluateOidc({
                    acl,
                    host,
                    hostHeader: rawHostHeader || host,
                    pathname,
                    rawUrl,
                    isTls,
                    cookieHeader,
                    acceptHeader,
                  });

            if (ssoOutcome.action === 'redirect') {
              res.statusCode = 302;
              if (ssoOutcome.setCookie) {
                res.setHeader('Set-Cookie', ssoOutcome.setCookie);
              }
              res.setHeader('Location', ssoOutcome.location);
              res.setHeader('Cache-Control', 'no-store');
              res.end();
              return;
            }
            if (ssoOutcome.action === 'deny') {
              res.statusCode = ssoOutcome.statusCode;
              res.setHeader('Content-Type', 'text/plain; charset=utf-8');
              res.setHeader('Cache-Control', 'no-store');
              res.end(ssoOutcome.body);
              return;
            }
            ssoInjectHeaders = ssoOutcome.injectHeaders;
            for (const h of ssoOutcome.stripHeaders) ssoStripHeaders.add(h);
          } else if (acl.sso?.stripIncomingHeaders) {
            for (const h of acl.sso.copyHeaders || []) {
              ssoStripHeaders.add(h.toLowerCase());
            }
          }
        } else {
          const decision = checkAccessList(acl, clientIp, authHeader);
          if (!decision.allowed) {
            if (decision.requireBasicAuth) {
              res.statusCode = 401;
              res.setHeader('WWW-Authenticate', 'Basic realm="FerroProxy"');
              res.setHeader('Content-Type', 'text/plain; charset=utf-8');
              res.end('401 Unauthorized');
            } else {
              res.statusCode = 403;
              res.setHeader('Content-Type', 'text/plain; charset=utf-8');
              res.end('403 Forbidden — Access List');
            }
            return;
          }
          if (acl.authMode === 'basic' && !acl.passAuth) {
            stripBasicAuthHeader = true;
          }
        }
      }
    }

    // 9. Block Common Exploits (inkl. Next.js Middleware-Bypass-Header & doppelt URL-kodierte Pfade)
    if (proxyHost.blockExploits) {
      if (req.headers['x-middleware-subrequest'] !== undefined) {
        res.statusCode = 403;
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.end('403 Forbidden');
        return;
      }
      let decodedOnce = rawUrl;
      let decodedTwice = rawUrl;
      try {
        decodedOnce = decodeURIComponent(rawUrl);
        decodedTwice = decodeURIComponent(decodedOnce);
      } catch {
        // Keep last successfully decoded value
      }
      if (
        EXPLOIT_PATTERNS.some(
          (re) => re.test(rawUrl) || re.test(decodedOnce) || re.test(decodedTwice)
        )
      ) {
        res.statusCode = 403;
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.end('403 Forbidden');
        return;
      }
    }

    // 10. Resolve Upstream Target (Custom Locations longest-prefix match)
    let targetScheme = proxyHost.forwardScheme;
    let targetHost = proxyHost.forwardHost;
    let targetPort = proxyHost.forwardPort;
    let upstreamPath = rawUrl;
    let locationMatched = false;

    let locationCustomHeaders: Record<string, string> = {};
    if (proxyHost.locations.length > 0) {
      const sorted = [...proxyHost.locations].sort((a, b) => b.path.length - a.path.length);
      const matchedLoc = sorted.find((loc) => pathname.startsWith(loc.path));
      if (matchedLoc) {
        locationMatched = true;
        targetScheme = matchedLoc.forwardScheme;
        targetHost = matchedLoc.forwardHost;
        targetPort = matchedLoc.forwardPort;
        locationCustomHeaders = matchedLoc.customHeaders || {};
        if (matchedLoc.stripPrefix) {
          const rest = rawUrl.slice(matchedLoc.path.length);
          upstreamPath = rest.startsWith('/') ? rest : `/${rest}`;
        }
      }
    }
    const forwardPathBase = normalizeForwardPathBase(proxyHost.forwardPath);
    const forwardPathMode: NonNullable<ProxyHost['forwardPathMode']> = proxyHost.forwardPathMode || 'redirect';
    let appliedForwardPrefix: string | null = null;

    if (!locationMatched && forwardPathBase) {
      if (forwardPathMode === 'redirect' && pathname === '/' && (method === 'GET' || method === 'HEAD')) {
        const safeRaw = rawUrl.replace(/[\r\n\0]/g, '');
        const qIdx = safeRaw.indexOf('?');
        const query = qIdx >= 0 ? safeRaw.slice(qIdx) : '';
        const redirectLocation = `${forwardPathBase}${query}`;
        res.statusCode = 302;
        res.setHeader('Location', redirectLocation);
        res.setHeader('Cache-Control', 'no-store');
        res.end();
        return;
      }
      upstreamPath = applyForwardPath(forwardPathBase, rawUrl, forwardPathMode);
      if (forwardPathMode === 'prefix') {
        appliedForwardPrefix = forwardPathBase;
      }
    }

    const mergedCustomHeaders = {
      ...(proxyHost.customHeaders || {}),
      ...locationCustomHeaders,
    };

    // 10b. Live Asset Cache Lookup (GET / HEAD only when cacheAssets enabled & unauthenticated)
    const canCacheReq =
      proxyHost.cacheAssets &&
      (method === 'GET' || method === 'HEAD') &&
      !authHeader &&
      !proxyHost.accessListId;
    const acceptEnc = String(req.headers['accept-encoding'] || '').toLowerCase();
    const encBucket = acceptEnc.includes('br') ? 'br' : acceptEnc.includes('gzip') ? 'gzip' : 'id';
    const cacheKey = canCacheReq ? `${host}|${upstreamPath}|${encBucket}` : '';

    if (canCacheReq && cacheKey) {
      const cached = this.getCachedAsset(cacheKey);
      if (cached) {
        const hitHeaders: http.OutgoingHttpHeaders = { ...cached.headers, 'x-ferroproxy-cache': 'HIT' };
        if (isTls && proxyHost.hstsEnabled) {
          hitHeaders['strict-transport-security'] = proxyHost.hstsSubdomains
            ? 'max-age=31536000; includeSubDomains'
            : 'max-age=31536000';
        }
        (res as http.ServerResponse).writeHead(cached.statusCode, hitHeaders);
        if (method === 'HEAD') {
          res.end();
        } else {
          (res as http.ServerResponse).end(cached.body);
        }
        return;
      }
    }

    // 11. Forward HTTP/HTTPS request to upstream
    const geoHeaderName =
      this.state.geoIp?.injectCountryHeader &&
      isValidHeaderName(this.state.geoIp.countryHeaderName || '')
        ? this.state.geoIp.countryHeaderName
        : null;
    const geoHeaderLower = geoHeaderName ? geoHeaderName.toLowerCase() : null;

    const outgoingHeaders: http.OutgoingHttpHeaders = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (k.startsWith(':')) continue; // Strip HTTP/2 pseudo-headers when forwarding over HTTP/1.1
      const lower = k.toLowerCase();
      if (HOP_BY_HOP_HEADERS.has(lower)) continue;
      if (geoHeaderLower && lower === geoHeaderLower) continue;
      if (ssoStripHeaders.has(lower)) continue;
      if (stripBasicAuthHeader && lower === 'authorization') continue;
      if (v !== undefined) outgoingHeaders[k] = v;
    }

    if (!outgoingHeaders.host && (rawHostHeader || host)) {
      outgoingHeaders.host = rawHostHeader || host;
    }

    if (geoHeaderName && resolvedGeoCountry) {
      outgoingHeaders[geoHeaderName] = resolvedGeoCountry;
    }

    for (const [name, value] of Object.entries(ssoInjectHeaders)) {
      if (isValidHeaderName(name) && isValidHeaderValue(value)) {
        outgoingHeaders[name] = value;
      }
    }

    const existingXff = req.headers['x-forwarded-for'];
    outgoingHeaders['x-forwarded-for'] = existingXff
      ? `${Array.isArray(existingXff) ? existingXff.join(', ') : existingXff}, ${clientIp}`
      : clientIp;
    outgoingHeaders['x-real-ip'] = clientIp;
    outgoingHeaders['x-forwarded-proto'] = isTls ? 'https' : 'http';
    outgoingHeaders['x-forwarded-host'] = rawHostHeader || host;
    outgoingHeaders['x-forwarded-port'] = String(isTls ? this.state.httpsPort || 443 : this.state.httpPort || 80);
    if (appliedForwardPrefix) {
      outgoingHeaders['x-forwarded-prefix'] = appliedForwardPrefix;
    }

    for (const [name, value] of Object.entries(mergedCustomHeaders)) {
      if (isValidHeaderName(name) && isValidHeaderValue(value)) {
        outgoingHeaders[name] = value;
      }
    }

    const requestOptions: https.RequestOptions = {
      hostname: stripIpv6Brackets(targetHost),
      port: targetPort,
      path: upstreamPath,
      method,
      headers: outgoingHeaders,
      maxHeaderSize: PROXY_MAX_HEADER_SIZE,
      timeout: 180_000,
      ...(targetScheme === 'https' ? { rejectUnauthorized: false } : {}),
    };

    const transport = targetScheme === 'https' ? https : http;
    const upstreamReq = transport.request(requestOptions, (upstreamRes) => {
      const statusCode = upstreamRes.statusCode || 502;
      const responseHeaders: http.OutgoingHttpHeaders = {};
      const cacheableHeaders: Record<string, string | string[]> = {};

      for (const [k, v] of Object.entries(upstreamRes.headers)) {
        const lower = k.toLowerCase();
        if (HOP_BY_HOP_HEADERS.has(lower)) continue;
        if (v !== undefined) {
          let headerVal: string | string[] = v;
          if (lower === 'location' && typeof v === 'string') {
            headerVal = rewriteUpstreamLocation(
              v,
              targetScheme,
              targetHost,
              targetPort,
              isTls,
              rawHostHeader || host
            );
          }
          responseHeaders[k] = headerVal;
          if (typeof headerVal === 'string' || Array.isArray(headerVal)) {
            cacheableHeaders[lower] = headerVal;
          }
        }
      }
      if (isTls && proxyHost.hstsEnabled) {
        responseHeaders['strict-transport-security'] = proxyHost.hstsSubdomains
          ? 'max-age=31536000; includeSubDomains'
          : 'max-age=31536000';
      }
      for (const [name, value] of Object.entries(mergedCustomHeaders)) {
        const lower = name.toLowerCase();
        if (lower === 'host') continue; // Never echo Host back as a response header (invalid in HTTP/2)
        if (isValidHeaderName(name) && isValidHeaderValue(value)) {
          responseHeaders[name] = value;
          cacheableHeaders[lower] = value;
        }
      }

      const ccHeader = typeof upstreamRes.headers['cache-control'] === 'string'
        ? upstreamRes.headers['cache-control']
        : undefined;
      const hasSetCookie = Boolean(upstreamRes.headers['set-cookie']);
      const cacheTtlMs =
        canCacheReq && statusCode === 200 && !hasSetCookie
          ? this.parseCacheTtlMs(ccHeader, pathname)
          : 0;

      if (cacheTtlMs > 0 && method === 'GET') {
        responseHeaders['x-ferroproxy-cache'] = 'MISS';
        (res as http.ServerResponse).writeHead(statusCode, responseHeaders);

        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let overflow = false;

        upstreamRes.on('data', (chunk: Buffer) => {
          (res as http.ServerResponse).write(chunk);
          if (!overflow) {
            totalBytes += chunk.length;
            if (totalBytes <= MAX_CACHE_ENTRY_BYTES) {
              chunks.push(chunk);
            } else {
              overflow = true;
              chunks.length = 0;
            }
          }
        });
        upstreamRes.on('end', () => {
          res.end();
          if (!overflow && totalBytes > 0) {
            const body = Buffer.concat(chunks, totalBytes);
            this.setCachedAsset(cacheKey, {
              statusCode,
              headers: cacheableHeaders,
              body,
              expiresAt: Date.now() + cacheTtlMs,
              sizeBytes: totalBytes,
            });
          }
        });
        upstreamRes.on('error', () => {
          if (!res.writableEnded) res.end();
        });
      } else {
        (res as http.ServerResponse).writeHead(statusCode, responseHeaders);
        upstreamRes.pipe(res as unknown as NodeJS.WritableStream);
      }
    });

    upstreamReq.on('timeout', () => {
      upstreamReq.destroy();
      if (!res.headersSent) {
        res.statusCode = 504;
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.end('504 Gateway Timeout');
      }
    });

    upstreamReq.on('error', () => {
      if (!res.headersSent) {
        res.statusCode = 502;
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.end('502 Bad Gateway');
      } else {
        res.end();
      }
    });

    req.on('aborted', () => upstreamReq.destroy());
    req.pipe(upstreamReq);
  }

  private async handleUpgrade(
    req: http.IncomingMessage,
    clientSocket: net.Socket,
    head: Buffer,
    isTls: boolean
  ): Promise<void> {
    const clientIp = normalizeIp(req.socket.remoteAddress);
    const rawHostHeader = extractRawHostHeader(req);
    const host = extractHostHeader(req);
    const rawUrl = req.url || '/';
    const userAgent = String(req.headers['user-agent'] || '');
    const cookieHeader = typeof req.headers.cookie === 'string' ? req.headers.cookie : undefined;
    const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined;

    let pathname = '/';
    try {
      pathname = new URL(rawUrl, 'http://ferroproxy.local').pathname;
    } catch {
      pathname = rawUrl.split('?')[0] || '/';
    }

    const proxyHost = findProxyHost(this.state.proxyHosts, host);
    if (!proxyHost || !proxyHost.websocketSupport) {
      clientSocket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      clientSocket.destroy();
      return;
    }

    if (this.crowdSecService && this.state.crowdsec.enabled && proxyHost.crowdsecEnabled !== false) {
      const csDecision = await this.crowdSecService.evaluateRequest({
        clientIp,
        host,
        method: 'GET',
        uri: rawUrl,
        userAgent,
      });
      if (csDecision.action !== 'allow') {
        clientSocket.write(`HTTP/1.1 ${csDecision.statusCode} Forbidden\r\nConnection: close\r\n\r\n`);
        clientSocket.destroy();
        return;
      }
    }

    if (this.geoIpService && this.state.geoIp?.enabled) {
      const geoDecision = this.geoIpService.evaluateRequest(
        clientIp,
        this.state.geoIp,
        proxyHost.geoIp
      );
      if (geoDecision.blocked) {
        clientSocket.write(`HTTP/1.1 ${geoDecision.statusCode} Forbidden\r\nConnection: close\r\n\r\n`);
        clientSocket.destroy();
        return;
      }
    }

    let wsInjectHeaders: Record<string, string> = {};
    const wsStripHeaders = new Set<string>();
    if (proxyHost.accessListId) {
      const acl = this.state.accessLists.find((a) => a.id === proxyHost.accessListId);
      if (acl) {
        if ((acl.authMode === 'forward_auth' || acl.authMode === 'oidc') && this.ssoService) {
          const ipAllowed = evaluateAccessListIp(acl, clientIp);
          if (!acl.satisfyAny && !ipAllowed) {
            clientSocket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
            clientSocket.destroy();
            return;
          }
          if (!(acl.satisfyAny && acl.clients.length > 0 && ipAllowed)) {
            const ssoOutcome =
              acl.authMode === 'forward_auth'
                ? await this.ssoService.evaluateForwardAuth({
                    acl,
                    clientIp,
                    host,
                    hostHeader: rawHostHeader || host,
                    method: 'GET',
                    rawUrl,
                    isTls,
                    cookieHeader,
                    authorizationHeader: authHeader,
                    acceptHeader: undefined,
                  })
                : await this.ssoService.evaluateOidc({
                    acl,
                    host,
                    hostHeader: rawHostHeader || host,
                    pathname,
                    rawUrl,
                    isTls,
                    cookieHeader,
                    acceptHeader: undefined,
                  });
            if (ssoOutcome.action !== 'allow') {
              clientSocket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
              clientSocket.destroy();
              return;
            }
            wsInjectHeaders = ssoOutcome.injectHeaders;
            for (const h of ssoOutcome.stripHeaders) wsStripHeaders.add(h);
          }
        } else {
          const decision = checkAccessList(acl, clientIp, authHeader);
          if (!decision.allowed) {
            clientSocket.write(
              decision.requireBasicAuth
                ? 'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="FerroProxy"\r\nConnection: close\r\n\r\n'
                : 'HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n'
            );
            clientSocket.destroy();
            return;
          }
        }
      }
    }

    let targetScheme = proxyHost.forwardScheme;
    let targetHost = proxyHost.forwardHost;
    let targetPort = proxyHost.forwardPort;
    let upgradePath = rawUrl;
    let wsLocationMatched = false;
    if (proxyHost.locations.length > 0) {
      const sorted = [...proxyHost.locations].sort((a, b) => b.path.length - a.path.length);
      const matchedLoc = sorted.find((loc) => pathname.startsWith(loc.path));
      if (matchedLoc) {
        wsLocationMatched = true;
        targetScheme = matchedLoc.forwardScheme;
        targetHost = matchedLoc.forwardHost;
        targetPort = matchedLoc.forwardPort;
        if (matchedLoc.stripPrefix) {
          const rest = rawUrl.slice(matchedLoc.path.length);
          upgradePath = rest.startsWith('/') ? rest : `/${rest}`;
        }
      }
    }
    if (!wsLocationMatched && proxyHost.forwardPath) {
      const wsForwardMode = proxyHost.forwardPathMode || 'redirect';
      upgradePath = applyForwardPath(proxyHost.forwardPath, rawUrl, wsForwardMode);
    }

    const connectCb = () => {
      const safeUpgradePath = upgradePath.replace(/[\r\n\0]/g, '') || '/';
      const safeMethod = /^[A-Z]+$/.test(req.method || '') ? req.method! : 'GET';
      const lines: string[] = [`${safeMethod} ${safeUpgradePath} HTTP/1.1`];
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        const k = req.rawHeaders[i];
        const v = req.rawHeaders[i + 1];
        if (!k || v === undefined) continue;
        if (!isValidHeaderName(k) || !isValidHeaderValue(v)) continue;
        const lower = k.toLowerCase();
        if (
          lower === 'x-forwarded-for' ||
          lower === 'x-forwarded-proto' ||
          lower === 'x-real-ip' ||
          (proxyHost.blockExploits && lower === 'x-middleware-subrequest') ||
          wsStripHeaders.has(lower)
        ) {
          continue;
        }
        lines.push(`${k}: ${v}`);
      }
      for (const [k, v] of Object.entries(wsInjectHeaders)) {
        if (isValidHeaderName(k) && isValidHeaderValue(v)) {
          lines.push(`${k}: ${v}`);
        }
      }
      lines.push(`X-Forwarded-For: ${clientIp}`);
      lines.push(`X-Real-IP: ${clientIp}`);
      lines.push(`X-Forwarded-Proto: ${isTls ? 'https' : 'http'}`);
      lines.push('\r\n');

      upstreamSocket.write(lines.join('\r\n'));
      if (head.length > 0) upstreamSocket.write(head);
      clientSocket.pipe(upstreamSocket);
      upstreamSocket.pipe(clientSocket);
    };

    const cleanWsTargetHost = stripIpv6Brackets(targetHost);
    const upstreamSocket: net.Socket =
      targetScheme === 'https'
        ? tls.connect(
            {
              host: cleanWsTargetHost,
              port: targetPort,
              servername: net.isIP(cleanWsTargetHost) ? undefined : cleanWsTargetHost,
              rejectUnauthorized: false,
            },
            connectCb
          )
        : net.connect({ host: cleanWsTargetHost, port: targetPort }, connectCb);

    const teardown = () => {
      if (!clientSocket.destroyed) clientSocket.destroy();
      if (!upstreamSocket.destroyed) upstreamSocket.destroy();
    };
    upstreamSocket.on('error', () => {
      try {
        clientSocket.write('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n');
      } catch {
        // Ignore
      }
      teardown();
    });
    clientSocket.on('error', teardown);
    clientSocket.on('close', teardown);
    upstreamSocket.on('close', teardown);
  }

  public getStatus(persistenceActive: boolean, persistenceError: string | null = null): ProxyRuntimeStatus {
    return {
      enabled: this.enabled,
      http: { ...this.httpStatus },
      https: { ...this.httpsStatus },
      streams: [...this.managedStreams.values()].map((m) => ({ ...m.status })),
      loadedTlsDomains: this.sniContexts.size,
      hasFallbackCert: this.fallbackContext !== null,
      persistenceActive,
      persistenceError,
      dataDir: this.dataDir,
      totalProxiedRequests: this.totalProxiedRequests,
    };
  }

  public async stop(): Promise<void> {
    await this.closeHttpServers(this.httpServers);
    await this.closeHttpServers(this.httpsServers);
    this.httpServers = [];
    this.httpsServers = [];
    for (const managed of this.managedStreams.values()) {
      await managed.close();
    }
    this.managedStreams.clear();
  }
}

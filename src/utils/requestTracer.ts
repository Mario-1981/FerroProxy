import { getCountryName, simulateGeoLookup } from '../data/geoipCatalog';
import type {
  AccessList,
  ProxyHost,
  ProxyState,
  RedirectionHost,
  TlsCertificate,
  WellKnownEntry,
} from '../types/proxy';

export interface TraceRequest {
  scheme: 'http' | 'https';
  method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  host: string;
  path: string;
  clientIp: string;
  basicUser: string;
  basicPass: string;
  ssoAuthenticated: boolean;
  ssoUser: string;
  ssoGroups: string;
  userAgent: string;
  powCookieValid: boolean;
  websocketUpgrade: boolean;
}

export interface TraceStage {
  step: string;
  module: string;
  status: 'pass' | 'redirect' | 'blocked' | 'info';
  detail: string;
}

export interface TraceResult {
  httpStatus: number;
  statusText: string;
  outcome:
    | 'proxied'
    | 'redirected'
    | 'blocked'
    | 'not_found'
    | 'websocket'
    | 'challenge'
    | 'well_known'
    | 'default_page';
  upstreamUrl: string | null;
  matchedCertificate: TlsCertificate | null;
  matchedHost: ProxyHost | null;
  matchedRedirection: RedirectionHost | null;
  matchedWellKnown?: WellKnownEntry | null;
  responseBodyPreview?: string;
  responseIsHtml?: boolean;
  stages: TraceStage[];
  forwardedHeaders: Record<string, string>;
  responseHeaders: Record<string, string>;
}

export interface AdminAccessTestInput {
  userId: string;
  clientIp: string;
}

export interface AdminAccessTestResult {
  allowed: boolean;
  httpStatus: number;
  stages: TraceStage[];
}

function matchDomain(pattern: string, host: string): boolean {
  const p = pattern.toLowerCase().trim();
  const h = host.toLowerCase().trim().split(':')[0];
  if (p === h) return true;
  if (p.startsWith('*.')) {
    const suffix = p.slice(1);
    return h.endsWith(suffix) && h.length > suffix.length;
  }
  return false;
}

function escapeHtmlText(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function extractApexZone(domain: string): string | null {
  const clean = domain.trim().toLowerCase().split(':')[0].replace(/^\*\./, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length < 2) return null;
  if (/^\d+$/.test(parts[parts.length - 1])) return null;
  return parts.slice(-2).join('.');
}

function collectKnownZones(state: ProxyState): Set<string> {
  const zones = new Set<string>();
  for (const h of state.proxyHosts) {
    for (const d of h.domainNames) {
      const z = extractApexZone(d);
      if (z) zones.add(z);
    }
  }
  for (const r of state.redirectionHosts) {
    for (const d of r.domainNames) {
      const z = extractApexZone(d);
      if (z) zones.add(z);
    }
  }
  for (const c of state.certificates) {
    for (const d of c.domainNames) {
      const z = extractApexZone(d);
      if (z) zones.add(z);
    }
  }
  return zones;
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

export function matchesCidr(clientIp: string, cidr: string): boolean {
  const rule = cidr.trim().toLowerCase();
  const ip = clientIp.trim().toLowerCase();
  if (rule === 'all' || rule === '0.0.0.0/0' || rule === '::/0') return true;
  if (rule === ip) return true;
  const [netIp, prefixRaw] = rule.split('/');
  const clientNum = ipv4ToInt(ip);
  const netNum = ipv4ToInt(netIp);
  if (clientNum === null || netNum === null) {
    return ip === netIp;
  }
  const prefix = prefixRaw === undefined ? 32 : Number(prefixRaw);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (clientNum & mask) === (netNum & mask);
}

interface AclEvalResult {
  allowed: boolean;
  reason: string;
  status: number;
  redirectLocation?: string;
  injectedHeaders?: Record<string, string>;
}

function buildSsoRedirectUrl(
  template: string,
  scheme: string,
  host: string,
  path: string
): string {
  const fullUrl = `${scheme}://${host}${path}`;
  if (template.includes('$scheme') || template.includes('$host') || template.includes('$request_uri')) {
    return template
      .replace(/\$scheme/g, scheme)
      .replace(/\$host/g, host)
      .replace(/\$request_uri/g, encodeURIComponent(path));
  }
  const sep = template.includes('?') ? '&' : '?';
  return `${template}${sep}rd=${encodeURIComponent(fullUrl)}`;
}

function evaluateAccessList(
  acl: AccessList,
  req: TraceRequest,
  normalizedPath: string,
  cleanHost: string
): AclEvalResult {
  let ipAllowed = acl.clients.length === 0;
  let matchedRuleLabel = 'Standard (alle IPs erlaubt)';
  for (const rule of acl.clients) {
    if (matchesCidr(req.clientIp, rule.address)) {
      ipAllowed = rule.directive === 'allow';
      matchedRuleLabel = `${rule.directive} ${rule.address}`;
      break;
    }
  }

  // 1. SSO: Forward Auth oder OIDC
  if ((acl.authMode === 'forward_auth' || acl.authMode === 'oidc') && acl.sso) {
    const sso = acl.sso;
    const ssoEmail = req.ssoUser.trim().toLowerCase();
    const ssoValidSession = req.ssoAuthenticated && ssoEmail.length > 0;

    if (acl.satisfyAny && ipAllowed) {
      return {
        allowed: true,
        reason: `IP ${req.clientIp} erlaubt (${matchedRuleLabel}, satisfy_any — SSO übersprungen)`,
        status: 200,
      };
    }

    if (!ipAllowed && !acl.satisfyAny) {
      return {
        allowed: false,
        reason: `Client-IP ${req.clientIp} durch IP-Regel (${matchedRuleLabel}) in „${acl.name}“ vor SSO-Prüfung blockiert`,
        status: 403,
      };
    }

    if (!ssoValidSession) {
      const targetUrl =
        acl.authMode === 'forward_auth' && sso.signInUrl
          ? buildSsoRedirectUrl(sso.signInUrl, req.scheme, cleanHost, normalizedPath)
          : `${sso.issuerUrl || 'https://auth.example.de'}/protocol/openid-connect/auth?client_id=${encodeURIComponent(sso.clientId || 'ferroproxy')}&redirect_uri=${encodeURIComponent(`${req.scheme}://${cleanHost}${sso.callbackPath || '/_ferroproxy/oidc/callback'}`)}`;

      return {
        allowed: false,
        status: 302,
        redirectLocation: targetUrl,
        reason:
          acl.authMode === 'forward_auth'
            ? `Forward Auth (${sso.verifyUrl}) meldet keine gültige SSO-Session → 302 Weiterleitung zum SSO-Login`
            : `OIDC (${sso.issuerUrl}) erkennt keine Session → 302 Weiterleitung zum Identity Provider`,
      };
    }

    if (
      sso.allowedUsers.length > 0 &&
      !sso.allowedUsers.some((u) => u.trim().toLowerCase() === ssoEmail)
    ) {
      return {
        allowed: false,
        status: 403,
        reason: `SSO-Identität „${ssoEmail}“ ist in der erlaubten Benutzerliste von „${acl.name}“ nicht freigegeben (403)`,
      };
    }

    const injectedHeaders: Record<string, string> = {};
    const shortName = ssoEmail.split('@')[0] || ssoEmail;
    for (const hdr of sso.copyHeaders) {
      const low = hdr.toLowerCase();
      if (low.includes('email')) injectedHeaders[hdr] = ssoEmail;
      else if (low.includes('group')) injectedHeaders[hdr] = req.ssoGroups.trim() || 'admins';
      else if (low.includes('name')) injectedHeaders[hdr] = shortName;
      else injectedHeaders[hdr] = shortName;
    }

    return {
      allowed: true,
      status: 200,
      injectedHeaders,
      reason:
        acl.authMode === 'forward_auth'
          ? `Forward Auth (${sso.verifyUrl}) bestätigt „${ssoEmail}“${sso.stripIncomingHeaders ? ' · Spoofing-Header gestrippt' : ''} · ${Object.keys(injectedHeaders).length} Identity-Header gesetzt`
          : `OIDC Session (${sso.issuerUrl}) bestätigt „${ssoEmail}“ · ${Object.keys(injectedHeaders).length} Identity-Header gesetzt`,
    };
  }

  // 2. Nur IP-Regeln
  if (acl.authMode === 'none') {
    if (ipAllowed) {
      return {
        allowed: true,
        status: 200,
        reason: `IP-Regel (${matchedRuleLabel}) bestanden (${acl.name})`,
      };
    }
    return {
      allowed: false,
      status: 403,
      reason: `Client-IP ${req.clientIp} durch IP-Regel (${matchedRuleLabel}) in „${acl.name}“ blockiert`,
    };
  }

  // 3. HTTP Basic Auth + IP-Ebene
  const hasAuthUsers = acl.authUsers.length > 0;
  const authProvided = req.basicUser.trim().length > 0;
  const matchedUser = acl.authUsers.find((u) => u.username === req.basicUser.trim());

  let userIpAllowed = true;
  let authValid = !hasAuthUsers;

  if (hasAuthUsers && authProvided) {
    if (!matchedUser) {
      authValid = false;
    } else if (!matchedUser.enabled) {
      return {
        allowed: false,
        reason: `Benutzer „${matchedUser.username}“ ist in Zugriffsliste „${acl.name}“ deaktiviert (403)`,
        status: 403,
      };
    } else if (
      matchedUser.allowedIps.length > 0 &&
      !matchedUser.allowedIps.some((cidr) => matchesCidr(req.clientIp, cidr))
    ) {
      userIpAllowed = false;
      authValid = false;
    } else {
      authValid = req.basicPass.trim().length > 0;
    }
  }

  if (acl.satisfyAny) {
    if (ipAllowed || (hasAuthUsers && authValid && authProvided)) {
      return {
        allowed: true,
        reason: ipAllowed
          ? `IP ${req.clientIp} erlaubt (${matchedRuleLabel}, satisfy_any)`
          : `Benutzer „${req.basicUser}“ authentifiziert (${matchedUser?.allowedIps.length ? 'inkl. Benutzer-IP-Check' : 'alle IPs'}, satisfy_any)`,
        status: 200,
      };
    }
  } else if (ipAllowed && (!hasAuthUsers || (authProvided && authValid))) {
    return {
      allowed: true,
      reason: `IP-Regel (${matchedRuleLabel}) und Benutzer-Prüfung bestanden (${acl.name})`,
      status: 200,
    };
  }

  if (!userIpAllowed && matchedUser) {
    return {
      allowed: false,
      reason: `Benutzer „${matchedUser.username}“ darf sich von IP ${req.clientIp} nicht anmelden (erlaubt: ${matchedUser.allowedIps.join(', ')})`,
      status: 403,
    };
  }

  if (!ipAllowed && (!acl.satisfyAny || !hasAuthUsers)) {
    return {
      allowed: false,
      reason: `Client-IP ${req.clientIp} durch IP-Regel (${matchedRuleLabel}) in „${acl.name}“ blockiert`,
      status: 403,
    };
  }

  return {
    allowed: false,
    reason: authProvided
      ? `Ungültige Zugangsdaten für Benutzer „${req.basicUser}“ in „${acl.name}“`
      : `HTTP Basic Auth erforderlich („${acl.name}“ — IP-Check: ${matchedRuleLabel})`,
    status: 401,
  };
}

function containsExploitPattern(path: string): boolean {
  const lower = path.toLowerCase();
  return (
    lower.includes('../') ||
    lower.includes('..\\') ||
    lower.includes('..%2f') ||
    lower.includes('%2e%2e') ||
    lower.includes('<script') ||
    lower.includes('union select') ||
    lower.includes('/.env') ||
    lower.includes('wp-login.php')
  );
}

export function traceAdminAccess(
  state: ProxyState,
  input: AdminAccessTestInput
): AdminAccessTestResult {
  const stages: TraceStage[] = [];
  const { adminSecurity, users } = state;

  if (adminSecurity.enforceIpAllowlist) {
    const globalOk = adminSecurity.allowedCidrs.some((c) => matchesCidr(input.clientIp, c));
    if (!globalOk) {
      stages.push({
        step: '1. Globale Admin-IP-Allowlist',
        module: 'src/auth.rs',
        status: 'blocked',
        detail: `IP ${input.clientIp} ist in keinem erlaubten CIDR (${adminSecurity.allowedCidrs.join(', ') || 'leer'}) enthalten → 403 Forbidden`,
      });
      return { allowed: false, httpStatus: 403, stages };
    }
    stages.push({
      step: '1. Globale Admin-IP-Allowlist',
      module: 'src/auth.rs',
      status: 'pass',
      detail: `IP ${input.clientIp} durch globale Admin-Allowlist freigegeben`,
    });
  } else {
    stages.push({
      step: '1. Globale Admin-IP-Allowlist',
      module: 'src/auth.rs',
      status: 'info',
      detail: 'Globale IP-Einschränkung ist deaktiviert (Zugriff von allen IPs möglich)',
    });
  }

  const user = users.find((u) => u.id === input.userId);
  if (!user) {
    stages.push({
      step: '2. JWT & Admin-Konto',
      module: 'src/auth.rs',
      status: 'blocked',
      detail: 'Kein gültiges Admin-Konto ausgewählt → 401 Unauthorized',
    });
    return { allowed: false, httpStatus: 401, stages };
  }
  if (!user.enabled) {
    stages.push({
      step: '2. JWT & Admin-Konto',
      module: 'src/auth.rs',
      status: 'blocked',
      detail: `Admin-Konto „${user.email}“ ist deaktiviert → 403 Forbidden`,
    });
    return { allowed: false, httpStatus: 403, stages };
  }
  stages.push({
    step: '2. JWT & Admin-Konto',
    module: 'src/auth.rs',
    status: 'pass',
    detail: `Admin-Konto „${user.name}“ (${user.email}) ist aktiv`,
  });

  if (user.allowedIps.length > 0) {
    const userIpOk = user.allowedIps.some((c) => matchesCidr(input.clientIp, c));
    if (!userIpOk) {
      stages.push({
        step: '3. Kontospezifische IP-Ebene',
        module: 'src/auth.rs',
        status: 'blocked',
        detail: `IP ${input.clientIp} nicht in den erlaubten Netzen von ${user.email} (${user.allowedIps.join(', ')}) → 403 Forbidden`,
      });
      return { allowed: false, httpStatus: 403, stages };
    }
    stages.push({
      step: '3. Kontospezifische IP-Ebene',
      module: 'src/auth.rs',
      status: 'pass',
      detail: `IP ${input.clientIp} entspricht den erlaubten CIDR-Regeln (${user.allowedIps.join(', ')}) → 200 OK`,
    });
  } else {
    stages.push({
      step: '3. Kontospezifische IP-Ebene',
      module: 'src/auth.rs',
      status: 'pass',
      detail: `Keine zusätzliche IP-Einschränkung für ${user.email} hinterlegt → 200 OK`,
    });
  }

  return { allowed: true, httpStatus: 200, stages };
}

export function traceProxyRequest(state: ProxyState, req: TraceRequest): TraceResult {
  const stages: TraceStage[] = [];
  const normalizedPath = req.path.startsWith('/') ? req.path : `/${req.path}`;
  const cleanHost = req.host.trim().toLowerCase();

  const listenPort = req.scheme === 'https' ? state.httpsPort : state.httpPort;
  stages.push({
    step: '1. Listener & Verbindung',
    module: 'src/main.rs',
    status: 'info',
    detail: `Eingehende ${req.scheme.toUpperCase()}-Verbindung auf Port :${listenPort} von ${req.clientIp}`,
  });

  let matchedCert: TlsCertificate | null = null;
  if (req.scheme === 'https') {
    matchedCert =
      state.certificates.find((c) => c.domainNames.some((d) => matchDomain(d, cleanHost))) ?? null;
    if (matchedCert) {
      stages.push({
        step: '2. TLS / SNI Resolver',
        module: 'src/tls.rs',
        status: 'pass',
        detail: `SNI „${cleanHost}“ → Zertifikat „${matchedCert.niceName}“ (TLS 1.3, gültig bis ${matchedCert.expiresAt})`,
      });
    } else {
      stages.push({
        step: '2. TLS / SNI Resolver',
        module: 'src/tls.rs',
        status: 'info',
        detail: `Kein passendes Zertifikat für „${cleanHost}“ gefunden — Fallback auf selbstsigniertes Zertifikat (rcgen)`,
      });
    }
  } else {
    stages.push({
      step: '2. TLS / SNI Resolver',
      module: 'src/tls.rs',
      status: 'info',
      detail: 'Unverschlüsselte HTTP-Anfrage — TLS-Handshake übersprungen',
    });
  }

  const findWellKnown = (bypassOnly: boolean): WellKnownEntry | null => {
    if (!normalizedPath.startsWith('/.well-known/')) return null;
    const subpath = normalizedPath.slice('/.well-known/'.length).split('?')[0];
    if (!subpath) return null;
    const candidates = (state.wellKnownEntries || []).filter(
      (e) => e.enabled && e.path === subpath && e.bypassSecurity === bypassOnly
    );
    const domainSpecific = candidates.find(
      (e) => e.domains.length > 0 && e.domains.some((d) => matchDomain(d, cleanHost))
    );
    if (domainSpecific) return domainSpecific;
    return candidates.find((e) => e.domains.length === 0) ?? null;
  };

  const buildWellKnownResult = (
    entry: WellKnownEntry,
    stepLabel: string,
    hostObj: ProxyHost | null
  ): TraceResult => {
    const scopeLabel =
      entry.domains.length > 0 ? `Domain-spezifisch (${entry.domains.join(', ')})` : 'Global (*)';
    const responseHeaders: Record<string, string> = {
      Server: 'FerroProxy/Rust',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control':
        entry.cacheControlSecs > 0 ? `public, max-age=${entry.cacheControlSecs}` : 'no-cache',
      ...entry.customHeaders,
    };
    if (entry.corsEnabled) {
      responseHeaders['Access-Control-Allow-Origin'] = '*';
    }

    if (entry.responseMode === 'redirect') {
      responseHeaders.Location = entry.redirectUrl;
      const statusText =
        entry.redirectCode === 301
          ? 'Moved Permanently'
          : entry.redirectCode === 302
            ? 'Found'
            : entry.redirectCode === 307
              ? 'Temporary Redirect'
              : 'Permanent Redirect';
      stages.push({
        step: stepLabel,
        module: 'src/proxy.rs',
        status: 'redirect',
        detail: `/.well-known/${entry.path} (${scopeLabel}) → HTTP ${entry.redirectCode} Weiterleitung nach ${entry.redirectUrl}`,
      });
      return {
        httpStatus: entry.redirectCode,
        statusText,
        outcome: 'redirected',
        upstreamUrl: entry.redirectUrl,
        matchedCertificate: matchedCert,
        matchedHost: hostObj,
        matchedRedirection: null,
        matchedWellKnown: entry,
        stages,
        forwardedHeaders: {},
        responseHeaders,
      };
    }

    responseHeaders['Content-Type'] = entry.contentType || 'text/plain; charset=utf-8';
    stages.push({
      step: stepLabel,
      module: 'src/proxy.rs',
      status: 'pass',
      detail: `Direktantwort für /.well-known/${entry.path} (${scopeLabel} · ${responseHeaders['Content-Type']}${entry.corsEnabled ? ' · CORS *' : ''}) — kein Upstream-Aufruf`,
    });
    return {
      httpStatus: 200,
      statusText: 'OK (.well-known)',
      outcome: 'well_known',
      upstreamUrl: null,
      matchedCertificate: matchedCert,
      matchedHost: hostObj,
      matchedRedirection: null,
      matchedWellKnown: entry,
      responseBodyPreview: entry.body,
      stages,
      forwardedHeaders: {},
      responseHeaders,
    };
  };

  const earlyWellKnown = findWellKnown(true);
  if (earlyWellKnown) {
    return buildWellKnownResult(earlyWellKnown, '3. Custom .well-known (RFC 8615)', null);
  }

  const matchedRedir = state.redirectionHosts.find(
    (r) => r.enabled && r.domainNames.some((d) => matchDomain(d, cleanHost))
  );

  if (matchedRedir) {
    if (matchedRedir.blockExploits && containsExploitPattern(normalizedPath)) {
      stages.push({
        step: '3. Exploit-Filter',
        module: 'src/proxy.rs',
        status: 'blocked',
        detail: `Verdächtiges Pfadmuster erkannt (${normalizedPath}) → 403 Forbidden`,
      });
      return {
        httpStatus: 403,
        statusText: 'Forbidden',
        outcome: 'blocked',
        upstreamUrl: null,
        matchedCertificate: matchedCert,
        matchedHost: null,
        matchedRedirection: matchedRedir,
        stages,
        forwardedHeaders: {},
        responseHeaders: { Server: 'FerroProxy/Rust', 'X-Blocked-Reason': 'exploit-filter' },
      };
    }

    const targetScheme =
      matchedRedir.forwardScheme === '$scheme' ? req.scheme : matchedRedir.forwardScheme;
    const location = matchedRedir.preservePath
      ? `${targetScheme}://${matchedRedir.forwardDomainName}${normalizedPath}`
      : `${targetScheme}://${matchedRedir.forwardDomainName}`;

    stages.push({
      step: '3. Weiterleitungsregel',
      module: 'src/proxy.rs',
      status: 'redirect',
      detail: `Treffer in Weiterleitung → HTTP ${matchedRedir.httpCode} nach ${location}`,
    });

    return {
      httpStatus: matchedRedir.httpCode,
      statusText:
        matchedRedir.httpCode === 301
          ? 'Moved Permanently'
          : matchedRedir.httpCode === 302
            ? 'Found'
            : matchedRedir.httpCode === 307
              ? 'Temporary Redirect'
              : 'Permanent Redirect',
      outcome: 'redirected',
      upstreamUrl: location,
      matchedCertificate: matchedCert,
      matchedHost: null,
      matchedRedirection: matchedRedir,
      stages,
      forwardedHeaders: {},
      responseHeaders: {
        Location: location,
        Server: 'FerroProxy/Rust',
      },
    };
  }

  const matchedHost = state.proxyHosts.find(
    (h) => h.enabled && h.domainNames.some((d) => matchDomain(d, cleanHost))
  );

  if (!matchedHost) {
    const dp = state.defaultPage;
    const knownZones = collectKnownZones(state);
    const hostWithoutPort = cleanHost.split(':')[0];
    const matchedZone = Array.from(knownZones).find(
      (z) => hostWithoutPort === z || hostWithoutPort.endsWith(`.${z}`)
    );
    const isApexOfKnownZone = Boolean(matchedZone && hostWithoutPort === matchedZone);
    const inScope =
      dp &&
      dp.mode !== 'not_found' &&
      (dp.scope === 'all_unmatched' || Boolean(matchedZone));

    const matchReason = isApexOfKnownZone
      ? `Hauptdomain „${hostWithoutPort}“ ohne eigenen Host (nur Subdomains vergeben)`
      : matchedZone
        ? `Nicht vergebene Subdomain unter „${matchedZone}“`
        : `Nicht vergebener Host „${hostWithoutPort}“`;

    if (inScope && dp.mode === 'redirect' && dp.redirectUrl.trim()) {
      const baseTarget = dp.redirectUrl.trim().replace(/\/+$/, '');
      const safePath = `/${normalizedPath.replace(/^\/+/, '').replace(/[\r\n\0]/g, '')}`;
      const location = dp.preservePath ? `${baseTarget}${safePath}` : dp.redirectUrl.trim();
      const statusText =
        dp.redirectCode === 301
          ? 'Moved Permanently (Default-Seite)'
          : dp.redirectCode === 302
            ? 'Found (Default-Seite)'
            : dp.redirectCode === 307
              ? 'Temporary Redirect (Default-Seite)'
              : 'Permanent Redirect (Default-Seite)';
      stages.push({
        step: '3. Default-Seite (Externe Weiterleitung)',
        module: 'src/proxy.rs',
        status: 'redirect',
        detail: `${matchReason} → HTTP ${dp.redirectCode} Weiterleitung nach ${location}`,
      });
      return {
        httpStatus: dp.redirectCode,
        statusText,
        outcome: 'redirected',
        upstreamUrl: location,
        matchedCertificate: matchedCert,
        matchedHost: null,
        matchedRedirection: null,
        stages,
        forwardedHeaders: {},
        responseHeaders: {
          Server: 'FerroProxy/Rust',
          Location: location,
          'Cache-Control': 'no-cache',
        },
      };
    }

    if (inScope && dp.mode === 'html') {
      const renderedHtml = (dp.htmlContent || '')
        .replace(/\{\{host\}\}/g, escapeHtmlText(hostWithoutPort))
        .replace(/\{\{path\}\}/g, escapeHtmlText(normalizedPath));
      const statusLabelMap: Record<number, string> = {
        200: 'OK (Default-Seite)',
        404: 'Not Found (Default-Seite)',
        410: 'Gone (Default-Seite)',
        451: 'Unavailable For Legal Reasons (Default-Seite)',
        503: 'Service Unavailable (Default-Seite)',
      };
      stages.push({
        step: '3. Default-Seite (Eigenes HTML)',
        module: 'src/proxy.rs',
        status: 'pass',
        detail: `${matchReason} → Eigene HTML-Default-Seite mit HTTP ${dp.htmlStatusCode} ausgeliefert`,
      });
      return {
        httpStatus: dp.htmlStatusCode,
        statusText: statusLabelMap[dp.htmlStatusCode] || 'Default-Seite',
        outcome: 'default_page',
        upstreamUrl: null,
        matchedCertificate: matchedCert,
        matchedHost: null,
        matchedRedirection: null,
        responseBodyPreview: renderedHtml,
        responseIsHtml: true,
        stages,
        forwardedHeaders: {},
        responseHeaders: {
          Server: 'FerroProxy/Rust',
          'Content-Type': 'text/html; charset=utf-8',
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
          'X-Frame-Options': 'SAMEORIGIN',
          'Cache-Control': 'no-cache',
        },
      };
    }

    stages.push({
      step: '3. Host-Router',
      module: 'src/proxy.rs',
      status: 'blocked',
      detail:
        dp && dp.mode !== 'not_found' && dp.scope === 'known_zones_only'
          ? `Host „${hostWithoutPort}“ gehört zu keiner bekannten Zone → 404 Not Found`
          : `Kein aktiver Proxy-Host für „${cleanHost}“ konfiguriert → 404 Not Found`,
    });
    return {
      httpStatus: 404,
      statusText: 'Not Found',
      outcome: 'not_found',
      upstreamUrl: null,
      matchedCertificate: matchedCert,
      matchedHost: null,
      matchedRedirection: null,
      stages,
      forwardedHeaders: {},
      responseHeaders: { Server: 'FerroProxy/Rust', 'Content-Type': 'text/plain; charset=utf-8' },
    };
  }

  stages.push({
    step: '3. Host-Router',
    module: 'src/proxy.rs',
    status: 'pass',
    detail: `Proxy-Host „${matchedHost.domainNames.join(', ')}“ gefunden (Upstream ${matchedHost.forwardScheme}://${matchedHost.forwardHost}:${matchedHost.forwardPort}${matchedHost.forwardPath || ''})`,
  });

  if (req.scheme === 'http' && matchedHost.forceSsl) {
    const httpsLocation = `https://${cleanHost}${normalizedPath}`;
    stages.push({
      step: '4. Force SSL',
      module: 'src/proxy.rs',
      status: 'redirect',
      detail: `Force SSL aktiv → Automatische 301-Umleitung auf ${httpsLocation}`,
    });
    return {
      httpStatus: 301,
      statusText: 'Moved Permanently',
      outcome: 'redirected',
      upstreamUrl: httpsLocation,
      matchedCertificate: matchedCert,
      matchedHost,
      matchedRedirection: null,
      stages,
      forwardedHeaders: {},
      responseHeaders: { Location: httpsLocation, Server: 'FerroProxy/Rust' },
    };
  }

  if (matchedHost.blockExploits && containsExploitPattern(normalizedPath)) {
    stages.push({
      step: '4. Exploit-Schutz',
      module: 'src/proxy.rs',
      status: 'blocked',
      detail: `Anfrage auf ${normalizedPath} durch Exploit-Schutz blockiert → 403 Forbidden`,
    });
    return {
      httpStatus: 403,
      statusText: 'Forbidden',
      outcome: 'blocked',
      upstreamUrl: null,
      matchedCertificate: matchedCert,
      matchedHost,
      matchedRedirection: null,
      stages,
      forwardedHeaders: {},
      responseHeaders: { Server: 'FerroProxy/Rust', 'X-Blocked-Reason': 'block-exploits' },
    };
  }

  let resolvedGeoCountry: string | null = null;
  const hostGeoMode = matchedHost.geoIp?.mode ?? 'inherit';
  if (state.geoIp.enabled && hostGeoMode !== 'disabled') {
    const geo = state.geoIp;
    const effectiveMode =
      hostGeoMode === 'allowlist' || hostGeoMode === 'blocklist' ? hostGeoMode : geo.mode;
    const effectiveCountries =
      hostGeoMode === 'allowlist' || hostGeoMode === 'blocklist'
        ? matchedHost.geoIp?.countries ?? []
        : geo.countries;
    const policyLabel =
      hostGeoMode === 'inherit'
        ? `Globale ${effectiveMode === 'allowlist' ? 'Allowlist' : 'Blocklist'}`
        : `Host-${effectiveMode === 'allowlist' ? 'Allowlist' : 'Blocklist'}`;

    const bypassHit = geo.bypassCidrs.find((c) => matchesCidr(req.clientIp, c));
    const lookup = simulateGeoLookup(req.clientIp);
    resolvedGeoCountry = lookup.countryCode;

    if (bypassHit) {
      stages.push({
        step: '3a. GeoIP-Blocker',
        module: 'src/geoip.rs',
        status: 'pass',
        detail: `Client-IP ${req.clientIp} entspricht Bypass-CIDR ${bypassHit} → GeoIP übersprungen`,
      });
    } else if (lookup.isPrivate && geo.allowPrivateIps) {
      stages.push({
        step: '3a. GeoIP-Blocker',
        module: 'src/geoip.rs',
        status: 'pass',
        detail: `Client-IP ${req.clientIp} ist eine private/lokale Adresse → automatisch erlaubt`,
      });
    } else if (lookup.asn && geo.blockedAsns.includes(lookup.asn)) {
      const statusText =
        geo.blockHttpStatus === 451
          ? 'Unavailable For Legal Reasons'
          : geo.blockHttpStatus === 429
            ? 'Too Many Requests'
            : 'Forbidden';
      stages.push({
        step: '3a. GeoIP-Blocker',
        module: 'src/geoip.rs',
        status: 'blocked',
        detail: `IP ${req.clientIp} (${lookup.countryCode ?? '??'} · AS${lookup.asn} ${lookup.asnOrg ?? ''}) durch ASN-Sperrliste blockiert → HTTP ${geo.blockHttpStatus}`,
      });
      return {
        httpStatus: geo.blockHttpStatus,
        statusText,
        outcome: 'blocked',
        upstreamUrl: null,
        matchedCertificate: matchedCert,
        matchedHost,
        matchedRedirection: null,
        stages,
        forwardedHeaders: {},
        responseHeaders: {
          Server: 'FerroProxy/Rust',
          'X-GeoIP-Action': `blocked-asn; asn=AS${lookup.asn}`,
          'Cache-Control': 'no-store',
        },
      };
    } else if (!lookup.countryCode) {
      if (geo.unknownCountryAction === 'block') {
        const statusText =
          geo.blockHttpStatus === 451
            ? 'Unavailable For Legal Reasons'
            : geo.blockHttpStatus === 429
              ? 'Too Many Requests'
              : 'Forbidden';
        stages.push({
          step: '3a. GeoIP-Blocker',
          module: 'src/geoip.rs',
          status: 'blocked',
          detail: `Land für IP ${req.clientIp} nicht in MMDB gefunden und „Unbekannte IPs blockieren“ aktiv → HTTP ${geo.blockHttpStatus}`,
        });
        return {
          httpStatus: geo.blockHttpStatus,
          statusText,
          outcome: 'blocked',
          upstreamUrl: null,
          matchedCertificate: matchedCert,
          matchedHost,
          matchedRedirection: null,
          stages,
          forwardedHeaders: {},
          responseHeaders: {
            Server: 'FerroProxy/Rust',
            'X-GeoIP-Action': 'blocked-unknown',
            'Cache-Control': 'no-store',
          },
        };
      }
      stages.push({
        step: '3a. GeoIP-Blocker',
        module: 'src/geoip.rs',
        status: 'info',
        detail: `Kein Ländereintrag für ${req.clientIp} in MMDB — Fallback „Erlauben“ aktiv`,
      });
    } else {
      const inList = effectiveCountries.includes(lookup.countryCode);
      const isBlocked = effectiveMode === 'blocklist' ? inList : !inList;
      if (isBlocked) {
        const statusText =
          geo.blockHttpStatus === 451
            ? 'Unavailable For Legal Reasons'
            : geo.blockHttpStatus === 429
              ? 'Too Many Requests'
              : 'Forbidden';
        stages.push({
          step: '3a. GeoIP-Blocker',
          module: 'src/geoip.rs',
          status: 'blocked',
          detail: `IP ${req.clientIp} → ${lookup.countryCode} (${getCountryName(lookup.countryCode)}${lookup.asn ? `, AS${lookup.asn}` : ''}) durch ${policyLabel} (${effectiveCountries.join(', ') || 'leer'}) blockiert → HTTP ${geo.blockHttpStatus}`,
        });
        return {
          httpStatus: geo.blockHttpStatus,
          statusText,
          outcome: 'blocked',
          upstreamUrl: null,
          matchedCertificate: matchedCert,
          matchedHost,
          matchedRedirection: null,
          stages,
          forwardedHeaders: {},
          responseHeaders: {
            Server: 'FerroProxy/Rust',
            'X-GeoIP-Action': `blocked-${effectiveMode}; country=${lookup.countryCode}`,
            'Cache-Control': 'no-store',
          },
        };
      }
      stages.push({
        step: '3a. GeoIP-Blocker',
        module: 'src/geoip.rs',
        status: 'pass',
        detail: `IP ${req.clientIp} → ${lookup.countryCode} (${getCountryName(lookup.countryCode)}${lookup.asn ? `, AS${lookup.asn}` : ''}) erlaubt (${policyLabel})${geo.injectCountryHeader ? ` · setzt ${geo.countryHeaderName}: ${lookup.countryCode}` : ''}`,
      });
    }
  } else if (state.geoIp.enabled && hostGeoMode === 'disabled') {
    stages.push({
      step: '3a. GeoIP-Blocker',
      module: 'src/geoip.rs',
      status: 'info',
      detail: 'GeoIP-Prüfung für diesen Host explizit deaktiviert',
    });
  }

  let powVerified = false;
  if (state.crowdsec.enabled && matchedHost.crowdsecEnabled !== false) {
    const cs = state.crowdsec;
    const whitelisted = cs.whitelistCidrs.find((c) => matchesCidr(req.clientIp, c));
    if (whitelisted) {
      stages.push({
        step: '3b. CrowdSec Bouncer',
        module: 'src/crowdsec.rs',
        status: 'pass',
        detail: `Client-IP ${req.clientIp} steht auf der CrowdSec-Whitelist (${whitelisted})`,
      });
    } else {
      const matchedDecision = cs.decisions.find((d) => matchesCidr(req.clientIp, d.value));
      if (matchedDecision) {
        if (matchedDecision.type === 'ban' || cs.captchaAction === 'ban') {
          stages.push({
            step: '3b. CrowdSec Bouncer',
            module: 'src/crowdsec.rs',
            status: 'blocked',
            detail: `CrowdSec ${matchedDecision.type.toUpperCase()} (${matchedDecision.origin}: ${matchedDecision.scenario}) für ${matchedDecision.value} → HTTP ${cs.banHttpStatus}`,
          });
          return {
            httpStatus: cs.banHttpStatus,
            statusText: cs.banHttpStatus === 429 ? 'Too Many Requests' : 'Forbidden',
            outcome: 'blocked',
            upstreamUrl: null,
            matchedCertificate: matchedCert,
            matchedHost,
            matchedRedirection: null,
            stages,
            forwardedHeaders: {},
            responseHeaders: {
              Server: 'FerroProxy/Rust',
              'X-CrowdSec-Decision': matchedDecision.type,
              'X-CrowdSec-Scenario': matchedDecision.scenario,
              'Cache-Control': 'no-store',
            },
          };
        }

        // captcha -> lokaler Anubis SHA-256 Proof-of-Work
        if (req.powCookieValid) {
          powVerified = true;
          stages.push({
            step: '3b. CrowdSec Bouncer',
            module: 'src/crowdsec.rs',
            status: 'pass',
            detail: `CrowdSec CAPTCHA (${matchedDecision.scenario}) durch gültiges ferroproxy_pow Cookie bereits gelöst`,
          });
        } else {
          const diff = matchedHost.botProtection?.difficulty ?? 4;
          stages.push({
            step: '3b. CrowdSec Bouncer',
            module: 'src/crowdsec.rs',
            status: 'redirect',
            detail: `CrowdSec CAPTCHA (${matchedDecision.origin}: ${matchedDecision.scenario}) für ${matchedDecision.value} → Anubis SHA-256 PoW-Challenge (Schwierigkeit ${diff}) ausgelöst`,
          });
          return {
            httpStatus: 200,
            statusText: 'OK (CrowdSec → PoW Challenge)',
            outcome: 'challenge',
            upstreamUrl: null,
            matchedCertificate: matchedCert,
            matchedHost,
            matchedRedirection: null,
            stages,
            forwardedHeaders: {},
            responseHeaders: {
              Server: 'FerroProxy/Rust',
              'Content-Type': 'text/html; charset=utf-8',
              'Cache-Control': 'no-store, max-age=0',
              'X-CrowdSec-Decision': 'captcha -> pow_challenge',
              'X-CrowdSec-Scenario': matchedDecision.scenario,
              'X-FerroProxy-PoW': `challenge; algorithm=sha256; difficulty=${diff}`,
            },
          };
        }
      } else {
        stages.push({
          step: '3b. CrowdSec Bouncer',
          module: 'src/crowdsec.rs',
          status: 'pass',
          detail: `Keine aktive Decision für ${req.clientIp} im ${cs.mode === 'stream' ? 'Stream-Cache' : 'LAPI-Live-Check'}${cs.appsecEnabled ? ' + AppSec WAF OK' : ''}`,
        });
      }
    }
  }

  const bp = matchedHost.botProtection;
  if (bp?.enabled) {
    const ua = (req.userAgent || '').trim();
    const uaLower = ua.toLowerCase();
    const pathBypass = bp.bypassPaths.find((p) => p.length > 0 && normalizedPath.startsWith(p));
    const cidrBypass = bp.bypassCidrs.find((c) => matchesCidr(req.clientIp, c));
    const linkPreviewPatterns = ['discordbot', 'slackbot', 'telegrambot', 'whatsapp', 'mastodon', 'bluesky'];
    const isLinkPreview =
      bp.allowLinkPreviews && linkPreviewPatterns.some((pat) => uaLower.includes(pat));
    const allowedBot = bp.allowedUserAgents.find(
      (pat) => pat.trim() && uaLower.includes(pat.trim().toLowerCase())
    );
    const blockedScraper = bp.blockedUserAgents.find(
      (pat) => pat.trim() && uaLower.includes(pat.trim().toLowerCase())
    );

    if (pathBypass) {
      stages.push({
        step: '4a. Bot-Schutz (Anubis PoW)',
        module: 'src/pow.rs',
        status: 'info',
        detail: `Pfad „${normalizedPath}“ entspricht Bypass-Regel „${pathBypass}“ → PoW-Prüfung übersprungen`,
      });
    } else if (cidrBypass) {
      stages.push({
        step: '4a. Bot-Schutz (Anubis PoW)',
        module: 'src/pow.rs',
        status: 'pass',
        detail: `Client-IP ${req.clientIp} liegt in vertrauenswürdigem Netz ${cidrBypass} → PoW übersprungen`,
      });
    } else if (allowedBot || isLinkPreview) {
      stages.push({
        step: '4a. Bot-Schutz (Anubis PoW)',
        module: 'src/pow.rs',
        status: 'pass',
        detail: allowedBot
          ? `User-Agent entspricht erlaubtem Bot „${allowedBot}“ → PoW übersprungen`
          : 'OpenGraph/Link-Vorschau-Crawler erkannt und erlaubt → PoW übersprungen',
      });
    } else if (blockedScraper && bp.mode === 'strict') {
      stages.push({
        step: '4a. Bot-Schutz (Anubis PoW)',
        module: 'src/pow.rs',
        status: 'blocked',
        detail: `Bekannter KI-Scraper „${blockedScraper}“ im Strict-Modus erkannt → 403 Forbidden (ohne Upstream-Last)`,
      });
      return {
        httpStatus: 403,
        statusText: 'Forbidden',
        outcome: 'blocked',
        upstreamUrl: null,
        matchedCertificate: matchedCert,
        matchedHost,
        matchedRedirection: null,
        stages,
        forwardedHeaders: {},
        responseHeaders: {
          Server: 'FerroProxy/Rust',
          'X-FerroProxy-PoW': `blocked; rule=${blockedScraper}`,
          'Cache-Control': 'no-store',
        },
      };
    } else if (req.powCookieValid) {
      powVerified = true;
      stages.push({
        step: '4a. Bot-Schutz (Anubis PoW)',
        module: 'src/pow.rs',
        status: 'pass',
        detail: `Gültiges signiertes ferroproxy_pow Cookie (Schwierigkeit ${bp.difficulty}, TTL ${bp.cookieTtlHours}h) verifiziert`,
      });
    } else {
      const effectiveDiff = blockedScraper ? Math.min(6, bp.difficulty + 1) : bp.difficulty;
      const expectedHashes = Math.pow(16, effectiveDiff).toLocaleString('de-DE');
      stages.push({
        step: '4a. Bot-Schutz (Anubis PoW)',
        module: 'src/pow.rs',
        status: 'redirect',
        detail: `Kein gültiges ferroproxy_pow Cookie → SHA-256 Proof-of-Work Challenge ausgeliefert (Schwierigkeit ${effectiveDiff}, Ø ${expectedHashes} Hashes, Verify via /_ferroproxy/pow/verify)`,
      });
      return {
        httpStatus: 200,
        statusText: 'OK (PoW Challenge)',
        outcome: 'challenge',
        upstreamUrl: null,
        matchedCertificate: matchedCert,
        matchedHost,
        matchedRedirection: null,
        stages,
        forwardedHeaders: {},
        responseHeaders: {
          Server: 'FerroProxy/Rust',
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store, max-age=0',
          'X-FerroProxy-PoW': `challenge; algorithm=sha256; difficulty=${effectiveDiff}`,
          'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
        },
      };
    }
  }

  let passAuth = true;
  let ssoInjectedHeaders: Record<string, string> = {};
  if (matchedHost.accessListId) {
    const acl = state.accessLists.find((a) => a.id === matchedHost.accessListId);
    if (acl) {
      passAuth = acl.passAuth;
      const evaluation = evaluateAccessList(acl, req, normalizedPath, cleanHost);
      if (!evaluation.allowed) {
        const isSsoRedirect = evaluation.status === 302 && Boolean(evaluation.redirectLocation);
        stages.push({
          step: '4. Zugriffsliste (IP, Basic Auth & SSO)',
          module: 'src/access.rs',
          status: isSsoRedirect ? 'redirect' : 'blocked',
          detail: evaluation.reason,
        });
        const respHeaders: Record<string, string> = { Server: 'FerroProxy/Rust' };
        if (evaluation.status === 401) {
          respHeaders['WWW-Authenticate'] = `Basic realm="${acl.name}"`;
        }
        if (evaluation.redirectLocation) {
          respHeaders.Location = evaluation.redirectLocation;
        }
        return {
          httpStatus: evaluation.status,
          statusText:
            evaluation.status === 302
              ? 'Found'
              : evaluation.status === 401
                ? 'Unauthorized'
                : 'Forbidden',
          outcome: isSsoRedirect ? 'redirected' : 'blocked',
          upstreamUrl: evaluation.redirectLocation ?? null,
          matchedCertificate: matchedCert,
          matchedHost,
          matchedRedirection: null,
          stages,
          forwardedHeaders: {},
          responseHeaders: respHeaders,
        };
      }
      if (evaluation.injectedHeaders) {
        ssoInjectedHeaders = evaluation.injectedHeaders;
      }
      stages.push({
        step: '4. Zugriffsliste (IP, Basic Auth & SSO)',
        module: 'src/access.rs',
        status: 'pass',
        detail: evaluation.reason,
      });
    }
  } else {
    stages.push({
      step: '4. Zugriffsliste (IP, Basic Auth & SSO)',
      module: 'src/access.rs',
      status: 'info',
      detail: 'Öffentlich zugänglich — keine Zugriffsliste zugewiesen',
    });
  }

  const protectedWellKnown = findWellKnown(false);
  if (protectedWellKnown) {
    return buildWellKnownResult(protectedWellKnown, '5. Custom .well-known (geschützt)', matchedHost);
  }

  const sortedLocations = [...matchedHost.locations].sort((a, b) => b.path.length - a.path.length);
  const matchedLocation = sortedLocations.find((loc) => normalizedPath.startsWith(loc.path));

  let targetScheme = matchedHost.forwardScheme;
  let targetHost = matchedHost.forwardHost;
  let targetPort = matchedHost.forwardPort;
  let targetPath = normalizedPath;
  const extraHeaders: Record<string, string> = { ...matchedHost.customHeaders };

  let appliedForwardPrefix: string | null = null;
  if (matchedLocation) {
    targetScheme = matchedLocation.forwardScheme;
    targetHost = matchedLocation.forwardHost;
    targetPort = matchedLocation.forwardPort;
    if (matchedLocation.stripPrefix) {
      const stripped = normalizedPath.slice(matchedLocation.path.length);
      targetPath = stripped.startsWith('/') ? stripped : `/${stripped}`;
    }
    Object.assign(extraHeaders, matchedLocation.customHeaders);
    stages.push({
      step: '5. Custom Location',
      module: 'src/proxy.rs',
      status: 'pass',
      detail: `Pfad-Präfix „${matchedLocation.path}“ greift → Weiterleitung an ${targetScheme}://${targetHost}:${targetPort}${targetPath}`,
    });
  } else if (matchedHost.forwardPath && matchedHost.forwardPath !== '/') {
    const cleanBase = matchedHost.forwardPath.replace(/\/+$/, '');
    const mode = matchedHost.forwardPathMode || 'redirect';
    if (mode === 'redirect' && normalizedPath === '/' && req.method === 'GET') {
      stages.push({
        step: '5. Ziel-Pfad Weiterleitung',
        module: 'src/proxy.rs',
        status: 'redirect',
        detail: `Startseite „/“ wird per HTTP 302 auf „${cleanBase}“ umgeleitet (Modus: Startseite umleiten)`,
      });
      return {
        httpStatus: 302,
        statusText: 'Found',
        outcome: 'redirected',
        upstreamUrl: cleanBase,
        matchedCertificate: matchedCert,
        matchedHost,
        matchedRedirection: null,
        stages,
        forwardedHeaders: {},
        responseHeaders: {
          Server: 'FerroProxy/Rust',
          Location: cleanBase,
          'Cache-Control': 'no-store',
        },
      };
    } else if (mode === 'root') {
      targetPath = normalizedPath === '/' ? cleanBase : normalizedPath;
    } else if (mode === 'prefix') {
      const suffix = normalizedPath.startsWith('/') ? normalizedPath : `/${normalizedPath}`;
      targetPath =
        suffix === '/'
          ? cleanBase
          : suffix === cleanBase || suffix.startsWith(`${cleanBase}/`)
            ? suffix
            : `${cleanBase}${suffix}`;
      appliedForwardPrefix = cleanBase;
    }
  }

  if (req.websocketUpgrade && !matchedHost.websocketSupport) {
    stages.push({
      step: '6. WebSocket-Upgrade',
      module: 'src/proxy.rs',
      status: 'blocked',
      detail: 'WebSocket-Unterstützung ist für diesen Host deaktiviert → Upgrade-Header entfernt (426)',
    });
    return {
      httpStatus: 426,
      statusText: 'Upgrade Required',
      outcome: 'blocked',
      upstreamUrl: `${targetScheme}://${targetHost}:${targetPort}${targetPath}`,
      matchedCertificate: matchedCert,
      matchedHost,
      matchedRedirection: null,
      stages,
      forwardedHeaders: {},
      responseHeaders: { Server: 'FerroProxy/Rust' },
    };
  }

  const upstreamUrl = `${targetScheme}://${targetHost}:${targetPort}${targetPath}`;
  const forwardedHeaders: Record<string, string> = {
    Host: cleanHost,
    'X-Real-IP': req.clientIp,
    'X-Forwarded-For': req.clientIp,
    'X-Forwarded-Proto': req.scheme,
    'X-Forwarded-Host': cleanHost,
  };

  if (req.websocketUpgrade && matchedHost.websocketSupport) {
    forwardedHeaders.Connection = 'Upgrade';
    forwardedHeaders.Upgrade = 'websocket';
  }
  if (passAuth && req.basicUser) {
    forwardedHeaders.Authorization = 'Basic ••••••••';
  }
  if (powVerified) {
    forwardedHeaders['X-FerroProxy-PoW'] = 'verified';
  }
  if (state.geoIp.enabled && state.geoIp.injectCountryHeader && resolvedGeoCountry) {
    forwardedHeaders[state.geoIp.countryHeaderName || 'X-GeoIP-Country'] = resolvedGeoCountry;
  }
  if (appliedForwardPrefix) {
    forwardedHeaders['X-Forwarded-Prefix'] = appliedForwardPrefix;
  }
  Object.assign(forwardedHeaders, ssoInjectedHeaders);

  const responseHeaders: Record<string, string> = {
    Server: 'FerroProxy/Rust',
    ...extraHeaders,
  };

  if (req.scheme === 'https' && matchedHost.hstsEnabled) {
    responseHeaders['Strict-Transport-Security'] = matchedHost.hstsSubdomains
      ? 'max-age=63072000; includeSubDomains; preload'
      : 'max-age=31536000';
  }
  if (matchedHost.cacheAssets) {
    responseHeaders['Cache-Control'] = 'public, max-age=86400';
  }

  stages.push({
    step: matchedLocation ? '6. Upstream-Forwarding' : '5. Upstream-Forwarding',
    module: 'src/proxy.rs',
    status: 'pass',
    detail: req.websocketUpgrade
      ? `Bidirektionaler WebSocket-Tunnel (101 Switching Protocols) zu ${upstreamUrl}`
      : `${req.method} weitergeleitet über Hyper Connection Pool an ${upstreamUrl}`,
  });

  return {
    httpStatus: req.websocketUpgrade ? 101 : 200,
    statusText: req.websocketUpgrade ? 'Switching Protocols' : 'OK',
    outcome: req.websocketUpgrade ? 'websocket' : 'proxied',
    upstreamUrl,
    matchedCertificate: matchedCert,
    matchedHost,
    matchedRedirection: null,
    stages,
    forwardedHeaders,
    responseHeaders,
  };
}

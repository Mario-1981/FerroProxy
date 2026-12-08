import * as acme from 'acme-client';
import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import type { AcmeChallenge, DnsProvider } from '../src/types/proxy.ts';
import type { PersistenceManager } from './persistence.ts';
import type { LiveProxyEngine } from './proxyEngine.ts';

export interface ParsedCertMetadata {
  issuedAt: string;
  expiresAt: string;
  fingerprint: string;
  issuer: string;
  subjectAltNames: string[];
}

export interface IssueAcmeParams {
  domains: string[];
  email: string;
  challenge: AcmeChallenge;
  staging: boolean;
  dnsProvider?: DnsProvider;
  dnsToken?: string;
  proxyEngine: LiveProxyEngine;
  persistence: PersistenceManager;
}

export interface IssuedAcmeResult extends ParsedCertMetadata {
  fullchainPem: string;
  privkeyPem: string;
}

const accountKeyMemoryCache = new Map<string, string>();
let acmeIssuanceInFlight = false;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function extractFirstLeafCertPem(fullchainPem: string): string {
  const match = fullchainPem.match(
    /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/
  );
  if (!match) {
    throw new Error('Ungültiges PEM-Format: Kein CERTIFICATE-Block gefunden.');
  }
  return match[0];
}

function formatIssuerName(rawIssuer: string): string {
  const fields: Record<string, string> = {};
  for (const line of rawIssuer.split('\n')) {
    const idx = line.indexOf('=');
    if (idx > 0) {
      const key = line.slice(0, idx).trim();
      const val = line.slice(idx + 1).trim();
      if (key && val) fields[key] = val;
    }
  }
  const org = fields.O;
  const cn = fields.CN;
  if (org && cn && org !== cn) return `${org} (${cn})`;
  return cn || org || rawIssuer.replace(/\n/g, ', ').trim() || 'Unbekannter Aussteller';
}

export function parseX509Metadata(fullchainPem: string): ParsedCertMetadata {
  const leafPem = extractFirstLeafCertPem(fullchainPem);
  const x509 = new crypto.X509Certificate(leafPem);

  const validFrom = new Date(x509.validFrom);
  const validTo = new Date(x509.validTo);
  if (Number.isNaN(validFrom.getTime()) || Number.isNaN(validTo.getTime())) {
    throw new Error('Ungültige Gültigkeitsdaten im X.509-Zertifikat.');
  }

  const subjectAltNames: string[] = [];
  if (x509.subjectAltName) {
    for (const part of x509.subjectAltName.split(',')) {
      const trimmed = part.trim();
      if (trimmed.startsWith('DNS:')) {
        subjectAltNames.push(trimmed.slice(4).trim().toLowerCase());
      }
    }
  }

  return {
    issuedAt: validFrom.toISOString().slice(0, 10),
    expiresAt: validTo.toISOString().slice(0, 10),
    fingerprint: `SHA256:${x509.fingerprint256}`,
    issuer: formatIssuerName(x509.issuer),
    subjectAltNames,
  };
}

export function validatePemPair(fullchainPem: string, privkeyPem: string): ParsedCertMetadata {
  const meta = parseX509Metadata(fullchainPem);
  if (!privkeyPem.includes('-----BEGIN') || !privkeyPem.includes('PRIVATE KEY-----')) {
    throw new Error('Ungültiges PEM-Format: Kein PRIVATE KEY-Block gefunden.');
  }
  try {
    tls.createSecureContext({ cert: fullchainPem, key: privkeyPem });
  } catch (err) {
    throw new Error(
      `Zertifikat und privater Schlüssel passen nicht zusammen oder sind beschädigt: ${(err as Error).message}`
    );
  }
  return meta;
}

function isPublicAcmeDomain(raw: string): boolean {
  const clean = raw.startsWith('*.') ? raw.slice(2) : raw;
  if (!clean || clean.length > 253) return false;
  if (net.isIP(clean)) return false;
  if (
    clean === 'localhost' ||
    clean.endsWith('.local') ||
    clean.endsWith('.localhost') ||
    clean.endsWith('.internal') ||
    clean.endsWith('.lan') ||
    clean.endsWith('.home.arpa')
  ) {
    return false;
  }
  const labels = clean.split('.');
  if (labels.length < 2) return false;
  return labels.every(
    (label) =>
      label.length >= 1 &&
      label.length <= 63 &&
      /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label)
  );
}

function candidateParentZones(domain: string): string[] {
  const labels = domain.toLowerCase().replace(/^\*\./, '').split('.').filter(Boolean);
  const candidates: string[] = [];
  for (let i = 0; i <= labels.length - 2; i += 1) {
    candidates.push(labels.slice(i).join('.'));
  }
  return candidates;
}

interface DnsRecordCleanup {
  provider: DnsProvider;
  zoneId?: string;
  recordId?: string;
  duckDomain?: string;
}

// --- Cloudflare DNS-01 (hardcoded https://api.cloudflare.com/client/v4) ---
async function cloudflareCreateTxt(
  domain: string,
  txtValue: string,
  token: string
): Promise<DnsRecordCleanup> {
  const cleanDomain = domain.toLowerCase().replace(/^\*\./, '');
  const headers = {
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
  };

  let zoneId: string | null = null;
  for (const candidate of candidateParentZones(cleanDomain)) {
    const res = await fetch(
      `https://api.cloudflare.com/client/v4/zones?name=${encodeURIComponent(candidate)}&status=active`,
      { headers, signal: AbortSignal.timeout(15_000) }
    );
    if (res.status === 401 || res.status === 403) {
      throw new Error(
        'Cloudflare API-Token ungültig oder fehlende Berechtigung (benötigt Zone:Read und DNS:Edit).'
      );
    }
    if (!res.ok) continue;
    const json = (await res.json()) as {
      success?: boolean;
      result?: Array<{ id?: string; name?: string }>;
    };
    if (json.success && json.result && json.result.length > 0 && json.result[0].id) {
      zoneId = json.result[0].id;
      break;
    }
  }

  if (!zoneId) {
    throw new Error(
      `Keine passende Cloudflare-Zone für "${cleanDomain}" gefunden. Token-Rechte (Zone:Read, DNS:Edit) prüfen.`
    );
  }

  const recordName = `_acme-challenge.${cleanDomain}`;
  const createRes = await fetch(
    `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/dns_records`,
    {
      method: 'POST',
      headers,
      body: JSON.stringify({
        type: 'TXT',
        name: recordName,
        content: `"${txtValue}"`,
        ttl: 120,
      }),
      signal: AbortSignal.timeout(15_000),
    }
  );
  const createJson = (await createRes.json().catch(() => ({}))) as {
    success?: boolean;
    result?: { id?: string };
    errors?: Array<{ message?: string }>;
  };
  if (!createRes.ok || !createJson.success || !createJson.result?.id) {
    const msg = createJson.errors?.[0]?.message || `HTTP ${createRes.status}`;
    throw new Error(`Cloudflare TXT-Eintrag für ${recordName} fehlgeschlagen: ${msg}`);
  }

  return { provider: 'cloudflare', zoneId, recordId: createJson.result.id };
}

async function cloudflareDeleteTxt(cleanup: DnsRecordCleanup, token: string): Promise<void> {
  if (!cleanup.zoneId || !cleanup.recordId) return;
  try {
    await fetch(
      `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(cleanup.zoneId)}/dns_records/${encodeURIComponent(cleanup.recordId)}`,
      {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(15_000),
      }
    );
  } catch {
    // Cleanup best-effort
  }
}

// --- Hetzner DNS-01 (hardcoded https://dns.hetzner.com/api/v1) ---
async function hetznerCreateTxt(
  domain: string,
  txtValue: string,
  token: string
): Promise<DnsRecordCleanup> {
  const cleanDomain = domain.toLowerCase().replace(/^\*\./, '');
  const headers = {
    'Auth-API-Token': token,
    'Content-Type': 'application/json',
  };

  let zoneId: string | null = null;
  let zoneName: string | null = null;
  for (const candidate of candidateParentZones(cleanDomain)) {
    const res = await fetch(
      `https://dns.hetzner.com/api/v1/zones?name=${encodeURIComponent(candidate)}`,
      { headers, signal: AbortSignal.timeout(15_000) }
    );
    if (res.status === 401 || res.status === 403) {
      throw new Error('Hetzner DNS API-Token ungültig oder fehlende Berechtigung.');
    }
    if (!res.ok) continue;
    const json = (await res.json()) as {
      zones?: Array<{ id?: string; name?: string }>;
    };
    const found = json.zones?.find((z) => z.name?.toLowerCase() === candidate);
    if (found?.id && found.name) {
      zoneId = found.id;
      zoneName = found.name.toLowerCase();
      break;
    }
  }

  if (!zoneId || !zoneName) {
    throw new Error(`Keine passende Hetzner-DNS-Zone für "${cleanDomain}" gefunden.`);
  }

  const relativePrefix =
    cleanDomain === zoneName
      ? '_acme-challenge'
      : `_acme-challenge.${cleanDomain.slice(0, -(zoneName.length + 1))}`;

  const createRes = await fetch('https://dns.hetzner.com/api/v1/records', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      zone_id: zoneId,
      type: 'TXT',
      name: relativePrefix,
      value: `"${txtValue}"`,
      ttl: 60,
    }),
    signal: AbortSignal.timeout(15_000),
  });
  const createJson = (await createRes.json().catch(() => ({}))) as {
    record?: { id?: string };
    error?: { message?: string };
  };
  if (!createRes.ok || !createJson.record?.id) {
    const msg = createJson.error?.message || `HTTP ${createRes.status}`;
    throw new Error(`Hetzner TXT-Eintrag fehlgeschlagen: ${msg}`);
  }

  return { provider: 'hetzner', recordId: createJson.record.id };
}

async function hetznerDeleteTxt(cleanup: DnsRecordCleanup, token: string): Promise<void> {
  if (!cleanup.recordId) return;
  try {
    await fetch(
      `https://dns.hetzner.com/api/v1/records/${encodeURIComponent(cleanup.recordId)}`,
      {
        method: 'DELETE',
        headers: { 'Auth-API-Token': token },
        signal: AbortSignal.timeout(15_000),
      }
    );
  } catch {
    // Cleanup best-effort
  }
}

// --- DuckDNS DNS-01 (hardcoded https://www.duckdns.org/update) ---
async function duckdnsCreateTxt(
  domain: string,
  txtValue: string,
  token: string
): Promise<DnsRecordCleanup> {
  const cleanDomain = domain.toLowerCase().replace(/^\*\./, '');
  if (!cleanDomain.endsWith('.duckdns.org')) {
    throw new Error(
      `DuckDNS unterstützt nur *.duckdns.org-Domains (angegeben: "${cleanDomain}").`
    );
  }
  const subParts = cleanDomain.slice(0, -'.duckdns.org'.length).split('.').filter(Boolean);
  const duckDomain = subParts[subParts.length - 1];
  if (!duckDomain || !/^[a-z0-9-]+$/i.test(duckDomain)) {
    throw new Error(`Ungültige DuckDNS-Subdomain: "${cleanDomain}".`);
  }

  const res = await fetch(
    `https://www.duckdns.org/update?domains=${encodeURIComponent(duckDomain)}&token=${encodeURIComponent(token)}&txt=${encodeURIComponent(txtValue)}`,
    { signal: AbortSignal.timeout(15_000) }
  );
  const body = (await res.text()).trim();
  if (!res.ok || body !== 'OK') {
    throw new Error('DuckDNS TXT-Update fehlgeschlagen (Token oder Domain-Name prüfen).');
  }
  return { provider: 'duckdns', duckDomain };
}

async function duckdnsDeleteTxt(cleanup: DnsRecordCleanup, token: string): Promise<void> {
  if (!cleanup.duckDomain) return;
  try {
    await fetch(
      `https://www.duckdns.org/update?domains=${encodeURIComponent(cleanup.duckDomain)}&token=${encodeURIComponent(token)}&txt=&clear=true`,
      { signal: AbortSignal.timeout(15_000) }
    );
  } catch {
    // Cleanup best-effort
  }
}

async function getOrCreateAccountKey(
  staging: boolean,
  persistence: PersistenceManager
): Promise<string> {
  const filename = staging ? 'acme-staging-account.key' : 'acme-account.key';
  const cached = accountKeyMemoryCache.get(filename);
  if (cached) return cached;

  const fromDisk = persistence.loadSecretFile('certs', filename);
  if (fromDisk && fromDisk.includes('-----BEGIN')) {
    accountKeyMemoryCache.set(filename, fromDisk);
    return fromDisk;
  }

  const keyBuf = await acme.crypto.createPrivateKey(2048);
  const keyPem = keyBuf.toString('utf8');
  accountKeyMemoryCache.set(filename, keyPem);
  persistence.saveSecretFile('certs', filename, keyPem);
  return keyPem;
}

function translateAcmeError(err: unknown, challenge: AcmeChallenge, httpPort: number): string {
  const raw = err instanceof Error ? err.message : String(err);
  const lower = raw.toLowerCase();

  if (lower.includes('too many certificates') || lower.includes('ratelimited')) {
    return `Let's Encrypt Rate-Limit erreicht (${raw}). Bitte später erneut versuchen oder zuerst im Staging-Modus testen.`;
  }
  if (
    challenge === 'http-01' &&
    (lower.includes('connection refused') ||
      lower.includes('timeout during connect') ||
      lower.includes('fetching http://') ||
      lower.includes('invalid response from http://'))
  ) {
    return `Let's Encrypt HTTP-01 Validierung fehlgeschlagen: Deine Domain war über Port 80 nicht erreichbar (Proxy-HTTP-Port ist :${httpPort}). Prüfe DNS-A/AAAA-Eintrag, Router-Portweiterleitung auf Port 80 und ob kein anderer Dienst Port 80 blockiert. Detail: ${raw}`;
  }
  if (lower.includes('dns problem') || lower.includes('nxdomain') || lower.includes('servfail')) {
    return `Let's Encrypt DNS-Fehler: Für die Domain wurde kein gültiger DNS-Eintrag gefunden. Detail: ${raw}`;
  }
  if (lower.includes('unauthorized')) {
    return `Let's Encrypt Validierung abgelehnt (${challenge.toUpperCase()}): ${raw}`;
  }
  return `Let's Encrypt Ausstellung fehlgeschlagen: ${raw}`;
}

export async function issueAcmeCertificate(params: IssueAcmeParams): Promise<IssuedAcmeResult> {
  const { domains, email, challenge, staging, dnsProvider, dnsToken, proxyEngine, persistence } =
    params;

  const normalizedDomains = [
    ...new Set(domains.map((d) => d.trim().toLowerCase()).filter(Boolean)),
  ];
  if (normalizedDomains.length === 0) {
    throw new Error('Bitte mindestens eine öffentliche Domain angeben.');
  }
  for (const d of normalizedDomains) {
    if (!isPublicAcmeDomain(d)) {
      throw new Error(
        `Ungültige oder nicht-öffentliche Domain für Let's Encrypt: "${d}". Let's Encrypt stellt Zertifikate nur für echte, öffentlich auflösbare Domains aus (nicht für localhost, IPs oder .local).`
      );
    }
  }

  const trimmedEmail = email.trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
    throw new Error(
      'Bitte eine gültige E-Mail-Adresse für das Let’s Encrypt ACME-Konto angeben.'
    );
  }

  const hasWildcard = normalizedDomains.some((d) => d.startsWith('*.'));
  if (hasWildcard && challenge === 'http-01') {
    throw new Error(
      'Wildcard-Zertifikate (*.domain.de) werden von Let’s Encrypt nur per DNS-01 ausgestellt. Bitte DNS-01 wählen und einen DNS-Anbieter konfigurieren.'
    );
  }

  const runtimeStatus = proxyEngine.getStatus(persistence.isActive(), persistence.getError());
  if (challenge === 'http-01') {
    if (!runtimeStatus.enabled || !runtimeStatus.http.listening) {
      const reason = runtimeStatus.http.error
        ? ` (${runtimeStatus.http.error})`
        : ' (Live-Proxy-Engine ist nicht aktiv)';
      throw new Error(
        `HTTP-01 erfordert einen laufenden HTTP-Proxy-Listener auf Port ${runtimeStatus.http.port}${reason}. Alternativ kannst du DNS-01 nutzen.`
      );
    }
  } else {
    if (!dnsProvider || !['cloudflare', 'hetzner', 'duckdns'].includes(dnsProvider)) {
      throw new Error(
        'Für DNS-01 bitte einen unterstützten DNS-Anbieter wählen (Cloudflare, Hetzner DNS oder DuckDNS).'
      );
    }
    if (!dnsToken || !dnsToken.trim()) {
      throw new Error('Für DNS-01 wird das API-Token des gewählten DNS-Anbieters benötigt.');
    }
  }

  if (acmeIssuanceInFlight) {
    throw new Error(
      'Es läuft bereits eine Let’s Encrypt Zertifikatsanforderung. Bitte einen Moment warten.'
    );
  }

  acmeIssuanceInFlight = true;
  const activeHttpTokens = new Set<string>();
  const activeDnsCleanups = new Map<string, DnsRecordCleanup>();

  try {
    const accountKey = await getOrCreateAccountKey(staging, persistence);
    const directoryUrl = staging
      ? acme.directory.letsencrypt.staging
      : acme.directory.letsencrypt.production;

    const client = new acme.Client({
      directoryUrl,
      accountKey,
    });

    const [domainKeyBuf, csrBuf] = await acme.crypto.createCsr({
      keySize: 2048,
      commonName: normalizedDomains[0],
      altNames: normalizedDomains,
    });

    console.log(
      `[FerroProxy] Starte Let's Encrypt ${staging ? 'Staging' : 'Production'} (${challenge.toUpperCase()}) für: ${normalizedDomains.join(', ')}`
    );

    const fullchainPem = await client.auto({
      csr: csrBuf,
      email: trimmedEmail,
      termsOfServiceAgreed: true,
      skipChallengeVerification: true,
      challengePriority: [challenge],
      challengeCreateFn: async (authz, ch, keyAuthorization) => {
        if (ch.type === 'http-01') {
          proxyEngine.setAcmeChallenge(ch.token, keyAuthorization);
          activeHttpTokens.add(ch.token);
          console.log(
            `[FerroProxy] ACME HTTP-01 Challenge bereitgestellt für ${authz.identifier.value}`
          );
          return;
        }
        if (ch.type === 'dns-01') {
          const cleanToken = dnsToken!.trim();
          let cleanup: DnsRecordCleanup;
          if (dnsProvider === 'cloudflare') {
            cleanup = await cloudflareCreateTxt(
              authz.identifier.value,
              keyAuthorization,
              cleanToken
            );
            activeDnsCleanups.set(ch.token, cleanup);
            console.log(
              `[FerroProxy] Cloudflare DNS-01 TXT gesetzt für ${authz.identifier.value} — warte 15s auf DNS-Propagierung...`
            );
            await sleep(15_000);
          } else if (dnsProvider === 'hetzner') {
            cleanup = await hetznerCreateTxt(
              authz.identifier.value,
              keyAuthorization,
              cleanToken
            );
            activeDnsCleanups.set(ch.token, cleanup);
            console.log(
              `[FerroProxy] Hetzner DNS-01 TXT gesetzt für ${authz.identifier.value} — warte 20s auf DNS-Propagierung...`
            );
            await sleep(20_000);
          } else if (dnsProvider === 'duckdns') {
            cleanup = await duckdnsCreateTxt(
              authz.identifier.value,
              keyAuthorization,
              cleanToken
            );
            activeDnsCleanups.set(ch.token, cleanup);
            console.log(
              `[FerroProxy] DuckDNS TXT gesetzt für ${authz.identifier.value} — warte 15s auf DNS-Propagierung...`
            );
            await sleep(15_000);
          }
        }
      },
      challengeRemoveFn: async (_authz, ch) => {
        if (ch.type === 'http-01') {
          proxyEngine.deleteAcmeChallenge(ch.token);
          activeHttpTokens.delete(ch.token);
          return;
        }
        if (ch.type === 'dns-01' && dnsToken) {
          const cleanup = activeDnsCleanups.get(ch.token);
          activeDnsCleanups.delete(ch.token);
          if (!cleanup) return;
          const cleanToken = dnsToken.trim();
          if (cleanup.provider === 'cloudflare') {
            await cloudflareDeleteTxt(cleanup, cleanToken);
          } else if (cleanup.provider === 'hetzner') {
            await hetznerDeleteTxt(cleanup, cleanToken);
          } else if (cleanup.provider === 'duckdns') {
            await duckdnsDeleteTxt(cleanup, cleanToken);
          }
        }
      },
    });

    const privkeyPem = domainKeyBuf.toString('utf8');
    const metadata = validatePemPair(fullchainPem, privkeyPem);
    console.log(
      `[FerroProxy] Let's Encrypt Zertifikat erfolgreich ausgestellt (${metadata.issuer}, gültig bis ${metadata.expiresAt})`
    );

    return {
      fullchainPem,
      privkeyPem,
      ...metadata,
    };
  } catch (err) {
    const msg = translateAcmeError(err, challenge, runtimeStatus.http.port);
    console.warn(`[FerroProxy] ${msg}`);
    throw new Error(msg);
  } finally {
    for (const token of activeHttpTokens) {
      proxyEngine.deleteAcmeChallenge(token);
    }
    if (dnsToken && activeDnsCleanups.size > 0) {
      const cleanToken = dnsToken.trim();
      for (const cleanup of activeDnsCleanups.values()) {
        if (cleanup.provider === 'cloudflare') {
          await cloudflareDeleteTxt(cleanup, cleanToken);
        } else if (cleanup.provider === 'hetzner') {
          await hetznerDeleteTxt(cleanup, cleanToken);
        } else if (cleanup.provider === 'duckdns') {
          await duckdnsDeleteTxt(cleanup, cleanToken);
        }
      }
      activeDnsCleanups.clear();
    }
    acmeIssuanceInFlight = false;
  }
}

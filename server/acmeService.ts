import * as acme from 'acme-client';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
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
  hetznerApi?: 'cloud' | 'legacy';
  rrName?: string;
  txtValue?: string;
}

async function safeReadJson<T>(
  res: Response
): Promise<{ data: T | null; isHtml: boolean; rawSnippet: string }> {
  const text = await res.text();
  const trimmed = text.trimStart();
  const isHtml = /^<(?:!doctype|html|head|body)/i.test(trimmed);
  if (!trimmed || isHtml) {
    return { data: null, isHtml, rawSnippet: trimmed.slice(0, 120) };
  }
  try {
    return { data: JSON.parse(trimmed) as T, isHtml: false, rawSnippet: '' };
  } catch {
    return { data: null, isHtml: false, rawSnippet: trimmed.slice(0, 120) };
  }
}

let hetznerWriteChain: Promise<void> = Promise.resolve();

function withHetznerWriteLock<T>(task: () => Promise<T>): Promise<T> {
  const next = hetznerWriteChain.then(task, task);
  hetznerWriteChain = next.then(
    () => undefined,
    () => undefined
  );
  return next;
}

async function waitForHetznerCloudAction(
  actionId: number | string | undefined,
  headers: Record<string, string>
): Promise<void> {
  if (actionId === undefined || actionId === null || actionId === '') return;
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(
        `https://api.hetzner.cloud/v1/actions/${encodeURIComponent(String(actionId))}`,
        { headers, signal: AbortSignal.timeout(10_000) }
      );
      if (!res.ok) return;
      const parsed = await safeReadJson<{
        action?: { status?: string; error?: { message?: string } | null };
      }>(res);
      const status = parsed.data?.action?.status;
      if (status === 'success') return;
      if (status === 'error') {
        const msg = parsed.data?.action?.error?.message || 'Hetzner Cloud DNS Aktion fehlgeschlagen';
        throw new Error(msg);
      }
    } catch (err) {
      if (err instanceof Error && err.message.includes('Hetzner Cloud DNS Aktion')) {
        throw err;
      }
      return;
    }
    await sleep(1_000);
  }
}

interface AuthoritativeNsTarget {
  host: string;
  ip: string;
}

async function discoverAuthoritativeNameservers(cleanDomain: string): Promise<AuthoritativeNsTarget[]> {
  let nsHosts: string[] = [];
  for (const candidate of candidateParentZones(cleanDomain)) {
    try {
      const found = await dns.resolveNs(candidate);
      if (found.length > 0) {
        nsHosts = [...new Set(found.map((h) => h.replace(/\.$/, '').toLowerCase()))].slice(0, 6);
        break;
      }
    } catch {
      // Try parent zone
    }
  }
  if (nsHosts.length === 0) return [];

  const targets: AuthoritativeNsTarget[] = [];
  for (const host of nsHosts) {
    try {
      const v4 = await dns.resolve4(host);
      if (v4.length > 0) {
        targets.push({ host, ip: v4[0] });
        continue;
      }
    } catch {
      // Fallback to IPv6
    }
    try {
      const v6 = await dns.resolve6(host);
      if (v6.length > 0) {
        targets.push({ host, ip: v6[0] });
      }
    } catch {
      // Skip unresolvable NS
    }
  }
  return targets;
}

async function queryTxtFromNameserver(
  nsIp: string,
  fqdn: string
): Promise<{ reachable: boolean; values: string[] }> {
  const resolver = new dns.Resolver({ timeout: 4_000, tries: 1 });
  try {
    resolver.setServers([nsIp]);
    const rows = await resolver.resolveTxt(fqdn);
    return { reachable: true, values: rows.map((chunks) => chunks.join('')) };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOTFOUND' || code === 'ENODATA') {
      return { reachable: true, values: [] };
    }
    return { reachable: false, values: [] };
  }
}

function unquoteDnsTxt(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed
      .slice(1, -1)
      .replace(/"\s+"/g, '')
      .replace(/\\"/g, '"');
  }
  return trimmed;
}

async function queryTxtViaDoh(endpoint: 'cloudflare' | 'google', fqdn: string): Promise<string[] | null> {
  const url =
    endpoint === 'cloudflare'
      ? `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(fqdn)}&type=TXT`
      : `https://dns.google/resolve?name=${encodeURIComponent(fqdn)}&type=TXT`;
  try {
    const res = await fetch(url, {
      headers: { Accept: 'application/dns-json' },
      signal: AbortSignal.timeout(8_000),
    });
    if (!res.ok) return null;
    const parsed = await safeReadJson<{
      Answer?: Array<{ type?: number; data?: string }>;
    }>(res);
    if (!parsed.data) return null;
    const answers = parsed.data.Answer || [];
    return answers
      .filter((a) => a.type === 16 && typeof a.data === 'string')
      .map((a) => unquoteDnsTxt(a.data!));
  } catch {
    return null;
  }
}

async function waitForDnsTxtPropagation(
  domain: string,
  expectedTxt: string,
  options: { fallbackWaitMs: number; maxWaitMs?: number; settleBufferMs?: number }
): Promise<void> {
  const cleanDomain = domain.toLowerCase().replace(/^\*\./, '');
  const recordFqdn = `_acme-challenge.${cleanDomain}`;
  const maxWaitMs = options.maxWaitMs ?? 90_000;
  const settleBufferMs = options.settleBufferMs ?? 10_000;

  const nsTargets = await discoverAuthoritativeNameservers(cleanDomain);
  const startMs = Date.now();
  const deadline = startMs + maxWaitMs;
  let directNsBlocked = nsTargets.length === 0;
  let dohUnavailable = false;

  // Kurzer initialer Vorsprung, bevor die erste Abfrage rausgeht
  await sleep(3_000);

  while (Date.now() < deadline) {
    if (!directNsBlocked && nsTargets.length > 0) {
      const checks = await Promise.all(
        nsTargets.map(async (target) => ({
          target,
          result: await queryTxtFromNameserver(target.ip, recordFqdn),
        }))
      );
      const reachable = checks.filter((c) => c.result.reachable);
      const matched = reachable.filter((c) => c.result.values.includes(expectedTxt));

      if (reachable.length === 0) {
        directNsBlocked = true;
      } else if (matched.length === reachable.length && reachable.length >= nsTargets.length) {
        console.log(
          `[FerroProxy] DNS-01 TXT für ${recordFqdn} auf allen ${matched.length}/${nsTargets.length} autoritativen Nameservern bestätigt (${nsTargets.map((n) => n.host).join(', ')}) — warte ${Math.round(settleBufferMs / 1000)}s auf globale Anycast-Konvergenz...`
        );
        await sleep(settleBufferMs);
        return;
      }
    }

    if (directNsBlocked && !dohUnavailable) {
      const [cf, gg] = await Promise.all([
        queryTxtViaDoh('cloudflare', recordFqdn),
        queryTxtViaDoh('google', recordFqdn),
      ]);
      if (cf === null && gg === null) {
        dohUnavailable = true;
      } else if (cf !== null && gg !== null && cf.includes(expectedTxt) && gg.includes(expectedTxt)) {
        console.log(
          `[FerroProxy] DNS-01 TXT für ${recordFqdn} über Cloudflare & Google DoH bestätigt — warte ${Math.round(settleBufferMs / 1000)}s auf Anycast-Konvergenz...`
        );
        await sleep(settleBufferMs);
        return;
      }
    }

    if (directNsBlocked && dohUnavailable) {
      const remaining = Math.max(0, options.fallbackWaitMs - (Date.now() - startMs));
      if (remaining > 0) await sleep(remaining);
      return;
    }

    await sleep(4_000);
  }

  console.warn(
    `[FerroProxy] DNS-01 Propagierungs-Timeout (${Math.round(maxWaitMs / 1000)}s) für ${recordFqdn} erreicht — starte Let's Encrypt Prüfung trotzdem.`
  );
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
    Accept: 'application/json',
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
    const parsed = await safeReadJson<{
      success?: boolean;
      result?: Array<{ id?: string; name?: string }>;
    }>(res);
    const json = parsed.data;
    if (json?.success && json.result && json.result.length > 0 && json.result[0].id) {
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

// --- Hetzner DNS-01 (Hetzner Cloud Console API https://api.hetzner.cloud/v1 + sicherer Legacy-Fallback) ---
async function hetznerCreateTxt(
  domain: string,
  txtValue: string,
  token: string
): Promise<DnsRecordCleanup> {
  const cleanDomain = domain.toLowerCase().replace(/^\*\./, '');
  const quotedTxt = `"${txtValue.replace(/["\\]/g, '')}"`;
  const candidates = candidateParentZones(cleanDomain);

  // 1. Primär: Neue Hetzner Cloud Console DNS API (api.hetzner.cloud/v1/zones)
  const cloudHeaders = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/json',
    'Content-Type': 'application/json',
  };

  let cloudZoneId: string | null = null;
  let cloudZoneName: string | null = null;
  let cloudAuthFailed = false;

  for (const candidate of candidates) {
    const res = await fetch(
      `https://api.hetzner.cloud/v1/zones?name=${encodeURIComponent(candidate)}`,
      { headers: cloudHeaders, signal: AbortSignal.timeout(15_000) }
    );
    if (res.status === 401 || res.status === 403) {
      cloudAuthFailed = true;
      break;
    }
    if (!res.ok) continue;
    const parsed = await safeReadJson<{
      zones?: Array<{ id?: number | string; name?: string }>;
    }>(res);
    const found = parsed.data?.zones?.find((z) => z.name?.toLowerCase() === candidate);
    if (found?.id !== undefined && found.name) {
      cloudZoneId = String(found.id);
      cloudZoneName = found.name.toLowerCase();
      break;
    }
  }

  if (cloudZoneId && cloudZoneName) {
    const relativePrefix =
      cleanDomain === cloudZoneName
        ? '_acme-challenge'
        : `_acme-challenge.${cleanDomain.slice(0, -(cloudZoneName.length + 1))}`;

    const zoneIdForMutation = cloudZoneId;
    const zoneNameForMutation = cloudZoneName;

    await withHetznerWriteLock(async () => {
      const addUrl = `https://api.hetzner.cloud/v1/zones/${encodeURIComponent(zoneIdForMutation)}/rrsets/${encodeURIComponent(relativePrefix)}/TXT/actions/add_records`;
      let createRes: Response | null = null;
      let createParsed: {
        data: { action?: { id?: number | string }; error?: { message?: string; code?: string } } | null;
        isHtml: boolean;
        rawSnippet: string;
      } = { data: null, isHtml: false, rawSnippet: '' };

      for (let attempt = 1; attempt <= 3; attempt += 1) {
        createRes = await fetch(addUrl, {
          method: 'POST',
          headers: cloudHeaders,
          body: JSON.stringify({
            ttl: 60,
            records: [{ value: quotedTxt, comment: 'FerroProxy ACME DNS-01' }],
          }),
          signal: AbortSignal.timeout(15_000),
        });

        // Falls RRSet noch nicht existiert und add_records 404 meldet, RRSet direkt anlegen
        if (createRes.status === 404) {
          createRes = await fetch(
            `https://api.hetzner.cloud/v1/zones/${encodeURIComponent(zoneIdForMutation)}/rrsets`,
            {
              method: 'POST',
              headers: cloudHeaders,
              body: JSON.stringify({
                name: relativePrefix,
                type: 'TXT',
                ttl: 60,
                records: [{ value: quotedTxt, comment: 'FerroProxy ACME DNS-01' }],
              }),
              signal: AbortSignal.timeout(15_000),
            }
          );
        }

        createParsed = await safeReadJson<{
          action?: { id?: number | string };
          error?: { message?: string; code?: string };
        }>(createRes);

        if (createRes.ok) break;
        const retryable =
          createRes.status === 409 ||
          createRes.status === 429 ||
          createRes.status === 503 ||
          createParsed.data?.error?.code === 'locked' ||
          createParsed.data?.error?.code === 'conflict';
        if (!retryable || attempt === 3) break;
        await sleep(2_000 * attempt);
      }

      if (!createRes || !createRes.ok) {
        const msg = createParsed.data?.error?.message || `HTTP ${createRes?.status ?? 'unbekannt'}`;
        throw new Error(
          `Hetzner Cloud DNS TXT-Eintrag für ${relativePrefix}.${zoneNameForMutation} fehlgeschlagen: ${msg}`
        );
      }

      await waitForHetznerCloudAction(createParsed.data?.action?.id, cloudHeaders);
    });

    return {
      provider: 'hetzner',
      hetznerApi: 'cloud',
      zoneId: cloudZoneId,
      rrName: relativePrefix,
      txtValue: quotedTxt,
    };
  }

  // Wenn Cloud-Token gültig war, aber keine Zone im Projekt gefunden wurde
  if (!cloudAuthFailed) {
    throw new Error(
      `Keine passende DNS-Zone für "${cleanDomain}" in diesem Hetzner-Cloud-Projekt gefunden. Bitte prüfen, ob der API-Token aus dem richtigen Projekt stammt und die Domain dort unter DNS verwaltet wird.`
    );
  }

  // 2. Legacy-Fallback (nur falls noch ein altes dns.hetzner.com Auth-API-Token verwendet wird)
  const legacyHeaders = {
    'Auth-API-Token': token,
    Accept: 'application/json',
    'Content-Type': 'application/json',
  };

  let legacyZoneId: string | null = null;
  let legacyZoneName: string | null = null;
  let legacyReturnedHtml = false;

  for (const candidate of candidates) {
    const res = await fetch(
      `https://dns.hetzner.com/api/v1/zones?name=${encodeURIComponent(candidate)}`,
      { headers: legacyHeaders, signal: AbortSignal.timeout(15_000) }
    );
    const parsed = await safeReadJson<{
      zones?: Array<{ id?: string; name?: string }>;
    }>(res);
    if (parsed.isHtml) {
      legacyReturnedHtml = true;
      break;
    }
    if (res.status === 401 || res.status === 403) {
      break;
    }
    if (!res.ok) continue;
    const found = parsed.data?.zones?.find((z) => z.name?.toLowerCase() === candidate);
    if (found?.id && found.name) {
      legacyZoneId = found.id;
      legacyZoneName = found.name.toLowerCase();
      break;
    }
  }

  if (!legacyZoneId || !legacyZoneName) {
    if (legacyReturnedHtml) {
      throw new Error(
        'Hetzner DNS API-Token wurde abgelehnt und die alte DNS Console (dns.hetzner.com) antwortet nur noch mit HTML. Bitte einen API-Token aus der Hetzner Cloud Console (Projekt → Sicherheit → API-Tokens mit „Lesen & Schreiben“) verwenden.'
      );
    }
    throw new Error(
      'Hetzner DNS API-Token ungültig oder fehlende Berechtigung. Bitte in der Hetzner Cloud Console (Projekt → Sicherheit → API-Tokens) einen Token mit „Lesen & Schreiben“ erstellen.'
    );
  }

  const relativePrefix =
    cleanDomain === legacyZoneName
      ? '_acme-challenge'
      : `_acme-challenge.${cleanDomain.slice(0, -(legacyZoneName.length + 1))}`;

  const createRes = await fetch('https://dns.hetzner.com/api/v1/records', {
    method: 'POST',
    headers: legacyHeaders,
    body: JSON.stringify({
      zone_id: legacyZoneId,
      type: 'TXT',
      name: relativePrefix,
      value: quotedTxt,
      ttl: 60,
    }),
    signal: AbortSignal.timeout(15_000),
  });
  const createParsed = await safeReadJson<{
    record?: { id?: string };
    error?: { message?: string };
  }>(createRes);
  if (!createRes.ok || !createParsed.data?.record?.id) {
    const msg = createParsed.isHtml
      ? 'Hetzner Legacy-API liefert HTML statt JSON (bitte Hetzner Cloud API-Token nutzen)'
      : createParsed.data?.error?.message || `HTTP ${createRes.status}`;
    throw new Error(`Hetzner TXT-Eintrag fehlgeschlagen: ${msg}`);
  }

  return { provider: 'hetzner', hetznerApi: 'legacy', recordId: createParsed.data.record.id };
}

async function hetznerDeleteTxt(cleanup: DnsRecordCleanup, token: string): Promise<void> {
  try {
    if (cleanup.hetznerApi === 'cloud') {
      if (!cleanup.zoneId || !cleanup.rrName || !cleanup.txtValue) return;
      const cloudHeaders = {
        Authorization: `Bearer ${token}`,
        Accept: 'application/json',
        'Content-Type': 'application/json',
      };
      await withHetznerWriteLock(async () => {
        const res = await fetch(
          `https://api.hetzner.cloud/v1/zones/${encodeURIComponent(cleanup.zoneId!)}/rrsets/${encodeURIComponent(cleanup.rrName!)}/TXT/actions/remove_records`,
          {
            method: 'POST',
            headers: cloudHeaders,
            body: JSON.stringify({
              records: [{ value: cleanup.txtValue }],
            }),
            signal: AbortSignal.timeout(15_000),
          }
        );
        if (res.ok) {
          const parsed = await safeReadJson<{ action?: { id?: number | string } }>(res);
          await waitForHetznerCloudAction(parsed.data?.action?.id, cloudHeaders).catch(() => undefined);
        }
      });
      return;
    }

    if (!cleanup.recordId) return;
    await fetch(
      `https://dns.hetzner.com/api/v1/records/${encodeURIComponent(cleanup.recordId)}`,
      {
        method: 'DELETE',
        headers: { 'Auth-API-Token': token, Accept: 'application/json' },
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
              `[FerroProxy] Cloudflare DNS-01 TXT gesetzt für ${authz.identifier.value} — prüfe Propagierung auf autoritativen Nameservern...`
            );
            await waitForDnsTxtPropagation(authz.identifier.value, keyAuthorization, {
              fallbackWaitMs: 20_000,
              maxWaitMs: 75_000,
              settleBufferMs: 6_000,
            });
          } else if (dnsProvider === 'hetzner') {
            cleanup = await hetznerCreateTxt(
              authz.identifier.value,
              keyAuthorization,
              cleanToken
            );
            activeDnsCleanups.set(ch.token, cleanup);
            console.log(
              `[FerroProxy] Hetzner DNS-01 TXT gesetzt für ${authz.identifier.value} — prüfe Propagierung auf allen autoritativen Nameservern...`
            );
            await waitForDnsTxtPropagation(authz.identifier.value, keyAuthorization, {
              fallbackWaitMs: 35_000,
              maxWaitMs: 90_000,
              settleBufferMs: 12_000,
            });
          } else if (dnsProvider === 'duckdns') {
            cleanup = await duckdnsCreateTxt(
              authz.identifier.value,
              keyAuthorization,
              cleanToken
            );
            activeDnsCleanups.set(ch.token, cleanup);
            console.log(
              `[FerroProxy] DuckDNS TXT gesetzt für ${authz.identifier.value} — prüfe DNS-Propagierung...`
            );
            await waitForDnsTxtPropagation(authz.identifier.value, keyAuthorization, {
              fallbackWaitMs: 20_000,
              maxWaitMs: 75_000,
              settleBufferMs: 6_000,
            });
          }
        }
      },
      challengeRemoveFn: async (_authz, ch) => {
        if (ch.type === 'http-01') {
          proxyEngine.deleteAcmeChallenge(ch.token);
          activeHttpTokens.delete(ch.token);
          return;
        }
        // DNS-01 TXT-Einträge erst nach Abschluss ALLER Autorisierungen im finally-Block löschen,
        // damit parallele Challenges auf derselben Domain (z. B. syventus.net + *.syventus.net)
        // während der Secondary Validation nicht gegenseitig aus dem RRSet entfernt werden.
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

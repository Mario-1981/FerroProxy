import dns from 'node:dns/promises';
import net from 'node:net';
import type { CrowdSecConfig, CrowdSecDecision } from '../src/types/proxy.ts';

export interface CrowdSecRuntimeStatus {
  enabled: boolean;
  mode: 'stream' | 'live';
  lapiUrl: string;
  apiKeyConfigured: boolean;
  connected: boolean;
  lastSyncAt: string | null;
  lastError: string | null;
  liveDecisionsCount: number;
  manualDecisionsCount: number;
  blockedRequestsTotal: number;
  captchaChallengesTotal: number;
  appsecEnabled: boolean;
  appsecBlockedTotal: number;
}

export interface CrowdSecEvalResult {
  action: 'allow' | 'ban' | 'captcha';
  statusCode: 403 | 429;
  reason?: string;
  source?: 'lapi' | 'manual' | 'appsec';
}

interface LiveDecisionRecord {
  id: string;
  scope: 'ip' | 'range';
  value: string;
  type: 'ban' | 'captcha';
  origin: 'crowdsec' | 'CAPI' | 'cscli' | 'lists';
  scenario: string;
  duration: string;
  expiresAt: number;
}

interface LapiDecisionJson {
  id?: number | string;
  origin?: string;
  type?: string;
  scope?: string;
  value?: string;
  duration?: string;
  scenario?: string;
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

function parseGoDurationMs(raw: string | undefined): number {
  if (!raw) return 4 * 3600_000;
  let totalMs = 0;
  const regex = /(\d+(?:\.\d+)?)(h|m|s|ms)/gi;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(raw)) !== null) {
    const val = Number(match[1]);
    const unit = match[2].toLowerCase();
    if (!Number.isFinite(val)) continue;
    if (unit === 'h') totalMs += val * 3600_000;
    else if (unit === 'm') totalMs += val * 60_000;
    else if (unit === 's') totalMs += val * 1000;
    else if (unit === 'ms') totalMs += val;
  }
  return totalMs > 0 ? totalMs : 4 * 3600_000;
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

function isSafeCrowdSecUrl(rawUrl: string): boolean {
  try {
    const trimmed = rawUrl.trim();
    if (!trimmed || /[\r\n\0]/.test(trimmed)) return false;
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    if (parsed.username || parsed.password) return false;
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    // Block cloud metadata & link-local addresses while allowing private Docker/LAN CrowdSec hosts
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

async function assertSafeResolvedCrowdSecUrl(rawUrl: string): Promise<void> {
  if (!isSafeCrowdSecUrl(rawUrl)) {
    throw new Error('Ungültige oder nicht zulässige CrowdSec-URL.');
  }
  const parsed = new URL(rawUrl.trim());
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIP(host) !== 0) {
    if (isBlockedMetadataOrLinkLocalIp(host)) {
      throw new Error('CrowdSec-IP ist gesperrt (Link-Local / Metadaten-Adresse).');
    }
    return;
  }
  try {
    const resolved = await dns.lookup(host, { all: true, verbatim: true });
    for (const entry of resolved) {
      if (isBlockedMetadataOrLinkLocalIp(entry.address)) {
        throw new Error('CrowdSec-Hostname löst auf eine gesperrte Link-Local- oder Metadaten-IP auf.');
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes('gesperrte')) {
      throw err;
    }
  }
}

function normalizeOrigin(origin: string | undefined): 'crowdsec' | 'CAPI' | 'cscli' | 'lists' {
  const s = (origin || '').trim();
  if (s === 'CAPI' || s === 'cscli' || s === 'lists' || s === 'crowdsec') return s;
  return 'crowdsec';
}

export class CrowdSecService {
  private config: CrowdSecConfig;
  private liveDecisions = new Map<string, LiveDecisionRecord>();
  private liveModeCache = new Map<string, { decision: LiveDecisionRecord | null; expiresAt: number }>();
  private pollTimer: NodeJS.Timeout | null = null;
  private initializedStream = false;
  private connected = false;
  private lastSyncAt: string | null = null;
  private lastError: string | null = null;
  private blockedRequestsTotal = 0;
  private captchaChallengesTotal = 0;
  private appsecBlockedTotal = 0;
  private syncing = false;
  private storedApiKey: string | null = null;

  constructor(initialConfig: CrowdSecConfig, storedApiKey?: string | null) {
    this.config = initialConfig;
    this.storedApiKey = storedApiKey?.trim() || null;
  }

  public setStoredApiKey(key: string | null): void {
    this.storedApiKey = key?.trim() || null;
  }

  public getEffectiveApiKey(): string {
    if (this.storedApiKey) return this.storedApiKey;
    const envName = (this.config.apiKeyEnv || 'CROWDSEC_LAPI_KEY').trim();
    if (/^[A-Z][A-Z0-9_]*$/.test(envName)) {
      const val = process.env[envName];
      if (val && val.trim()) return val.trim();
    }
    return '';
  }

  public updateConfig(next: CrowdSecConfig): void {
    const lapiChanged =
      next.lapiUrl !== this.config.lapiUrl ||
      next.apiKeyEnv !== this.config.apiKeyEnv ||
      next.mode !== this.config.mode ||
      next.updateFrequencySecs !== this.config.updateFrequencySecs ||
      next.enabled !== this.config.enabled;

    this.config = next;
    if (lapiChanged) {
      this.initializedStream = false;
      this.liveDecisions.clear();
      this.liveModeCache.clear();
      this.restartPolling();
    }
  }

  public start(): void {
    this.restartPolling();
  }

  public stop(): void {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  private restartPolling(): void {
    this.stop();
    if (!this.config.enabled) {
      this.connected = false;
      this.lastError = null;
      return;
    }
    if (this.config.mode === 'stream') {
      void this.syncStreamNow(true);
      const intervalMs = Math.max(5, Math.min(300, this.config.updateFrequencySecs || 10)) * 1000;
      this.pollTimer = setInterval(() => {
        void this.syncStreamNow(false);
      }, intervalMs);
    }
  }

  private pruneExpired(): void {
    const now = Date.now();
    for (const [key, rec] of this.liveDecisions.entries()) {
      if (rec.expiresAt <= now) {
        this.liveDecisions.delete(key);
      }
    }
    for (const [ip, rec] of this.liveModeCache.entries()) {
      if (rec.expiresAt <= now) {
        this.liveModeCache.delete(ip);
      }
    }
  }

  public async syncStreamNow(forceStartup = false): Promise<{
    ok: boolean;
    message: string;
    added: number;
    deleted: number;
    totalLive: number;
  }> {
    if (!this.config.enabled) {
      return { ok: false, message: 'CrowdSec Bouncer ist deaktiviert.', added: 0, deleted: 0, totalLive: 0 };
    }
    const apiKey = this.getEffectiveApiKey();
    if (!apiKey) {
      this.connected = false;
      this.lastError = `Kein CrowdSec LAPI-Key gesetzt (Umgebungsvariable ${this.config.apiKeyEnv || 'CROWDSEC_LAPI_KEY'}).`;
      return { ok: false, message: this.lastError, added: 0, deleted: 0, totalLive: this.liveDecisions.size };
    }
    if (!isSafeCrowdSecUrl(this.config.lapiUrl)) {
      this.connected = false;
      this.lastError = 'Ungültige oder nicht zulässige CrowdSec LAPI-URL.';
      return { ok: false, message: this.lastError, added: 0, deleted: 0, totalLive: this.liveDecisions.size };
    }
    if (this.syncing) {
      return { ok: true, message: 'Synchronisierung läuft bereits.', added: 0, deleted: 0, totalLive: this.liveDecisions.size };
    }

    this.syncing = true;
    try {
      const startup = forceStartup || !this.initializedStream;
      const baseUrl = this.config.lapiUrl.replace(/\/+$/, '');
      const url = `${baseUrl}/v1/decisions/stream?startup=${startup ? 'true' : 'false'}`;
      await assertSafeResolvedCrowdSecUrl(url);

      const res = await fetch(url, {
        method: 'GET',
        headers: {
          'X-Api-Key': apiKey,
          Accept: 'application/json',
          'User-Agent': 'FerroProxy-CrowdSec-Bouncer/1.0',
        },
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });

      if (!res.ok) {
        this.connected = false;
        this.lastError = `CrowdSec LAPI antwortete mit HTTP ${res.status}`;
        return { ok: false, message: this.lastError, added: 0, deleted: 0, totalLive: this.liveDecisions.size };
      }

      const payload = (await res.json()) as {
        new?: LapiDecisionJson[] | null;
        deleted?: LapiDecisionJson[] | null;
      };

      if (startup) {
        this.liveDecisions.clear();
      }

      let deletedCount = 0;
      if (Array.isArray(payload.deleted)) {
        for (const item of payload.deleted) {
          const val = String(item.value || '').trim();
          if (!val) continue;
          const key = `${item.scope || (val.includes('/') ? 'range' : 'ip')}:${val}`;
          if (this.liveDecisions.delete(key)) {
            deletedCount += 1;
          }
        }
      }

      let addedCount = 0;
      const now = Date.now();
      if (Array.isArray(payload.new)) {
        for (const item of payload.new) {
          const val = String(item.value || '').trim();
          if (!val) continue;
          const typeRaw = String(item.type || 'ban').toLowerCase();
          if (typeRaw !== 'ban' && typeRaw !== 'captcha') continue;
          const scope: 'ip' | 'range' =
            String(item.scope || '').toLowerCase() === 'range' || val.includes('/') ? 'range' : 'ip';
          const key = `${scope}:${val}`;
          this.liveDecisions.set(key, {
            id: `lapi-${item.id ?? `${now}-${addedCount}`}`,
            scope,
            value: val,
            type: typeRaw,
            origin: normalizeOrigin(item.origin),
            scenario: String(item.scenario || 'crowdsec/lapi').slice(0, 120),
            duration: String(item.duration || '4h').slice(0, 32),
            expiresAt: now + parseGoDurationMs(item.duration),
          });
          addedCount += 1;
        }
      }

      this.pruneExpired();
      this.initializedStream = true;
      this.connected = true;
      this.lastSyncAt = new Date().toISOString();
      this.lastError = null;

      return {
        ok: true,
        message: `Synchronisiert (+${addedCount} / -${deletedCount}, aktiv: ${this.liveDecisions.size})`,
        added: addedCount,
        deleted: deletedCount,
        totalLive: this.liveDecisions.size,
      };
    } catch (err) {
      this.connected = false;
      this.lastError = err instanceof Error ? err.message : 'Verbindung zur CrowdSec LAPI fehlgeschlagen.';
      return { ok: false, message: this.lastError, added: 0, deleted: 0, totalLive: this.liveDecisions.size };
    } finally {
      this.syncing = false;
    }
  }

  private async queryLiveIp(clientIp: string): Promise<LiveDecisionRecord | null | 'error'> {
    const now = Date.now();
    const cached = this.liveModeCache.get(clientIp);
    if (cached && cached.expiresAt > now) {
      return cached.decision;
    }
    const apiKey = this.getEffectiveApiKey();
    if (!apiKey || !isSafeCrowdSecUrl(this.config.lapiUrl)) {
      return 'error';
    }
    try {
      const baseUrl = this.config.lapiUrl.replace(/\/+$/, '');
      const url = `${baseUrl}/v1/decisions?ip=${encodeURIComponent(clientIp)}`;
      await assertSafeResolvedCrowdSecUrl(url);
      const res = await fetch(url, {
        method: 'GET',
        headers: {
          'X-Api-Key': apiKey,
          Accept: 'application/json',
          'User-Agent': 'FerroProxy-CrowdSec-Bouncer/1.0',
        },
        redirect: 'error',
        signal: AbortSignal.timeout(2000),
      });
      if (!res.ok) {
        this.connected = false;
        this.lastError = `Live-LAPI HTTP ${res.status}`;
        return 'error';
      }
      const raw = (await res.json()) as LapiDecisionJson[] | null;
      this.connected = true;
      this.lastSyncAt = new Date().toISOString();
      this.lastError = null;

      let chosen: LiveDecisionRecord | null = null;
      if (Array.isArray(raw) && raw.length > 0) {
        const ban = raw.find((d) => String(d.type || '').toLowerCase() === 'ban');
        const hit = ban || raw.find((d) => String(d.type || '').toLowerCase() === 'captcha');
        if (hit && hit.value) {
          chosen = {
            id: `lapi-${hit.id ?? now}`,
            scope: String(hit.scope || '').toLowerCase() === 'range' || hit.value.includes('/') ? 'range' : 'ip',
            value: String(hit.value),
            type: String(hit.type).toLowerCase() === 'captcha' ? 'captcha' : 'ban',
            origin: normalizeOrigin(hit.origin),
            scenario: String(hit.scenario || 'crowdsec/live'),
            duration: String(hit.duration || '4h'),
            expiresAt: now + 15_000,
          };
        }
      }
      if (this.liveModeCache.size > 4096) {
        this.liveModeCache.clear();
      }
      this.liveModeCache.set(clientIp, { decision: chosen, expiresAt: now + 15_000 });
      return chosen;
    } catch (err) {
      this.connected = false;
      this.lastError = err instanceof Error ? err.message : 'Live-LAPI nicht erreichbar';
      return 'error';
    }
  }

  private async evaluateAppSec(params: {
    clientIp: string;
    host: string;
    method: string;
    uri: string;
    userAgent: string;
  }): Promise<{ blocked: boolean; statusCode: 403 | 429; reason?: string }> {
    if (!this.config.appsecEnabled) return { blocked: false, statusCode: this.config.banHttpStatus };
    const apiKey = this.getEffectiveApiKey();
    if (!apiKey || !isSafeCrowdSecUrl(this.config.appsecUrl)) {
      return {
        blocked: !this.config.failOpen,
        statusCode: this.config.banHttpStatus,
        reason: 'CrowdSec AppSec nicht konfiguriert (fail-closed)',
      };
    }

    try {
      const baseUrl = this.config.appsecUrl.replace(/\/+$/, '');
      await assertSafeResolvedCrowdSecUrl(`${baseUrl}/`);
      const res = await fetch(`${baseUrl}/`, {
        method: 'GET',
        headers: {
          'X-Crowdsec-Appsec-Ip': params.clientIp,
          'X-Crowdsec-Appsec-Host': params.host,
          'X-Crowdsec-Appsec-Verb': params.method,
          'X-Crowdsec-Appsec-Uri': params.uri.slice(0, 2048),
          'X-Crowdsec-Appsec-User-Agent': params.userAgent.slice(0, 512),
          'X-Crowdsec-Appsec-Api-Key': apiKey,
        },
        redirect: 'error',
        signal: AbortSignal.timeout(2000),
      });
      if (res.status === 200) {
        return { blocked: false, statusCode: this.config.banHttpStatus };
      }
      if (res.status === 403 || res.status === 429) {
        this.appsecBlockedTotal += 1;
        return {
          blocked: true,
          statusCode: res.status === 429 ? 429 : this.config.banHttpStatus,
          reason: 'Blockiert durch CrowdSec AppSec WAF',
        };
      }
      return { blocked: false, statusCode: this.config.banHttpStatus };
    } catch {
      if (!this.config.failOpen) {
        this.appsecBlockedTotal += 1;
        return {
          blocked: true,
          statusCode: this.config.banHttpStatus,
          reason: 'CrowdSec AppSec nicht erreichbar (fail-closed)',
        };
      }
      return { blocked: false, statusCode: this.config.banHttpStatus };
    }
  }

  public async evaluateRequest(params: {
    clientIp: string;
    host: string;
    method: string;
    uri: string;
    userAgent: string;
  }): Promise<CrowdSecEvalResult> {
    if (!this.config.enabled) {
      return { action: 'allow', statusCode: this.config.banHttpStatus };
    }

    // 1. Whitelist always takes precedence
    if (this.config.whitelistCidrs.some((cidr) => ipMatchesCidr(params.clientIp, cidr))) {
      return { action: 'allow', statusCode: this.config.banHttpStatus };
    }

    this.pruneExpired();

    // 2. Check manual/local decisions in config
    const manualMatch = this.config.decisions.find((d) => ipMatchesCidr(params.clientIp, d.value));
    if (manualMatch) {
      return this.decisionToResult(manualMatch.type, manualMatch.scenario, 'manual');
    }

    // 3. Check live LAPI decisions (stream cache or live mode)
    if (this.config.mode === 'stream') {
      const exactKey = `ip:${params.clientIp}`;
      const exact = this.liveDecisions.get(exactKey);
      if (exact) {
        return this.decisionToResult(exact.type, exact.scenario, 'lapi');
      }
      for (const rec of this.liveDecisions.values()) {
        if (rec.scope === 'range' && ipMatchesCidr(params.clientIp, rec.value)) {
          return this.decisionToResult(rec.type, rec.scenario, 'lapi');
        }
      }
      if (!this.connected && this.getEffectiveApiKey() && !this.config.failOpen) {
        this.blockedRequestsTotal += 1;
        return {
          action: 'ban',
          statusCode: this.config.banHttpStatus,
          reason: 'CrowdSec LAPI nicht verbunden (fail-closed)',
          source: 'lapi',
        };
      }
    } else if (this.getEffectiveApiKey()) {
      const liveHit = await this.queryLiveIp(params.clientIp);
      if (liveHit === 'error') {
        if (!this.config.failOpen) {
          this.blockedRequestsTotal += 1;
          return {
            action: 'ban',
            statusCode: this.config.banHttpStatus,
            reason: 'CrowdSec LAPI nicht erreichbar (fail-closed)',
            source: 'lapi',
          };
        }
      } else if (liveHit) {
        return this.decisionToResult(liveHit.type, liveHit.scenario, 'lapi');
      }
    }

    // 4. Optional CrowdSec AppSec WAF inspection
    if (this.config.appsecEnabled) {
      const appsec = await this.evaluateAppSec(params);
      if (appsec.blocked) {
        this.blockedRequestsTotal += 1;
        return {
          action: 'ban',
          statusCode: appsec.statusCode,
          reason: appsec.reason,
          source: 'appsec',
        };
      }
    }

    return { action: 'allow', statusCode: this.config.banHttpStatus };
  }

  private decisionToResult(
    type: 'ban' | 'captcha',
    scenario: string,
    source: 'lapi' | 'manual'
  ): CrowdSecEvalResult {
    if (type === 'captcha' && this.config.captchaAction === 'pow_challenge') {
      this.captchaChallengesTotal += 1;
      return {
        action: 'captcha',
        statusCode: this.config.banHttpStatus,
        reason: `CrowdSec Captcha (${scenario})`,
        source,
      };
    }
    this.blockedRequestsTotal += 1;
    return {
      action: 'ban',
      statusCode: this.config.banHttpStatus,
      reason: `CrowdSec Ban (${scenario})`,
      source,
    };
  }

  public getLiveDecisionsSnapshot(limit = 100): CrowdSecDecision[] {
    this.pruneExpired();
    const out: CrowdSecDecision[] = [];
    for (const rec of this.liveDecisions.values()) {
      out.push({
        id: rec.id,
        scope: rec.scope,
        value: rec.value,
        type: rec.type,
        origin: rec.origin,
        scenario: rec.scenario,
        duration: rec.duration,
      });
      if (out.length >= limit) break;
    }
    return out;
  }

  public getStatus(): CrowdSecRuntimeStatus {
    this.pruneExpired();
    return {
      enabled: this.config.enabled,
      mode: this.config.mode,
      lapiUrl: this.config.lapiUrl,
      apiKeyConfigured: Boolean(this.getEffectiveApiKey()),
      connected: this.connected,
      lastSyncAt: this.lastSyncAt,
      lastError: this.lastError,
      liveDecisionsCount: this.liveDecisions.size,
      manualDecisionsCount: this.config.decisions.length,
      blockedRequestsTotal: this.blockedRequestsTotal,
      captchaChallengesTotal: this.captchaChallengesTotal,
      appsecEnabled: this.config.appsecEnabled,
      appsecBlockedTotal: this.appsecBlockedTotal,
    };
  }
}

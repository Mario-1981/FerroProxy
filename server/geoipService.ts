import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { Reader } from 'maxmind';
import type { AsnResponse, CountryResponse } from 'maxmind';
import type {
  GeoIpConfig,
  GeoIpLookupResponse,
  GeoIpRuntimeStatus,
  HostGeoIpOverride,
} from '../src/types/proxy.ts';

const MMDB_METADATA_MARKER = Buffer.from('\xab\xcd\xefMaxMind.com', 'latin1');
const MAX_DOWNLOAD_BYTES = 48 * 1024 * 1024; // 48 MB compressed limit
const MAX_DECOMPRESSED_BYTES = 128 * 1024 * 1024; // 128 MB decompressed limit (anti zip-bomb)

export interface MaxMindCredentials {
  accountId: string;
  licenseKey: string;
}

export interface GeoIpDecision {
  blocked: boolean;
  statusCode: number;
  countryCode: string | null;
  asn: number | null;
  asnOrg: string | null;
  isPrivate: boolean;
  reason: string;
  databaseLoaded: boolean;
}

function normalizeIp(raw: string | undefined): string {
  const s = (raw || '').trim();
  if (s.startsWith('::ffff:')) return s.slice(7);
  return s;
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

const PRIVATE_CIDRS = [
  '127.0.0.0/8',
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '169.254.0.0/16',
  '100.64.0.0/10',
  '0.0.0.0/8',
  '::1/128',
  'fc00::/7',
  'fe80::/10',
];

export function isPrivateIp(rawIp: string): boolean {
  const ip = normalizeIp(rawIp);
  if (!ip) return true;
  return PRIVATE_CIDRS.some((cidr) => ipMatchesCidr(ip, cidr));
}

async function fetchBufferWithLimit(
  url: string,
  headers: Record<string, string>,
  maxBytes: number
): Promise<{ status: number; buffer: Buffer }> {
  const res = await fetch(url, {
    headers: {
      'User-Agent': 'FerroProxy-GeoIP-Updater/1.0',
      ...headers,
    },
    redirect: 'follow',
    signal: AbortSignal.timeout(45_000),
  });

  if (!res.ok) {
    return { status: res.status, buffer: Buffer.alloc(0) };
  }

  const contentLength = Number(res.headers.get('content-length') || '0');
  if (contentLength > maxBytes) {
    throw new Error(`GeoIP-Download überschreitet das Größenlimit (${Math.round(maxBytes / 1024 / 1024)} MB).`);
  }

  const reader = res.body?.getReader();
  if (!reader) {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw new Error('GeoIP-Download überschreitet das Größenlimit.');
    }
    return { status: res.status, buffer: Buffer.from(ab) };
  }

  const chunks: Buffer[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error('GeoIP-Download überschreitet das Größenlimit.');
    }
    chunks.push(Buffer.from(value));
  }
  return { status: res.status, buffer: Buffer.concat(chunks, total) };
}

function gunzipWithLimit(compressed: Buffer, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const gunzip = zlib.createGunzip();
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      gunzip.destroy();
      reject(err);
    };

    gunzip.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        fail(new Error('Entpackte GeoIP-Datenbank überschreitet das Größenlimit.'));
        return;
      }
      chunks.push(chunk);
    });
    gunzip.on('error', (err) => fail(err));
    gunzip.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks, total));
    });

    gunzip.end(compressed);
  });
}

function extractMmdbFromTar(tarBuffer: Buffer): Buffer {
  let offset = 0;
  while (offset + 512 <= tarBuffer.length) {
    const header = tarBuffer.subarray(offset, offset + 512);
    // Check for empty end-of-archive block
    if (header.every((b) => b === 0)) break;

    const nameRaw = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const prefixRaw = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
    const fullName = prefixRaw ? `${prefixRaw}/${nameRaw}` : nameRaw;

    const sizeOctal = header
      .subarray(124, 136)
      .toString('ascii')
      .replace(/\0.*$/, '')
      .trim();
    const fileSize = parseInt(sizeOctal, 8);
    if (!Number.isFinite(fileSize) || fileSize < 0) {
      throw new Error('Beschädigtes tar-Archiv von MaxMind.');
    }

    const dataStart = offset + 512;
    const dataEnd = dataStart + fileSize;
    if (dataEnd > tarBuffer.length) {
      throw new Error('Unvollständiges tar-Archiv von MaxMind.');
    }

    const typeFlag = header[156];
    const isRegularFile = typeFlag === 0 || typeFlag === 0x30; // '\0' or '0'
    if (isRegularFile && fullName.endsWith('.mmdb') && !fullName.includes('..')) {
      return Buffer.from(tarBuffer.subarray(dataStart, dataEnd));
    }

    const paddedSize = Math.ceil(fileSize / 512) * 512;
    offset = dataStart + paddedSize;
  }

  throw new Error('Keine .mmdb-Datei im heruntergeladenen MaxMind-Archiv gefunden.');
}

function validateMmdbBuffer(buf: Buffer): Reader<CountryResponse | AsnResponse> {
  if (buf.length < 128 || buf.lastIndexOf(MMDB_METADATA_MARKER) === -1) {
    throw new Error('Heruntergeladene Datei ist keine gültige MaxMind-MMDB-Datenbank.');
  }
  return new Reader<CountryResponse | AsnResponse>(buf);
}

function recentYearMonths(): Array<{ year: string; month: string }> {
  const results: Array<{ year: string; month: string }> = [];
  const now = new Date();
  for (let delta = 0; delta < 4; delta += 1) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - delta, 1));
    results.push({
      year: String(d.getUTCFullYear()),
      month: String(d.getUTCMonth() + 1).padStart(2, '0'),
    });
  }
  return results;
}

export class GeoIpService {
  private readonly baseGeoIpDir: string;
  private countryReader: Reader<CountryResponse> | null = null;
  private asnReader: Reader<AsnResponse> | null = null;

  private loadedCountryPath: string = '';
  private loadedCountrySize: number | null = null;
  private loadedCountryBuildDate: string | null = null;
  private loadedCountryType: string | null = null;

  private loadedAsnPath: string = '';
  private loadedAsnBuildDate: string | null = null;

  private lastUpdatedAt: string | null = null;
  private lastUpdateError: string | null = null;
  private updating = false;
  private blockedRequestsTotal = 0;
  private warnedMissingDb = false;

  constructor(dataDir: string | null) {
    this.baseGeoIpDir = dataDir
      ? path.resolve(dataDir, 'geoip')
      : path.resolve(os.tmpdir(), 'ferroproxy-geoip');
    try {
      fs.mkdirSync(this.baseGeoIpDir, { recursive: true, mode: 0o750 });
    } catch {
      // Directory may be read-only if persistence is inactive; handled gracefully on write
    }
  }

  public getGeoIpDir(): string {
    return this.baseGeoIpDir;
  }

  private resolveSafeGeoIpPath(configuredPath: string, fallbackFilename: string): string {
    const trimmed = (configuredPath || '').trim();
    const baseName = path.basename(trimmed || fallbackFilename);
    if (!/^[A-Za-z0-9._-]+\.mmdb$/.test(baseName)) {
      throw new Error('Ungültiger MMDB-Dateiname.');
    }

    // If configuredPath already lies inside baseGeoIpDir or /data/geoip, preserve its filename inside baseGeoIpDir
    const resolved = path.resolve(this.baseGeoIpDir, baseName);
    if (!resolved.startsWith(this.baseGeoIpDir + path.sep)) {
      throw new Error('GeoIP-Dateipfad außerhalb des zulässigen Verzeichnisses.');
    }
    return resolved;
  }

  private resolveReadablePath(configuredPath: string): string | null {
    const trimmed = (configuredPath || '').trim();
    if (!trimmed || trimmed.includes('..') || trimmed.includes('\0') || !trimmed.endsWith('.mmdb')) {
      return null;
    }

    const allowedDirs = [this.baseGeoIpDir, '/data/geoip'];
    const isInsideAllowed = (candidatePath: string): string | null => {
      try {
        if (!fs.existsSync(candidatePath)) return null;
        const realCandidate = fs.realpathSync(candidatePath);
        const permitted = allowedDirs.some((dir) => {
          let realDir = path.resolve(dir);
          try {
            realDir = fs.realpathSync(dir);
          } catch {
            // Directory may not exist yet
          }
          return realCandidate === realDir || realCandidate.startsWith(realDir + path.sep);
        });
        return permitted ? realCandidate : null;
      } catch {
        return null;
      }
    };

    // First try inside our managed baseGeoIpDir using basename
    const localCandidate = path.resolve(this.baseGeoIpDir, path.basename(trimmed));
    if (localCandidate.startsWith(this.baseGeoIpDir + path.sep)) {
      const safeLocal = isInsideAllowed(localCandidate);
      if (safeLocal) return safeLocal;
    }

    // Also allow explicit /data/geoip/*.mmdb if mounted there
    const resolved = path.resolve(trimmed);
    const lexicalPermitted = allowedDirs.some(
      (dir) => resolved === dir || resolved.startsWith(dir + path.sep)
    );
    if (lexicalPermitted) {
      return isInsideAllowed(resolved);
    }
    return null;
  }

  private writeAtomicMmdb(targetPath: string, buffer: Buffer): void {
    fs.mkdirSync(path.dirname(targetPath), { recursive: true, mode: 0o750 });
    const tmp = `${targetPath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, buffer, { mode: 0o644 });
    fs.renameSync(tmp, targetPath);
  }

  public loadFromDisk(cfg: GeoIpConfig): void {
    this.loadedCountryPath = cfg.dbPath;
    this.loadedAsnPath = cfg.asnDbPath;

    const countryFile = this.resolveReadablePath(cfg.dbPath);
    if (countryFile) {
      try {
        const buf = fs.readFileSync(countryFile);
        const reader = validateMmdbBuffer(buf) as Reader<CountryResponse>;
        this.countryReader = reader;
        this.loadedCountryPath = countryFile;
        this.loadedCountrySize = buf.length;
        this.loadedCountryBuildDate = reader.metadata.buildEpoch
          ? new Date(reader.metadata.buildEpoch.getTime()).toISOString().slice(0, 10)
          : null;
        this.loadedCountryType = reader.metadata.databaseType || 'MMDB';
        this.warnedMissingDb = false;
        console.log(
          `[FerroProxy] GeoIP-Datenbank geladen: ${this.loadedCountryType} (Stand: ${this.loadedCountryBuildDate || 'unbekannt'}, ${(buf.length / 1024 / 1024).toFixed(1)} MB)`
        );
      } catch (err) {
        this.countryReader = null;
        this.loadedCountrySize = null;
        this.loadedCountryBuildDate = null;
        this.loadedCountryType = null;
        console.warn('[FerroProxy] GeoIP-Datenbank ungültig:', (err as Error).message);
      }
    } else {
      this.countryReader = null;
      this.loadedCountrySize = null;
      this.loadedCountryBuildDate = null;
      this.loadedCountryType = null;
    }

    const asnFile = cfg.asnDbPath ? this.resolveReadablePath(cfg.asnDbPath) : null;
    if (asnFile) {
      try {
        const buf = fs.readFileSync(asnFile);
        const reader = validateMmdbBuffer(buf) as Reader<AsnResponse>;
        this.asnReader = reader;
        this.loadedAsnPath = asnFile;
        this.loadedAsnBuildDate = reader.metadata.buildEpoch
          ? new Date(reader.metadata.buildEpoch.getTime()).toISOString().slice(0, 10)
          : null;
      } catch {
        this.asnReader = null;
        this.loadedAsnBuildDate = null;
      }
    } else {
      this.asnReader = null;
      this.loadedAsnBuildDate = null;
    }
  }

  private async downloadDbIpLite(kind: 'country' | 'asn'): Promise<Buffer> {
    const prefix = kind === 'country' ? 'dbip-country-lite' : 'dbip-asn-lite';
    let lastStatus = 0;

    for (const { year, month } of recentYearMonths()) {
      const url = `https://download.db-ip.com/free/${prefix}-${year}-${month}.mmdb.gz`;
      const { status, buffer } = await fetchBufferWithLimit(url, {}, MAX_DOWNLOAD_BYTES);
      lastStatus = status;
      if (status === 200 && buffer.length > 0) {
        return gunzipWithLimit(buffer, MAX_DECOMPRESSED_BYTES);
      }
      if (status !== 404) {
        throw new Error(`DB-IP Download fehlgeschlagen (HTTP ${status}).`);
      }
    }

    throw new Error(
      `Konnte aktuelle DB-IP Lite Datenbank nicht abrufen (letzter Status: HTTP ${lastStatus}).`
    );
  }

  private async downloadMaxMind(
    edition: 'GeoLite2-Country' | 'GeoLite2-ASN',
    creds: MaxMindCredentials
  ): Promise<Buffer> {
    const accountId = creds.accountId.trim();
    const licenseKey = creds.licenseKey.trim();
    if (!accountId || !licenseKey) {
      throw new Error(
        'Für MaxMind GeoLite2 werden Account-ID und Lizenzschlüssel benötigt (alternativ DB-IP Lite ohne Account wählen).'
      );
    }

    const authHeader = `Basic ${Buffer.from(`${accountId}:${licenseKey}`, 'utf8').toString('base64')}`;
    const url = `https://download.maxmind.com/geoip/databases/${edition}/download?suffix=tar.gz`;
    const { status, buffer } = await fetchBufferWithLimit(
      url,
      { Authorization: authHeader },
      MAX_DOWNLOAD_BYTES
    );

    if (status === 401 || status === 403) {
      throw new Error('MaxMind Account-ID oder Lizenzschlüssel ungültig (HTTP 401/403).');
    }
    if (status !== 200 || buffer.length === 0) {
      throw new Error(`MaxMind Download fehlgeschlagen (HTTP ${status}).`);
    }

    const tarBuf = await gunzipWithLimit(buffer, MAX_DECOMPRESSED_BYTES);
    return extractMmdbFromTar(tarBuf);
  }

  public async updateDatabases(
    cfg: GeoIpConfig,
    maxmindCreds?: MaxMindCredentials | null
  ): Promise<GeoIpRuntimeStatus> {
    if (this.updating) {
      throw new Error('Ein GeoIP-Datenbank-Update läuft bereits. Bitte kurz warten.');
    }

    this.updating = true;
    this.lastUpdateError = null;

    try {
      if (cfg.provider === 'custom_mmdb') {
        this.loadFromDisk(cfg);
        if (!this.countryReader) {
          throw new Error(
            `Eigene MMDB-Datei unter "${cfg.dbPath}" nicht gefunden. Bitte Datei in /data/geoip ablegen.`
          );
        }
        this.lastUpdatedAt = new Date().toISOString();
        return this.getStatus();
      }

      const countryTarget = this.resolveSafeGeoIpPath(
        cfg.dbPath,
        cfg.provider === 'dbip_lite' ? 'dbip-country-lite.mmdb' : 'GeoLite2-Country.mmdb'
      );

      let countryBuf: Buffer;
      if (cfg.provider === 'dbip_lite') {
        console.log('[FerroProxy] Lade kostenlose DB-IP Lite Länder-Datenbank herunter…');
        countryBuf = await this.downloadDbIpLite('country');
      } else {
        const creds = maxmindCreds || {
          accountId: (process.env.FERROPROXY_MAXMIND_ACCOUNT_ID || '').trim(),
          licenseKey: (process.env.FERROPROXY_MAXMIND_LICENSE_KEY || '').trim(),
        };
        console.log('[FerroProxy] Lade MaxMind GeoLite2-Country Datenbank herunter…');
        countryBuf = await this.downloadMaxMind('GeoLite2-Country', creds);
      }

      const countryReader = validateMmdbBuffer(countryBuf) as Reader<CountryResponse>;
      this.writeAtomicMmdb(countryTarget, countryBuf);
      this.countryReader = countryReader;
      this.loadedCountryPath = countryTarget;
      this.loadedCountrySize = countryBuf.length;
      this.loadedCountryBuildDate = countryReader.metadata.buildEpoch
        ? new Date(countryReader.metadata.buildEpoch.getTime()).toISOString().slice(0, 10)
        : null;
      this.loadedCountryType = countryReader.metadata.databaseType || 'MMDB';
      this.warnedMissingDb = false;

      // Optional ASN database
      if (cfg.asnDbPath.trim()) {
        const asnTarget = this.resolveSafeGeoIpPath(
          cfg.asnDbPath,
          cfg.provider === 'dbip_lite' ? 'dbip-asn-lite.mmdb' : 'GeoLite2-ASN.mmdb'
        );
        try {
          const asnBuf =
            cfg.provider === 'dbip_lite'
              ? await this.downloadDbIpLite('asn')
              : await this.downloadMaxMind(
                  'GeoLite2-ASN',
                  maxmindCreds || {
                    accountId: (process.env.FERROPROXY_MAXMIND_ACCOUNT_ID || '').trim(),
                    licenseKey: (process.env.FERROPROXY_MAXMIND_LICENSE_KEY || '').trim(),
                  }
                );
          const asnReader = validateMmdbBuffer(asnBuf) as Reader<AsnResponse>;
          this.writeAtomicMmdb(asnTarget, asnBuf);
          this.asnReader = asnReader;
          this.loadedAsnPath = asnTarget;
          this.loadedAsnBuildDate = asnReader.metadata.buildEpoch
            ? new Date(asnReader.metadata.buildEpoch.getTime()).toISOString().slice(0, 10)
            : null;
        } catch (asnErr) {
          console.warn(
            '[FerroProxy] Optionale ASN-Datenbank konnte nicht aktualisiert werden:',
            (asnErr as Error).message
          );
        }
      }

      this.lastUpdatedAt = new Date().toISOString();
      this.updating = false;
      console.log(
        `[FerroProxy] GeoIP-Datenbank aktualisiert: ${this.loadedCountryType} (Stand: ${this.loadedCountryBuildDate || 'aktuell'}, ${(countryBuf.length / 1024 / 1024).toFixed(1)} MB)`
      );
      return this.getStatus();
    } catch (err) {
      const msg = (err as Error).message;
      this.lastUpdateError = msg;
      console.warn(`[FerroProxy] GeoIP-Update fehlgeschlagen: ${msg}`);
      throw new Error(msg);
    } finally {
      this.updating = false;
    }
  }

  public needsPeriodicRefresh(): boolean {
    if (!this.countryReader) return true;
    if (!this.loadedCountryBuildDate) return false;
    const buildMs = new Date(`${this.loadedCountryBuildDate}T00:00:00Z`).getTime();
    if (Number.isNaN(buildMs)) return false;
    const ageDays = (Date.now() - buildMs) / 86400_000;
    return ageDays >= 32; // DB-IP updates monthly; MaxMind weekly/monthly
  }

  public lookupIp(rawIp: string): GeoIpLookupResponse {
    const ip = normalizeIp(rawIp);
    const validIp = net.isIP(ip) !== 0;
    const priv = !validIp || isPrivateIp(ip);

    if (!validIp || priv) {
      return {
        ip,
        isPrivate: priv,
        countryCode: null,
        countryName: null,
        asn: null,
        asnOrg: null,
        databaseLoaded: this.countryReader !== null,
      };
    }

    let countryCode: string | null = null;
    let countryName: string | null = null;
    if (this.countryReader) {
      try {
        const res = this.countryReader.get(ip);
        countryCode =
          res?.country?.iso_code ||
          res?.registered_country?.iso_code ||
          null;
        countryName =
          res?.country?.names?.de ||
          res?.country?.names?.en ||
          res?.registered_country?.names?.de ||
          res?.registered_country?.names?.en ||
          null;
      } catch {
        // Invalid IP lookup ignored safely
      }
    }

    let asn: number | null = null;
    let asnOrg: string | null = null;
    if (this.asnReader) {
      try {
        const res = this.asnReader.get(ip);
        if (typeof res?.autonomous_system_number === 'number') {
          asn = res.autonomous_system_number;
        }
        if (typeof res?.autonomous_system_organization === 'string') {
          asnOrg = res.autonomous_system_organization;
        }
      } catch {
        // Ignore
      }
    }

    return {
      ip,
      isPrivate: false,
      countryCode,
      countryName,
      asn,
      asnOrg,
      databaseLoaded: this.countryReader !== null,
    };
  }

  public evaluateRequest(
    rawIp: string,
    globalCfg: GeoIpConfig,
    hostOverride?: HostGeoIpOverride
  ): GeoIpDecision {
    const ip = normalizeIp(rawIp);

    if (!globalCfg.enabled) {
      return {
        blocked: false,
        statusCode: 200,
        countryCode: null,
        asn: null,
        asnOrg: null,
        isPrivate: isPrivateIp(ip),
        reason: 'GeoIP-Blocker deaktiviert',
        databaseLoaded: this.countryReader !== null,
      };
    }

    if (hostOverride?.mode === 'disabled') {
      return {
        blocked: false,
        statusCode: 200,
        countryCode: null,
        asn: null,
        asnOrg: null,
        isPrivate: isPrivateIp(ip),
        reason: 'GeoIP für diesen Host deaktiviert',
        databaseLoaded: this.countryReader !== null,
      };
    }

    const lookup = this.lookupIp(ip);

    // 1. Bypass CIDRs
    const bypass = globalCfg.bypassCidrs.find((cidr) => ipMatchesCidr(ip, cidr));
    if (bypass) {
      return {
        blocked: false,
        statusCode: 200,
        countryCode: lookup.countryCode,
        asn: lookup.asn,
        asnOrg: lookup.asnOrg,
        isPrivate: lookup.isPrivate,
        reason: `Bypass-CIDR (${bypass})`,
        databaseLoaded: lookup.databaseLoaded,
      };
    }

    // 2. Private / RFC1918 / Loopback
    if (lookup.isPrivate && globalCfg.allowPrivateIps) {
      return {
        blocked: false,
        statusCode: 200,
        countryCode: null,
        asn: null,
        asnOrg: null,
        isPrivate: true,
        reason: 'Privates/lokales Netz erlaubt',
        databaseLoaded: lookup.databaseLoaded,
      };
    }

    // 3. Fail-open safety if DB hasn't been downloaded yet
    if (!lookup.databaseLoaded) {
      if (!this.warnedMissingDb) {
        this.warnedMissingDb = true;
        console.warn(
          '[FerroProxy] GeoIP aktiv, aber noch keine MMDB-Datenbank geladen — Fail-Open bis zum ersten Update.'
        );
      }
      return {
        blocked: false,
        statusCode: 200,
        countryCode: null,
        asn: null,
        asnOrg: null,
        isPrivate: lookup.isPrivate,
        reason: 'Keine GeoIP-Datenbank geladen (Fail-Open)',
        databaseLoaded: false,
      };
    }

    // 4. ASN Blocklist
    if (lookup.asn !== null && globalCfg.blockedAsns.includes(lookup.asn)) {
      this.blockedRequestsTotal += 1;
      return {
        blocked: true,
        statusCode: globalCfg.blockHttpStatus || 403,
        countryCode: lookup.countryCode,
        asn: lookup.asn,
        asnOrg: lookup.asnOrg,
        isPrivate: false,
        reason: `AS${lookup.asn} auf ASN-Sperrliste`,
        databaseLoaded: true,
      };
    }

    // 5. Unknown IP
    if (!lookup.countryCode) {
      const shouldBlock = globalCfg.unknownCountryAction === 'block';
      if (shouldBlock) this.blockedRequestsTotal += 1;
      return {
        blocked: shouldBlock,
        statusCode: shouldBlock ? globalCfg.blockHttpStatus || 403 : 200,
        countryCode: null,
        asn: lookup.asn,
        asnOrg: lookup.asnOrg,
        isPrivate: false,
        reason: shouldBlock ? 'Unbekannte IP blockiert' : 'Unbekannte IP erlaubt',
        databaseLoaded: true,
      };
    }

    // 6. Country Allowlist / Blocklist (Host override takes precedence)
    const effectiveMode =
      hostOverride && (hostOverride.mode === 'allowlist' || hostOverride.mode === 'blocklist')
        ? hostOverride.mode
        : globalCfg.mode;
    const effectiveCountries =
      hostOverride && (hostOverride.mode === 'allowlist' || hostOverride.mode === 'blocklist')
        ? hostOverride.countries
        : globalCfg.countries;

    const hit = effectiveCountries.includes(lookup.countryCode);
    const blocked = effectiveMode === 'blocklist' ? hit : !hit;
    if (blocked) this.blockedRequestsTotal += 1;

    return {
      blocked,
      statusCode: blocked ? globalCfg.blockHttpStatus || 403 : 200,
      countryCode: lookup.countryCode,
      asn: lookup.asn,
      asnOrg: lookup.asnOrg,
      isPrivate: false,
      reason: blocked
        ? `${lookup.countryCode} durch ${effectiveMode === 'allowlist' ? 'Allowlist' : 'Blocklist'} gesperrt`
        : `${lookup.countryCode} freigegeben`,
      databaseLoaded: true,
    };
  }

  public getStatus(): GeoIpRuntimeStatus {
    return {
      countryDbLoaded: this.countryReader !== null,
      countryDbPath: this.loadedCountryPath,
      countryDbBuildDate: this.loadedCountryBuildDate,
      countryDbType: this.loadedCountryType,
      countryDbSizeBytes: this.loadedCountrySize,
      asnDbLoaded: this.asnReader !== null,
      asnDbBuildDate: this.loadedAsnBuildDate,
      lastUpdatedAt: this.lastUpdatedAt,
      lastUpdateError: this.lastUpdateError,
      updating: this.updating,
      blockedRequestsTotal: this.blockedRequestsTotal,
    };
  }
}

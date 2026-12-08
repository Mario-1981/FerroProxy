import fs from 'node:fs';
import path from 'node:path';
import type { ProxyState } from '../src/types/proxy.ts';

export interface PersistedAuthData {
  adminClaimed: boolean;
  passwords: Array<[string, { salt: string; hashHex: string }]>;
  totp: Array<
    [
      string,
      {
        secretBase32: string;
        lastUsedStep?: number;
        backupCodeHashes: Array<{ salt: string; hashHex: string }>;
      },
    ]
  >;
  webauthn: Array<[string, unknown[]]>;
  certPems: Array<[string, { fullchainPem: string; privkeyPem: string; etag: string }]>;
  certSyncTokens: Array<[string, string]>;
  certDnsTokens?: Array<[string, string]>;
  geoipMaxMind?: { accountId: string; licenseKey: string } | null;
  crowdsecApiKey?: string | null;
}

export class PersistenceManager {
  public readonly dataDir: string | null;
  private active = false;
  private initError: string | null = null;

  constructor(dataDirOverride?: string | null) {
    const raw =
      dataDirOverride !== undefined
        ? dataDirOverride
        : process.env.FERROPROXY_DATA_DIR ||
          (process.env.NODE_ENV === 'production' ? '/data' : '');
    const trimmed = (raw || '').trim();
    this.dataDir = trimmed ? path.resolve(trimmed) : null;

    if (this.dataDir) {
      try {
        const configDir = this.resolveInside('config');
        const certsDir = this.resolveInside('certs');
        const geoipDir = this.resolveInside('geoip');
        fs.mkdirSync(configDir, { recursive: true, mode: 0o750 });
        fs.mkdirSync(certsDir, { recursive: true, mode: 0o750 });
        fs.mkdirSync(geoipDir, { recursive: true, mode: 0o750 });
        fs.accessSync(configDir, fs.constants.W_OK);
        this.active = true;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        this.active = false;
        this.initError =
          code === 'EACCES' || code === 'EROFS'
            ? `Keine Schreibrechte in ${this.dataDir} (UID 10001). Auf dem Host ausführen: sudo chown -R 10001:10001 ./data`
            : `Datenverzeichnis ${this.dataDir} nicht beschreibbar: ${(err as Error).message}`;
        console.warn(`[FerroProxy] WARNUNG: ${this.initError}`);
      }
    }
  }

  public isActive(): boolean {
    return this.active;
  }

  public getError(): string | null {
    return this.initError;
  }

  private resolveInside(...segments: string[]): string {
    if (!this.dataDir) {
      throw new Error('Persistence directory not configured');
    }
    const base = this.dataDir;
    const resolved = path.resolve(base, ...segments);
    if (resolved !== base && !resolved.startsWith(base + path.sep)) {
      throw new Error('Path escapes configured FERROPROXY_DATA_DIR');
    }
    return resolved;
  }

  private writeAtomicJson(relPath: string, data: unknown, mode = 0o600): void {
    if (!this.active) return;
    const target = this.resolveInside(relPath);
    const tmp = `${target}.${process.pid}.${Date.now()}.tmp`;
    const serialized = JSON.stringify(data, null, 2);
    fs.writeFileSync(tmp, serialized, { encoding: 'utf8', mode });
    fs.renameSync(tmp, target);
  }

  public loadState(): ProxyState | null {
    if (!this.active) return null;
    try {
      const target = this.resolveInside('config', 'state.json');
      if (!fs.existsSync(target)) return null;
      const raw = fs.readFileSync(target, 'utf8');
      const parsed = JSON.parse(raw) as ProxyState;
      if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.proxyHosts)) {
        return null;
      }
      return parsed;
    } catch (err) {
      console.warn('[FerroProxy] Konnte state.json nicht laden:', (err as Error).message);
      return null;
    }
  }

  public saveState(state: ProxyState): void {
    if (!this.active) return;
    try {
      this.writeAtomicJson(path.join('config', 'state.json'), state, 0o600);
    } catch (err) {
      console.warn('[FerroProxy] Konnte state.json nicht speichern:', (err as Error).message);
    }
  }

  public loadAuth(): PersistedAuthData | null {
    if (!this.active) return null;
    try {
      const target = this.resolveInside('config', 'auth.json');
      if (!fs.existsSync(target)) return null;
      const raw = fs.readFileSync(target, 'utf8');
      const parsed = JSON.parse(raw) as PersistedAuthData;
      if (!parsed || typeof parsed !== 'object') return null;
      return parsed;
    } catch (err) {
      console.warn('[FerroProxy] Konnte auth.json nicht laden:', (err as Error).message);
      return null;
    }
  }

  public saveAuth(auth: PersistedAuthData): void {
    if (!this.active) return;
    try {
      this.writeAtomicJson(path.join('config', 'auth.json'), auth, 0o600);
    } catch (err) {
      console.warn('[FerroProxy] Konnte auth.json nicht speichern:', (err as Error).message);
    }
  }

  public writeCertFiles(certId: string, fullchainPem: string, privkeyPem: string): void {
    if (!this.active) return;
    const safeId = certId.replace(/[^A-Za-z0-9_-]/g, '_');
    if (!safeId) return;
    try {
      const certTarget = this.resolveInside('certs', `${safeId}-fullchain.pem`);
      const keyTarget = this.resolveInside('certs', `${safeId}-privkey.pem`);
      fs.writeFileSync(certTarget, fullchainPem, { encoding: 'utf8', mode: 0o644 });
      fs.writeFileSync(keyTarget, privkeyPem, { encoding: 'utf8', mode: 0o600 });
    } catch (err) {
      console.warn('[FerroProxy] Konnte Zertifikatsdateien nicht schreiben:', (err as Error).message);
    }
  }

  public loadSecretFile(dir: 'certs' | 'config', filename: string): string | null {
    if (!this.active) return null;
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(filename)) return null;
    try {
      const target = this.resolveInside(dir, filename);
      if (!fs.existsSync(target)) return null;
      return fs.readFileSync(target, 'utf8');
    } catch {
      return null;
    }
  }

  public saveSecretFile(dir: 'certs' | 'config', filename: string, content: string): void {
    if (!this.active) return;
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(filename)) return;
    try {
      const target = this.resolveInside(dir, filename);
      const tmp = `${target}.${process.pid}.${Date.now()}.tmp`;
      fs.writeFileSync(tmp, content, { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmp, target);
    } catch (err) {
      console.warn('[FerroProxy] Konnte Schlüsseldatei nicht speichern:', (err as Error).message);
    }
  }
}

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { ProxyState } from '../src/types/proxy.ts';

export interface EncryptedSecretEnvelope {
  alg: 'aes-256-gcm';
  iv: string;
  tag: string;
  ct: string;
}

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
  certSyncTokens: Array<[string, EncryptedSecretEnvelope | string]>;
  certDnsTokens?: Array<[string, string]>;
  geoipMaxMind?: { accountId: string; licenseKey: string } | null;
  crowdsecApiKey?: string | null;
  oidcClientSecrets?: Array<[string, EncryptedSecretEnvelope]>;
  adminSsoClientSecret?: EncryptedSecretEnvelope | null;
}

export type LoadResult<T> =
  | { status: 'ok'; data: T; recoveredFromBackup: boolean }
  | { status: 'missing' }
  | { status: 'corrupt'; error: string };

function fsyncDirectorySafe(dirPath: string): void {
  let fd: number | null = null;
  try {
    fd = fs.openSync(dirPath, 'r');
    fs.fsyncSync(fd);
  } catch {
    // Some filesystems (e.g. certain FUSE/overlay mounts) do not support fsync on directories
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

function writeFileDurableAtomic(targetPath: string, content: string, mode: number): void {
  const suffix = `${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
  const tmpPath = `${targetPath}.${suffix}.tmp`;
  let fd: number | null = null;
  try {
    fd = fs.openSync(tmpPath, 'wx', mode);
    fs.writeFileSync(fd, content, { encoding: 'utf8' });
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmpPath, targetPath);
    fsyncDirectorySafe(path.dirname(targetPath));
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    throw err;
  }
}

function cleanupOrphanedTmpFiles(dirPath: string): void {
  try {
    const entries = fs.readdirSync(dirPath);
    for (const name of entries) {
      if (name.endsWith('.tmp')) {
        try {
          fs.unlinkSync(path.join(dirPath, name));
        } catch {
          // ignore
        }
      }
    }
  } catch {
    // ignore
  }
}

export class PersistenceManager {
  public readonly dataDir: string | null;
  private active = false;
  private writeLocked = false;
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
        cleanupOrphanedTmpFiles(configDir);
        cleanupOrphanedTmpFiles(certsDir);
        this.active = true;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        this.active = false;
        const uid = typeof process.getuid === 'function' ? process.getuid() : 10001;
        this.initError =
          code === 'EACCES' || code === 'EROFS'
            ? `Keine Schreibrechte in ${this.dataDir} (UID ${uid}). Auf dem Host ausführen: sudo chown -R ${uid}:${uid} ./data`
            : `Datenverzeichnis ${this.dataDir} nicht beschreibbar: ${(err as Error).message}`;
        console.warn(`[FerroProxy] WARNUNG: ${this.initError}`);
      }
    }
  }

  public isActive(): boolean {
    return this.active && !this.writeLocked;
  }

  public isWriteLocked(): boolean {
    return this.writeLocked;
  }

  public getError(): string | null {
    return this.initError;
  }

  public hasStorageError(): boolean {
    return this.writeLocked || Boolean(this.dataDir && !this.active);
  }

  public lockWrites(reason: string): void {
    this.writeLocked = true;
    this.initError = reason;
    console.error(`[FerroProxy] KRITISCH (Schreibschutz aktiv): ${reason}`);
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

  private preserveValidBackup(targetPath: string, mode: number): void {
    try {
      if (!fs.existsSync(targetPath)) return;
      const existingRaw = fs.readFileSync(targetPath, 'utf8');
      if (!existingRaw.trim()) return;
      // Only overwrite .bak if the current live file parses as valid JSON
      JSON.parse(existingRaw);
      const bakPath = `${targetPath}.bak`;
      writeFileDurableAtomic(bakPath, existingRaw, mode);
    } catch {
      // Never overwrite a good .bak with a corrupt live file
    }
  }

  private archiveCorruptFile(targetPath: string): void {
    try {
      if (!fs.existsSync(targetPath)) return;
      const corruptPath = `${targetPath}.corrupt.${Date.now()}`;
      fs.copyFileSync(targetPath, corruptPath);
      console.warn(`[FerroProxy] Beschädigte Datei gesichert unter: ${corruptPath}`);
    } catch {
      // ignore if unreadable
    }
  }

  private writeAtomicJson(relPath: string, data: unknown, mode = 0o600): void {
    if (!this.active || this.writeLocked) return;
    const target = this.resolveInside(relPath);
    const serialized = JSON.stringify(data, null, 2);
    if (!serialized || serialized.length < 2) {
      throw new Error('Refusing to persist empty JSON payload');
    }
    this.preserveValidBackup(target, mode);
    writeFileDurableAtomic(target, serialized, mode);
  }

  private loadValidatedJson<T>(
    relPath: string,
    validator: (parsed: unknown) => parsed is T,
    mode = 0o600
  ): LoadResult<T> {
    if (!this.active) {
      if (this.dataDir) {
        return {
          status: 'corrupt',
          error:
            this.initError ||
            `Datenverzeichnis ${this.dataDir} ist nicht verfügbar — Ersteinrichtung zum Schutz bestehender Daten gesperrt.`,
        };
      }
      return { status: 'missing' };
    }

    const target = this.resolveInside(relPath);
    const bakPath = `${target}.bak`;
    const primaryExists = fs.existsSync(target);
    const bakExists = fs.existsSync(bakPath);

    if (!primaryExists && !bakExists) {
      return { status: 'missing' };
    }

    let primaryError = '';
    if (primaryExists) {
      try {
        const raw = fs.readFileSync(target, 'utf8');
        const parsed = JSON.parse(raw) as unknown;
        if (validator(parsed)) {
          return { status: 'ok', data: parsed, recoveredFromBackup: false };
        }
        primaryError = 'Ungültige JSON-Struktur';
      } catch (err) {
        primaryError = (err as Error).message || 'Unlesbare Datei';
      }
      console.warn(`[FerroProxy] Konnte ${relPath} nicht laden (${primaryError}) — prüfe Backup…`);
      this.archiveCorruptFile(target);
    }

    if (bakExists) {
      try {
        const bakRaw = fs.readFileSync(bakPath, 'utf8');
        const bakParsed = JSON.parse(bakRaw) as unknown;
        if (validator(bakParsed)) {
          console.warn(
            `[FerroProxy] ${relPath} wurde automatisch aus dem Backup (${relPath}.bak) wiederhergestellt.`
          );
          try {
            writeFileDurableAtomic(target, bakRaw, mode);
          } catch {
            // Keep running with recovered in-memory data even if restore write fails
          }
          return { status: 'ok', data: bakParsed, recoveredFromBackup: true };
        }
      } catch (err) {
        primaryError = `${primaryError || 'Fehlend'} / Backup ebenfalls fehlerhaft: ${(err as Error).message}`;
      }
    }

    return {
      status: 'corrupt',
      error: `${relPath} existiert, konnte aber nicht geladen werden (${primaryError || 'unbekannter Fehler'}). Schreibschutz aktiviert, um bestehende Daten in ${this.dataDir} nicht zu überschreiben.`,
    };
  }

  public loadStateSafe(): LoadResult<ProxyState> {
    return this.loadValidatedJson<ProxyState>(
      path.join('config', 'state.json'),
      (parsed): parsed is ProxyState =>
        Boolean(parsed && typeof parsed === 'object' && Array.isArray((parsed as ProxyState).proxyHosts)),
      0o600
    );
  }

  public loadState(): ProxyState | null {
    const res = this.loadStateSafe();
    return res.status === 'ok' ? res.data : null;
  }

  public saveState(state: ProxyState): void {
    if (!this.active || this.writeLocked) return;
    try {
      this.writeAtomicJson(path.join('config', 'state.json'), state, 0o600);
    } catch (err) {
      console.warn('[FerroProxy] Konnte state.json nicht speichern:', (err as Error).message);
    }
  }

  public loadAuthSafe(): LoadResult<PersistedAuthData> {
    return this.loadValidatedJson<PersistedAuthData>(
      path.join('config', 'auth.json'),
      (parsed): parsed is PersistedAuthData =>
        Boolean(parsed && typeof parsed === 'object' && 'adminClaimed' in (parsed as Record<string, unknown>)),
      0o600
    );
  }

  public loadAuth(): PersistedAuthData | null {
    const res = this.loadAuthSafe();
    return res.status === 'ok' ? res.data : null;
  }

  public saveAuth(auth: PersistedAuthData): void {
    if (!this.active || this.writeLocked) return;
    try {
      this.writeAtomicJson(path.join('config', 'auth.json'), auth, 0o600);
    } catch (err) {
      console.warn('[FerroProxy] Konnte auth.json nicht speichern:', (err as Error).message);
    }
  }

  public backupBeforeReset(): void {
    if (!this.active || this.writeLocked) return;
    const stamp = Date.now();
    for (const file of ['state.json', 'auth.json']) {
      try {
        const src = this.resolveInside('config', file);
        if (fs.existsSync(src)) {
          fs.copyFileSync(src, this.resolveInside('config', `${file}.before-reset.${stamp}`));
        }
      } catch {
        // ignore
      }
    }
  }

  public writeCertFiles(certId: string, fullchainPem: string, privkeyPem: string): void {
    if (!this.active || this.writeLocked) return;
    const safeId = certId.replace(/[^A-Za-z0-9_-]/g, '_');
    if (!safeId) return;
    try {
      const certTarget = this.resolveInside('certs', `${safeId}-fullchain.pem`);
      const keyTarget = this.resolveInside('certs', `${safeId}-privkey.pem`);

      let certUnchanged = false;
      try {
        if (fs.existsSync(certTarget) && fs.readFileSync(certTarget, 'utf8') === fullchainPem) {
          certUnchanged = true;
        }
      } catch {
        // rewrite
      }
      if (!certUnchanged) {
        writeFileDurableAtomic(certTarget, fullchainPem, 0o644);
      }

      let keyUnchanged = false;
      try {
        if (fs.existsSync(keyTarget) && fs.readFileSync(keyTarget, 'utf8') === privkeyPem) {
          keyUnchanged = true;
        }
      } catch {
        // rewrite
      }
      if (!keyUnchanged) {
        writeFileDurableAtomic(keyTarget, privkeyPem, 0o600);
      }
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
    if (!this.active || this.writeLocked) return;
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(filename)) return;
    try {
      const target = this.resolveInside(dir, filename);
      writeFileDurableAtomic(target, content, 0o600);
    } catch (err) {
      console.warn('[FerroProxy] Konnte Schlüsseldatei nicht speichern:', (err as Error).message);
    }
  }
}

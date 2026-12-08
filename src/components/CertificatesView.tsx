import React, { useState } from 'react';
import {
  Check,
  Copy,
  KeyRound,
  Link2,
  Pencil,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import type {
  AcmeChallenge,
  CertApiConfig,
  CertSyncConfig,
  CertSyncSource,
  CertificateProvider,
  DnsProvider,
  ProxyHost,
  ProxyState,
  TlsCertificate,
} from '../types/proxy';

export interface CertCreatePayload extends TlsCertificate {
  fullchainPem?: string;
  privkeyPem?: string;
  dnsToken?: string;
}

export interface CreateCertTokenPayload {
  name: string;
  allowedDomains: string[];
  allowedIps: string[];
  includePrivateKey: boolean;
  expiresInDays?: number;
}

export interface SaveCertSyncSourcePayload {
  id?: string;
  name: string;
  baseUrl: string;
  token?: string;
  tokenEnv: string;
  domainFilter: string[];
  syncIntervalMins: number;
  targetDir: string;
  allowSelfSignedTls: boolean;
  enabled: boolean;
}

interface CertificatesViewProps {
  certificates: TlsCertificate[];
  certApi: CertApiConfig;
  certSync: CertSyncConfig;
  hosts: ProxyHost[];
  onSave: (cert: CertCreatePayload) => Promise<string | null>;
  onDelete: (id: string) => void;
  onRenew: (id: string) => Promise<string | null>;
  onSaveCertApiConfig: (cfg: Pick<CertApiConfig, 'enabled' | 'allowPrivateKeyExport' | 'allowedCidrs'>) => Promise<string | null>;
  onCreateCertApiToken: (
    payload: CreateCertTokenPayload
  ) => Promise<{ ok: boolean; error?: string; plaintextToken?: string; state?: ProxyState }>;
  onToggleCertApiToken: (id: string) => void;
  onDeleteCertApiToken: (id: string) => void;
  onToggleCertSyncEnabled: (enabled: boolean) => Promise<string | null>;
  onSaveCertSyncSource: (payload: SaveCertSyncSourcePayload) => Promise<string | null>;
  onToggleCertSyncSource: (id: string) => void;
  onDeleteCertSyncSource: (id: string) => void;
  onRunCertSyncSource: (id: string) => Promise<{ ok: boolean; message?: string; error?: string }>;
}

type CertTab = 'certs' | 'api' | 'sync';
type SnippetTab = 'curl' | 'postfix' | 'json';

function daysUntil(isoDate: string): number {
  const now = new Date();
  const target = new Date(`${isoDate}T00:00:00Z`);
  if (Number.isNaN(target.getTime())) return 0;
  return Math.ceil((target.getTime() - now.getTime()) / (1000 * 60 * 60 * 24));
}

function generateFingerprint(): string {
  const hex = '0123456789ABCDEF';
  const pairs: string[] = [];
  for (let i = 0; i < 12; i++) {
    pairs.push(hex[Math.floor(Math.random() * 16)] + hex[Math.floor(Math.random() * 16)]);
  }
  return `SHA256:${pairs.join(':')}`;
}

function formatIsoShort(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('de-DE', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export const CertificatesView: React.FC<CertificatesViewProps> = ({
  certificates,
  certApi,
  certSync,
  hosts,
  onSave,
  onDelete,
  onRenew,
  onSaveCertApiConfig,
  onCreateCertApiToken,
  onToggleCertApiToken,
  onDeleteCertApiToken,
  onToggleCertSyncEnabled,
  onSaveCertSyncSource,
  onToggleCertSyncSource,
  onDeleteCertSyncSource,
  onRunCertSyncSource,
}) => {
  const [activeTab, setActiveTab] = useState<CertTab>('certs');

  // --- Tab 1: Zertifikat hinzufügen Modal ---
  const [modalOpen, setModalOpen] = useState(false);
  const [provider, setProvider] = useState<CertificateProvider>('letsencrypt');
  const [niceName, setNiceName] = useState('');
  const [domainsInput, setDomainsInput] = useState('');
  const [acmeEmail, setAcmeEmail] = useState('');
  const [acmeChallenge, setAcmeChallenge] = useState<AcmeChallenge>('http-01');
  const [acmeStaging, setAcmeStaging] = useState(false);
  const [dnsProvider, setDnsProvider] = useState<DnsProvider>('cloudflare');
  const [dnsToken, setDnsToken] = useState('');
  const [autoRenew, setAutoRenew] = useState(true);
  const [certPath, setCertPath] = useState('/data/certs/custom/fullchain.pem');
  const [keyPath, setKeyPath] = useState('/data/certs/custom/privkey.pem');
  const [fullchainPem, setFullchainPem] = useState('');
  const [privkeyPem, setPrivkeyPem] = useState('');
  const [submittingCert, setSubmittingCert] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [renewingId, setRenewingId] = useState<string | null>(null);
  const [certAlert, setCertAlert] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // --- Tab 2: Zertifikats-API (Export) ---
  const [apiEnabled, setApiEnabled] = useState(certApi.enabled);
  const [apiAllowPrivKey, setApiAllowPrivKey] = useState(certApi.allowPrivateKeyExport);
  const [apiCidrsInput, setApiCidrsInput] = useState(certApi.allowedCidrs.join(', '));
  const [apiSaving, setApiSaving] = useState(false);
  const [apiFeedback, setApiFeedback] = useState<string | null>(null);

  const [tokenModalOpen, setTokenModalOpen] = useState(false);
  const [tokName, setTokName] = useState('');
  const [tokDomains, setTokDomains] = useState('');
  const [tokIps, setTokIps] = useState('');
  const [tokIncludePrivKey, setTokIncludePrivKey] = useState(true);
  const [tokExpiresDays, setTokExpiresDays] = useState('');
  const [tokError, setTokError] = useState<string | null>(null);
  const [createdPlaintextToken, setCreatedPlaintextToken] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [snippetTab, setSnippetTab] = useState<SnippetTab>('curl');

  // --- Tab 3: FerroProxy-Sync (Remote-Hub) ---
  const [syncModalOpen, setSyncModalOpen] = useState(false);
  const [editingSourceId, setEditingSourceId] = useState<string | null>(null);
  const [srcName, setSrcName] = useState('');
  const [srcBaseUrl, setSrcBaseUrl] = useState('');
  const [srcToken, setSrcToken] = useState('');
  const [srcTokenEnv, setSrcTokenEnv] = useState('FERROPROXY_CERT_SYNC_TOKEN');
  const [srcDomainFilter, setSrcDomainFilter] = useState('');
  const [srcIntervalMins, setSrcIntervalMins] = useState('60');
  const [srcTargetDir, setSrcTargetDir] = useState('/data/certs/synced');
  const [srcAllowSelfSigned, setSrcAllowSelfSigned] = useState(false);
  const [srcError, setSrcError] = useState<string | null>(null);
  const [runningSyncId, setRunningSyncId] = useState<string | null>(null);
  const [syncAlert, setSyncAlert] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const originUrl =
    typeof window !== 'undefined' ? window.location.origin : 'https://proxy-hub.meinedomain.de:81';
  const sampleDomain =
    certificates[0]?.domainNames.find((d) => !d.startsWith('*.')) ||
    certificates[0]?.domainNames[0] ||
    'meinedomain.de';
  const snippetToken = createdPlaintextToken || '<DEIN_CERT_API_TOKEN>';

  const copyText = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
    } catch {
      // ignore clipboard errors
    }
  };

  // --- Handlers: Tab 1 ---
  const openCertModal = (defaultProvider: CertificateProvider) => {
    setProvider(defaultProvider);
    setNiceName('');
    setDomainsInput('');
    setAcmeChallenge('http-01');
    setAcmeStaging(false);
    setDnsProvider('cloudflare');
    setDnsToken('');
    setAutoRenew(defaultProvider === 'letsencrypt');
    setFullchainPem('');
    setPrivkeyPem('');
    setSubmittingCert(false);
    setError(null);
    setModalOpen(true);
  };

  const handleCertSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submittingCert) return;
    const domainNames = domainsInput
      .split(/[\s,;]+/)
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean);

    if (domainNames.length === 0) {
      setError('Bitte mindestens eine Domain angeben.');
      return;
    }

    if (provider === 'letsencrypt') {
      if (!acmeEmail.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(acmeEmail.trim())) {
        setError('Bitte eine gültige E-Mail-Adresse für Let’s Encrypt angeben.');
        return;
      }
      if (domainNames.some((d) => d.startsWith('*.')) && acmeChallenge === 'http-01') {
        setError('Wildcard-Domains (*.domain.de) erfordern DNS-01. Bitte oben DNS-01 wählen.');
        return;
      }
      if (acmeChallenge === 'dns-01' && !dnsToken.trim()) {
        setError('Für DNS-01 wird das API-Token des gewählten DNS-Anbieters benötigt.');
        return;
      }
    }

    setError(null);
    setSubmittingCert(true);
    const id = `cert-${Date.now()}`;
    const slug = domainNames[0].replace(/[^a-z0-9.-]/gi, '_');
    const now = new Date();
    const issuedAt = now.toISOString().slice(0, 10);
    const expiresAt = new Date(
      now.getTime() + (provider === 'letsencrypt' ? 90 : 365) * 86400_000
    )
      .toISOString()
      .slice(0, 10);

    const errMsg = await onSave({
      id,
      niceName:
        niceName.trim() ||
        `${provider === 'letsencrypt' ? 'Let’s Encrypt' : 'Eigenes TLS'} — ${domainNames[0]}`,
      provider,
      domainNames,
      acmeEmail: provider === 'letsencrypt' ? acmeEmail.trim() : undefined,
      acmeChallenge: provider === 'letsencrypt' ? acmeChallenge : undefined,
      acmeStaging: provider === 'letsencrypt' ? acmeStaging : undefined,
      dnsProvider: provider === 'letsencrypt' && acmeChallenge === 'dns-01' ? dnsProvider : undefined,
      dnsToken: provider === 'letsencrypt' && acmeChallenge === 'dns-01' ? dnsToken.trim() : undefined,
      autoRenew: provider === 'letsencrypt' ? autoRenew : false,
      issuedAt,
      expiresAt,
      fingerprint: generateFingerprint(),
      certPath:
        provider === 'letsencrypt' ? `/data/certs/${slug}/fullchain.pem` : certPath.trim(),
      keyPath: provider === 'letsencrypt' ? `/data/certs/${slug}/privkey.pem` : keyPath.trim(),
      fullchainPem: provider === 'custom' && fullchainPem.trim() ? fullchainPem.trim() : undefined,
      privkeyPem: provider === 'custom' && privkeyPem.trim() ? privkeyPem.trim() : undefined,
    });
    setSubmittingCert(false);
    if (errMsg) {
      setError(errMsg);
      return;
    }
    setCertAlert(null);
    setModalOpen(false);
  };

  const handleRenewClick = async (cert: TlsCertificate) => {
    if (renewingId) return;
    setRenewingId(cert.id);
    setCertAlert(null);
    const errMsg = await onRenew(cert.id);
    setRenewingId(null);
    if (errMsg) {
      setCertAlert({ type: 'err', text: errMsg });
    } else {
      setCertAlert({
        type: 'ok',
        text: `Let’s Encrypt Zertifikat für ${cert.domainNames.join(', ')} erfolgreich erneuert und live geladen.`,
      });
    }
  };

  // --- Handlers: Tab 2 ---
  const handleSaveApiSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setApiSaving(true);
    setApiFeedback(null);
    const allowedCidrs = apiCidrsInput
      .split(/[\s,;]+/)
      .map((c) => c.trim())
      .filter(Boolean);
    const err = await onSaveCertApiConfig({
      enabled: apiEnabled,
      allowPrivateKeyExport: apiAllowPrivKey,
      allowedCidrs,
    });
    setApiSaving(false);
    setApiFeedback(err ? `Fehler: ${err}` : 'API-Einstellungen gespeichert.');
  };

  const openTokenModal = () => {
    setTokName('');
    setTokDomains('');
    setTokIps('');
    setTokIncludePrivKey(true);
    setTokExpiresDays('');
    setTokError(null);
    setTokenModalOpen(true);
  };

  const handleCreateTokenSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tokName.trim()) {
      setTokError('Bitte einen Namen für das API-Token angeben.');
      return;
    }
    const allowedDomains = tokDomains
      .split(/[\s,;]+/)
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean);
    const allowedIps = tokIps
      .split(/[\s,;]+/)
      .map((ip) => ip.trim())
      .filter(Boolean);
    const expiresInDays = tokExpiresDays.trim() ? Number(tokExpiresDays.trim()) : undefined;

    const result = await onCreateCertApiToken({
      name: tokName.trim(),
      allowedDomains,
      allowedIps,
      includePrivateKey: tokIncludePrivKey,
      expiresInDays,
    });
    if (!result.ok) {
      setTokError(result.error || 'Token konnte nicht erstellt werden.');
      return;
    }
    if (result.plaintextToken) {
      setCreatedPlaintextToken(result.plaintextToken);
    }
    setTokenModalOpen(false);
  };

  // --- Handlers: Tab 3 ---
  const openSyncModal = (existing?: CertSyncSource) => {
    if (existing) {
      setEditingSourceId(existing.id);
      setSrcName(existing.name);
      setSrcBaseUrl(existing.baseUrl);
      setSrcToken('');
      setSrcTokenEnv(existing.tokenEnv);
      setSrcDomainFilter(existing.domainFilter.join(', '));
      setSrcIntervalMins(String(existing.syncIntervalMins));
      setSrcTargetDir(existing.targetDir);
      setSrcAllowSelfSigned(existing.allowSelfSignedTls);
    } else {
      setEditingSourceId(null);
      setSrcName('');
      setSrcBaseUrl('');
      setSrcToken(createdPlaintextToken || '');
      setSrcTokenEnv('FERROPROXY_CERT_SYNC_TOKEN');
      setSrcDomainFilter('');
      setSrcIntervalMins('60');
      setSrcTargetDir('/data/certs/synced');
      setSrcAllowSelfSigned(false);
    }
    setSrcError(null);
    setSyncModalOpen(true);
  };

  const handleSaveSyncSource = async (e: React.FormEvent) => {
    e.preventDefault();
    const domainFilter = srcDomainFilter
      .split(/[\s,;]+/)
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean);

    const err = await onSaveCertSyncSource({
      id: editingSourceId || undefined,
      name: srcName.trim(),
      baseUrl: srcBaseUrl.trim(),
      token: srcToken.trim() || undefined,
      tokenEnv: srcTokenEnv.trim().toUpperCase() || 'FERROPROXY_CERT_SYNC_TOKEN',
      domainFilter,
      syncIntervalMins: Math.max(5, Number(srcIntervalMins) || 60),
      targetDir: srcTargetDir.trim() || '/data/certs/synced',
      allowSelfSignedTls: srcAllowSelfSigned,
      enabled: true,
    });
    if (err) {
      setSrcError(err);
      return;
    }
    setSyncModalOpen(false);
  };

  const handleRunSync = async (id: string) => {
    setRunningSyncId(id);
    setSyncAlert(null);
    const res = await onRunCertSyncSource(id);
    setRunningSyncId(null);
    if (res.ok) {
      setSyncAlert({ type: 'ok', text: res.message || 'Zertifikate erfolgreich synchronisiert.' });
    } else {
      setSyncAlert({ type: 'err', text: res.error || 'Synchronisation fehlgeschlagen.' });
    }
  };

  const curlSnippet = `# 1) Alle freigegebenen Zertifikate auflisten
curl -fsSL -H "Authorization: Bearer ${snippetToken}" \\
  "${originUrl}/api/v1/cert-export"

# 2) Fullchain PEM & Private Key einzeln abrufen (z. B. Nginx / Apache / Proxmox)
curl -fsSL -H "Authorization: Bearer ${snippetToken}" \\
  "${originUrl}/api/v1/cert-export/${sampleDomain}?format=fullchain" -o fullchain.pem

curl -fsSL -H "Authorization: Bearer ${snippetToken}" \\
  "${originUrl}/api/v1/cert-export/${sampleDomain}?format=privkey" -o privkey.pem
chmod 600 privkey.pem

# 3) Kombiniertes Bundle (Fullchain + Key, z. B. für HAProxy / Dovecot)
curl -fsSL -H "Authorization: Bearer ${snippetToken}" \\
  "${originUrl}/api/v1/cert-export/${sampleDomain}?format=bundle" -o combined.pem`;

  const postfixSnippet = `#!/bin/sh
# Beispiel-Cronjob (z. B. täglich /etc/cron.daily/ferroproxy-cert-pull)
# Lädt Zertifikat nur bei Änderung (ETag / 304) und lädt Postfix/Dovecot neu.
set -eu
API="${originUrl}/api/v1/cert-export/${sampleDomain}"
TOKEN="${snippetToken}"
DEST="/etc/ssl/ferroproxy/${sampleDomain}"
mkdir -p "$DEST"

curl -fsSL -H "Authorization: Bearer $TOKEN" "$API?format=fullchain" -o "$DEST/fullchain.pem.tmp"
curl -fsSL -H "Authorization: Bearer $TOKEN" "$API?format=privkey"   -o "$DEST/privkey.pem.tmp"
chmod 644 "$DEST/fullchain.pem.tmp"
chmod 600 "$DEST/privkey.pem.tmp"

if ! cmp -s "$DEST/fullchain.pem.tmp" "$DEST/fullchain.pem" 2>/dev/null; then
  mv "$DEST/fullchain.pem.tmp" "$DEST/fullchain.pem"
  mv "$DEST/privkey.pem.tmp"   "$DEST/privkey.pem"
  systemctl reload postfix dovecot 2>/dev/null || true
else
  rm -f "$DEST/fullchain.pem.tmp" "$DEST/privkey.pem.tmp"
fi`;

  const jsonSnippet = `# JSON-Export inkl. Metadaten, Fingerprint, ETag und PEM-Blöcken
curl -fsSL -i -H "Authorization: Bearer ${snippetToken}" \\
  "${originUrl}/api/v1/cert-export/${sampleDomain}?format=json"

# Batch-Sync-Endpunkt (genutzt von sekundären FerroProxy-Instanzen)
curl -fsSL -H "Authorization: Bearer ${snippetToken}" \\
  "${originUrl}/api/v1/cert-export/bundle/sync"

# Bandbreitenschonendes Polling mit If-None-Match (gibt 304 Not Modified zurück)
curl -i -H "Authorization: Bearer ${snippetToken}" \\
  -H 'If-None-Match: "<ETAG_AUS_VORHERIGEM_ABRUF>"' \\
  "${originUrl}/api/v1/cert-export/${sampleDomain}?format=fullchain"`;

  const activeSnippet =
    snippetTab === 'curl' ? curlSnippet : snippetTab === 'postfix' ? postfixSnippet : jsonSnippet;

  return (
    <div className="space-y-5">
      {/* Sub-Navigation Tabs */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-3">
        <div className="flex items-center gap-1 overflow-x-auto">
          <button
            type="button"
            onClick={() => setActiveTab('certs')}
            className={`inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium rounded-lg transition-colors whitespace-nowrap ${
              activeTab === 'certs'
                ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            <ShieldCheck className="w-4 h-4" />
            Zertifikate
            <span className="font-mono text-xs opacity-75">({certificates.length})</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('api')}
            className={`inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium rounded-lg transition-colors whitespace-nowrap ${
              activeTab === 'api'
                ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            <KeyRound className="w-4 h-4" />
            Zertifikats-API (Export)
            <span className="font-mono text-xs opacity-75">({certApi.tokens.length})</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('sync')}
            className={`inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium rounded-lg transition-colors whitespace-nowrap ${
              activeTab === 'sync'
                ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            <Link2 className="w-4 h-4" />
            FerroProxy-Sync (Hub)
            <span className="font-mono text-xs opacity-75">({certSync.sources.length})</span>
          </button>
        </div>

        {activeTab === 'certs' && (
          <div className="flex items-center gap-2.5 shrink-0">
            <button
              onClick={() => openCertModal('custom')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap"
            >
              Eigenes Zertifikat
            </button>
            <button
              onClick={() => openCertModal('letsencrypt')}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors whitespace-nowrap"
            >
              <Plus className="w-4 h-4" />
              Let’s Encrypt anfordern
            </button>
          </div>
        )}

        {activeTab === 'api' && (
          <button
            onClick={openTokenModal}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-4 h-4" />
            Neues API-Token
          </button>
        )}

        {activeTab === 'sync' && (
          <button
            onClick={() => openSyncModal()}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-4 h-4" />
            Remote-FerroProxy verbinden
          </button>
        )}
      </div>

      {/* ===================================================================== */}
      {/* TAB 1: ZERTIFIKATE                                                    */}
      {/* ===================================================================== */}
      {activeTab === 'certs' && (
        <>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Echte <strong className="font-medium text-slate-800 dark:text-slate-200">Let’s Encrypt ACME v2</strong>-Zertifikate
            (HTTP-01 über Port 80 oder DNS-01 via Cloudflare, Hetzner DNS &amp; DuckDNS) sowie eigene PEMs werden
            sofort per Live-TLS-SNI ohne Neustart aktiv und alle 12 Stunden automatisch geprüft.
          </p>

          {certAlert && (
            <div
              className={`p-3.5 rounded-xl border text-xs flex items-center justify-between gap-3 ${
                certAlert.type === 'ok'
                  ? 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-800 text-emerald-800 dark:text-emerald-200'
                  : 'bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900 text-red-700 dark:text-red-300'
              }`}
            >
              <span>{certAlert.text}</span>
              <button
                type="button"
                onClick={() => setCertAlert(null)}
                className="p-0.5 opacity-70 hover:opacity-100 shrink-0"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            {certificates.length === 0 ? (
              <div className="py-16 px-6 text-center space-y-3">
                <ShieldCheck className="w-8 h-8 text-slate-400 mx-auto" />
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Keine SSL-Zertifikate hinterlegt
                </div>
                <button
                  onClick={() => openCertModal('letsencrypt')}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-orange-700 hover:bg-orange-800 rounded-lg"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Erstes Zertifikat anfordern
                </button>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                      <th className="py-3 px-5">Bezeichnung & Domains</th>
                      <th className="py-3 px-4">Quelle / Aussteller</th>
                      <th className="py-3 px-4">Dateipfad (PEM)</th>
                      <th className="py-3 px-4">Verwendung</th>
                      <th className="py-3 px-4">Gültig bis</th>
                      <th className="py-3 px-5 text-right">Aktionen</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                    {certificates.map((cert) => {
                      const days = daysUntil(cert.expiresAt);
                      const usageCount = hosts.filter((h) => h.certificateId === cert.id).length;
                      const isRenewing = renewingId === cert.id;
                      const daysColor =
                        days <= 14
                          ? 'text-red-700 dark:text-red-400'
                          : days <= 30
                            ? 'text-amber-700 dark:text-amber-400'
                            : 'text-emerald-700 dark:text-emerald-400';

                      return (
                        <tr
                          key={cert.id}
                          className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                        >
                          <td className="py-3.5 px-5">
                            <div className="font-medium text-slate-900 dark:text-slate-100">
                              {cert.niceName}
                            </div>
                            <div className="font-mono text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                              {cert.domainNames.join(', ')}
                            </div>
                          </td>
                          <td className="py-3.5 px-4 text-xs text-slate-600 dark:text-slate-400">
                            <div className="whitespace-nowrap">
                              {cert.provider === 'letsencrypt' ? (
                                <>
                                  Let’s Encrypt · {cert.acmeChallenge?.toUpperCase() ?? 'HTTP-01'}
                                  {cert.dnsProvider ? ` (${cert.dnsProvider})` : ''}
                                  {cert.acmeStaging && (
                                    <span className="ml-1.5 font-mono text-[11px] text-amber-700 dark:text-amber-400">
                                      [Staging]
                                    </span>
                                  )}
                                </>
                              ) : cert.provider === 'synced' ? (
                                <span className="inline-flex items-center gap-1.5 text-sky-700 dark:text-sky-400 font-medium">
                                  <Link2 className="w-3.5 h-3.5" />
                                  FerroProxy-Sync{cert.syncedFromName ? ` · ${cert.syncedFromName}` : ''}
                                </span>
                              ) : (
                                'Eigenes PEM'
                              )}
                            </div>
                            {cert.issuer && (
                              <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 truncate max-w-[260px]">
                                {cert.issuer}
                              </div>
                            )}
                          </td>
                          <td className="py-3.5 px-4 font-mono text-xs text-slate-500 dark:text-slate-400">
                            {cert.certPath}
                          </td>
                          <td className="py-3.5 px-4 text-xs text-slate-600 dark:text-slate-400 tabular-nums whitespace-nowrap">
                            {usageCount} {usageCount === 1 ? 'Host' : 'Hosts'}
                          </td>
                          <td className="py-3.5 px-4 whitespace-nowrap">
                            <div className="font-mono text-xs tabular-nums text-slate-900 dark:text-slate-100">
                              {cert.expiresAt}
                            </div>
                            <div className={`text-xs font-mono tabular-nums ${daysColor}`}>
                              {days} Tage {cert.autoRenew ? '· Auto-Renew' : ''}
                            </div>
                          </td>
                          <td className="py-3.5 px-5 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1">
                              {cert.provider === 'letsencrypt' && (
                                <button
                                  type="button"
                                  disabled={renewingId !== null}
                                  onClick={() => void handleRenewClick(cert)}
                                  title="Über Let’s Encrypt neu anfordern / verlängern"
                                  aria-label="Zertifikat verlängern"
                                  className="p-2 text-slate-500 hover:text-orange-700 dark:hover:text-orange-400 hover:bg-orange-50 dark:hover:bg-orange-950/40 disabled:opacity-50 rounded-md"
                                >
                                  <RefreshCw className={`w-4 h-4 ${isRenewing ? 'animate-spin text-orange-600' : ''}`} />
                                </button>
                              )}
                              <button
                                onClick={() => onDelete(cert.id)}
                                aria-label="Zertifikat löschen"
                                className="p-2 text-slate-500 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-md"
                              >
                                <Trash2 className="w-4 h-4" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}

      {/* ===================================================================== */}
      {/* TAB 2: ZERTIFIKATS-API (EXPORT FÜR TOOLS & ANDERE FERROPROXYS)        */}
      {/* ===================================================================== */}
      {activeTab === 'api' && (
        <div className="space-y-5">
          {createdPlaintextToken && (
            <div className="p-4 rounded-xl border border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/40 space-y-2.5">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="text-sm font-semibold text-emerald-900 dark:text-emerald-200">
                    API-Token erstellt — bitte jetzt sicher kopieren
                  </div>
                  <p className="text-xs text-emerald-800 dark:text-emerald-300 mt-0.5">
                    Dieses Token wird aus Sicherheitsgründen nur dieses eine Mal im Klartext angezeigt
                    (auf dem Server wird ausschließlich der SHA-256-Hash gespeichert).
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setCreatedPlaintextToken(null)}
                  className="p-1 text-emerald-700 dark:text-emerald-300 hover:opacity-75"
                  aria-label="Hinweis schließen"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <div className="flex items-center gap-2">
                <code className="flex-1 px-3 py-2 font-mono text-xs bg-white dark:bg-slate-950 border border-emerald-200 dark:border-emerald-800 rounded-lg text-slate-900 dark:text-slate-100 break-all">
                  {createdPlaintextToken}
                </code>
                <button
                  type="button"
                  onClick={() => void copyText('new-token', createdPlaintextToken)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-emerald-700 hover:bg-emerald-800 rounded-lg shrink-0"
                >
                  {copiedId === 'new-token' ? (
                    <>
                      <Check className="w-3.5 h-3.5" />
                      Kopiert
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      Kopieren
                    </>
                  )}
                </button>
              </div>
            </div>
          )}

          {/* Globale API-Einstellungen */}
          <form
            onSubmit={handleSaveApiSettings}
            className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Zertifikats-Abruf-API (<code className="font-mono text-xs">/api/v1/cert-export</code>)
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Ermöglicht externen Diensten (Postfix, Dovecot, Proxmox, HAProxy, Home Assistant) und
                  sekundären FerroProxy-Instanzen den geschützten Abruf aktueller Zertifikate.
                </p>
              </div>
              <span
                className={`text-xs font-mono font-medium shrink-0 ${
                  certApi.enabled
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                {certApi.enabled ? '● API aktiv' : '○ API deaktiviert'}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1">
              <label className="flex items-start gap-2.5 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={apiEnabled}
                  onChange={(e) => setApiEnabled(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                />
                <span>
                  <span className="font-medium block">Zertifikats-API aktivieren</span>
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    Nur Clients mit gültigem, aktivem Bearer-Token erhalten Zugriff.
                  </span>
                </span>
              </label>

              <label className="flex items-start gap-2.5 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={apiAllowPrivKey}
                  onChange={(e) => setApiAllowPrivKey(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                />
                <span>
                  <span className="font-medium block">Export privater Schlüssel zulassen</span>
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    Wird für <code className="font-mono">privkey</code>, <code className="font-mono">bundle</code> und
                    FerroProxy-Sync benötigt (pro Token zusätzlich einschränkbar).
                  </span>
                </span>
              </label>
            </div>

            <div className="flex flex-col sm:flex-row items-stretch sm:items-end gap-3 pt-1">
              <label className="block flex-1">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Globale IP-Allowlist für Zertifikats-API (optional, CIDR kommagetrennt)
                </span>
                <input
                  type="text"
                  value={apiCidrsInput}
                  onChange={(e) => setApiCidrsInput(e.target.value)}
                  placeholder="Leer = alle IPs (oder z. B. 10.8.0.0/24, 192.168.10.0/24)"
                  className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>
              <button
                type="submit"
                disabled={apiSaving}
                className="px-4 py-2 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200 rounded-lg whitespace-nowrap"
              >
                {apiSaving ? 'Speichere…' : 'Einstellungen speichern'}
              </button>
            </div>

            {apiFeedback && (
              <div className="text-xs text-slate-600 dark:text-slate-300">{apiFeedback}</div>
            )}
          </form>

          {/* API-Token Tabelle */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Ausgestellte API-Tokens (Read-Only)
              </h3>
              <span className="text-xs text-slate-500 dark:text-slate-400">
                Pro Dienst oder FerroProxy-Knoten ein eigenes Token verwenden
              </span>
            </div>

            {certApi.tokens.length === 0 ? (
              <div className="py-12 px-6 text-center space-y-2.5">
                <KeyRound className="w-7 h-7 text-slate-400 mx-auto" />
                <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  Noch kein Zertifikats-API-Token erstellt
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                  Erstelle ein Token, um Zertifikate per <code className="font-mono">curl</code>, Skript oder von
                  einem zweiten FerroProxy abzurufen.
                </p>
                <button
                  type="button"
                  onClick={openTokenModal}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-orange-700 hover:bg-orange-800 rounded-lg"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Erstes API-Token erzeugen
                </button>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                      <th className="py-3 px-5">Name & Präfix</th>
                      <th className="py-3 px-4">Domain-Freigabe</th>
                      <th className="py-3 px-4">Privater Schlüssel</th>
                      <th className="py-3 px-4">IP-Filter</th>
                      <th className="py-3 px-4">Zuletzt genutzt</th>
                      <th className="py-3 px-5 text-right">Status & Aktionen</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                    {certApi.tokens.map((tok) => (
                      <tr
                        key={tok.id}
                        className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                      >
                        <td className="py-3 px-5">
                          <div className="font-medium text-slate-900 dark:text-slate-100">{tok.name}</div>
                          <div className="font-mono text-xs text-slate-500 dark:text-slate-400">
                            {tok.tokenPrefix}
                            {tok.expiresAt ? ` · bis ${tok.expiresAt}` : ''}
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono text-xs text-slate-600 dark:text-slate-300">
                          {tok.allowedDomains.length > 0 ? tok.allowedDomains.join(', ') : 'Alle Domains'}
                        </td>
                        <td className="py-3 px-4 text-xs whitespace-nowrap">
                          {tok.includePrivateKey ? (
                            <span className="text-amber-700 dark:text-amber-400 font-medium">
                              Fullchain + PrivKey
                            </span>
                          ) : (
                            <span className="text-slate-500 dark:text-slate-400">Nur Fullchain</span>
                          )}
                        </td>
                        <td className="py-3 px-4 font-mono text-xs text-slate-500 dark:text-slate-400">
                          {tok.allowedIps.length > 0 ? tok.allowedIps.join(', ') : 'Global'}
                        </td>
                        <td className="py-3 px-4 font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {formatIsoShort(tok.lastUsedAt)}
                        </td>
                        <td className="py-3 px-5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => onToggleCertApiToken(tok.id)}
                              className={`px-2.5 py-1 text-xs font-medium rounded-md border transition-colors ${
                                tok.enabled
                                  ? 'border-emerald-200 dark:border-emerald-800 text-emerald-700 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/40'
                                  : 'border-slate-200 dark:border-slate-700 text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-slate-800/50'
                              }`}
                            >
                              {tok.enabled ? 'Aktiv' : 'Deaktiviert'}
                            </button>
                            <button
                              type="button"
                              onClick={() => onDeleteCertApiToken(tok.id)}
                              aria-label="API-Token widerrufen"
                              title="Token widerrufen"
                              className="p-1.5 text-slate-500 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-md"
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Code-Beispiele für externe Tools */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-orange-700 dark:text-orange-400" />
                <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Integration in externe Tools
                </span>
              </div>
              <div className="flex items-center gap-1">
                {(
                  [
                    ['curl', 'curl / PEM'],
                    ['postfix', 'Postfix / Cron-Hook'],
                    ['json', 'JSON / Batch / ETag'],
                  ] as [SnippetTab, string][]
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setSnippetTab(key)}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                      snippetTab === key
                        ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                        : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    {label}
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => void copyText(`snippet-${snippetTab}`, activeSnippet)}
                  className="ml-2 inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md"
                >
                  {copiedId === `snippet-${snippetTab}` ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600" />
                      Kopiert
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      Kopieren
                    </>
                  )}
                </button>
              </div>
            </div>
            <pre className="p-5 font-mono text-xs text-slate-800 dark:text-slate-200 bg-slate-50 dark:bg-slate-950 overflow-x-auto leading-relaxed">
              {activeSnippet}
            </pre>
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* TAB 3: FERROPROXY-SYNC (ZERTIFIKATE VON ANDEREM FERROPROXY ZIEHEN)    */}
      {/* ===================================================================== */}
      {activeTab === 'sync' && (
        <div className="space-y-5">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <Server className="w-4 h-4 text-orange-700 dark:text-orange-400" />
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  FerroProxy-zu-FerroProxy Zertifikats-Synchronisation
                </h2>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-2xl">
                Beziehe TLS-Zertifikate automatisch über die Zertifikats-API eines zentralen Haupt-FerroProxy.
                So muss Let’s Encrypt / ACME (DNS-01 oder HTTP-01) nur auf einer Instanz konfiguriert werden —
                alle weiteren FerroProxy-Knoten laden aktualisierte PEMs ohne Neustart nach.
              </p>
            </div>
            <label className="inline-flex items-center gap-2.5 text-sm font-medium text-slate-700 dark:text-slate-200 cursor-pointer shrink-0">
              <input
                type="checkbox"
                checked={certSync.enabled}
                onChange={(e) => void onToggleCertSyncEnabled(e.target.checked)}
                className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
              />
              Auto-Sync aktiv
            </label>
          </div>

          {syncAlert && (
            <div
              className={`p-3.5 rounded-xl border text-xs flex items-center justify-between gap-3 ${
                syncAlert.type === 'ok'
                  ? 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-800 text-emerald-800 dark:text-emerald-200'
                  : 'bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900 text-red-700 dark:text-red-300'
              }`}
            >
              <span>{syncAlert.text}</span>
              <button
                type="button"
                onClick={() => setSyncAlert(null)}
                className="p-0.5 opacity-70 hover:opacity-100"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          {certSync.sources.length === 0 ? (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl py-14 px-6 text-center space-y-3">
              <Link2 className="w-8 h-8 text-slate-400 mx-auto" />
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Noch kein Remote-FerroProxy verbunden
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                Hinterlege die URL und ein Zertifikats-API-Token deiner zentralen FerroProxy-Instanz, um
                Zertifikate per Klick oder periodisch im Hintergrund zu übernehmen.
              </p>
              <button
                type="button"
                onClick={() => openSyncModal()}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-orange-700 hover:bg-orange-800 rounded-lg"
              >
                <Plus className="w-3.5 h-3.5" />
                Remote-FerroProxy verbinden
              </button>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4">
              {certSync.sources.map((src) => {
                const isRunning = runningSyncId === src.id;
                return (
                  <div
                    key={src.id}
                    className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
                  >
                    <div className="space-y-1.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <span className="font-semibold text-sm text-slate-900 dark:text-slate-100">
                          {src.name}
                        </span>
                        <span
                          className={`text-xs font-mono ${
                            src.enabled
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'text-slate-400 dark:text-slate-500'
                          }`}
                        >
                          {src.enabled ? '● Aktiv' : '○ Pausiert'}
                        </span>
                        <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                          alle {src.syncIntervalMins} Min.
                        </span>
                      </div>
                      <div className="font-mono text-xs text-slate-600 dark:text-slate-300 truncate">
                        {src.baseUrl}/api/v1/cert-export/bundle/sync
                      </div>
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                        <span>
                          Domains:{' '}
                          <code className="font-mono text-slate-700 dark:text-slate-300">
                            {src.domainFilter.length > 0 ? src.domainFilter.join(', ') : 'Alle freigegebenen'}
                          </code>
                        </span>
                        <span>
                          Zielpfad:{' '}
                          <code className="font-mono text-slate-700 dark:text-slate-300">{src.targetDir}</code>
                        </span>
                        <span>
                          Env (Rust/Docker):{' '}
                          <code className="font-mono text-slate-700 dark:text-slate-300">{src.tokenEnv}</code>
                        </span>
                        <span>
                          Token:{' '}
                          <strong
                            className={
                              src.hasToken
                                ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                                : 'text-amber-700 dark:text-amber-400 font-medium'
                            }
                          >
                            {src.hasToken ? 'Hinterlegt' : 'Nur Env-Variable'}
                          </strong>
                        </span>
                      </div>
                      <div className="text-xs pt-1">
                        {src.lastSyncStatus === 'ok' ? (
                          <span className="text-emerald-700 dark:text-emerald-400">
                            Letzter Sync ({formatIsoShort(src.lastSyncAt)}): {src.lastSyncMessage}
                          </span>
                        ) : src.lastSyncStatus === 'error' ? (
                          <span className="text-red-700 dark:text-red-400">
                            Fehler ({formatIsoShort(src.lastSyncAt)}): {src.lastSyncMessage}
                          </span>
                        ) : (
                          <span className="text-slate-400 dark:text-slate-500">
                            Noch keine Synchronisation durchgeführt.
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={isRunning}
                        onClick={() => void handleRunSync(src.id)}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-orange-700 hover:bg-orange-800 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap"
                      >
                        <RefreshCw className={`w-3.5 h-3.5 ${isRunning ? 'animate-spin' : ''}`} />
                        {isRunning ? 'Synchronisiere…' : 'Jetzt synchronisieren'}
                      </button>
                      <button
                        type="button"
                        onClick={() => onToggleCertSyncSource(src.id)}
                        className="px-2.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg"
                      >
                        {src.enabled ? 'Pausieren' : 'Aktivieren'}
                      </button>
                      <button
                        type="button"
                        onClick={() => openSyncModal(src)}
                        aria-label="Sync-Quelle bearbeiten"
                        className="p-2 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg"
                      >
                        <Pencil className="w-4 h-4" />
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeleteCertSyncSource(src.id)}
                        aria-label="Sync-Quelle löschen"
                        className="p-2 text-slate-500 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-lg"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* ===================================================================== */}
      {/* MODAL: ZERTIFIKAT HINZUFÜGEN                                          */}
      {/* ===================================================================== */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-[1px]">
          <form
            onSubmit={handleCertSubmit}
            className="w-full max-w-lg max-h-[90vh] flex flex-col bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between shrink-0">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                {provider === 'letsencrypt'
                  ? 'Let’s Encrypt Zertifikat anfordern'
                  : 'Eigenes TLS-Zertifikat einbinden'}
              </h2>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="p-1 text-slate-500"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="p-6 space-y-4 overflow-y-auto">
              {error && (
                <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/50 rounded-lg border border-red-200 dark:border-red-900">
                  {error}
                </div>
              )}

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Domainnamen (kommagetrennt)
                </span>
                <input
                  type="text"
                  value={domainsInput}
                  onChange={(e) => setDomainsInput(e.target.value)}
                  placeholder="shop.meinedomain.de, *.shop.meinedomain.de"
                  className="w-full px-3.5 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Anzeigename (optional)
                </span>
                <input
                  type="text"
                  value={niceName}
                  onChange={(e) => setNiceName(e.target.value)}
                  placeholder="z. B. Produktion Wildcard"
                  className="w-full px-3.5 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              {provider === 'letsencrypt' ? (
                <>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <label className="block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        ACME E-Mail (Pflicht)
                      </span>
                      <input
                        type="email"
                        required
                        value={acmeEmail}
                        onChange={(e) => setAcmeEmail(e.target.value)}
                        placeholder="admin@deinedomain.de"
                        className="w-full px-3.5 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                      />
                    </label>
                    <label className="block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        Challenge-Verfahren
                      </span>
                      <select
                        value={acmeChallenge}
                        onChange={(e) => setAcmeChallenge(e.target.value as AcmeChallenge)}
                        className="w-full px-3 py-2 text-sm font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                      >
                        <option value="http-01">HTTP-01 (Port 80)</option>
                        <option value="dns-01">DNS-01 (Wildcards / ohne Port 80)</option>
                      </select>
                    </label>
                  </div>

                  {acmeChallenge === 'http-01' ? (
                    <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
                      Für <strong className="text-slate-800 dark:text-slate-200">HTTP-01</strong> muss deine
                      Domain per DNS auf diesen Server zeigen und Port 80 von außen auf FerroProxy erreichbar sein.
                      Die Challenge unter <code className="font-mono">/.well-known/acme-challenge/</code> wird
                      automatisch ausgeliefert.
                    </div>
                  ) : (
                    <div className="space-y-3 p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                      <label className="block">
                        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                          DNS-Anbieter
                        </span>
                        <select
                          value={dnsProvider}
                          onChange={(e) => setDnsProvider(e.target.value as DnsProvider)}
                          className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                        >
                          <option value="cloudflare">Cloudflare (API-Token: Zone:Read + DNS:Edit)</option>
                          <option value="hetzner">Hetzner DNS (Auth-API-Token)</option>
                          <option value="duckdns">DuckDNS (Account-Token)</option>
                        </select>
                      </label>
                      <label className="block">
                        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                          DNS API-Token
                        </span>
                        <input
                          type="password"
                          autoComplete="off"
                          value={dnsToken}
                          onChange={(e) => setDnsToken(e.target.value)}
                          placeholder="API-Token eingeben (wird nur serverseitig gespeichert)"
                          className="w-full px-3.5 py-2 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                        />
                      </label>
                    </div>
                  )}

                  <div className="space-y-2 pt-1">
                    <label className="flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={autoRenew}
                        onChange={(e) => setAutoRenew(e.target.checked)}
                        className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                      />
                      Automatische Verlängerung 30 Tage vor Ablauf aktivieren
                    </label>
                    <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={acmeStaging}
                        onChange={(e) => setAcmeStaging(e.target.checked)}
                        className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                      />
                      Let’s Encrypt Staging (Test-Zertifikat ohne Rate-Limit — Browser zeigt Warnung)
                    </label>
                  </div>
                </>
              ) : (
                <div className="space-y-3">
                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Zertifikatskette (Fullchain PEM-Pfad)
                    </span>
                    <input
                      type="text"
                      value={certPath}
                      onChange={(e) => setCertPath(e.target.value)}
                      className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                  </label>
                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Privater Schlüssel (Private Key PEM-Pfad)
                    </span>
                    <input
                      type="text"
                      value={keyPath}
                      onChange={(e) => setKeyPath(e.target.value)}
                      className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                  </label>
                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Fullchain PEM Inhalt (oder gültiger Pfad unter /data/certs)
                    </span>
                    <textarea
                      rows={3}
                      value={fullchainPem}
                      onChange={(e) => setFullchainPem(e.target.value)}
                      placeholder="-----BEGIN CERTIFICATE-----&#10;..."
                      className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                  </label>
                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Private Key PEM Inhalt
                    </span>
                    <textarea
                      rows={3}
                      value={privkeyPem}
                      onChange={(e) => setPrivkeyPem(e.target.value)}
                      placeholder="-----BEGIN PRIVATE KEY-----&#10;..."
                      className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                  </label>
                </div>
              )}
            </div>
            <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-3 bg-slate-50/60 dark:bg-slate-900 shrink-0">
              <button
                type="button"
                disabled={submittingCert}
                onClick={() => setModalOpen(false)}
                className="px-4 py-2 text-sm font-medium text-slate-600 dark:text-slate-300 disabled:opacity-50"
              >
                Abbrechen
              </button>
              <button
                type="submit"
                disabled={submittingCert}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 disabled:opacity-60 rounded-lg"
              >
                {submittingCert && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
                {submittingCert
                  ? provider === 'letsencrypt'
                    ? 'Validiere bei Let’s Encrypt…'
                    : 'Prüfe & speichere…'
                  : provider === 'letsencrypt'
                    ? 'Bei Let’s Encrypt anfordern'
                    : 'Zertifikat speichern'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ===================================================================== */}
      {/* MODAL: NEUES ZERTIFIKATS-API-TOKEN                                    */}
      {/* ===================================================================== */}
      {tokenModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-[1px]">
          <form
            onSubmit={handleCreateTokenSubmit}
            className="w-full max-w-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Neues Zertifikats-API-Token erstellen
              </h2>
              <button
                type="button"
                onClick={() => setTokenModalOpen(false)}
                className="p-1 text-slate-500"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="p-6 space-y-4">
              {tokError && (
                <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/50 rounded-lg border border-red-200 dark:border-red-900">
                  {tokError}
                </div>
              )}

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Bezeichnung (Dienst oder Ziel-FerroProxy)
                </span>
                <input
                  type="text"
                  value={tokName}
                  onChange={(e) => setTokName(e.target.value)}
                  placeholder="z. B. FerroProxy Edge-Node 2 oder Mailserver Postfix"
                  className="w-full px-3.5 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Erlaubte Domains (optional, kommagetrennt — leer = alle Zertifikate)
                </span>
                <input
                  type="text"
                  value={tokDomains}
                  onChange={(e) => setTokDomains(e.target.value)}
                  placeholder="*.meinedomain.de, mail.meinedomain.de"
                  className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    IP/CIDR-Einschränkung (optional)
                  </span>
                  <input
                    type="text"
                    value={tokIps}
                    onChange={(e) => setTokIps(e.target.value)}
                    placeholder="z. B. 10.8.0.5/32"
                    className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  />
                </label>
                <label className="block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Gültigkeit in Tagen (leer = unbegrenzt)
                  </span>
                  <input
                    type="number"
                    min={1}
                    max={3650}
                    value={tokExpiresDays}
                    onChange={(e) => setTokExpiresDays(e.target.value)}
                    placeholder="z. B. 365"
                    className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  />
                </label>
              </div>

              <label className="flex items-start gap-2.5 text-sm text-slate-700 dark:text-slate-300 cursor-pointer pt-1">
                <input
                  type="checkbox"
                  checked={tokIncludePrivKey}
                  onChange={(e) => setTokIncludePrivKey(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                />
                <span>
                  <span className="font-medium block">Privaten Schlüssel (privkey.pem & Bundle) freigeben</span>
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    Deaktivieren, falls der Client nur das öffentliche Zertifikat (Monitoring/Trust) benötigt.
                  </span>
                </span>
              </label>
            </div>
            <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-3 bg-slate-50/60 dark:bg-slate-900">
              <button
                type="button"
                onClick={() => setTokenModalOpen(false)}
                className="px-4 py-2 text-sm font-medium text-slate-600 dark:text-slate-300"
              >
                Abbrechen
              </button>
              <button
                type="submit"
                className="px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 rounded-lg"
              >
                Token generieren
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ===================================================================== */}
      {/* MODAL: REMOTE-FERROPROXY SYNC-QUELLE                                  */}
      {/* ===================================================================== */}
      {syncModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-[1px]">
          <form
            onSubmit={handleSaveSyncSource}
            className="w-full max-w-lg max-h-[90vh] flex flex-col bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between shrink-0">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                {editingSourceId
                  ? 'Remote-FerroProxy bearbeiten'
                  : 'Remote-FerroProxy als Zertifikats-Hub verbinden'}
              </h2>
              <button
                type="button"
                onClick={() => setSyncModalOpen(false)}
                className="p-1 text-slate-500"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="p-6 space-y-4 overflow-y-auto">
              {srcError && (
                <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/50 rounded-lg border border-red-200 dark:border-red-900">
                  {srcError}
                </div>
              )}

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Name der zentralen FerroProxy-Instanz
                </span>
                <input
                  type="text"
                  value={srcName}
                  onChange={(e) => setSrcName(e.target.value)}
                  placeholder="z. B. Haupt-FerroProxy (DMZ)"
                  className="w-full px-3.5 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Basis-URL des Remote-FerroProxy
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setSrcBaseUrl(originUrl);
                      if (!srcName.trim()) setSrcName('Lokaler FerroProxy (Test)');
                    }}
                    className="text-xs text-orange-700 dark:text-orange-400 hover:underline"
                  >
                    Diese Instanz zum Testen eintragen
                  </button>
                </div>
                <input
                  type="url"
                  value={srcBaseUrl}
                  onChange={(e) => setSrcBaseUrl(e.target.value)}
                  placeholder="https://proxy-hub.meinedomain.de:81"
                  className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </div>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Zertifikats-API-Token (für Live-Sync)
                </span>
                <input
                  type="password"
                  autoComplete="off"
                  value={srcToken}
                  onChange={(e) => setSrcToken(e.target.value)}
                  placeholder={
                    editingSourceId
                      ? 'Leer lassen, um gespeichertes Token beizubehalten'
                      : 'fp_cert_...'
                  }
                  className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
                <span className="block text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                  Wird ausschließlich im Server-Speicher gehalten und niemals in <code className="font-mono">ferroproxy.toml</code> geschrieben.
                </span>
              </label>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Env-Variable (Rust / Docker)
                  </span>
                  <input
                    type="text"
                    value={srcTokenEnv}
                    onChange={(e) => setSrcTokenEnv(e.target.value)}
                    placeholder="FERROPROXY_CERT_SYNC_TOKEN"
                    className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  />
                </label>
                <label className="block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Sync-Intervall (Minuten)
                  </span>
                  <input
                    type="number"
                    min={5}
                    max={1440}
                    value={srcIntervalMins}
                    onChange={(e) => setSrcIntervalMins(e.target.value)}
                    className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  />
                </label>
              </div>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Domain-Filter (optional, kommagetrennt — leer = alle freigegebenen)
                </span>
                <input
                  type="text"
                  value={srcDomainFilter}
                  onChange={(e) => setSrcDomainFilter(e.target.value)}
                  placeholder="z. B. *.meinedomain.de, app.meinedomain.de"
                  className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Lokales Zielverzeichnis für synchronisierte PEM-Dateien
                </span>
                <input
                  type="text"
                  value={srcTargetDir}
                  onChange={(e) => setSrcTargetDir(e.target.value)}
                  className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={srcAllowSelfSigned}
                  onChange={(e) => setSrcAllowSelfSigned(e.target.checked)}
                  className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                />
                Selbstsigniertes Admin-TLS des Remote-FerroProxy akzeptieren (internes LAN/VPN)
              </label>
            </div>
            <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-3 bg-slate-50/60 dark:bg-slate-900 shrink-0">
              <button
                type="button"
                onClick={() => setSyncModalOpen(false)}
                className="px-4 py-2 text-sm font-medium text-slate-600 dark:text-slate-300"
              >
                Abbrechen
              </button>
              <button
                type="submit"
                className="px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 rounded-lg"
              >
                Sync-Quelle speichern
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};

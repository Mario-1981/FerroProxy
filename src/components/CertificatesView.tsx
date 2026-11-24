import React, { useState } from 'react';
import { Plus, RefreshCw, ShieldCheck, Trash2, X } from 'lucide-react';
import { AcmeChallenge, CertificateProvider, ProxyHost, TlsCertificate } from '../types/proxy';

interface CertificatesViewProps {
  certificates: TlsCertificate[];
  hosts: ProxyHost[];
  onSave: (cert: TlsCertificate) => void;
  onDelete: (id: string) => void;
  onRenew: (id: string) => void;
}

function daysUntil(isoDate: string): number {
  const now = new Date('2026-11-23T00:00:00Z');
  const target = new Date(`${isoDate}T00:00:00Z`);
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

export const CertificatesView: React.FC<CertificatesViewProps> = ({
  certificates,
  hosts,
  onSave,
  onDelete,
  onRenew,
}) => {
  const [modalOpen, setModalOpen] = useState(false);
  const [provider, setProvider] = useState<CertificateProvider>('letsencrypt');
  const [niceName, setNiceName] = useState('');
  const [domainsInput, setDomainsInput] = useState('');
  const [acmeEmail, setAcmeEmail] = useState('admin@meinedomain.de');
  const [acmeChallenge, setAcmeChallenge] = useState<AcmeChallenge>('http-01');
  const [autoRenew, setAutoRenew] = useState(true);
  const [certPath, setCertPath] = useState('/data/certs/custom/fullchain.pem');
  const [keyPath, setKeyPath] = useState('/data/certs/custom/privkey.pem');
  const [error, setError] = useState<string | null>(null);

  const openModal = (defaultProvider: CertificateProvider) => {
    setProvider(defaultProvider);
    setNiceName('');
    setDomainsInput('');
    setAcmeChallenge('http-01');
    setAutoRenew(defaultProvider === 'letsencrypt');
    setError(null);
    setModalOpen(true);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const domainNames = domainsInput
      .split(/[\s,;]+/)
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean);

    if (domainNames.length === 0) {
      setError('Bitte mindestens eine Domain angeben.');
      return;
    }

    const id = `cert-${Date.now()}`;
    const slug = domainNames[0].replace(/[^a-z0-9.-]/gi, '_');
    const issuedAt = '2026-11-23';
    const expiresAt = provider === 'letsencrypt' ? '2027-02-21' : '2027-11-23';

    onSave({
      id,
      niceName:
        niceName.trim() ||
        `${provider === 'letsencrypt' ? 'Let’s Encrypt' : 'Eigenes TLS'} — ${domainNames[0]}`,
      provider,
      domainNames,
      acmeEmail: provider === 'letsencrypt' ? acmeEmail.trim() : undefined,
      acmeChallenge: provider === 'letsencrypt' ? acmeChallenge : undefined,
      autoRenew: provider === 'letsencrypt' ? autoRenew : false,
      issuedAt,
      expiresAt,
      fingerprint: generateFingerprint(),
      certPath:
        provider === 'letsencrypt' ? `/data/certs/${slug}/fullchain.pem` : certPath.trim(),
      keyPath: provider === 'letsencrypt' ? `/data/certs/${slug}/privkey.pem` : keyPath.trim(),
    });
    setModalOpen(false);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Zertifikate werden dynamisch über Rustls SNI (<code className="font-mono text-xs">ResolvesServerCert</code>)
          ohne Neustart nachgeladen.
        </p>
        <div className="flex items-center gap-2.5 shrink-0">
          <button
            onClick={() => openModal('custom')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap"
          >
            Eigenes Zertifikat
          </button>
          <button
            onClick={() => openModal('letsencrypt')}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors whitespace-nowrap"
          >
            <Plus className="w-4 h-4" />
            Let’s Encrypt anfordern
          </button>
        </div>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        {certificates.length === 0 ? (
          <div className="py-16 px-6 text-center space-y-3">
            <ShieldCheck className="w-8 h-8 text-slate-400 mx-auto" />
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Keine SSL-Zertifikate hinterlegt
            </div>
            <button
              onClick={() => openModal('letsencrypt')}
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
                  <th className="py-3 px-4">Aussteller</th>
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
                      <td className="py-3.5 px-4 text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {cert.provider === 'letsencrypt'
                          ? `Let’s Encrypt · ${cert.acmeChallenge?.toUpperCase() ?? 'HTTP-01'}`
                          : 'Eigenes PEM'}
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
                              onClick={() => onRenew(cert.id)}
                              title="Jetzt verlängern (+90 Tage)"
                              aria-label="Zertifikat verlängern"
                              className="p-2 text-slate-500 hover:text-orange-700 dark:hover:text-orange-400 hover:bg-orange-50 dark:hover:bg-orange-950/40 rounded-md"
                            >
                              <RefreshCw className="w-4 h-4" />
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

      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-[1px]">
          <form
            onSubmit={handleSubmit}
            className="w-full max-w-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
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
            <div className="p-6 space-y-4">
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
                        ACME E-Mail
                      </span>
                      <input
                        type="email"
                        value={acmeEmail}
                        onChange={(e) => setAcmeEmail(e.target.value)}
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
                        <option value="http-01">HTTP-01 (/.well-known)</option>
                        <option value="dns-01">DNS-01 (Wildcards)</option>
                      </select>
                    </label>
                  </div>
                  <label className="inline-flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={autoRenew}
                      onChange={(e) => setAutoRenew(e.target.checked)}
                      className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                    />
                    Automatische Verlängerung 30 Tage vor Ablauf aktivieren
                  </label>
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
                </div>
              )}
            </div>
            <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-3 bg-slate-50/60 dark:bg-slate-900">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="px-4 py-2 text-sm font-medium text-slate-600 dark:text-slate-300"
              >
                Abbrechen
              </button>
              <button
                type="submit"
                className="px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 rounded-lg"
              >
                Zertifikat speichern
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};

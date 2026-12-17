import React, { useEffect, useState } from 'react';
import { ArrowRight, Plus, RefreshCw, Server } from 'lucide-react';
import type { NavSection, ProxyRuntimeStatus, ProxyState } from '../types/proxy';

interface OverviewViewProps {
  state: ProxyState;
  proxyStatus: ProxyRuntimeStatus | null;
  onNavigate: (section: NavSection) => void;
  onUpdatePorts: (httpPort: number, httpsPort: number, adminPort: number) => Promise<void> | void;
  onReloadProxy: () => Promise<void> | void;
}

function daysUntil(isoDate: string): number {
  const now = new Date();
  const target = new Date(`${isoDate}T00:00:00Z`);
  return Math.ceil((target.getTime() - now.getTime()) / (1000 * 60 * 60 * 24));
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  state,
  proxyStatus,
  onNavigate,
  onUpdatePorts,
  onReloadProxy,
}) => {
  const [httpPortDraft, setHttpPortDraft] = useState(state.httpPort);
  const [httpsPortDraft, setHttpsPortDraft] = useState(state.httpsPort);
  const [savingPorts, setSavingPorts] = useState(false);
  const [reloading, setReloading] = useState(false);

  useEffect(() => {
    setHttpPortDraft(state.httpPort);
    setHttpsPortDraft(state.httpsPort);
  }, [state.httpPort, state.httpsPort]);

  const activeHosts = state.proxyHosts.filter((h) => h.enabled).length;
  const activeRedirs = state.redirectionHosts.filter((r) => r.enabled).length;
  const activeStreams = state.streams.filter((s) => s.enabled).length;
  const expiringSoon = state.certificates.filter((c) => daysUntil(c.expiresAt) <= 30).length;

  const portsDirty = httpPortDraft !== state.httpPort || httpsPortDraft !== state.httpsPort;

  const handleApplyPorts = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingPorts(true);
    try {
      await onUpdatePorts(httpPortDraft || 80, httpsPortDraft || 443, state.adminPort);
    } finally {
      setSavingPorts(false);
    }
  };

  const handleReload = async () => {
    setReloading(true);
    try {
      await onReloadProxy();
    } finally {
      setReloading(false);
    }
  };

  const kpis = [
    {
      label: 'Proxy-Hosts',
      value: state.proxyHosts.length,
      sub: `${activeHosts} aktiv · ${state.proxyHosts.length - activeHosts} pausiert`,
      action: () => onNavigate('hosts'),
    },
    {
      label: 'Weiterleitungen',
      value: state.redirectionHosts.length,
      sub: `${activeRedirs} aktiv · HTTP 301–308`,
      action: () => onNavigate('redirections'),
    },
    {
      label: 'TCP/UDP-Streams',
      value: state.streams.length,
      sub: `${activeStreams} Layer-4 Weiterleitungen`,
      action: () => onNavigate('streams'),
    },
    {
      label: 'SSL-Zertifikate',
      value: state.certificates.length,
      sub:
        expiringSoon > 0
          ? `${expiringSoon} laufen innerhalb von 30 Tagen ab`
          : 'Alle Zertifikate gültig',
      action: () => onNavigate('certificates'),
    },
  ];

  const activeStreamListeners = proxyStatus?.streams.filter((s) => s.listening).length ?? 0;

  return (
    <div className="space-y-8">
      {/* Intro & Live Proxy Controls */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6">
        <div className="space-y-1.5 max-w-2xl">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            FerroProxy Reverse Proxy Manager
          </h1>
          <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-400">
            Verwalten Sie Proxy-Hosts, Weiterleitungen, TCP/UDP-Streams, TLS-Zertifikate,
            Zugriffslisten, Custom <code className="text-xs font-mono">.well-known</code>-Einträge
            und die Default-Seite. Alle Änderungen werden ohne Neustart direkt in der Live-Proxy-Engine
            übernommen.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => void handleReload()}
            disabled={reloading}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-60"
          >
            <RefreshCw className={`w-4 h-4 ${reloading ? 'animate-spin' : ''}`} />
            Proxy neu laden
          </button>
          <button
            type="button"
            onClick={() => onNavigate('hosts')}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-4 h-4" />
            Proxy-Host anlegen
          </button>
        </div>
      </section>

      {/* 4-Column KPI Strip */}
      <section
        aria-label="Kennzahlen"
        className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800"
      >
        {kpis.map((item) => (
          <button
            key={item.label}
            onClick={item.action}
            className="p-5 text-left hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors first:rounded-t-xl sm:first:rounded-l-xl sm:first:rounded-tr-none last:rounded-b-xl sm:last:rounded-r-xl sm:last:rounded-bl-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-orange-600"
          >
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              {item.label}
            </div>
            <div className="mt-2 text-3xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {item.value}
            </div>
            <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">{item.sub}</div>
          </button>
        ))}
      </section>

      {/* Main 2-Column Operational Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Active Proxy Routes Table */}
        <section className="xl:col-span-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Aktive Proxy-Routen
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Eingehende Domains und zugeordnete Upstream-Ziele
              </p>
            </div>
            <button
              onClick={() => onNavigate('hosts')}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-orange-700 dark:text-orange-400 hover:underline whitespace-nowrap shrink-0"
            >
              Alle verwalten
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-5">Domain</th>
                  <th className="py-3 px-4">Ziel (Upstream)</th>
                  <th className="py-3 px-4">TLS / Schutz</th>
                  <th className="py-3 px-5 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                {state.proxyHosts.map((host) => {
                  const cert = state.certificates.find((c) => c.id === host.certificateId);
                  const acl = state.accessLists.find((a) => a.id === host.accessListId);
                  return (
                    <tr
                      key={host.id}
                      className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="py-3 px-5">
                        <div className="font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100">
                          {host.domainNames[0]}
                        </div>
                        {host.locations.length > 0 && (
                          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                            +{host.locations.length} Custom Locations
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono text-xs text-slate-600 dark:text-slate-300 tabular-nums">
                        {host.forwardScheme}://{host.forwardHost}:{host.forwardPort}
                        {host.forwardPath || ''}
                      </td>
                      <td className="py-3 px-4 text-xs text-slate-600 dark:text-slate-400">
                        {cert
                          ? cert.provider === 'letsencrypt'
                            ? 'Let’s Encrypt'
                            : 'Eigenes TLS'
                          : 'Nur HTTP'}
                        {host.forceSsl && cert ? ' · Force SSL' : ''}
                        {acl ? ` · ${acl.name}` : ''}
                      </td>
                      <td className="py-3 px-5 text-right text-xs font-medium whitespace-nowrap">
                        <span
                          className={
                            host.enabled
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'text-slate-500 dark:text-slate-400'
                          }
                        >
                          {host.enabled ? 'Aktiv' : 'Deaktiviert'}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>

        {/* SSL Renewal & Live Listener Ports Column */}
        <div className="space-y-6">
          <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                SSL-Laufzeiten
              </h2>
              <button
                onClick={() => onNavigate('certificates')}
                className="text-xs font-medium text-orange-700 dark:text-orange-400 hover:underline whitespace-nowrap"
              >
                Zertifikate
              </button>
            </div>
            <ul className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {state.certificates.map((cert) => {
                const days = daysUntil(cert.expiresAt);
                const statusColor =
                  days <= 14
                    ? 'text-red-700 dark:text-red-400'
                    : days <= 30
                      ? 'text-amber-700 dark:text-amber-400'
                      : 'text-emerald-700 dark:text-emerald-400';
                return (
                  <li key={cert.id} className="px-5 py-3.5 flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                        {cert.domainNames[0]}
                      </div>
                      <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                        {cert.provider === 'letsencrypt' ? 'Let’s Encrypt' : 'Eigenes Zertifikat'}
                        {cert.autoRenew ? ' · Auto-Renew' : ''}
                      </div>
                    </div>
                    <div className="text-right shrink-0">
                      <div className={`text-xs font-mono font-semibold tabular-nums ${statusColor}`}>
                        {days} Tage
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 tabular-nums">
                        {cert.expiresAt}
                      </div>
                    </div>
                  </li>
                );
              })}
            </ul>
          </section>

          {/* Live Proxy Listener Ports & Bindings */}
          <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
                  <Server className="w-4 h-4 text-orange-600 dark:text-orange-400" />
                  Proxy-Listener
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Aktive HTTP/HTTPS-Ports des Containers
                </p>
              </div>
              {proxyStatus && (
                <span className="text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                  {activeStreamListeners} Streams
                </span>
              )}
            </div>

            {proxyStatus && (
              <div className="space-y-2 text-xs">
                <div className="flex items-center justify-between gap-2 py-1.5 px-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <span className="font-mono text-slate-700 dark:text-slate-300">
                    HTTP :{proxyStatus.http.port}
                  </span>
                  <span
                    className={
                      proxyStatus.http.listening
                        ? 'font-medium text-emerald-700 dark:text-emerald-400'
                        : proxyStatus.enabled
                          ? 'font-medium text-amber-700 dark:text-amber-400'
                          : 'text-slate-500 dark:text-slate-400'
                    }
                  >
                    {proxyStatus.http.listening
                      ? 'Aktiv'
                      : proxyStatus.enabled
                        ? 'Nicht gebunden'
                        : 'Pausiert (Dev)'}
                  </span>
                </div>
                {proxyStatus.http.error && (
                  <p className="text-[11px] text-amber-700 dark:text-amber-400 px-1">
                    {proxyStatus.http.error}
                  </p>
                )}

                <div className="flex items-center justify-between gap-2 py-1.5 px-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <span className="font-mono text-slate-700 dark:text-slate-300">
                    HTTPS :{proxyStatus.https.port}
                  </span>
                  <span
                    className={
                      proxyStatus.https.listening
                        ? 'font-medium text-emerald-700 dark:text-emerald-400'
                        : proxyStatus.enabled
                          ? 'font-medium text-amber-700 dark:text-amber-400'
                          : 'text-slate-500 dark:text-slate-400'
                    }
                  >
                    {proxyStatus.https.listening
                      ? `Aktiv (${proxyStatus.loadedTlsDomains} SNI)`
                      : proxyStatus.enabled
                        ? 'Nicht gebunden'
                        : 'Pausiert (Dev)'}
                  </span>
                </div>
                {proxyStatus.https.error && (
                  <p className="text-[11px] text-amber-700 dark:text-amber-400 px-1">
                    {proxyStatus.https.error}
                  </p>
                )}

                <div className="flex items-center justify-between gap-2 pt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  <span>Konfiguration</span>
                  <span
                    className={`font-mono ${
                      proxyStatus.persistenceError ? 'text-amber-700 dark:text-amber-400 font-medium' : ''
                    }`}
                  >
                    {proxyStatus.persistenceActive && proxyStatus.dataDir
                      ? `${proxyStatus.dataDir}/config`
                      : 'Temporär (RAM)'}
                  </span>
                </div>
                {proxyStatus.persistenceError && (
                  <p className="text-[11px] text-amber-700 dark:text-amber-400 px-1">
                    {proxyStatus.persistenceError}
                  </p>
                )}
              </div>
            )}

            <form onSubmit={(e) => void handleApplyPorts(e)} className="space-y-3 pt-1">
              <div className="grid grid-cols-2 gap-3">
                <label className="block">
                  <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    HTTP-Port
                  </span>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={httpPortDraft}
                    onChange={(e) => setHttpPortDraft(Number(e.target.value) || 80)}
                    className="w-full px-3 py-1.5 font-mono text-sm tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                  />
                </label>
                <label className="block">
                  <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    HTTPS-Port
                  </span>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={httpsPortDraft}
                    onChange={(e) => setHttpsPortDraft(Number(e.target.value) || 443)}
                    className="w-full px-3 py-1.5 font-mono text-sm tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                  />
                </label>
              </div>
              {portsDirty && (
                <button
                  type="submit"
                  disabled={savingPorts}
                  className="w-full py-2 text-xs font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors disabled:opacity-60"
                >
                  {savingPorts ? 'Ports werden gebunden…' : 'Ports speichern & neu binden'}
                </button>
              )}
            </form>
          </section>
        </div>
      </div>

      {/* Audit Log & Quick Actions */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Letzte Konfigurationsänderungen
          </h2>
          <button
            onClick={() => onNavigate('tester')}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-orange-700 dark:hover:text-orange-400 whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            Routing im Tester prüfen
          </button>
        </div>
        <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
          {state.auditLog.slice(0, 6).map((entry) => (
            <div
              key={entry.id}
              className="px-5 py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 text-sm"
            >
              <div className="flex items-center gap-2 text-slate-800 dark:text-slate-200">
                <span className="font-medium">{entry.action}</span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                  ·
                </span>
                <span className="font-mono text-xs text-slate-600 dark:text-slate-400">
                  {entry.target}
                </span>
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                {entry.actor} ({entry.clientIp}) · {entry.resourceType} · {entry.timestamp}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};

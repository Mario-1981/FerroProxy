import React from 'react';
import { ArrowRight, Code2, Download, Plus } from 'lucide-react';
import { NavSection, ProxyState } from '../types/proxy';

interface OverviewViewProps {
  state: ProxyState;
  onNavigate: (section: NavSection) => void;
  onDownloadZip: () => void;
  onUpdatePorts: (httpPort: number, httpsPort: number, adminPort: number) => void;
}

function daysUntil(isoDate: string): number {
  const now = new Date('2026-11-23T00:00:00Z');
  const target = new Date(`${isoDate}T00:00:00Z`);
  return Math.ceil((target.getTime() - now.getTime()) / (1000 * 60 * 60 * 24));
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  state,
  onNavigate,
  onDownloadZip,
  onUpdatePorts,
}) => {
  const activeHosts = state.proxyHosts.filter((h) => h.enabled).length;
  const activeRedirs = state.redirectionHosts.filter((r) => r.enabled).length;
  const activeStreams = state.streams.filter((s) => s.enabled).length;
  const expiringSoon = state.certificates.filter((c) => daysUntil(c.expiresAt) <= 30).length;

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

  return (
    <div className="space-y-8">
      {/* Intro & Rust Export Focal Strip */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6">
        <div className="space-y-1.5 max-w-2xl">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            Reverse Proxy Manager in Rust
          </h1>
          <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-400">
            Verwalten Sie Proxy-Hosts, Weiterleitungen, Layer-4-Streams, TLS-Zertifikate und
            Zugriffslisten. Jede Änderung synchronisiert automatisch die generierte{' '}
            <code className="text-xs font-mono text-slate-800 dark:text-slate-200">
              ferroproxy.toml
            </code>{' '}
            und das vollständige Cargo-Projekt auf Basis von Tokio, Hyper, Axum und Rustls.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            onClick={() => onNavigate('rust-code')}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Code2 className="w-4 h-4" />
            Rust-Quellcode ansehen
          </button>
          <button
            onClick={onDownloadZip}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-4 h-4" />
            Cargo-Projekt (.zip)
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
                      </td>
                      <td className="py-3 px-4 text-xs text-slate-600 dark:text-slate-400">
                        {cert ? (cert.provider === 'letsencrypt' ? 'Let’s Encrypt' : 'Eigenes TLS') : 'Nur HTTP'}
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

        {/* SSL Renewal & Listener Ports Column */}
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

          {/* Listener Port Configuration */}
          <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Daemon-Ports
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Wird direkt in <code className="font-mono">[server]</code> der TOML-Datei übernommen
              </p>
            </div>
            <div className="grid grid-cols-3 gap-3">
              <label className="block">
                <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  HTTP
                </span>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={state.httpPort}
                  onChange={(e) =>
                    onUpdatePorts(Number(e.target.value) || 80, state.httpsPort, state.adminPort)
                  }
                  className="w-full px-3 py-1.5 font-mono text-sm tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                />
              </label>
              <label className="block">
                <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  HTTPS
                </span>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={state.httpsPort}
                  onChange={(e) =>
                    onUpdatePorts(state.httpPort, Number(e.target.value) || 443, state.adminPort)
                  }
                  className="w-full px-3 py-1.5 font-mono text-sm tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                />
              </label>
              <label className="block">
                <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Admin-API
                </span>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={state.adminPort}
                  onChange={(e) =>
                    onUpdatePorts(state.httpPort, state.httpsPort, Number(e.target.value) || 81)
                  }
                  className="w-full px-3 py-1.5 font-mono text-sm tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                />
              </label>
            </div>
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

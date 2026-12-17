import React, { useMemo, useState } from 'react';
import { Edit3, Globe, Plus, Search, Trash2, X } from 'lucide-react';
import {
  AccessList,
  BotProtectionConfig,
  BotProtectionMode,
  CustomLocation,
  ForwardPathMode,
  HostGeoIpMode,
  ProxyHost,
  Scheme,
  TlsCertificate,
} from '../types/proxy';

interface ProxyHostsViewProps {
  hosts: ProxyHost[];
  certificates: TlsCertificate[];
  accessLists: AccessList[];
  onSaveHost: (host: ProxyHost) => void;
  onDeleteHost: (id: string) => void;
  onToggleHost: (id: string) => void;
}

type EditorTab = 'details' | 'locations' | 'ssl' | 'pow' | 'advanced';

const DEFAULT_AI_SCRAPERS = [
  'GPTBot',
  'ClaudeBot',
  'Bytespider',
  'CCBot',
  'Amazonbot',
  'Meta-ExternalAgent',
  'PerplexityBot',
  'Scrapy',
];

const createPowPreset = (kind: 'web' | 'git' | 'strict'): BotProtectionConfig => {
  if (kind === 'git') {
    return {
      enabled: true,
      difficulty: 4,
      mode: 'strict',
      cookieTtlHours: 24,
      bypassPaths: ['/.well-known/', '/info/refs', '/git-upload-pack', '/robots.txt'],
      bypassCidrs: ['10.8.0.0/24', '192.168.0.0/16'],
      blockedUserAgents: [...DEFAULT_AI_SCRAPERS],
      allowedUserAgents: ['git/'],
      allowLinkPreviews: false,
    };
  }
  if (kind === 'strict') {
    return {
      enabled: true,
      difficulty: 5,
      mode: 'strict',
      cookieTtlHours: 12,
      bypassPaths: ['/.well-known/'],
      bypassCidrs: ['10.8.0.0/24'],
      blockedUserAgents: [...DEFAULT_AI_SCRAPERS, 'HeadlessChrome', 'AhrefsBot', 'SemrushBot'],
      allowedUserAgents: [],
      allowLinkPreviews: false,
    };
  }
  return {
    enabled: true,
    difficulty: 4,
    mode: 'strict',
    cookieTtlHours: 24,
    bypassPaths: ['/.well-known/', '/api/', '/robots.txt', '/favicon.ico'],
    bypassCidrs: ['10.8.0.0/24', '192.168.0.0/16'],
    blockedUserAgents: [...DEFAULT_AI_SCRAPERS],
    allowedUserAgents: ['UptimeRobot', 'DuckDuckBot'],
    allowLinkPreviews: true,
  };
};

const createDisabledPow = (): BotProtectionConfig => ({
  ...createPowPreset('web'),
  enabled: false,
});

const createEmptyHost = (): ProxyHost => ({
  id: `host-${Date.now()}`,
  domainNames: [],
  forwardScheme: 'http',
  forwardHost: '127.0.0.1',
  forwardPort: 8080,
  forwardPath: '',
  forwardPathMode: 'redirect',
  enabled: true,
  certificateId: null,
  forceSsl: false,
  http2Support: true,
  hstsEnabled: false,
  hstsSubdomains: false,
  websocketSupport: false,
  cacheAssets: false,
  blockExploits: true,
  accessListId: null,
  crowdsecEnabled: true,
  geoIp: { mode: 'inherit', countries: [] },
  botProtection: createDisabledPow(),
  locations: [],
  customHeaders: {},
  createdAt: new Date().toISOString().slice(0, 10),
});

export const ProxyHostsView: React.FC<ProxyHostsViewProps> = ({
  hosts,
  certificates,
  accessLists,
  onSaveHost,
  onDeleteHost,
  onToggleHost,
}) => {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'disabled'>('all');
  const [editing, setEditing] = useState<ProxyHost | null>(null);
  const [activeTab, setActiveTab] = useState<EditorTab>('details');
  const [domainInput, setDomainInput] = useState('');
  const [headerKey, setHeaderKey] = useState('');
  const [headerVal, setHeaderVal] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return hosts.filter((h) => {
      if (statusFilter === 'active' && !h.enabled) return false;
      if (statusFilter === 'disabled' && h.enabled) return false;
      if (!q) return true;
      return (
        h.domainNames.some((d) => d.toLowerCase().includes(q)) ||
        h.forwardHost.toLowerCase().includes(q) ||
        String(h.forwardPort).includes(q) ||
        (h.forwardPath || '').toLowerCase().includes(q)
      );
    });
  }, [hosts, search, statusFilter]);

  const openEditor = (host?: ProxyHost) => {
    const target = host
      ? {
          ...host,
          forwardPath: host.forwardPath || '',
          forwardPathMode: host.forwardPathMode || 'redirect',
          domainNames: [...host.domainNames],
          crowdsecEnabled: host.crowdsecEnabled !== false,
          geoIp: host.geoIp
            ? { mode: host.geoIp.mode, countries: [...host.geoIp.countries] }
            : { mode: 'inherit' as HostGeoIpMode, countries: [] as string[] },
          botProtection: host.botProtection
            ? {
                ...host.botProtection,
                bypassPaths: [...host.botProtection.bypassPaths],
                bypassCidrs: [...host.botProtection.bypassCidrs],
                blockedUserAgents: [...host.botProtection.blockedUserAgents],
                allowedUserAgents: [...host.botProtection.allowedUserAgents],
              }
            : createDisabledPow(),
          locations: host.locations.map((l) => ({ ...l, customHeaders: { ...l.customHeaders } })),
          customHeaders: { ...host.customHeaders },
        }
      : createEmptyHost();
    setEditing(target);
    setDomainInput(target.domainNames.join(', '));
    setActiveTab('details');
    setErrorMsg(null);
  };

  const updatePow = (patch: Partial<BotProtectionConfig>) => {
    if (!editing) return;
    const base = editing.botProtection ?? createDisabledPow();
    setEditing({ ...editing, botProtection: { ...base, ...patch } });
  };

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    const domains = domainInput
      .split(/[\s,;]+/)
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean);

    if (domains.length === 0) {
      setErrorMsg('Bitte mindestens eine Domain angeben (z. B. app.meinedomain.de).');
      setActiveTab('details');
      return;
    }
    if (!editing.forwardHost.trim()) {
      setErrorMsg('Bitte einen Ziel-Hostnamen oder eine IP-Adresse angeben.');
      setActiveTab('details');
      return;
    }
    const rawPath = (editing.forwardPath || '').trim();
    let normalizedPath: string | undefined;
    if (rawPath && rawPath !== '/') {
      const prefixed = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
      const cleaned = prefixed.replace(/\/+$/, '');
      if (/\s|\?|#|\/\/|\.\./.test(cleaned)) {
        setErrorMsg('Ungültiger Ziel-Pfad (z. B. /status — ohne Leerzeichen, "?", "#" oder "..").');
        setActiveTab('details');
        return;
      }
      normalizedPath = cleaned;
    }
    onSaveHost({
      ...editing,
      domainNames: domains,
      forwardPath: normalizedPath,
      forwardPathMode: normalizedPath ? editing.forwardPathMode || 'redirect' : undefined,
    });
    setEditing(null);
  };

  const addLocation = () => {
    if (!editing) return;
    const next: CustomLocation = {
      id: `loc-${Date.now()}`,
      path: '/api',
      forwardScheme: 'http',
      forwardHost: editing.forwardHost,
      forwardPort: editing.forwardPort,
      stripPrefix: false,
      customHeaders: {},
    };
    setEditing({ ...editing, locations: [...editing.locations, next] });
  };

  const updateLocation = (id: string, patch: Partial<CustomLocation>) => {
    if (!editing) return;
    setEditing({
      ...editing,
      locations: editing.locations.map((l) => (l.id === id ? { ...l, ...patch } : l)),
    });
  };

  const removeLocation = (id: string) => {
    if (!editing) return;
    setEditing({ ...editing, locations: editing.locations.filter((l) => l.id !== id) });
  };

  const addCustomHeader = () => {
    if (!editing || !headerKey.trim()) return;
    setEditing({
      ...editing,
      customHeaders: { ...editing.customHeaders, [headerKey.trim()]: headerVal.trim() },
    });
    setHeaderKey('');
    setHeaderVal('');
  };

  const removeCustomHeader = (k: string) => {
    if (!editing) return;
    const next = { ...editing.customHeaders };
    delete next[k];
    setEditing({ ...editing, customHeaders: next });
  };

  return (
    <div className="space-y-5">
      {/* Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Domain oder Upstream suchen…"
              className="pl-9 pr-3 py-2 text-sm w-64 sm:w-72 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-orange-600"
            />
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg">
            {(
              [
                ['all', 'Alle'],
                ['active', 'Aktiv'],
                ['disabled', 'Pausiert'],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                onClick={() => setStatusFilter(val)}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  statusFilter === val
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <button
          onClick={() => openEditor()}
          className="inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Plus className="w-4 h-4" />
          Proxy-Host hinzufügen
        </button>
      </div>

      {/* Data Table */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        {filtered.length === 0 ? (
          <div className="py-16 px-6 text-center space-y-3">
            <Globe className="w-8 h-8 text-slate-400 mx-auto" />
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Keine Proxy-Hosts gefunden
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-sm mx-auto">
              Legen Sie Ihren ersten Reverse-Proxy-Host an, um eingehende Domains an interne
              Container oder Dienste weiterzuleiten.
            </p>
            <button
              onClick={() => openEditor()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-orange-700 hover:bg-orange-800 rounded-lg"
            >
              <Plus className="w-3.5 h-3.5" />
              Ersten Proxy-Host anlegen
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-5">Quell-Domains</th>
                  <th className="py-3 px-4">Ziel (Upstream)</th>
                  <th className="py-3 px-4">SSL & Funktionen</th>
                  <th className="py-3 px-4">Zugriff</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-5 text-right">Aktionen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                {filtered.map((host) => {
                  const cert = certificates.find((c) => c.id === host.certificateId);
                  const acl = accessLists.find((a) => a.id === host.accessListId);
                  const features: string[] = [];
                  if (cert) features.push(cert.provider === 'letsencrypt' ? 'Let’s Encrypt' : 'Custom TLS');
                  else features.push('Nur HTTP');
                  if (host.forceSsl && cert) features.push('Force SSL');
                  if (host.http2Support && cert) features.push('HTTP/2');
                  if (host.websocketSupport) features.push('WebSockets');
                  if (host.botProtection?.enabled) {
                    features.push(`Anubis PoW (Diff. ${host.botProtection.difficulty})`);
                  }
                  if (host.geoIp && host.geoIp.mode !== 'inherit') {
                    features.push(
                      host.geoIp.mode === 'disabled'
                        ? 'GeoIP aus'
                        : `GeoIP ${host.geoIp.mode === 'allowlist' ? 'nur' : 'ohne'} ${host.geoIp.countries.join(',')}`
                    );
                  }
                  if (host.locations.length > 0) features.push(`${host.locations.length} Locations`);

                  return (
                    <tr
                      key={host.id}
                      className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="py-3.5 px-5">
                        <div className="font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100">
                          {host.domainNames.join(', ')}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
                          Erstellt {host.createdAt}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs text-slate-700 dark:text-slate-300 tabular-nums whitespace-nowrap">
                        {host.forwardScheme}://{host.forwardHost}:{host.forwardPort}
                        {host.forwardPath || ''}
                        {host.forwardPath && (
                          <span className="ml-1.5 font-sans text-[11px] text-slate-500 dark:text-slate-400">
                            (
                            {(host.forwardPathMode || 'redirect') === 'redirect'
                              ? '302'
                              : host.forwardPathMode === 'root'
                                ? 'nur /'
                                : 'Präfix'}
                            )
                          </span>
                        )}
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-600 dark:text-slate-400">
                        {features.join(' · ')}
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {acl ? acl.name : 'Öffentlich'}
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <button
                          onClick={() => onToggleHost(host.id)}
                          className={`text-xs font-medium hover:underline ${
                            host.enabled
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'text-slate-500 dark:text-slate-400'
                          }`}
                        >
                          {host.enabled ? 'Aktiv' : 'Deaktiviert'}
                        </button>
                      </td>
                      <td className="py-3.5 px-5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <button
                            onClick={() => openEditor(host)}
                            aria-label={`${host.domainNames[0]} bearbeiten`}
                            className="p-2 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors"
                          >
                            <Edit3 className="w-4 h-4" />
                          </button>
                          <button
                            onClick={() => onDeleteHost(host.id)}
                            aria-label={`${host.domainNames[0]} löschen`}
                            className="p-2 text-slate-500 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-md transition-colors"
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

      {/* Editor Modal */}
      {editing && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-[1px]">
          <form
            onSubmit={handleSave}
            className="w-full max-w-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden flex flex-col max-h-[90vh]"
          >
            {/* Modal Header */}
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                {hosts.some((h) => h.id === editing.id)
                  ? 'Proxy-Host bearbeiten'
                  : 'Neuer Proxy-Host'}
              </h2>
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 rounded-md"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Modal Tabs */}
            <div className="px-6 pt-3 border-b border-slate-200 dark:border-slate-800 flex items-center gap-6 text-sm overflow-x-auto">
              {(
                [
                  ['details', 'Details'],
                  ['locations', `Custom Locations (${editing.locations.length})`],
                  ['ssl', 'SSL / TLS'],
                  [
                    'pow',
                    editing.botProtection?.enabled ? 'Bot-Schutz (PoW · Aktiv)' : 'Bot-Schutz (PoW)',
                  ],
                  ['advanced', 'Erweitert'],
                ] as const
              ).map(([tab, label]) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setActiveTab(tab)}
                  className={`pb-3 font-medium whitespace-nowrap border-b-2 transition-colors ${
                    activeTab === tab
                      ? 'border-orange-700 text-orange-700 dark:border-orange-500 dark:text-orange-400'
                      : 'border-transparent text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            {/* Modal Body */}
            <div className="p-6 overflow-y-auto space-y-5 flex-1">
              {errorMsg && (
                <div className="p-3 text-xs font-medium text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 rounded-lg">
                  {errorMsg}
                </div>
              )}

              {activeTab === 'details' && (
                <div className="space-y-4">
                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Domainnamen (kommagetrennt, Wildcards wie *.example.de erlaubt)
                    </span>
                    <input
                      type="text"
                      value={domainInput}
                      onChange={(e) => setDomainInput(e.target.value)}
                      placeholder="app.meinedomain.de, api.meinedomain.de"
                      className="w-full px-3.5 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                    />
                  </label>

                  <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
                    <label className="sm:col-span-2 block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        Schema
                      </span>
                      <select
                        value={editing.forwardScheme}
                        onChange={(e) =>
                          setEditing({ ...editing, forwardScheme: e.target.value as Scheme })
                        }
                        className="w-full px-3 py-2 text-sm font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                      >
                        <option value="http">http</option>
                        <option value="https">https</option>
                      </select>
                    </label>
                    <label className="sm:col-span-4 block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        Ziel-Hostname / IP
                      </span>
                      <input
                        type="text"
                        value={editing.forwardHost}
                        onChange={(e) => setEditing({ ...editing, forwardHost: e.target.value })}
                        placeholder="10.15.0.5"
                        className="w-full px-3.5 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                      />
                    </label>
                    <label className="sm:col-span-2 block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        Ziel-Port
                      </span>
                      <input
                        type="number"
                        min={1}
                        max={65535}
                        value={editing.forwardPort}
                        onChange={(e) =>
                          setEditing({ ...editing, forwardPort: Number(e.target.value) || 80 })
                        }
                        className="w-full px-3 py-2 font-mono text-sm tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                      />
                    </label>
                    <label className="sm:col-span-4 block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        Ziel-Pfad (optional)
                      </span>
                      <input
                        type="text"
                        value={editing.forwardPath || ''}
                        onChange={(e) => setEditing({ ...editing, forwardPath: e.target.value })}
                        placeholder="/status"
                        className="w-full px-3.5 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                      />
                    </label>
                  </div>
                  <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 -mt-1.5">
                    Upstream-Ziel:{' '}
                    <span className="text-slate-700 dark:text-slate-300">
                      {editing.forwardScheme}://{editing.forwardHost.trim() || '127.0.0.1'}:
                      {editing.forwardPort}
                      {editing.forwardPath?.trim() && editing.forwardPath.trim() !== '/'
                        ? editing.forwardPath.trim().startsWith('/')
                          ? editing.forwardPath.trim().replace(/\/+$/, '')
                          : `/${editing.forwardPath.trim().replace(/\/+$/, '')}`
                        : ''}
                    </span>
                  </p>

                  {editing.forwardPath?.trim() && editing.forwardPath.trim() !== '/' && (
                    <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 space-y-2">
                      <label className="block">
                        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                          Pfad-Verhalten (für Assets &amp; Web-Apps)
                        </span>
                        <select
                          value={editing.forwardPathMode || 'redirect'}
                          onChange={(e) =>
                            setEditing({
                              ...editing,
                              forwardPathMode: e.target.value as ForwardPathMode,
                            })
                          }
                          className="w-full px-3 py-2 text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                        >
                          <option value="redirect">
                            Startseite (/) per 302 auf Ziel-Pfad umleiten (Empfohlen — für Uptime Kuma, Grafana &amp; SPAs)
                          </option>
                          <option value="root">
                            Nur Startseite (/) intern umschreiben (Browser-URL bleibt /, nur für serverseitiges HTML)
                          </option>
                          <option value="prefix">
                            Präfix vor jede Anfrage setzen (für reine Subpath-APIs / Unterordner-Apps)
                          </option>
                        </select>
                      </label>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                        {(editing.forwardPathMode || 'redirect') === 'redirect' &&
                          'Besucher auf „/“ werden direkt per HTTP 302 auf den Ziel-Pfad (z. B. /status/coratis) weitergeleitet, sodass Web-Apps und Client-Router (Vue/React) exakt dort landen und alle /assets/..., /api/... und WebSockets normal laden.'}
                        {editing.forwardPathMode === 'root' &&
                          'Anfragen an „/“ werden intern an den Ziel-Pfad geleitet, ohne die Browser-URL zu ändern; nachgeladene Dateien wie /assets/... gehen direkt an den Upstream. Hinweis: SPAs mit eigenem Router wechseln dabei oft zurück auf ihre Startseite.'}
                        {editing.forwardPathMode === 'prefix' &&
                          'Der Ziel-Pfad wird jeder Anfrage vorangestellt (mit Doppel-Präfix-Schutz und X-Forwarded-Prefix Header). Nur wählen, wenn auch alle Assets unter diesem Unterpfad liegen.'}
                      </p>
                    </div>
                  )}

                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Zugriffsliste (Access List)
                    </span>
                    <select
                      value={editing.accessListId ?? ''}
                      onChange={(e) =>
                        setEditing({
                          ...editing,
                          accessListId: e.target.value ? e.target.value : null,
                        })
                      }
                      className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                    >
                      <option value="">Öffentlich zugänglich (keine Zugriffsliste)</option>
                      {accessLists.map((acl) => {
                        const authSummary =
                          acl.authMode === 'forward_auth'
                            ? 'SSO Forward Auth'
                            : acl.authMode === 'oidc'
                              ? 'SSO OIDC'
                              : acl.authMode === 'basic'
                                ? `Basic Auth: ${acl.authUsers.length} Benutzer`
                                : 'Nur IP-Regeln';
                        return (
                          <option key={acl.id} value={acl.id}>
                            {acl.name} ({authSummary}, {acl.clients.length} IP-Regeln)
                          </option>
                        );
                      })}
                    </select>
                  </label>

                  <div className="pt-2 grid grid-cols-1 sm:grid-cols-2 gap-3">
                    {(
                      [
                        ['websocketSupport', 'WebSocket-Unterstützung', 'Upgrade-Tunnel (101) aktivieren'],
                        ['cacheAssets', 'Statische Assets cachen', 'Cache-Control Header setzen'],
                        ['blockExploits', 'Häufige Exploits blockieren', 'Path Traversal, SQLi & /.env blocken'],
                        ['enabled', 'Proxy-Host aktiviert', 'Traffic für diese Domain annehmen'],
                      ] as const
                    ).map(([key, title, desc]) => (
                      <label
                        key={key}
                        className="flex items-start gap-3 p-3 border border-slate-200 dark:border-slate-800 rounded-lg cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/40"
                      >
                        <input
                          type="checkbox"
                          checked={editing[key]}
                          onChange={(e) => setEditing({ ...editing, [key]: e.target.checked })}
                          className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                        />
                        <span>
                          <span className="block text-sm font-medium text-slate-900 dark:text-slate-100">
                            {title}
                          </span>
                          <span className="block text-xs text-slate-500 dark:text-slate-400">
                            {desc}
                          </span>
                        </span>
                      </label>
                    ))}
                    <label className="flex items-start gap-3 p-3 border border-slate-200 dark:border-slate-800 rounded-lg cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/40 sm:col-span-2">
                      <input
                        type="checkbox"
                        checked={editing.crowdsecEnabled !== false}
                        onChange={(e) =>
                          setEditing({ ...editing, crowdsecEnabled: e.target.checked })
                        }
                        className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                      />
                      <span>
                        <span className="block text-sm font-medium text-slate-900 dark:text-slate-100">
                          CrowdSec Bouncer für diesen Host anwenden
                        </span>
                        <span className="block text-xs text-slate-500 dark:text-slate-400">
                          Prüft eingehende Client-IPs gegen aktive CrowdSec LAPI-Decisions (Ban &
                          Captcha → Anubis PoW)
                        </span>
                      </span>
                    </label>

                    <div className="sm:col-span-2 p-3.5 border border-slate-200 dark:border-slate-800 rounded-lg space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                            GeoIP-Regel für diesen Host
                          </div>
                          <div className="text-xs text-slate-500 dark:text-slate-400">
                            Globale GeoIP-Richtlinie übernehmen oder länderspezifische Ausnahme
                            setzen (z. B. nur DACH).
                          </div>
                        </div>
                        <select
                          value={editing.geoIp?.mode ?? 'inherit'}
                          onChange={(e) =>
                            setEditing({
                              ...editing,
                              geoIp: {
                                mode: e.target.value as HostGeoIpMode,
                                countries: editing.geoIp?.countries ?? [],
                              },
                            })
                          }
                          className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                        >
                          <option value="inherit">Globale Regel erben</option>
                          <option value="disabled">GeoIP für Host deaktivieren</option>
                          <option value="allowlist">Eigene Allowlist (nur Länder)</option>
                          <option value="blocklist">Eigene Blocklist (Länder sperren)</option>
                        </select>
                      </div>

                      {(editing.geoIp?.mode === 'allowlist' ||
                        editing.geoIp?.mode === 'blocklist') && (
                        <div className="flex flex-wrap items-center gap-2 pt-1">
                          <input
                            type="text"
                            value={(editing.geoIp.countries || []).join(', ')}
                            onChange={(e) =>
                              setEditing({
                                ...editing,
                                geoIp: {
                                  mode: editing.geoIp!.mode,
                                  countries: e.target.value
                                    .split(/[\s,;]+/)
                                    .map((s) => s.trim().toUpperCase())
                                    .filter(Boolean),
                                },
                              })
                            }
                            placeholder="ISO-Codes, z. B. DE, AT, CH"
                            className="flex-1 min-w-[180px] px-2.5 py-1.5 font-mono text-xs uppercase bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                          />
                          <button
                            type="button"
                            onClick={() =>
                              setEditing({
                                ...editing,
                                geoIp: { mode: editing.geoIp!.mode, countries: ['DE', 'AT', 'CH'] },
                              })
                            }
                            className="px-2.5 py-1.5 text-[11px] font-medium border border-slate-200 dark:border-slate-700 rounded-md hover:border-orange-500"
                          >
                            DACH
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              setEditing({
                                ...editing,
                                geoIp: {
                                  mode: editing.geoIp!.mode,
                                  countries: ['DE', 'AT', 'CH', 'NL', 'FR', 'BE', 'LU', 'IT', 'ES', 'PL'],
                                },
                              })
                            }
                            className="px-2.5 py-1.5 text-[11px] font-medium border border-slate-200 dark:border-slate-700 rounded-md hover:border-orange-500"
                          >
                            EU-Kern
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {activeTab === 'locations' && (
                <div className="space-y-4">
                  <div className="flex items-center justify-between">
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Leiten Sie bestimmte Pfad-Präfixe (z. B. <code className="font-mono">/api</code>) an abweichende Backends weiter.
                    </p>
                    <button
                      type="button"
                      onClick={addLocation}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-orange-700 dark:text-orange-400 border border-orange-200 dark:border-orange-900 rounded-lg hover:bg-orange-50 dark:hover:bg-orange-950/40 whitespace-nowrap"
                    >
                      <Plus className="w-3.5 h-3.5" />
                      Location hinzufügen
                    </button>
                  </div>

                  {editing.locations.length === 0 ? (
                    <div className="py-8 text-center text-xs text-slate-500 dark:text-slate-400 border border-dashed border-slate-200 dark:border-slate-800 rounded-lg">
                      Noch keine Custom Locations definiert. Alle Pfade gehen an den Standard-Upstream.
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {editing.locations.map((loc) => (
                        <div
                          key={loc.id}
                          className="p-4 border border-slate-200 dark:border-slate-800 rounded-lg space-y-3"
                        >
                          <div className="grid grid-cols-12 gap-2.5">
                            <input
                              type="text"
                              value={loc.path}
                              onChange={(e) => updateLocation(loc.id, { path: e.target.value })}
                              placeholder="/api/v2"
                              className="col-span-3 px-2.5 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                            />
                            <select
                              value={loc.forwardScheme}
                              onChange={(e) =>
                                updateLocation(loc.id, { forwardScheme: e.target.value as Scheme })
                              }
                              className="col-span-2 px-2 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                            >
                              <option value="http">http</option>
                              <option value="https">https</option>
                            </select>
                            <input
                              type="text"
                              value={loc.forwardHost}
                              onChange={(e) =>
                                updateLocation(loc.id, { forwardHost: e.target.value })
                              }
                              placeholder="10.0.1.20"
                              className="col-span-4 px-2.5 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                            />
                            <input
                              type="number"
                              value={loc.forwardPort}
                              onChange={(e) =>
                                updateLocation(loc.id, {
                                  forwardPort: Number(e.target.value) || 80,
                                })
                              }
                              className="col-span-2 px-2 py-1.5 font-mono text-xs tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                            />
                            <button
                              type="button"
                              onClick={() => removeLocation(loc.id)}
                              className="col-span-1 flex items-center justify-center text-slate-400 hover:text-red-600"
                              aria-label="Location entfernen"
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          </div>
                          <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={loc.stripPrefix}
                              onChange={(e) =>
                                updateLocation(loc.id, { stripPrefix: e.target.checked })
                              }
                              className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                            />
                            Pfad-Präfix vor Weiterleitung an den Upstream entfernen
                          </label>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'ssl' && (
                <div className="space-y-4">
                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      TLS-Zertifikat (Rustls SNI)
                    </span>
                    <select
                      value={editing.certificateId ?? ''}
                      onChange={(e) =>
                        setEditing({
                          ...editing,
                          certificateId: e.target.value ? e.target.value : null,
                        })
                      }
                      className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                    >
                      <option value="">Kein Zertifikat (nur unverschlüsseltes HTTP)</option>
                      {certificates.map((cert) => (
                        <option key={cert.id} value={cert.id}>
                          {cert.niceName} — gültig bis {cert.expiresAt}
                        </option>
                      ))}
                    </select>
                  </label>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    {(
                      [
                        ['forceSsl', 'SSL erzwingen (Force SSL)', 'HTTP-Anfragen automatisch mit 301 auf HTTPS umleiten'],
                        ['http2Support', 'HTTP/2 (ALPN h2)', 'Multiplexing über Rustls ALPN aushandeln'],
                        ['hstsEnabled', 'HSTS aktivieren', 'Strict-Transport-Security Header senden'],
                        ['hstsSubdomains', 'HSTS für Subdomains', 'includeSubDomains & preload ergänzen'],
                      ] as const
                    ).map(([key, title, desc]) => (
                      <label
                        key={key}
                        className={`flex items-start gap-3 p-3 border border-slate-200 dark:border-slate-800 rounded-lg ${
                          !editing.certificateId ? 'opacity-50 cursor-not-allowed' : 'cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/40'
                        }`}
                      >
                        <input
                          type="checkbox"
                          disabled={!editing.certificateId}
                          checked={editing[key]}
                          onChange={(e) => setEditing({ ...editing, [key]: e.target.checked })}
                          className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                        />
                        <span>
                          <span className="block text-sm font-medium text-slate-900 dark:text-slate-100">
                            {title}
                          </span>
                          <span className="block text-xs text-slate-500 dark:text-slate-400">
                            {desc}
                          </span>
                        </span>
                      </label>
                    ))}
                  </div>
                </div>
              )}

              {activeTab === 'pow' && editing.botProtection && (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-start justify-between gap-3 p-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-slate-50/50 dark:bg-slate-950/40">
                    <label className="flex items-start gap-3 cursor-pointer flex-1 min-w-[240px]">
                      <input
                        type="checkbox"
                        checked={editing.botProtection.enabled}
                        onChange={(e) => updatePow({ enabled: e.target.checked })}
                        className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                      />
                      <span>
                        <span className="block text-sm font-semibold text-slate-900 dark:text-slate-100">
                          Anubis-ähnlichen Proof-of-Work Bot-Schutz aktivieren
                        </span>
                        <span className="block text-xs text-slate-600 dark:text-slate-400 mt-0.5 leading-relaxed">
                          Verlangt von unbekannten Clients einmalig eine SHA-256 Rechenaufgabe im
                          Browser (WebCrypto), bevor ein signiertes{' '}
                          <code className="font-mono">ferroproxy_pow</code> Pass-Cookie ausgestellt
                          wird. Schützt zuverlässig vor KI-Scrapern und Headless-Bot-Wellen.
                        </span>
                      </span>
                    </label>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] text-slate-500 mr-1">Vorlage:</span>
                      {(
                        [
                          ['web', 'Web / Blog'],
                          ['git', 'Git-Forge'],
                          ['strict', 'Hochschutz'],
                        ] as const
                      ).map(([preset, label]) => (
                        <button
                          key={preset}
                          type="button"
                          onClick={() => updatePow(createPowPreset(preset))}
                          className="px-2.5 py-1 text-[11px] font-medium rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:border-orange-500"
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div
                    className={`space-y-4 ${
                      !editing.botProtection.enabled ? 'opacity-50 pointer-events-none' : ''
                    }`}
                  >
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                      <label className="block">
                        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                          PoW-Schwierigkeit (führende Hex-Nullen)
                        </span>
                        <select
                          value={editing.botProtection.difficulty}
                          onChange={(e) => updatePow({ difficulty: Number(e.target.value) })}
                          className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                        >
                          <option value={3}>3 — Leicht (Ø 4.096 Hashes, ~0,1s)</option>
                          <option value={4}>4 — Standard wie Anubis (Ø 65.536, ~0,5s)</option>
                          <option value={5}>5 — Streng (Ø 1 Mio. Hashes, ~4s)</option>
                          <option value={6}>6 — Notfall / DDoS (Ø 16 Mio., ~30s)</option>
                        </select>
                      </label>

                      <label className="block">
                        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                          Modus für bekannte KI-Scraper
                        </span>
                        <select
                          value={editing.botProtection.mode}
                          onChange={(e) =>
                            updatePow({ mode: e.target.value as BotProtectionMode })
                          }
                          className="w-full px-3 py-2 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                        >
                          <option value="strict">Strikt (KI-Scraper sofort 403 blockieren)</option>
                          <option value="challenge">Challenge (KI-Scraper mit +1 Schwierigkeit)</option>
                        </select>
                      </label>

                      <label className="block">
                        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                          Pass-Cookie Gültigkeit (Stunden)
                        </span>
                        <input
                          type="number"
                          min={1}
                          max={168}
                          value={editing.botProtection.cookieTtlHours}
                          onChange={(e) =>
                            updatePow({ cookieTtlHours: Number(e.target.value) || 24 })
                          }
                          className="w-full px-3 py-2 font-mono text-xs tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                        />
                      </label>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <label className="block">
                        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                          Ausgenommene Pfade (ohne PoW, kommagetrennt)
                        </span>
                        <input
                          type="text"
                          value={editing.botProtection.bypassPaths.join(', ')}
                          onChange={(e) =>
                            updatePow({
                              bypassPaths: e.target.value
                                .split(/[\s,;]+/)
                                .map((s) => s.trim())
                                .filter(Boolean),
                            })
                          }
                          placeholder="/.well-known/, /api/, /robots.txt, /info/refs"
                          className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                        />
                      </label>

                      <label className="block">
                        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                          Vertrauenswürdige IP / CIDR (kein PoW nötig)
                        </span>
                        <input
                          type="text"
                          value={editing.botProtection.bypassCidrs.join(', ')}
                          onChange={(e) =>
                            updatePow({
                              bypassCidrs: e.target.value
                                .split(/[\s,;]+/)
                                .map((s) => s.trim())
                                .filter(Boolean),
                            })
                          }
                          placeholder="10.8.0.0/24, 192.168.0.0/16"
                          className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                        />
                      </label>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <label className="block">
                        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                          KI-Scraper & Crawler User-Agents
                        </span>
                        <input
                          type="text"
                          value={editing.botProtection.blockedUserAgents.join(', ')}
                          onChange={(e) =>
                            updatePow({
                              blockedUserAgents: e.target.value
                                .split(/[,;]+/)
                                .map((s) => s.trim())
                                .filter(Boolean),
                            })
                          }
                          placeholder="GPTBot, ClaudeBot, Bytespider, CCBot, Scrapy"
                          className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                        />
                      </label>

                      <label className="block">
                        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                          Erlaubte Bots / Clients (PoW-Bypass)
                        </span>
                        <input
                          type="text"
                          value={editing.botProtection.allowedUserAgents.join(', ')}
                          onChange={(e) =>
                            updatePow({
                              allowedUserAgents: e.target.value
                                .split(/[,;]+/)
                                .map((s) => s.trim())
                                .filter(Boolean),
                            })
                          }
                          placeholder="UptimeRobot, DuckDuckBot, git/"
                          className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                        />
                      </label>
                    </div>

                    <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={editing.botProtection.allowLinkPreviews}
                        onChange={(e) => updatePow({ allowLinkPreviews: e.target.checked })}
                        className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                      />
                      OpenGraph Link-Vorschauen (Discord, Telegram, Slack, Mastodon, WhatsApp) ohne
                      PoW zulassen
                    </label>
                  </div>
                </div>
              )}

              {activeTab === 'advanced' && (
                <div className="space-y-4">
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Zusätzliche HTTP-Antwort-Header, die FerroProxy automatisch an jede Upstream-Antwort anhängt.
                  </p>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={headerKey}
                      onChange={(e) => setHeaderKey(e.target.value)}
                      placeholder="Header-Name (z. B. X-Frame-Options)"
                      className="flex-1 px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                    <input
                      type="text"
                      value={headerVal}
                      onChange={(e) => setHeaderVal(e.target.value)}
                      placeholder="Wert (z. B. DENY)"
                      className="flex-1 px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                    <button
                      type="button"
                      onClick={addCustomHeader}
                      className="px-3.5 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-slate-700 hover:bg-slate-800 rounded-lg whitespace-nowrap"
                    >
                      Hinzufügen
                    </button>
                  </div>

                  {Object.keys(editing.customHeaders).length === 0 ? (
                    <div className="py-6 text-center text-xs text-slate-500 dark:text-slate-400 border border-dashed border-slate-200 dark:border-slate-800 rounded-lg">
                      Keine benutzerdefinierten Response-Header konfiguriert.
                    </div>
                  ) : (
                    <ul className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
                      {Object.entries(editing.customHeaders).map(([k, v]) => (
                        <li
                          key={k}
                          className="px-3.5 py-2.5 flex items-center justify-between text-xs font-mono"
                        >
                          <span>
                            <span className="font-semibold text-slate-900 dark:text-slate-100">
                              {k}:
                            </span>{' '}
                            <span className="text-slate-600 dark:text-slate-300">{v}</span>
                          </span>
                          <button
                            type="button"
                            onClick={() => removeCustomHeader(k)}
                            className="text-slate-400 hover:text-red-600"
                          >
                            Entfernen
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}
            </div>

            {/* Modal Footer */}
            <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-3 bg-slate-50/60 dark:bg-slate-900">
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="px-4 py-2 text-sm font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white rounded-lg"
              >
                Abbrechen
              </button>
              <button
                type="submit"
                className="px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors"
              >
                Speichern
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};

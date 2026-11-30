import React, { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  Edit3,
  Eye,
  FileCode2,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import type {
  ProxyHost,
  RedirectCode,
  RedirectionHost,
  WellKnownEntry,
  WellKnownResponseMode,
} from '../types/proxy';

interface WellKnownViewProps {
  entries: WellKnownEntry[];
  proxyHosts: ProxyHost[];
  redirectionHosts: RedirectionHost[];
  onSave: (entry: WellKnownEntry) => Promise<string | null>;
  onDelete: (id: string) => void;
  onToggle: (id: string) => void;
}

interface WellKnownPreset {
  label: string;
  path: string;
  responseMode: WellKnownResponseMode;
  contentType: string;
  body: string;
  redirectUrl: string;
  redirectCode: RedirectCode;
  corsEnabled: boolean;
  cacheControlSecs: number;
  description: string;
}

const PRESETS: WellKnownPreset[] = [
  {
    label: 'security.txt',
    path: 'security.txt',
    responseMode: 'inline',
    contentType: 'text/plain; charset=utf-8',
    body: 'Contact: mailto:security@meinedomain.de\nExpires: 2027-12-31T23:59:00.000Z\nPreferred-Languages: de, en\nCanonical: https://meinedomain.de/.well-known/security.txt\n',
    redirectUrl: '',
    redirectCode: 302,
    corsEnabled: false,
    cacheControlSecs: 86400,
    description: 'RFC 9116 Sicherheitskontakt',
  },
  {
    label: 'matrix/server',
    path: 'matrix/server',
    responseMode: 'inline',
    contentType: 'application/json',
    body: '{\n  "m.server": "matrix.meinedomain.de:443"\n}\n',
    redirectUrl: '',
    redirectCode: 302,
    corsEnabled: true,
    cacheControlSecs: 3600,
    description: 'Matrix Federation Delegation',
  },
  {
    label: 'matrix/client',
    path: 'matrix/client',
    responseMode: 'inline',
    contentType: 'application/json',
    body: '{\n  "m.homeserver": {\n    "base_url": "https://matrix.meinedomain.de"\n  }\n}\n',
    redirectUrl: '',
    redirectCode: 302,
    corsEnabled: true,
    cacheControlSecs: 3600,
    description: 'Matrix Client Discovery',
  },
  {
    label: 'webfinger',
    path: 'webfinger',
    responseMode: 'inline',
    contentType: 'application/jrd+json',
    body: '{\n  "subject": "acct:admin@meinedomain.de",\n  "links": [\n    {\n      "rel": "http://openid.net/specs/connect/1.0/issuer",\n      "href": "https://auth.meinedomain.de"\n    }\n  ]\n}\n',
    redirectUrl: '',
    redirectCode: 302,
    corsEnabled: true,
    cacheControlSecs: 3600,
    description: 'RFC 7033 WebFinger / OIDC Discovery',
  },
  {
    label: 'apple-app-site',
    path: 'apple-app-site-association',
    responseMode: 'inline',
    contentType: 'application/json',
    body: '{\n  "applinks": {\n    "apps": [],\n    "details": [\n      {\n        "appID": "TEAMID.de.meinedomain.app",\n        "paths": ["/*"]\n      }\n    ]\n  }\n}\n',
    redirectUrl: '',
    redirectCode: 302,
    corsEnabled: false,
    cacheControlSecs: 86400,
    description: 'Apple Universal Links',
  },
  {
    label: 'assetlinks.json',
    path: 'assetlinks.json',
    responseMode: 'inline',
    contentType: 'application/json',
    body: '[\n  {\n    "relation": ["delegate_permission/common.handle_all_urls"],\n    "target": {\n      "namespace": "android_app",\n      "package_name": "de.meinedomain.app",\n      "sha256_cert_fingerprints": ["AA:BB:CC:..."]\n    }\n  }\n]\n',
    redirectUrl: '',
    redirectCode: 302,
    corsEnabled: false,
    cacheControlSecs: 86400,
    description: 'Android Digital Asset Links',
  },
  {
    label: 'mta-sts.txt',
    path: 'mta-sts.txt',
    responseMode: 'inline',
    contentType: 'text/plain; charset=utf-8',
    body: 'version: STSv1\nmode: enforce\nmx: mail.meinedomain.de\nmax_age: 604800\n',
    redirectUrl: '',
    redirectCode: 302,
    corsEnabled: false,
    cacheControlSecs: 86400,
    description: 'RFC 8461 SMTP MTA-STS Policy',
  },
  {
    label: 'change-password',
    path: 'change-password',
    responseMode: 'redirect',
    contentType: 'text/plain; charset=utf-8',
    body: '',
    redirectUrl: 'https://auth.meinedomain.de/settings/password',
    redirectCode: 302,
    corsEnabled: false,
    cacheControlSecs: 0,
    description: 'W3C Passwort-Änderungs-Weiterleitung',
  },
  {
    label: 'caldav (Redirect)',
    path: 'caldav',
    responseMode: 'redirect',
    contentType: 'text/plain; charset=utf-8',
    body: '',
    redirectUrl: 'https://cloud.meinedomain.de/remote.php/dav/',
    redirectCode: 301,
    corsEnabled: false,
    cacheControlSecs: 86400,
    description: 'RFC 6764 CalDAV Service Discovery',
  },
  {
    label: 'nostr.json',
    path: 'nostr.json',
    responseMode: 'inline',
    contentType: 'application/json',
    body: '{\n  "names": {\n    "admin": "0000000000000000000000000000000000000000000000000000000000000000"\n  }\n}\n',
    redirectUrl: '',
    redirectCode: 302,
    corsEnabled: true,
    cacheControlSecs: 3600,
    description: 'Nostr NIP-05 Verifikation',
  },
  {
    label: 'atproto-did',
    path: 'atproto-did',
    responseMode: 'inline',
    contentType: 'text/plain; charset=utf-8',
    body: 'did:plc:beispiel1234567890abcdef',
    redirectUrl: '',
    redirectCode: 302,
    corsEnabled: true,
    cacheControlSecs: 3600,
    description: 'Bluesky / AT Protocol Handle-DID',
  },
];

const COMMON_CONTENT_TYPES = [
  'application/json',
  'text/plain; charset=utf-8',
  'application/jrd+json',
  'application/xml',
  'application/jose+json',
  'application/pgp-keys',
];

const emptyEntry = (): WellKnownEntry => ({
  id: `wk-${Date.now()}`,
  path: '',
  domains: [],
  responseMode: 'inline',
  contentType: 'application/json',
  body: '{\n  \n}\n',
  redirectUrl: '',
  redirectCode: 302,
  corsEnabled: false,
  cacheControlSecs: 3600,
  bypassSecurity: true,
  customHeaders: {},
  description: '',
  enabled: true,
  createdAt: new Date().toISOString().slice(0, 10),
});

function formatCacheDuration(secs: number): string {
  if (secs <= 0) return 'no-cache';
  if (secs % 86400 === 0) return `${secs / 86400}d`;
  if (secs % 3600 === 0) return `${secs / 3600}h`;
  if (secs % 60 === 0) return `${secs / 60}m`;
  return `${secs}s`;
}

function cleanInputPath(raw: string): string {
  let s = raw.trim();
  if (s.startsWith('/.well-known/')) s = s.slice('/.well-known/'.length);
  else if (s.startsWith('.well-known/')) s = s.slice('.well-known/'.length);
  return s.replace(/^\/+/, '');
}

interface LiveTestResult {
  loading: boolean;
  status?: number;
  statusText?: string;
  headers?: Record<string, string>;
  body?: string;
  error?: string;
}

export const WellKnownView: React.FC<WellKnownViewProps> = ({
  entries,
  proxyHosts,
  redirectionHosts,
  onSave,
  onDelete,
  onToggle,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [editing, setEditing] = useState<WellKnownEntry | null>(null);
  const [domainInput, setDomainInput] = useState('');
  const [customContentTypeMode, setCustomContentTypeMode] = useState(false);
  const [headerRows, setHeaderRows] = useState<{ key: string; value: string }[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const [previewEntry, setPreviewEntry] = useState<WellKnownEntry | null>(null);
  const [liveTest, setLiveTest] = useState<LiveTestResult>({ loading: false });
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const knownDomains = useMemo(() => {
    const set = new Set<string>();
    for (const h of proxyHosts) {
      for (const d of h.domainNames) set.add(d);
    }
    for (const r of redirectionHosts) {
      for (const d of r.domainNames) set.add(d);
    }
    return Array.from(set).sort();
  }, [proxyHosts, redirectionHosts]);

  const filteredEntries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter(
      (e) =>
        e.path.toLowerCase().includes(q) ||
        (e.description || '').toLowerCase().includes(q) ||
        e.domains.some((d) => d.toLowerCase().includes(q))
    );
  }, [entries, searchQuery]);

  const openEditor = (item?: WellKnownEntry) => {
    const target: WellKnownEntry = item
      ? {
          ...item,
          domains: [...item.domains],
          customHeaders: { ...(item.customHeaders || {}) },
        }
      : emptyEntry();
    setEditing(target);
    setDomainInput(target.domains.join(', '));
    setCustomContentTypeMode(!COMMON_CONTENT_TYPES.includes(target.contentType));
    setHeaderRows(
      Object.entries(target.customHeaders || {}).map(([key, value]) => ({ key, value }))
    );
    setError(null);
  };

  const openPreset = (preset: WellKnownPreset) => {
    const target: WellKnownEntry = {
      ...emptyEntry(),
      path: preset.path,
      responseMode: preset.responseMode,
      contentType: preset.contentType,
      body: preset.body,
      redirectUrl: preset.redirectUrl,
      redirectCode: preset.redirectCode,
      corsEnabled: preset.corsEnabled,
      cacheControlSecs: preset.cacheControlSecs,
      description: preset.description,
    };
    setEditing(target);
    setDomainInput('');
    setCustomContentTypeMode(!COMMON_CONTENT_TYPES.includes(target.contentType));
    setHeaderRows([]);
    setError(null);
  };

  const toggleSuggestedDomain = (domain: string) => {
    const current = domainInput
      .split(/[\s,;]+/)
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean);
    const exists = current.includes(domain.toLowerCase());
    const next = exists
      ? current.filter((d) => d !== domain.toLowerCase())
      : [...current, domain.toLowerCase()];
    setDomainInput(next.join(', '));
  };

  const jsonValidation = useMemo(() => {
    if (!editing || editing.responseMode !== 'inline') return null;
    const ct = editing.contentType.toLowerCase();
    if (!ct.includes('json')) return null;
    try {
      JSON.parse(editing.body || '');
      return { valid: true as const };
    } catch (err) {
      return {
        valid: false as const,
        message: err instanceof Error ? err.message : 'Ungültiges JSON',
      };
    }
  }, [editing]);

  const handleFormatJson = () => {
    if (!editing) return;
    try {
      const parsed = JSON.parse(editing.body);
      setEditing({ ...editing, body: `${JSON.stringify(parsed, null, 2)}\n` });
    } catch {
      // Invalid JSON already highlighted inline
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    const cleanedPath = cleanInputPath(editing.path).replace(/\/+$/, '');
    if (!cleanedPath) {
      setError('Bitte einen Pfad unter /.well-known/ angeben (z. B. security.txt oder matrix/server).');
      return;
    }
    if (cleanedPath.includes('..') || cleanedPath.includes('//') || /[\s?#]/.test(cleanedPath)) {
      setError('Der Pfad darf keine ".."-Segmente, doppelte Slashes oder Leerzeichen enthalten.');
      return;
    }

    const domains = Array.from(
      new Set(
        domainInput
          .split(/[\s,;]+/)
          .map((d) => d.trim().toLowerCase())
          .filter((d) => d.length > 0 && d !== '*')
      )
    );

    if (editing.responseMode === 'redirect' && !editing.redirectUrl.trim()) {
      setError('Bitte eine gültige Ziel-URL für die Weiterleitung angeben.');
      return;
    }

    const customHeaders: Record<string, string> = {};
    for (const row of headerRows) {
      const k = row.key.trim();
      const v = row.value.trim();
      if (k && v) customHeaders[k] = v;
    }

    setSaving(true);
    setError(null);
    const serverErr = await onSave({
      ...editing,
      path: cleanedPath,
      domains,
      customHeaders,
    });
    setSaving(false);
    if (serverErr) {
      setError(serverErr);
      return;
    }
    setEditing(null);
  };

  const runLiveTest = async (entry: WellKnownEntry) => {
    setLiveTest({ loading: true });
    try {
      const res = await fetch(`/.well-known/${entry.path}`, {
        method: 'GET',
        redirect: 'manual',
      });
      const headers: Record<string, string> = {};
      res.headers.forEach((value, key) => {
        headers[key] = value;
      });
      const body = res.type === 'opaqueredirect' ? '' : await res.text();
      setLiveTest({
        loading: false,
        status: res.status,
        statusText: res.statusText || (res.type === 'opaqueredirect' ? 'Redirect' : ''),
        headers,
        body,
      });
    } catch {
      setLiveTest({
        loading: false,
        error: 'Live-Abruf gegen den Server fehlgeschlagen.',
      });
    }
  };

  const openPreview = (entry: WellKnownEntry) => {
    setPreviewEntry(entry);
    if (entry.enabled && entry.domains.length === 0) {
      void runLiveTest(entry);
    } else {
      setLiveTest({ loading: false });
    }
  };

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((curr) => (curr === key ? null : curr)), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  const buildCurlCommand = (entry: WellKnownEntry): string => {
    const targetDomain = entry.domains[0]?.replace(/^\*\./, 'sub.') || 'meinedomain.de';
    return `curl -i https://${targetDomain}/.well-known/${entry.path}`;
  };

  return (
    <div className="space-y-5">
      {/* Header & CTA */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Erstellen Sie benutzerdefinierte{' '}
          <code className="font-mono text-xs text-slate-800 dark:text-slate-200">
            /.well-known/*
          </code>{' '}
          Endpunkte (RFC 8615) für <code className="font-mono text-xs">security.txt</code>, Matrix,
          WebFinger, App-Links oder Weiterleitungen — direkt aus dem Rust-Proxy ohne Upstream-Last.
        </p>
        <button
          onClick={() => openEditor()}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Plus className="w-4 h-4" />
          Eintrag hinzufügen
        </button>
      </div>

      {/* Quick-Start Templates */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
            Vorlagen für gängige .well-known-Standards
          </span>
          <span className="text-[11px] text-slate-500 dark:text-slate-400">
            Klick öffnet vorausgefüllten Editor
          </span>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {PRESETS.map((preset) => (
            <button
              key={preset.path}
              type="button"
              onClick={() => openPreset(preset)}
              className="px-2.5 py-1.5 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 hover:border-orange-500 dark:hover:border-orange-500 text-slate-700 dark:text-slate-300 rounded-lg transition-colors"
            >
              /.well-known/{preset.label}
            </button>
          ))}
        </div>
      </section>

      {/* Search & Entries Table */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="relative flex-1 max-w-sm">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Nach Pfad, Domain oder Beschreibung filtern…"
              className="w-full pl-9 pr-3 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-orange-600"
            />
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            {filteredEntries.length} von {entries.length}{' '}
            {entries.length === 1 ? 'Eintrag' : 'Einträgen'}
          </div>
        </div>

        {filteredEntries.length === 0 ? (
          <div className="py-16 px-6 text-center space-y-3">
            <FileCode2 className="w-8 h-8 text-slate-400 mx-auto" />
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {entries.length === 0
                ? 'Keine .well-known-Einträge konfiguriert'
                : 'Keine Einträge für diesen Filter gefunden'}
            </div>
            {entries.length === 0 && (
              <button
                onClick={() => openEditor()}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-orange-700 hover:bg-orange-800 rounded-lg"
              >
                <Plus className="w-3.5 h-3.5" />
                Ersten Eintrag anlegen
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-5">Pfad</th>
                  <th className="py-3 px-4">Geltungsbereich</th>
                  <th className="py-3 px-4">Antwort & Optionen</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-5 text-right">Aktionen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                {filteredEntries.map((item) => (
                  <tr
                    key={item.id}
                    className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="py-3.5 px-5">
                      <div className="font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100">
                        /.well-known/{item.path}
                      </div>
                      {item.description && (
                        <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                          {item.description}
                        </div>
                      )}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-xs text-slate-700 dark:text-slate-300">
                      {item.domains.length === 0 ? (
                        <span className="text-slate-500 dark:text-slate-400">Global (*)</span>
                      ) : (
                        item.domains.join(', ')
                      )}
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-600 dark:text-slate-400 space-y-0.5">
                      <div className="font-mono text-slate-800 dark:text-slate-200">
                        {item.responseMode === 'redirect' ? (
                          <>
                            {item.redirectCode} →{' '}
                            <span className="break-all">{item.redirectUrl}</span>
                          </>
                        ) : (
                          <>200 · {item.contentType}</>
                        )}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        Cache: {formatCacheDuration(item.cacheControlSecs)}
                        {item.corsEnabled ? ' · CORS *' : ''}
                        {item.bypassSecurity ? ' · Vor Schutzfiltern' : ' · Hinter Host-Schutz'}
                        {Object.keys(item.customHeaders || {}).length > 0
                          ? ` · +${Object.keys(item.customHeaders).length} Header`
                          : ''}
                      </div>
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      <button
                        onClick={() => onToggle(item.id)}
                        className={`text-xs font-medium hover:underline ${
                          item.enabled
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {item.enabled ? 'Aktiv' : 'Deaktiviert'}
                      </button>
                    </td>
                    <td className="py-3.5 px-5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <button
                          onClick={() => openPreview(item)}
                          title="Vorschau & Live-Test"
                          aria-label="Vorschau und Live-Test"
                          className="p-2 text-slate-500 hover:text-orange-700 dark:hover:text-orange-400 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => openEditor(item)}
                          title="Bearbeiten"
                          aria-label="Bearbeiten"
                          className="p-2 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
                        >
                          <Edit3 className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => onDelete(item.id)}
                          title="Löschen"
                          aria-label="Löschen"
                          className="p-2 text-slate-500 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-md"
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

      {/* Editor Modal */}
      {editing && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-[1px]">
          <form
            onSubmit={(e) => void handleSubmit(e)}
            className="w-full max-w-2xl max-h-[90vh] flex flex-col bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between shrink-0">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                .well-known-Eintrag konfigurieren
              </h2>
              <button
                type="button"
                onClick={() => setEditing(null)}
                aria-label="Schließen"
                className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 space-y-5 overflow-y-auto flex-1">
              {error && (
                <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/50 rounded-lg border border-red-200 dark:border-red-900">
                  {error}
                </div>
              )}

              {/* Path & Description */}
              <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
                <label className="sm:col-span-7 block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Pfad unter /.well-known/
                  </span>
                  <div className="flex items-stretch rounded-lg overflow-hidden border border-slate-200 dark:border-slate-700 focus-within:ring-2 focus-within:ring-orange-600">
                    <span className="px-2.5 py-2 font-mono text-xs bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400 border-r border-slate-200 dark:border-slate-700 flex items-center select-none">
                      /.well-known/
                    </span>
                    <input
                      type="text"
                      value={editing.path}
                      onChange={(e) =>
                        setEditing({ ...editing, path: cleanInputPath(e.target.value) })
                      }
                      placeholder="security.txt oder matrix/server"
                      className="flex-1 min-w-0 px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 focus:outline-none"
                    />
                  </div>
                </label>

                <label className="sm:col-span-5 block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Beschreibung (optional)
                  </span>
                  <input
                    type="text"
                    value={editing.description || ''}
                    onChange={(e) => setEditing({ ...editing, description: e.target.value })}
                    placeholder="z. B. Matrix Federation"
                    className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-orange-600"
                  />
                </label>
              </div>

              {/* Domain Scope */}
              <div className="space-y-2">
                <label className="block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Domains (leer lassen = Global für alle Domains)
                  </span>
                  <input
                    type="text"
                    value={domainInput}
                    onChange={(e) => setDomainInput(e.target.value)}
                    placeholder="meinedomain.de, *.meinedomain.de (leer = alle)"
                    className="w-full px-3.5 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-orange-600"
                  />
                </label>
                {knownDomains.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] text-slate-500 dark:text-slate-400 mr-1">
                      Vorhandene Domains:
                    </span>
                    {knownDomains.map((d) => {
                      const active = domainInput
                        .split(/[\s,;]+/)
                        .map((x) => x.trim().toLowerCase())
                        .includes(d.toLowerCase());
                      return (
                        <button
                          key={d}
                          type="button"
                          onClick={() => toggleSuggestedDomain(d)}
                          className={`px-2 py-0.5 text-[11px] font-mono rounded border transition-colors ${
                            active
                              ? 'bg-orange-50 dark:bg-orange-950/60 border-orange-400 dark:border-orange-600 text-orange-800 dark:text-orange-300'
                              : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:border-slate-400'
                          }`}
                        >
                          {d}
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Response Mode Switch */}
              <div className="space-y-1.5">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Antworttyp
                </span>
                <div className="grid grid-cols-2 gap-2 p-1 bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg">
                  <button
                    type="button"
                    onClick={() => setEditing({ ...editing, responseMode: 'inline' })}
                    className={`py-1.5 text-xs font-medium rounded-md transition-colors ${
                      editing.responseMode === 'inline'
                        ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Statischer Inhalt (HTTP 200)
                  </button>
                  <button
                    type="button"
                    onClick={() => setEditing({ ...editing, responseMode: 'redirect' })}
                    className={`py-1.5 text-xs font-medium rounded-md transition-colors ${
                      editing.responseMode === 'redirect'
                        ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Weiterleitung (HTTP 301–308)
                  </button>
                </div>
              </div>

              {editing.responseMode === 'inline' ? (
                <>
                  {/* Content-Type */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <label className="block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        Content-Type
                      </span>
                      <select
                        value={customContentTypeMode ? '__custom__' : editing.contentType}
                        onChange={(e) => {
                          if (e.target.value === '__custom__') {
                            setCustomContentTypeMode(true);
                          } else {
                            setCustomContentTypeMode(false);
                            setEditing({ ...editing, contentType: e.target.value });
                          }
                        }}
                        className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                      >
                        {COMMON_CONTENT_TYPES.map((ct) => (
                          <option key={ct} value={ct}>
                            {ct}
                          </option>
                        ))}
                        <option value="__custom__">Benutzerdefiniert…</option>
                      </select>
                    </label>

                    {customContentTypeMode && (
                      <label className="block">
                        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                          Eigener MIME-Typ
                        </span>
                        <input
                          type="text"
                          value={editing.contentType}
                          onChange={(e) => setEditing({ ...editing, contentType: e.target.value })}
                          placeholder="application/octet-stream"
                          className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                        />
                      </label>
                    )}

                    <label className="block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        Cache-Control (max-age Sekunden, 0 = no-cache)
                      </span>
                      <input
                        type="number"
                        min={0}
                        max={31536000}
                        value={editing.cacheControlSecs}
                        onChange={(e) =>
                          setEditing({
                            ...editing,
                            cacheControlSecs: Math.max(0, Number(e.target.value) || 0),
                          })
                        }
                        className="w-full px-3 py-2 font-mono text-xs tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                      />
                    </label>
                  </div>

                  {/* Body Editor */}
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        Inhalt (Response-Body)
                      </span>
                      <div className="flex items-center gap-3">
                        {jsonValidation && (
                          <span
                            className={`text-[11px] font-medium ${
                              jsonValidation.valid
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-red-700 dark:text-red-400'
                            }`}
                          >
                            {jsonValidation.valid ? 'Gültiges JSON' : 'JSON-Syntaxfehler'}
                          </span>
                        )}
                        {editing.contentType.toLowerCase().includes('json') && (
                          <button
                            type="button"
                            onClick={handleFormatJson}
                            className="text-[11px] font-medium text-orange-700 dark:text-orange-400 hover:underline"
                          >
                            Formatieren
                          </button>
                        )}
                        <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                          {new Blob([editing.body]).size} Bytes
                        </span>
                      </div>
                    </div>
                    <textarea
                      rows={8}
                      value={editing.body}
                      onChange={(e) => setEditing({ ...editing, body: e.target.value })}
                      spellCheck={false}
                      placeholder="Inhalt der /.well-known/ Antwort…"
                      className="w-full px-3.5 py-2.5 font-mono text-xs leading-relaxed bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-orange-600"
                    />
                  </div>
                </>
              ) : (
                /* Redirect fields */
                <div className="grid grid-cols-12 gap-3">
                  <label className="col-span-4 block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      HTTP-Statuscode
                    </span>
                    <select
                      value={editing.redirectCode}
                      onChange={(e) =>
                        setEditing({
                          ...editing,
                          redirectCode: Number(e.target.value) as RedirectCode,
                        })
                      }
                      className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                    >
                      <option value={301}>301 — Moved Permanently</option>
                      <option value={302}>302 — Found</option>
                      <option value={307}>307 — Temporary</option>
                      <option value={308}>308 — Permanent</option>
                    </select>
                  </label>
                  <label className="col-span-8 block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Ziel-URL (Location-Header)
                    </span>
                    <input
                      type="text"
                      value={editing.redirectUrl}
                      onChange={(e) => setEditing({ ...editing, redirectUrl: e.target.value })}
                      placeholder="https://auth.meinedomain.de/settings/password"
                      className="w-full px-3.5 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                  </label>
                </div>
              )}

              {/* Behavior Checkboxes */}
              <div className="space-y-2.5 pt-1 border-t border-slate-100 dark:border-slate-800">
                <label className="flex items-start gap-2.5 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editing.corsEnabled}
                    onChange={(e) => setEditing({ ...editing, corsEnabled: e.target.checked })}
                    className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                  />
                  <span>
                    <span className="font-medium">CORS-Header setzen</span>{' '}
                    <code className="font-mono text-xs text-slate-500">
                      (Access-Control-Allow-Origin: *)
                    </code>
                    <span className="block text-xs text-slate-500 dark:text-slate-400">
                      Erforderlich für Matrix Client/Server Discovery, WebFinger, Nostr und OIDC.
                    </span>
                  </span>
                </label>

                <label className="flex items-start gap-2.5 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editing.bypassSecurity}
                    onChange={(e) => setEditing({ ...editing, bypassSecurity: e.target.checked })}
                    className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                  />
                  <span>
                    <span className="font-medium">
                      Vor Weiterleitungen, Bot-Schutz (Anubis), GeoIP & Zugriffslisten ausliefern
                    </span>
                    <span className="block text-xs text-slate-500 dark:text-slate-400">
                      Empfohlen (RFC 8615), damit Clients und Föderationsserver den Endpunkt ohne
                      PoW-Challenge oder Login abrufen können.
                    </span>
                  </span>
                </label>
              </div>

              {/* Additional Custom Headers */}
              <div className="space-y-2 pt-2 border-t border-slate-100 dark:border-slate-800">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Zusätzliche Response-Header (optional)
                  </span>
                  <button
                    type="button"
                    onClick={() => setHeaderRows([...headerRows, { key: '', value: '' }])}
                    className="inline-flex items-center gap-1 text-xs font-medium text-orange-700 dark:text-orange-400 hover:underline"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    Header hinzufügen
                  </button>
                </div>
                {headerRows.map((row, idx) => (
                  <div key={idx} className="flex items-center gap-2">
                    <input
                      type="text"
                      value={row.key}
                      onChange={(e) => {
                        const next = [...headerRows];
                        next[idx] = { ...next[idx], key: e.target.value };
                        setHeaderRows(next);
                      }}
                      placeholder="Header-Name (z. B. X-Robots-Tag)"
                      className="w-5/12 px-2.5 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                    <input
                      type="text"
                      value={row.value}
                      onChange={(e) => {
                        const next = [...headerRows];
                        next[idx] = { ...next[idx], value: e.target.value };
                        setHeaderRows(next);
                      }}
                      placeholder="Wert (z. B. noindex)"
                      className="flex-1 px-2.5 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                    <button
                      type="button"
                      onClick={() => setHeaderRows(headerRows.filter((_, i) => i !== idx))}
                      aria-label="Header entfernen"
                      className="p-1.5 text-slate-400 hover:text-red-600"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>

            <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-3 bg-slate-50/60 dark:bg-slate-900 shrink-0">
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="px-4 py-2 text-sm font-medium text-slate-600 dark:text-slate-300"
              >
                Abbrechen
              </button>
              <button
                type="submit"
                disabled={saving}
                className="px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 disabled:opacity-50 rounded-lg"
              >
                {saving ? 'Speichere…' : 'Speichern'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Preview & Live Test Modal */}
      {previewEntry && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-[1px]">
          <div className="w-full max-w-2xl max-h-[88vh] flex flex-col bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div className="min-w-0">
                <h2 className="text-base font-semibold font-mono text-slate-900 dark:text-slate-100 truncate">
                  /.well-known/{previewEntry.path}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  {previewEntry.domains.length === 0
                    ? 'Global für alle Domains'
                    : `Domains: ${previewEntry.domains.join(', ')}`}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setPreviewEntry(null)}
                aria-label="Vorschau schließen"
                className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 space-y-5 overflow-y-auto flex-1">
              {/* Curl test command */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                    Test-Befehl (curl)
                  </span>
                  <button
                    type="button"
                    onClick={() => void copyText('curl', buildCurlCommand(previewEntry))}
                    className="inline-flex items-center gap-1 text-xs text-orange-700 dark:text-orange-400 hover:underline"
                  >
                    {copiedKey === 'curl' ? (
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
                <pre className="p-3 font-mono text-xs bg-slate-950 text-slate-100 rounded-lg overflow-x-auto">
                  {buildCurlCommand(previewEntry)}
                </pre>
              </div>

              {/* Live server check for global active entries */}
              {previewEntry.enabled && previewEntry.domains.length === 0 && (
                <div className="space-y-2 border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/70 dark:bg-slate-950/60">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                      Live-Antwort vom laufenden Server (GET /.well-known/{previewEntry.path})
                    </span>
                    <button
                      type="button"
                      onClick={() => void runLiveTest(previewEntry)}
                      className="inline-flex items-center gap-1 text-xs text-slate-600 dark:text-slate-300 hover:text-orange-700 dark:hover:text-orange-400"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${liveTest.loading ? 'animate-spin' : ''}`} />
                      Erneut prüfen
                    </button>
                  </div>
                  {liveTest.error ? (
                    <div className="text-xs text-red-700 dark:text-red-400">{liveTest.error}</div>
                  ) : liveTest.status !== undefined ? (
                    <div className="space-y-2 text-xs font-mono">
                      <div
                        className={
                          liveTest.status >= 200 && liveTest.status < 400
                            ? 'text-emerald-700 dark:text-emerald-400 font-semibold'
                            : 'text-red-700 dark:text-red-400 font-semibold'
                        }
                      >
                        HTTP {liveTest.status} {liveTest.statusText}
                      </div>
                      {liveTest.headers && (
                        <div className="text-[11px] text-slate-600 dark:text-slate-400 space-y-0.5">
                          {['content-type', 'cache-control', 'access-control-allow-origin', 'location', 'x-content-type-options']
                            .filter((h) => liveTest.headers?.[h])
                            .map((h) => (
                              <div key={h}>
                                {h}: {liveTest.headers?.[h]}
                              </div>
                            ))}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="text-xs text-slate-500">Prüfe Endpunkt…</div>
                  )}
                </div>
              )}

              {/* Configured Payload Preview */}
              <div className="space-y-1.5">
                <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  {previewEntry.responseMode === 'redirect'
                    ? `Konfigurierte Weiterleitung (HTTP ${previewEntry.redirectCode})`
                    : `Konfigurierter Inhalt (${previewEntry.contentType})`}
                </div>
                <pre className="p-3.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg overflow-x-auto whitespace-pre-wrap break-words text-slate-800 dark:text-slate-200 max-h-64">
                  {previewEntry.responseMode === 'redirect'
                    ? `Location: ${previewEntry.redirectUrl}`
                    : previewEntry.body || '(leerer Body)'}
                </pre>
              </div>
            </div>

            <div className="px-6 py-3.5 border-t border-slate-200 dark:border-slate-800 flex justify-end bg-slate-50/60 dark:bg-slate-900">
              <button
                type="button"
                onClick={() => setPreviewEntry(null)}
                className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 bg-slate-200/80 dark:bg-slate-800 hover:bg-slate-300/80 dark:hover:bg-slate-700 rounded-lg"
              >
                Schließen
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

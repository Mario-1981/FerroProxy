import React, { useEffect, useMemo, useState } from 'react';
import {
  Code,
  ExternalLink,
  Eye,
  Globe,
  LayoutTemplate,
  Save,
  ShieldOff,
} from 'lucide-react';
import type {
  DefaultPageConfig,
  DefaultPageHtmlStatus,
  DefaultPageMode,
  DefaultPageScope,
  ProxyHost,
  RedirectCode,
  RedirectionHost,
  TlsCertificate,
} from '../types/proxy';

interface DefaultPageViewProps {
  defaultPage: DefaultPageConfig;
  proxyHosts: ProxyHost[];
  redirectionHosts: RedirectionHost[];
  certificates: TlsCertificate[];
  onSave: (cfg: DefaultPageConfig) => Promise<string | null>;
}

const HTML_TEMPLATES: { id: string; label: string; status: DefaultPageHtmlStatus; html: string }[] = [
  {
    id: 'default-dark',
    label: 'FerroProxy Hinweis',
    status: 404,
    html: `<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>FerroProxy — Domain nicht zugewiesen</title>
  <style>
    :root { color-scheme: light dark; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; padding: 24px; }
    .card { max-width: 520px; width: 100%; background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 32px; box-shadow: 0 18px 40px rgba(0,0,0,.35); }
    .badge { display: inline-block; font-size: 12px; font-weight: 600; color: #fdba74; background: rgba(234,88,12,.18); padding: 4px 10px; border-radius: 6px; margin-bottom: 14px; }
    h1 { margin: 0 0 10px; font-size: 22px; color: #f8fafc; }
    p { margin: 0 0 16px; line-height: 1.6; color: #cbd5e1; font-size: 14px; }
    code { font-family: ui-monospace, SFMono-Regular, monospace; background: #0f172a; color: #fb923c; padding: 2px 6px; border-radius: 5px; }
  </style>
</head>
<body>
  <main class="card">
    <div class="badge">FerroProxy Default-Seite</div>
    <h1>Für diese Adresse ist kein Dienst hinterlegt</h1>
    <p>Die aufgerufene Domain <code>{{host}}</code> ist aktuell keinem aktiven Proxy-Host zugeordnet.</p>
    <p>Bitte prüfe die Adresse oder wende dich an den Administrator.</p>
  </main>
</body>
</html>`,
  },
  {
    id: 'maintenance',
    label: 'Wartung / Baustelle',
    status: 503,
    html: `<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Dienst in Vorbereitung</title>
  <style>
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; font-family: system-ui, -apple-system, sans-serif; background: #f8fafc; color: #0f172a; padding: 24px; }
    .box { max-width: 480px; width: 100%; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 32px; }
    h1 { margin: 0 0 10px; font-size: 22px; }
    p { margin: 0 0 12px; color: #475569; line-height: 1.6; font-size: 14px; }
    code { background: #f1f5f9; padding: 2px 6px; border-radius: 4px; font-size: 13px; color: #c2410c; }
  </style>
</head>
<body>
  <main class="box">
    <h1>Dieser Dienst wird derzeit eingerichtet</h1>
    <p>Unter <code>{{host}}</code> ist noch keine aktive Anwendung freigeschaltet.</p>
    <p>Bitte versuche es zu einem späteren Zeitpunkt erneut.</p>
  </main>
</body>
</html>`,
  },
  {
    id: 'minimal',
    label: 'Minimalistisch (200 OK)',
    status: 200,
    html: `<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Willkommen</title>
  <style>
    body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; font-family: system-ui, sans-serif; background: #ffffff; color: #1e293b; }
    div { text-align: center; padding: 24px; }
    h1 { font-size: 24px; margin: 0 0 8px; }
    p { color: #64748b; margin: 0; font-size: 14px; }
  </style>
</head>
<body>
  <div>
    <h1>{{host}}</h1>
    <p>Diese Domain wird über FerroProxy verwaltet.</p>
  </div>
</body>
</html>`,
  },
];

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function extractApexDomain(domain: string): string | null {
  const clean = domain.trim().toLowerCase().replace(/^\*\./, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length < 2) return null;
  if (/^\d+$/.test(parts[parts.length - 1])) return null;
  return parts.slice(-2).join('.');
}

export const DefaultPageView: React.FC<DefaultPageViewProps> = ({
  defaultPage,
  proxyHosts,
  redirectionHosts,
  certificates,
  onSave,
}) => {
  const [mode, setMode] = useState<DefaultPageMode>(defaultPage.mode);
  const [scope, setScope] = useState<DefaultPageScope>(defaultPage.scope);
  const [redirectUrl, setRedirectUrl] = useState<string>(defaultPage.redirectUrl);
  const [redirectCode, setRedirectCode] = useState<RedirectCode>(defaultPage.redirectCode);
  const [preservePath, setPreservePath] = useState<boolean>(defaultPage.preservePath);
  const [htmlStatusCode, setHtmlStatusCode] = useState<DefaultPageHtmlStatus>(
    defaultPage.htmlStatusCode
  );
  const [htmlContent, setHtmlContent] = useState<string>(defaultPage.htmlContent);
  const [previewHost, setPreviewHost] = useState<string>('unbekannt.meinedomain.de');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState(false);

  useEffect(() => {
    setMode(defaultPage.mode);
    setScope(defaultPage.scope);
    setRedirectUrl(defaultPage.redirectUrl);
    setRedirectCode(defaultPage.redirectCode);
    setPreservePath(defaultPage.preservePath);
    setHtmlStatusCode(defaultPage.htmlStatusCode);
    setHtmlContent(defaultPage.htmlContent);
  }, [defaultPage]);

  // Automatische Analyse: bekannte Zonen & Hauptdomains ohne eigene Route (nur Subdomains vergeben)
  const zoneSummary = useMemo(() => {
    const activeAssigned = new Set<string>();
    const allZones = new Set<string>();

    for (const h of proxyHosts) {
      for (const d of h.domainNames) {
        const low = d.trim().toLowerCase();
        if (h.enabled) activeAssigned.add(low);
        const apex = extractApexDomain(low);
        if (apex) allZones.add(apex);
      }
    }
    for (const r of redirectionHosts) {
      for (const d of r.domainNames) {
        const low = d.trim().toLowerCase();
        if (r.enabled) activeAssigned.add(low);
        const apex = extractApexDomain(low);
        if (apex) allZones.add(apex);
      }
    }
    for (const c of certificates) {
      for (const d of c.domainNames) {
        const apex = extractApexDomain(d);
        if (apex) allZones.add(apex);
      }
    }

    return Array.from(allZones)
      .sort()
      .map((zone) => {
        const apexAssigned = activeAssigned.has(zone);
        const subCount = Array.from(activeAssigned).filter((d) => d.endsWith(`.${zone}`)).length;
        return { zone, apexAssigned, subCount };
      });
  }, [proxyHosts, redirectionHosts, certificates]);

  const renderedPreviewHtml = useMemo(() => {
    const safeHost = escapeHtml(previewHost.trim() || 'unbekannt.meinedomain.de');
    const safePath = escapeHtml('/');
    return htmlContent.replace(/\{\{host\}\}/g, safeHost).replace(/\{\{path\}\}/g, safePath);
  }, [htmlContent, previewHost]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSavedNotice(false);
    setSaving(true);
    const err = await onSave({
      mode,
      scope,
      redirectUrl: redirectUrl.trim(),
      redirectCode,
      preservePath,
      htmlStatusCode,
      htmlContent,
    });
    setSaving(false);
    if (err) {
      setError(err);
      return;
    }
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 3000);
  };

  const applyTemplate = (tpl: (typeof HTML_TEMPLATES)[number]) => {
    setMode('html');
    setHtmlStatusCode(tpl.status);
    setHtmlContent(tpl.html);
    setError(null);
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <p className="text-sm text-slate-600 dark:text-slate-400 max-w-3xl">
          Lege fest, was FerroProxy ausliefert, wenn eine nicht vergebene Subdomain (z. B.{' '}
          <code className="font-mono text-xs">neu.meinedomain.de</code>) oder eine Hauptdomain
          ohne eigenen Host (z. B. <code className="font-mono text-xs">intern.de</code>, wenn nur
          Subdomains vergeben sind) aufgerufen wird.
        </p>
        <button
          type="submit"
          disabled={saving}
          className="inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Save className="w-4 h-4" />
          {saving ? 'Speichere…' : 'Default-Seite speichern'}
        </button>
      </div>

      {error && (
        <div className="p-3.5 rounded-xl border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 text-xs text-red-700 dark:text-red-300">
          {error}
        </div>
      )}

      {savedNotice && (
        <div className="p-3.5 rounded-xl border border-emerald-200 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/40 text-xs text-emerald-800 dark:text-emerald-200">
          Default-Seite gespeichert und im Routing-Tester sowie Rust-Export aktiv.
        </div>
      )}

      {/* Modus-Auswahl */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <button
          type="button"
          onClick={() => setMode('html')}
          className={`text-left p-4 rounded-xl border transition-colors ${
            mode === 'html'
              ? 'bg-orange-50/70 dark:bg-orange-950/30 border-orange-500 dark:border-orange-500'
              : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
          }`}
        >
          <div className="flex items-center justify-between mb-2">
            <Code
              className={`w-5 h-5 ${
                mode === 'html' ? 'text-orange-700 dark:text-orange-400' : 'text-slate-400'
              }`}
            />
            <span
              className={`text-xs font-mono ${
                mode === 'html' ? 'text-orange-700 dark:text-orange-300 font-semibold' : 'text-slate-400'
              }`}
            >
              {mode === 'html' ? '● Aktiv' : 'Auswählen'}
            </span>
          </div>
          <div className="font-semibold text-sm text-slate-900 dark:text-slate-100">
            Eigene HTML-Seite
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Direkt über ein HTML-Eingabefeld definieren – inkl. Live-Vorschau und Platzhaltern.
          </p>
        </button>

        <button
          type="button"
          onClick={() => setMode('redirect')}
          className={`text-left p-4 rounded-xl border transition-colors ${
            mode === 'redirect'
              ? 'bg-orange-50/70 dark:bg-orange-950/30 border-orange-500 dark:border-orange-500'
              : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
          }`}
        >
          <div className="flex items-center justify-between mb-2">
            <ExternalLink
              className={`w-5 h-5 ${
                mode === 'redirect' ? 'text-orange-700 dark:text-orange-400' : 'text-slate-400'
              }`}
            />
            <span
              className={`text-xs font-mono ${
                mode === 'redirect'
                  ? 'text-orange-700 dark:text-orange-300 font-semibold'
                  : 'text-slate-400'
              }`}
            >
              {mode === 'redirect' ? '● Aktiv' : 'Auswählen'}
            </span>
          </div>
          <div className="font-semibold text-sm text-slate-900 dark:text-slate-100">
            Externe URL (Weiterleitung)
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Leitet nicht vergebene Subdomains &amp; Hauptdomains per HTTP 301/302 an eine Ziel-URL weiter.
          </p>
        </button>

        <button
          type="button"
          onClick={() => setMode('not_found')}
          className={`text-left p-4 rounded-xl border transition-colors ${
            mode === 'not_found'
              ? 'bg-orange-50/70 dark:bg-orange-950/30 border-orange-500 dark:border-orange-500'
              : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
          }`}
        >
          <div className="flex items-center justify-between mb-2">
            <ShieldOff
              className={`w-5 h-5 ${
                mode === 'not_found' ? 'text-orange-700 dark:text-orange-400' : 'text-slate-400'
              }`}
            />
            <span
              className={`text-xs font-mono ${
                mode === 'not_found'
                  ? 'text-orange-700 dark:text-orange-300 font-semibold'
                  : 'text-slate-400'
              }`}
            >
              {mode === 'not_found' ? '● Aktiv' : 'Auswählen'}
            </span>
          </div>
          <div className="font-semibold text-sm text-slate-900 dark:text-slate-100">
            Standard 404 (Deaktiviert)
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Gibt ohne Weiterleitung oder HTML-Seite eine schlichte <code className="font-mono">404 Not Found</code>-Textantwort zurück.
          </p>
        </button>
      </section>

      {/* Geltungsbereich & automatische Zonenerkennung */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Globe className="w-4 h-4 text-orange-700 dark:text-orange-400" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Geltungsbereich für nicht vergebene Subdomains &amp; Hauptdomains
          </h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <label
            className={`flex items-start gap-3 p-3.5 rounded-lg border cursor-pointer transition-colors ${
              scope === 'all_unmatched'
                ? 'border-orange-500 bg-orange-50/40 dark:bg-orange-950/20'
                : 'border-slate-200 dark:border-slate-800'
            }`}
          >
            <input
              type="radio"
              name="defaultPageScope"
              checked={scope === 'all_unmatched'}
              onChange={() => setScope('all_unmatched')}
              className="mt-1 text-orange-700 focus:ring-orange-600"
            />
            <div>
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Alle nicht vergebenen Domains &amp; Subdomains (Empfohlen)
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Greift für jede Subdomain ohne eigenen Host, jede Hauptdomain (wenn nur Subdomains
                existieren) sowie sonstige unkonfigurierte Host-Header.
              </p>
            </div>
          </label>

          <label
            className={`flex items-start gap-3 p-3.5 rounded-lg border cursor-pointer transition-colors ${
              scope === 'known_zones_only'
                ? 'border-orange-500 bg-orange-50/40 dark:bg-orange-950/20'
                : 'border-slate-200 dark:border-slate-800'
            }`}
          >
            <input
              type="radio"
              name="defaultPageScope"
              checked={scope === 'known_zones_only'}
              onChange={() => setScope('known_zones_only')}
              className="mt-1 text-orange-700 focus:ring-orange-600"
            />
            <div>
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Nur bekannte Domain-Zonen
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Leitet nur freie Subdomains und nicht vergebene Hauptdomains deiner bekannten Zonen
                auf die Default-Seite. Völlig fremde Domains oder IP-Scans erhalten 404.
              </p>
            </div>
          </label>
        </div>

        {zoneSummary.length > 0 && (
          <div className="pt-2 border-t border-slate-100 dark:border-slate-800">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
              Erkannte Domain-Zonen auf diesem FerroProxy:
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {zoneSummary.map((z) => (
                <div
                  key={z.zone}
                  className="px-3 py-2.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {z.zone}
                    </span>
                    <span className="font-mono text-[11px] text-slate-500">
                      {z.subCount} {z.subCount === 1 ? 'Subdomain' : 'Subdomains'}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    {z.apexAssigned ? (
                      <>
                        Hauptdomain aktiv · freie <code className="font-mono">*.{z.zone}</code> → Default-Seite
                      </>
                    ) : (
                      <span className="text-orange-700 dark:text-orange-400 font-medium">
                        Nur Subdomains vergeben → <code className="font-mono">{z.zone}</code> &amp; freie{' '}
                        <code className="font-mono">*.{z.zone}</code> → Default-Seite
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Modus-spezifische Konfiguration */}
      {mode === 'redirect' && (
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2">
            <ExternalLink className="w-4 h-4 text-orange-700 dark:text-orange-400" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Weiterleitung auf externe URL
            </h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
            <label className="md:col-span-8 block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Externe Ziel-URL (http:// oder https://)
              </span>
              <input
                type="url"
                value={redirectUrl}
                onChange={(e) => setRedirectUrl(e.target.value)}
                placeholder="https://meinedomain.de/startseite"
                className="w-full px-3.5 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              />
            </label>

            <label className="md:col-span-4 block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                HTTP-Weiterleitungscode
              </span>
              <select
                value={redirectCode}
                onChange={(e) => setRedirectCode(Number(e.target.value) as RedirectCode)}
                className="w-full px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              >
                <option value={302}>302 Found (Temporär, empfohlen)</option>
                <option value={301}>301 Moved Permanently</option>
                <option value={307}>307 Temporary Redirect</option>
                <option value={308}>308 Permanent Redirect</option>
              </select>
            </label>
          </div>

          <label className="inline-flex items-center gap-2.5 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={preservePath}
              onChange={(e) => setPreservePath(e.target.checked)}
              className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
            />
            <span>
              Aufgerufenen Pfad an die Ziel-URL anhängen (z. B.{' '}
              <code className="font-mono text-xs">/kontakt</code> →{' '}
              <code className="font-mono text-xs">
                {(redirectUrl || 'https://ziel.de').replace(/\/+$/, '')}/kontakt
              </code>
              )
            </span>
          </label>
        </section>
      )}

      {mode === 'html' && (
        <section className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
          {/* HTML Eingabefeld */}
          <div className="xl:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <LayoutTemplate className="w-4 h-4 text-orange-700 dark:text-orange-400" />
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  HTML-Eingabefeld
                </h2>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-slate-500 dark:text-slate-400 mr-1">Vorlagen:</span>
                {HTML_TEMPLATES.map((tpl) => (
                  <button
                    key={tpl.id}
                    type="button"
                    onClick={() => applyTemplate(tpl)}
                    className="px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-300 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors"
                  >
                    {tpl.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="p-5 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <label className="flex items-center gap-2.5 text-xs font-medium text-slate-700 dark:text-slate-300">
                  <span>HTTP-Statuscode:</span>
                  <select
                    value={htmlStatusCode}
                    onChange={(e) =>
                      setHtmlStatusCode(Number(e.target.value) as DefaultPageHtmlStatus)
                    }
                    className="px-2.5 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  >
                    <option value={404}>404 Not Found</option>
                    <option value={200}>200 OK</option>
                    <option value={503}>503 Service Unavailable (Wartung)</option>
                    <option value={410}>410 Gone</option>
                    <option value={451}>451 Unavailable For Legal Reasons</option>
                  </select>
                </label>
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  Sichere Platzhalter: <code className="font-mono text-orange-700 dark:text-orange-400">{'{{host}}'}</code>{' '}
                  und <code className="font-mono text-orange-700 dark:text-orange-400">{'{{path}}'}</code>
                </div>
              </div>

              <textarea
                rows={18}
                spellCheck={false}
                value={htmlContent}
                onChange={(e) => setHtmlContent(e.target.value)}
                placeholder="<!doctype html>..."
                className="w-full p-3.5 font-mono text-xs leading-relaxed bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-orange-600"
              />
            </div>
          </div>

          {/* Isolierte Live-Vorschau */}
          <div className="xl:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Eye className="w-4 h-4 text-orange-700 dark:text-orange-400" />
                <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Live-Vorschau
                </span>
              </div>
              <input
                type="text"
                value={previewHost}
                onChange={(e) => setPreviewHost(e.target.value)}
                aria-label="Test-Domain für Vorschau"
                placeholder="unbekannt.meinedomain.de"
                className="w-48 px-2.5 py-1 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
              />
            </div>
            <iframe
              title="Default-Seite Live-Vorschau"
              sandbox=""
              srcDoc={renderedPreviewHtml}
              className="w-full h-[460px] bg-white border-0"
            />
            <div className="px-4 py-2.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-[11px] text-slate-500 dark:text-slate-400">
              Vorschau läuft isoliert ohne Skriptausführung. Platzhalter werden bei der Auslieferung automatisch HTML-maskiert.
            </div>
          </div>
        </section>
      )}
    </form>
  );
};

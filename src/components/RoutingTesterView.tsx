import React, { useMemo, useState } from 'react';
import { Play, Shield } from 'lucide-react';
import type { ProxyState } from '../types/proxy';
import {
  AdminAccessTestInput,
  TraceRequest,
  traceAdminAccess,
  traceProxyRequest,
} from '../utils/requestTracer';

interface RoutingTesterViewProps {
  state: ProxyState;
}

export const RoutingTesterView: React.FC<RoutingTesterViewProps> = ({ state }) => {
  const [mode, setMode] = useState<'proxy' | 'admin-access'>('proxy');

  const [req, setReq] = useState<TraceRequest>({
    scheme: 'https',
    method: 'GET',
    host: state.proxyHosts[0]?.domainNames[0] ?? 'app.meinedomain.de',
    path: '/api/v2/status',
    clientIp: '10.8.0.42',
    basicUser: '',
    basicPass: '',
    ssoAuthenticated: false,
    ssoUser: 'admin@meinedomain.de',
    ssoGroups: 'admins, devops',
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/134.0',
    powCookieValid: false,
    websocketUpgrade: false,
  });

  const [adminInput, setAdminInput] = useState<AdminAccessTestInput>({
    userId: state.users[0]?.id ?? '',
    clientIp: '10.8.0.15',
  });

  const result = useMemo(() => traceProxyRequest(state, req), [state, req]);
  const adminResult = useMemo(() => traceAdminAccess(state, adminInput), [state, adminInput]);

  const applyPreset = (patch: Partial<TraceRequest>) => {
    setReq((prev) => ({ ...prev, ...patch }));
  };

  const statusTone =
    result.outcome === 'challenge'
      ? 'text-amber-700 dark:text-amber-400'
      : result.httpStatus >= 200 && result.httpStatus < 300
        ? 'text-emerald-700 dark:text-emerald-400'
        : result.httpStatus === 101 || (result.httpStatus >= 300 && result.httpStatus < 400)
          ? 'text-amber-700 dark:text-amber-400'
          : 'text-red-700 dark:text-red-400';

  return (
    <div className="space-y-6">
      {/* Mode Switcher */}
      <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg w-fit">
        <button
          onClick={() => setMode('proxy')}
          className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
            mode === 'proxy'
              ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          Proxy-Traffic & Zugriffslisten
        </button>
        <button
          onClick={() => setMode('admin-access')}
          className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
            mode === 'admin-access'
              ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          Admin-Zugriff (Konto & IP-Ebene)
        </button>
      </div>

      {mode === 'proxy' ? (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400 mr-1">
              Testfälle:
            </span>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'app.meinedomain.de',
                  path: '/api/v2/users',
                  clientIp: '203.0.113.15',
                  basicUser: '',
                  basicPass: '',
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              Custom Location (/api/v2)
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'grafana.intern.de',
                  path: '/dashboards',
                  clientIp: '192.168.10.22',
                  basicUser: 'admin',
                  basicPass: 'passwort',
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              Benutzer-IP-Sperre (admin aus LAN)
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'grafana.intern.de',
                  path: '/dashboards',
                  clientIp: '10.8.0.15',
                  basicUser: 'admin',
                  basicPass: 'passwort',
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              ACL Pass (VPN + Benutzer)
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'app.meinedomain.de',
                  path: '/ws/stream',
                  clientIp: '203.0.113.15',
                  websocketUpgrade: true,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              WebSocket Upgrade
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'git.meinedomain.de',
                  path: '/org/repo',
                  clientIp: '203.0.113.15',
                  basicUser: '',
                  basicPass: '',
                  ssoAuthenticated: false,
                  ssoUser: '',
                  ssoGroups: '',
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              SSO Redirect (git, ausgeloggt)
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'app.meinedomain.de',
                  path: '/login',
                  clientIp: '198.51.100.77',
                  basicUser: '',
                  basicPass: '',
                  ssoAuthenticated: false,
                  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/134.0',
                  powCookieValid: false,
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              CrowdSec Ban (198.51.100.77)
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'app.meinedomain.de',
                  path: '/',
                  clientIp: '114.114.114.114',
                  basicUser: '',
                  basicPass: '',
                  ssoAuthenticated: false,
                  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/134.0',
                  powCookieValid: false,
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              GeoIP Block (CN · 114.114.114.114)
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'git.meinedomain.de',
                  path: '/org/repo',
                  clientIp: '104.248.12.34',
                  basicUser: '',
                  basicPass: '',
                  ssoAuthenticated: true,
                  ssoUser: 'admin@meinedomain.de',
                  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/134.0',
                  powCookieValid: true,
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              GeoIP DACH-Only (US → git)
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'app.meinedomain.de',
                  path: '/',
                  clientIp: '203.0.113.88',
                  basicUser: '',
                  basicPass: '',
                  ssoAuthenticated: false,
                  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/134.0',
                  powCookieValid: false,
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              CrowdSec Captcha → PoW
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'app.meinedomain.de',
                  path: '/',
                  clientIp: '203.0.113.15',
                  basicUser: '',
                  basicPass: '',
                  ssoAuthenticated: false,
                  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/134.0',
                  powCookieValid: false,
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              Anubis PoW Challenge
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'app.meinedomain.de',
                  path: '/docs/overview',
                  clientIp: '203.0.113.15',
                  basicUser: '',
                  basicPass: '',
                  ssoAuthenticated: false,
                  userAgent: 'Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2)',
                  powCookieValid: false,
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              KI-Scraper Block (GPTBot)
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'git.meinedomain.de',
                  path: '/org/repo',
                  clientIp: '203.0.113.15',
                  basicUser: '',
                  basicPass: '',
                  ssoAuthenticated: true,
                  ssoUser: 'admin@meinedomain.de',
                  ssoGroups: 'admins, devops',
                  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/134.0',
                  powCookieValid: true,
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              PoW + SSO Pass (git)
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'http',
                  host: 'www.meinedomain.de',
                  path: '/preise',
                  clientIp: '203.0.113.15',
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              301 Weiterleitung (www)
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'meinedomain.de',
                  path: '/.well-known/matrix/server',
                  clientIp: '203.0.113.15',
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              .well-known (Matrix)
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'unbekannt.meinedomain.de',
                  path: '/',
                  clientIp: '203.0.113.15',
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              Default: Freie Subdomain
            </button>
            <button
              onClick={() =>
                applyPreset({
                  scheme: 'https',
                  host: 'intern.de',
                  path: '/',
                  clientIp: '203.0.113.15',
                  websocketUpgrade: false,
                })
              }
              className="px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-400 dark:hover:border-orange-600 rounded-lg text-slate-700 dark:text-slate-300 transition-colors"
            >
              Default: Hauptdomain (intern.de)
            </button>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            <section className="xl:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Eingehende Proxy-Anfrage
                </h2>
                <Play className="w-4 h-4 text-orange-700 dark:text-orange-400" />
              </div>

              <div className="grid grid-cols-12 gap-2.5">
                <label className="col-span-4 block">
                  <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Methode
                  </span>
                  <select
                    value={req.method}
                    onChange={(e) =>
                      setReq({ ...req, method: e.target.value as TraceRequest['method'] })
                    }
                    className="w-full px-2.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  >
                    <option value="GET">GET</option>
                    <option value="POST">POST</option>
                    <option value="PUT">PUT</option>
                    <option value="DELETE">DELETE</option>
                  </select>
                </label>
                <label className="col-span-4 block">
                  <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Protokoll
                  </span>
                  <select
                    value={req.scheme}
                    onChange={(e) =>
                      setReq({ ...req, scheme: e.target.value as 'http' | 'https' })
                    }
                    className="w-full px-2.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  >
                    <option value="https">https</option>
                    <option value="http">http</option>
                  </select>
                </label>
                <label className="col-span-4 block">
                  <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Client-IP
                  </span>
                  <input
                    type="text"
                    value={req.clientIp}
                    onChange={(e) => setReq({ ...req, clientIp: e.target.value })}
                    className="w-full px-2.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  />
                </label>
              </div>

              <label className="block">
                <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Host-Header (Domain)
                </span>
                <input
                  type="text"
                  value={req.host}
                  onChange={(e) => setReq({ ...req, host: e.target.value })}
                  className="w-full px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Anfragepfad
                </span>
                <input
                  type="text"
                  value={req.path}
                  onChange={(e) => setReq({ ...req, path: e.target.value })}
                  className="w-full px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <div className="grid grid-cols-2 gap-3">
                <label className="block">
                  <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Basic Auth Benutzer
                  </span>
                  <input
                    type="text"
                    value={req.basicUser}
                    onChange={(e) => setReq({ ...req, basicUser: e.target.value })}
                    placeholder="z. B. admin"
                    className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  />
                </label>
                <label className="block">
                  <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Basic Auth Passwort
                  </span>
                  <input
                    type="password"
                    value={req.basicPass}
                    onChange={(e) => setReq({ ...req, basicPass: e.target.value })}
                    placeholder="optional"
                    className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  />
                </label>
              </div>

              <div className="pt-2 border-t border-slate-100 dark:border-slate-800 space-y-2.5">
                <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={req.ssoAuthenticated}
                    onChange={(e) => setReq({ ...req, ssoAuthenticated: e.target.checked })}
                    className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                  />
                  Gültige SSO-Session simulieren (Forward Auth 200 / OIDC-Cookie)
                </label>
                <div className="grid grid-cols-2 gap-3">
                  <label className="block">
                    <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                      SSO-Benutzer / E-Mail
                    </span>
                    <input
                      type="text"
                      value={req.ssoUser}
                      onChange={(e) => setReq({ ...req, ssoUser: e.target.value })}
                      placeholder="admin@meinedomain.de"
                      disabled={!req.ssoAuthenticated}
                      className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg disabled:opacity-50"
                    />
                  </label>
                  <label className="block">
                    <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                      SSO-Gruppen
                    </span>
                    <input
                      type="text"
                      value={req.ssoGroups}
                      onChange={(e) => setReq({ ...req, ssoGroups: e.target.value })}
                      placeholder="admins, devops"
                      disabled={!req.ssoAuthenticated}
                      className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg disabled:opacity-50"
                    />
                  </label>
                </div>
              </div>

              <div className="pt-2 border-t border-slate-100 dark:border-slate-800 space-y-2.5">
                <label className="block">
                  <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    User-Agent (für Anubis PoW & KI-Scraper-Filter)
                  </span>
                  <input
                    type="text"
                    value={req.userAgent}
                    onChange={(e) => setReq({ ...req, userAgent: e.target.value })}
                    placeholder="Mozilla/5.0 ... oder GPTBot/1.2"
                    className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  />
                </label>
                <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={req.powCookieValid}
                    onChange={(e) => setReq({ ...req, powCookieValid: e.target.checked })}
                    className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                  />
                  Gültiges <code className="font-mono">ferroproxy_pow</code> Pass-Cookie senden
                </label>
              </div>

              <label className="inline-flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300 cursor-pointer pt-1">
                <input
                  type="checkbox"
                  checked={req.websocketUpgrade}
                  onChange={(e) => setReq({ ...req, websocketUpgrade: e.target.checked })}
                  className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                />
                Header <code className="font-mono text-xs">Upgrade: websocket</code> senden
              </label>
            </section>

            <section className="xl:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                    Auswertung der Rust-Pipeline
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 font-mono mt-0.5">
                    {req.method} {req.scheme}://{req.host}
                    {req.path.startsWith('/') ? req.path : `/${req.path}`}
                  </p>
                </div>
                <div className={`font-mono text-sm font-bold tabular-nums ${statusTone}`}>
                  HTTP {result.httpStatus} {result.statusText}
                </div>
              </div>

              <ol className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {result.stages.map((stage, i) => {
                  const stageTone =
                    stage.status === 'pass'
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : stage.status === 'redirect'
                        ? 'text-amber-700 dark:text-amber-400'
                        : stage.status === 'blocked'
                          ? 'text-red-700 dark:text-red-400'
                          : 'text-slate-500 dark:text-slate-400';

                  return (
                    <li key={i} className="px-5 py-3.5 space-y-1">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-semibold text-slate-900 dark:text-slate-100">
                          {stage.step}
                        </span>
                        <span className={`font-mono ${stageTone}`}>{stage.module}</span>
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                        {stage.detail}
                      </p>
                    </li>
                  );
                })}
              </ol>

              <div className="grid grid-cols-1 md:grid-cols-2 border-t border-slate-200 dark:border-slate-800 divide-y md:divide-y-0 md:divide-x divide-slate-200 dark:divide-slate-800 bg-slate-50/50 dark:bg-slate-950/40">
                <div className="p-4 space-y-2">
                  <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                    Gesetzte Upstream-Header
                  </div>
                  {Object.keys(result.forwardedHeaders).length === 0 ? (
                    <div className="text-xs text-slate-500">Kein Upstream-Aufruf ausgelöst.</div>
                  ) : (
                    <dl className="space-y-1 font-mono text-[11.5px]">
                      {Object.entries(result.forwardedHeaders).map(([k, v]) => (
                        <div key={k} className="flex gap-2">
                          <dt className="text-slate-500 shrink-0">{k}:</dt>
                          <dd className="text-slate-800 dark:text-slate-200 break-all">{v}</dd>
                        </div>
                      ))}
                    </dl>
                  )}
                </div>
                <div className="p-4 space-y-2">
                  <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                    HTTP-Antwort-Header
                  </div>
                  <dl className="space-y-1 font-mono text-[11.5px]">
                    {Object.entries(result.responseHeaders).map(([k, v]) => (
                      <div key={k} className="flex gap-2">
                        <dt className="text-slate-500 shrink-0">{k}:</dt>
                        <dd className="text-slate-800 dark:text-slate-200 break-all">{v}</dd>
                      </div>
                    ))}
                  </dl>
                </div>
              </div>
              {result.responseBodyPreview !== undefined && (
                <div className="p-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 space-y-2.5">
                  <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                    {result.outcome === 'default_page'
                      ? 'Ausgelieferte Default-Seite (isolierte Vorschau)'
                      : 'Ausgelieferter .well-known-Inhalt'}
                  </div>
                  {result.responseIsHtml ? (
                    <iframe
                      title="Default-Seite Vorschau im Routing-Tester"
                      sandbox=""
                      srcDoc={result.responseBodyPreview}
                      className="w-full h-64 bg-white border border-slate-200 dark:border-slate-800 rounded-lg"
                    />
                  ) : (
                    <pre className="p-3 font-mono text-[11.5px] bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-x-auto whitespace-pre-wrap break-words text-slate-800 dark:text-slate-200">
                      {result.responseBodyPreview || '(leerer Body)'}
                    </pre>
                  )}
                </div>
              )}
            </section>
          </div>
        </>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <section className="xl:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Admin-API Zugriff prüfen
              </h2>
              <Shield className="w-4 h-4 text-orange-700 dark:text-orange-400" />
            </div>

            <label className="block">
              <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                Admin-Konto
              </span>
              <select
                value={adminInput.userId}
                onChange={(e) => setAdminInput({ ...adminInput, userId: e.target.value })}
                className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              >
                {state.users.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.name} — {u.email}
                  </option>
                ))}
              </select>
            </label>

            <label className="block">
              <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                Simulierte Client-IP
              </span>
              <input
                type="text"
                value={adminInput.clientIp}
                onChange={(e) => setAdminInput({ ...adminInput, clientIp: e.target.value })}
                placeholder="10.8.0.15 oder 203.0.113.9"
                className="w-full px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              />
            </label>
          </section>

          <section className="xl:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Admin-Konto & IP-Prüfung (src/auth.rs)
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Reihenfolge: Globale Admin-IP → Admin-Konto aktiv → Konto-IP-Allowlist
                </p>
              </div>
              <div
                className={`font-mono text-sm font-bold tabular-nums ${
                  adminResult.allowed
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-red-700 dark:text-red-400'
                }`}
              >
                HTTP {adminResult.httpStatus} {adminResult.allowed ? 'Erlaubt' : 'Blockiert'}
              </div>
            </div>

            <ol className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {adminResult.stages.map((stage, i) => {
                const stageTone =
                  stage.status === 'pass'
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : stage.status === 'blocked'
                      ? 'text-red-700 dark:text-red-400'
                      : 'text-slate-500 dark:text-slate-400';

                return (
                  <li key={i} className="px-5 py-3.5 space-y-1">
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        {stage.step}
                      </span>
                      <span className={`font-mono ${stageTone}`}>{stage.module}</span>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                      {stage.detail}
                    </p>
                  </li>
                );
              })}
            </ol>
          </section>
        </div>
      )}
    </div>
  );
};

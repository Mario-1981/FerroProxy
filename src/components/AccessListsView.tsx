import React, { useState } from 'react';
import { ArrowDown, ArrowUp, Edit3, Plus, ShieldEllipsis, Trash2, X } from 'lucide-react';
import type {
  AccessAuthMode,
  AccessList,
  AccessSsoConfig,
  ProxyHost,
  SsoPreset,
} from '../types/proxy';

interface AccessListsViewProps {
  accessLists: AccessList[];
  hosts: ProxyHost[];
  onSave: (acl: AccessList) => void;
  onDelete: (id: string) => void;
}

const HEADER_NAME_RE = /^[A-Za-z0-9-]+$/;
const ENV_VAR_RE = /^[A-Z][A-Z0-9_]*$/;

const isValidHttpUrl = (value: string): boolean => {
  try {
    const u = new URL(value.trim());
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
};

const createForwardAuthPreset = (
  preset: 'authelia' | 'authentik' | 'oauth2_proxy'
): AccessSsoConfig => {
  if (preset === 'authentik') {
    return {
      preset: 'authentik',
      verifyUrl: 'http://authentik-server:9000/outpost.goauthentik.io/auth/nginx',
      signInUrl:
        'https://auth.meinedomain.de/outpost.goauthentik.io/start?rd=$scheme://$host$request_uri',
      copyHeaders: [
        'X-authentik-username',
        'X-authentik-email',
        'X-authentik-groups',
        'X-authentik-name',
      ],
      allowedUsers: [],
      stripIncomingHeaders: true,
    };
  }
  if (preset === 'oauth2_proxy') {
    return {
      preset: 'oauth2_proxy',
      verifyUrl: 'http://oauth2-proxy:4180/oauth2/auth',
      signInUrl: 'https://auth.meinedomain.de/oauth2/start?rd=$scheme://$host$request_uri',
      copyHeaders: ['X-Auth-Request-User', 'X-Auth-Request-Email', 'X-Auth-Request-Groups'],
      allowedUsers: [],
      stripIncomingHeaders: true,
    };
  }
  return {
    preset: 'authelia',
    verifyUrl: 'http://authelia:9091/api/authz/forward-auth',
    signInUrl: 'https://auth.meinedomain.de/?rd=$scheme://$host$request_uri',
    copyHeaders: ['Remote-User', 'Remote-Name', 'Remote-Email', 'Remote-Groups'],
    allowedUsers: [],
    stripIncomingHeaders: true,
  };
};

const createOidcPreset = (preset: 'keycloak' | 'authentik' | 'custom'): AccessSsoConfig => {
  if (preset === 'authentik') {
    return {
      preset: 'authentik',
      verifyUrl: '',
      signInUrl: '',
      issuerUrl: 'https://auth.meinedomain.de/application/o/ferroproxy/',
      clientId: 'ferroproxy',
      scopes: ['openid', 'profile', 'email'],
      callbackPath: '/_ferroproxy/oidc/callback',
      copyHeaders: ['Remote-User', 'Remote-Email', 'Remote-Groups'],
      allowedUsers: [],
      stripIncomingHeaders: true,
    };
  }
  if (preset === 'custom') {
    return {
      preset: 'custom',
      verifyUrl: '',
      signInUrl: '',
      issuerUrl: 'https://login.microsoftonline.com/<tenant-id>/v2.0',
      clientId: 'ferroproxy-app-id',
      scopes: ['openid', 'profile', 'email'],
      callbackPath: '/_ferroproxy/oidc/callback',
      copyHeaders: ['Remote-User', 'Remote-Email', 'Remote-Groups'],
      allowedUsers: [],
      stripIncomingHeaders: true,
    };
  }
  return {
    preset: 'keycloak',
    verifyUrl: '',
    signInUrl: '',
    issuerUrl: 'https://sso.meinedomain.de/realms/master',
    clientId: 'ferroproxy',
    scopes: ['openid', 'profile', 'email', 'groups'],
    callbackPath: '/_ferroproxy/oidc/callback',
    copyHeaders: ['Remote-User', 'Remote-Email', 'Remote-Groups'],
    allowedUsers: [],
    stripIncomingHeaders: true,
  };
};

const ssoPresetLabel = (preset?: SsoPreset): string => {
  switch (preset) {
    case 'authelia':
      return 'Authelia';
    case 'authentik':
      return 'Authentik';
    case 'oauth2_proxy':
      return 'oauth2-proxy';
    case 'keycloak':
      return 'Keycloak';
    default:
      return 'Benutzerdefiniert';
  }
};

const emptyAccessList = (): AccessList => ({
  id: `acl-${Date.now()}`,
  name: '',
  authMode: 'basic',
  satisfyAny: false,
  passAuth: false,
  clients: [
    { id: `c-${Date.now()}-1`, directive: 'allow', address: '192.168.1.0/24', comment: 'LAN' },
    { id: `c-${Date.now()}-2`, directive: 'deny', address: 'all', comment: 'Standard-Sperre' },
  ],
  authUsers: [],
  createdAt: new Date().toISOString().slice(0, 10),
});

export const AccessListsView: React.FC<AccessListsViewProps> = ({
  accessLists,
  hosts,
  onSave,
  onDelete,
}) => {
  const [editing, setEditing] = useState<AccessList | null>(null);
  const [oidcSecretDraft, setOidcSecretDraft] = useState('');
  const [clearStoredOidcSecret, setClearStoredOidcSecret] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const openEditor = (acl?: AccessList) => {
    setEditing(
      acl
        ? {
            ...acl,
            authMode: acl.authMode ?? (acl.authUsers.length > 0 ? 'basic' : 'none'),
            clients: acl.clients.map((c) => ({ ...c })),
            authUsers: acl.authUsers.map((u) => ({
              ...u,
              allowedIps: [...u.allowedIps],
              password: '',
            })),
            sso: acl.sso
              ? {
                  ...acl.sso,
                  copyHeaders: [...acl.sso.copyHeaders],
                  allowedUsers: [...acl.sso.allowedUsers],
                  scopes: acl.sso.scopes ? [...acl.sso.scopes] : undefined,
                }
              : undefined,
          }
        : emptyAccessList()
    );
    setOidcSecretDraft('');
    setClearStoredOidcSecret(false);
    setError(null);
  };

  const switchAuthMode = (nextMode: AccessAuthMode) => {
    if (!editing) return;
    setError(null);
    if (nextMode === 'forward_auth') {
      const keepExisting =
        editing.sso && editing.sso.verifyUrl ? editing.sso : createForwardAuthPreset('authelia');
      setEditing({ ...editing, authMode: nextMode, sso: keepExisting });
    } else if (nextMode === 'oidc') {
      const keepExisting =
        editing.sso && editing.sso.issuerUrl ? editing.sso : createOidcPreset('keycloak');
      setEditing({ ...editing, authMode: nextMode, sso: keepExisting });
    } else {
      setEditing({ ...editing, authMode: nextMode });
    }
  };

  const updateSso = (patch: Partial<AccessSsoConfig>) => {
    if (!editing) return;
    const base =
      editing.sso ??
      (editing.authMode === 'oidc'
        ? createOidcPreset('keycloak')
        : createForwardAuthPreset('authelia'));
    setEditing({ ...editing, sso: { ...base, ...patch } });
  };

  const moveRule = (index: number, delta: -1 | 1) => {
    if (!editing) return;
    const nextIdx = index + delta;
    if (nextIdx < 0 || nextIdx >= editing.clients.length) return;
    const list = [...editing.clients];
    const [moved] = list.splice(index, 1);
    list.splice(nextIdx, 0, moved);
    setEditing({ ...editing, clients: list });
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    if (!editing.name.trim()) {
      setError('Bitte einen Namen für die Zugriffsliste angeben.');
      return;
    }

    if (editing.authMode === 'forward_auth') {
      const sso = editing.sso;
      if (!sso || !isValidHttpUrl(sso.verifyUrl)) {
        setError('Bitte eine gültige Verify-URL (http:// oder https://) für Forward Auth angeben.');
        return;
      }
      if (!isValidHttpUrl(sso.signInUrl)) {
        setError('Bitte eine gültige Sign-In-Portal-URL (http:// oder https://) angeben.');
        return;
      }
      const badHeader = sso.copyHeaders.find((h) => !HEADER_NAME_RE.test(h));
      if (badHeader) {
        setError(`Ungültiger Header-Name „${badHeader}“ (nur Buchstaben, Ziffern und Bindestrich).`);
        return;
      }
    }

    if (editing.authMode === 'oidc') {
      const sso = editing.sso;
      if (!sso || !sso.issuerUrl || !isValidHttpUrl(sso.issuerUrl)) {
        setError('Bitte eine gültige OIDC Issuer-URL (https://...) angeben.');
        return;
      }
      if (!sso.clientId?.trim()) {
        setError('Bitte eine OIDC Client-ID angeben.');
        return;
      }
      if (sso.clientSecretEnv && !ENV_VAR_RE.test(sso.clientSecretEnv.trim())) {
        setError(
          'Die optionale Fallback-Umgebungsvariable darf nur Großbuchstaben, Ziffern und Unterstriche enthalten (z. B. FERROPROXY_OIDC_SECRET).'
        );
        return;
      }
      if (sso.callbackPath && !sso.callbackPath.trim().startsWith('/')) {
        setError('Der OIDC Callback-Pfad muss mit "/" beginnen.');
        return;
      }
      const badHeader = sso.copyHeaders.find((h) => !HEADER_NAME_RE.test(h));
      if (badHeader) {
        setError(`Ungültiger Header-Name „${badHeader}“ (nur Buchstaben, Ziffern und Bindestrich).`);
        return;
      }
    }

    const sanitizedSso =
      editing.authMode === 'forward_auth' || editing.authMode === 'oidc'
        ? editing.sso
          ? {
              ...editing.sso,
              verifyUrl: editing.sso.verifyUrl.trim(),
              signInUrl: editing.sso.signInUrl.trim(),
              issuerUrl: editing.sso.issuerUrl?.trim() || undefined,
              clientId: editing.sso.clientId?.trim() || undefined,
              clientSecretEnv: editing.sso.clientSecretEnv?.trim() || undefined,
              clientSecret:
                editing.authMode === 'oidc' && oidcSecretDraft.trim()
                  ? oidcSecretDraft.trim()
                  : undefined,
              clearClientSecret:
                editing.authMode === 'oidc' && clearStoredOidcSecret && !oidcSecretDraft.trim()
                  ? true
                  : undefined,
              callbackPath: editing.sso.callbackPath?.trim() || undefined,
              copyHeaders: editing.sso.copyHeaders.map((h) => h.trim()).filter(Boolean),
              allowedUsers: editing.sso.allowedUsers.map((u) => u.trim()).filter(Boolean),
              scopes: editing.sso.scopes?.map((s) => s.trim()).filter(Boolean),
            }
          : undefined
        : undefined;

    onSave({
      ...editing,
      clients: editing.clients.filter((c) => c.address.trim().length > 0),
      authUsers:
        editing.authMode === 'basic'
          ? editing.authUsers.filter((u) => u.username.trim().length > 0)
          : [],
      sso: sanitizedSso,
    });
    setOidcSecretDraft('');
    setClearStoredOidcSecret(false);
    setEditing(null);
  };

  const renderAuthSummary = (acl: AccessList) => {
    if (acl.authMode === 'forward_auth') {
      const allowedCount = acl.sso?.allowedUsers.length ?? 0;
      return (
        <div>
          <span className="font-medium text-slate-900 dark:text-slate-100">
            SSO Forward Auth ({ssoPresetLabel(acl.sso?.preset)})
          </span>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">
            {allowedCount > 0
              ? `${allowedCount} erlaubte SSO-Konten`
              : 'Alle authentifizierten SSO-Benutzer'}
            {acl.sso?.stripIncomingHeaders ? ' · Anti-Spoofing' : ''}
          </div>
        </div>
      );
    }
    if (acl.authMode === 'oidc') {
      const allowedCount = acl.sso?.allowedUsers.length ?? 0;
      return (
        <div>
          <span className="font-medium text-slate-900 dark:text-slate-100">
            SSO OIDC ({ssoPresetLabel(acl.sso?.preset)})
          </span>
          <div className="text-[11px] text-slate-500 dark:text-slate-400">
            Client: <span className="font-mono">{acl.sso?.clientId || '—'}</span>
            {acl.sso?.hasStoredClientSecret ? ' · Secret verschlüsselt' : ''}
            {allowedCount > 0 ? ` · ${allowedCount} erlaubte Konten` : ''}
          </div>
        </div>
      );
    }
    if (acl.authMode === 'none' || acl.authUsers.length === 0) {
      return <span className="text-slate-500 dark:text-slate-400">Nur IP-Ebene</span>;
    }
    const activeUsers = acl.authUsers.filter((u) => u.enabled).length;
    return (
      <div>
        <span className="font-medium text-slate-900 dark:text-slate-100">Basic Auth</span>
        <span className="tabular-nums text-slate-600 dark:text-slate-400">
          {' '}
          · {activeUsers}/{acl.authUsers.length} aktiv
        </span>
        {acl.authUsers.some((u) => u.allowedIps.length > 0) && (
          <div className="text-[11px] text-slate-500 dark:text-slate-400">
            inkl. Benutzer-IP-Bindung
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Zugriffskontrolle für Proxy-Hosts auf <strong>IP-Ebene</strong> (IPv4/IPv6 CIDR
          Allow/Deny) und <strong>Benutzerebene</strong> — wahlweise per{' '}
          <strong>Basic Auth (Argon2id)</strong>, <strong>SSO Forward Auth</strong> (Authelia,
          Authentik, oauth2-proxy) oder <strong>OpenID Connect (OIDC)</strong>.
        </p>
        <button
          onClick={() => openEditor()}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Plus className="w-4 h-4" />
          Zugriffsliste anlegen
        </button>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        {accessLists.length === 0 ? (
          <div className="py-16 px-6 text-center space-y-3">
            <ShieldEllipsis className="w-8 h-8 text-slate-400 mx-auto" />
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Keine Zugriffslisten vorhanden
            </div>
            <button
              onClick={() => openEditor()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-orange-700 hover:bg-orange-800 rounded-lg"
            >
              <Plus className="w-3.5 h-3.5" />
              Erste Zugriffsliste anlegen
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-5">Name</th>
                  <th className="py-3 px-4">IP-Ebene (CIDR Allow / Deny)</th>
                  <th className="py-3 px-4">Authentifizierung (Basic Auth / SSO)</th>
                  <th className="py-3 px-4">Modus</th>
                  <th className="py-3 px-4">Hosts</th>
                  <th className="py-3 px-5 text-right">Aktionen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                {accessLists.map((acl) => {
                  const usedBy = hosts.filter((h) => h.accessListId === acl.id).length;
                  return (
                    <tr
                      key={acl.id}
                      className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="py-3.5 px-5 font-medium text-slate-900 dark:text-slate-100">
                        {acl.name}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs text-slate-600 dark:text-slate-400">
                        {acl.clients.length === 0
                          ? 'Alle IPs erlaubt'
                          : acl.clients.map((c) => `${c.directive} ${c.address}`).join(', ')}
                      </td>
                      <td className="py-3.5 px-4 text-xs">{renderAuthSummary(acl)}</td>
                      <td className="py-3.5 px-4 text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {acl.satisfyAny ? 'Satisfy Any (IP ODER Auth)' : 'Satisfy All (IP UND Auth)'}
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-600 dark:text-slate-400 tabular-nums whitespace-nowrap">
                        {usedBy} {usedBy === 1 ? 'Host' : 'Hosts'}
                      </td>
                      <td className="py-3.5 px-5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <button
                            onClick={() => openEditor(acl)}
                            aria-label="Bearbeiten"
                            className="p-2 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
                          >
                            <Edit3 className="w-4 h-4" />
                          </button>
                          <button
                            onClick={() => onDelete(acl.id)}
                            aria-label="Löschen"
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

      {editing && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-[1px]">
          <form
            onSubmit={handleSubmit}
            className="w-full max-w-3xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden flex flex-col max-h-[92vh]"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Zugriffsliste (IP-Ebene, Basic Auth & SSO) bearbeiten
              </h2>
              <button type="button" onClick={() => setEditing(null)} className="p-1 text-slate-500">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="p-6 overflow-y-auto space-y-6 flex-1">
              {error && (
                <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/50 rounded-lg border border-red-200 dark:border-red-900">
                  {error}
                </div>
              )}

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Name der Zugriffsliste
                </span>
                <input
                  type="text"
                  value={editing.name}
                  onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                  placeholder="z. B. Authelia SSO Portal oder Internes Admin-Netz"
                  className="w-full px-3.5 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              {/* Auth Mode Selector */}
              <div className="space-y-2">
                <span className="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Authentifizierungs-Methode
                </span>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                  {(
                    [
                      ['none', 'Nur IP-Regeln', 'Kein Benutzer-Login'],
                      ['basic', 'Basic Auth', 'Argon2id + Benutzer-IP'],
                      ['forward_auth', 'SSO (Forward Auth)', 'Authelia / Authentik / oauth2'],
                      ['oidc', 'SSO (OIDC)', 'Keycloak / Authentik / Entra'],
                    ] as const
                  ).map(([modeKey, title, sub]) => {
                    const active = editing.authMode === modeKey;
                    return (
                      <button
                        key={modeKey}
                        type="button"
                        onClick={() => switchAuthMode(modeKey)}
                        className={`text-left p-3 rounded-lg border transition-colors ${
                          active
                            ? 'border-orange-600 bg-orange-50/70 dark:bg-orange-950/30 text-slate-900 dark:text-slate-100'
                            : 'border-slate-200 dark:border-slate-800 bg-slate-50/40 dark:bg-slate-950/40 text-slate-600 dark:text-slate-400 hover:border-slate-300 dark:hover:border-slate-700'
                        }`}
                      >
                        <div className="text-xs font-semibold">{title}</div>
                        <div className="text-[11px] opacity-80 mt-0.5">{sub}</div>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="flex flex-wrap gap-6">
                <label className="inline-flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editing.satisfyAny}
                    onChange={(e) => setEditing({ ...editing, satisfyAny: e.target.checked })}
                    className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                  />
                  Satisfy Any (IP-Regel ODER gültige Anmeldung genügt)
                </label>
                {editing.authMode === 'basic' && (
                  <label className="inline-flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={editing.passAuth}
                      onChange={(e) => setEditing({ ...editing, passAuth: e.target.checked })}
                      className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                    />
                    Authorization-Header an Upstream durchreichen
                  </label>
                )}
              </div>

              {/* 1. IP-Ebene */}
              <div className="space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                    1. IP-Ebene — IPv4/IPv6 CIDR-Regeln (First-Match von oben nach unten)
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      setEditing({
                        ...editing,
                        clients: [
                          ...editing.clients,
                          { id: `c-${Date.now()}`, directive: 'allow', address: '', comment: '' },
                        ],
                      })
                    }
                    className="text-xs font-medium text-orange-700 dark:text-orange-400 hover:underline"
                  >
                    + IP-Regel hinzufügen
                  </button>
                </div>
                {editing.clients.length === 0 ? (
                  <div className="text-xs text-slate-500 dark:text-slate-400 py-3 border border-dashed border-slate-200 dark:border-slate-800 rounded-lg text-center">
                    Keine IP-Einschränkung — alle Client-IPs werden zur Authentifizierung zugelassen.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {editing.clients.map((rule, idx) => (
                      <div key={rule.id} className="flex items-center gap-2">
                        <select
                          value={rule.directive}
                          onChange={(e) =>
                            setEditing({
                              ...editing,
                              clients: editing.clients.map((c) =>
                                c.id === rule.id
                                  ? { ...c, directive: e.target.value as 'allow' | 'deny' }
                                  : c
                              ),
                            })
                          }
                          className="w-24 px-2 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                        >
                          <option value="allow">allow</option>
                          <option value="deny">deny</option>
                        </select>
                        <input
                          type="text"
                          value={rule.address}
                          onChange={(e) =>
                            setEditing({
                              ...editing,
                              clients: editing.clients.map((c) =>
                                c.id === rule.id ? { ...c, address: e.target.value } : c
                              ),
                            })
                          }
                          placeholder="10.8.0.0/24, 2001:db8::/32 oder all"
                          className="flex-1 px-3 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                        />
                        <input
                          type="text"
                          value={rule.comment || ''}
                          onChange={(e) =>
                            setEditing({
                              ...editing,
                              clients: editing.clients.map((c) =>
                                c.id === rule.id ? { ...c, comment: e.target.value } : c
                              ),
                            })
                          }
                          placeholder="Kommentar (z. B. VPN)"
                          className="w-40 hidden sm:block px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                        />
                        <button
                          type="button"
                          onClick={() => moveRule(idx, -1)}
                          disabled={idx === 0}
                          aria-label="Nach oben"
                          className="p-1 text-slate-400 hover:text-slate-700 disabled:opacity-30"
                        >
                          <ArrowUp className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => moveRule(idx, 1)}
                          disabled={idx === editing.clients.length - 1}
                          aria-label="Nach unten"
                          className="p-1 text-slate-400 hover:text-slate-700 disabled:opacity-30"
                        >
                          <ArrowDown className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            setEditing({
                              ...editing,
                              clients: editing.clients.filter((c) => c.id !== rule.id),
                            })
                          }
                          className="p-1.5 text-slate-400 hover:text-red-600"
                          aria-label="IP-Regel entfernen"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* 2. Benutzerebene: Basic Auth */}
              {editing.authMode === 'basic' && (
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                      2. Benutzerebene — Proxy-Benutzer (Argon2id + optionale Benutzer-IP-Bindung)
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        setEditing({
                          ...editing,
                          authUsers: [
                            ...editing.authUsers,
                            {
                              id: `u-${Date.now()}`,
                              username: '',
                              passwordHash: '',
                              password: '',
                              enabled: true,
                              allowedIps: [],
                            },
                          ],
                        })
                      }
                      className="text-xs font-medium text-orange-700 dark:text-orange-400 hover:underline"
                    >
                      + Proxy-Benutzer hinzufügen
                    </button>
                  </div>
                  {editing.authUsers.length === 0 ? (
                    <div className="text-xs text-slate-500 dark:text-slate-400 py-4 border border-dashed border-slate-200 dark:border-slate-800 rounded-lg text-center">
                      Noch keine Basic-Auth-Benutzer angelegt.
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {editing.authUsers.map((user) => (
                        <div
                          key={user.id}
                          className="p-3 border border-slate-200 dark:border-slate-800 rounded-lg space-y-2.5"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <input
                              type="text"
                              value={user.username}
                              onChange={(e) =>
                                setEditing({
                                  ...editing,
                                  authUsers: editing.authUsers.map((u) =>
                                    u.id === user.id ? { ...u, username: e.target.value } : u
                                  ),
                                })
                              }
                              placeholder="Benutzername"
                              className="flex-1 min-w-[140px] px-3 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                            />
                            <input
                              type="password"
                              value={user.password || ''}
                              onChange={(e) =>
                                setEditing({
                                  ...editing,
                                  authUsers: editing.authUsers.map((u) =>
                                    u.id === user.id ? { ...u, password: e.target.value } : u
                                  ),
                                })
                              }
                              placeholder={
                                user.passwordHash
                                  ? 'Neues Passwort (leer = behalten)'
                                  : 'Passwort setzen'
                              }
                              className="flex-1 min-w-[160px] px-3 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                            />
                            <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300 px-1 cursor-pointer">
                              <input
                                type="checkbox"
                                checked={user.enabled}
                                onChange={(e) =>
                                  setEditing({
                                    ...editing,
                                    authUsers: editing.authUsers.map((u) =>
                                      u.id === user.id ? { ...u, enabled: e.target.checked } : u
                                    ),
                                  })
                                }
                                className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                              />
                              Aktiv
                            </label>
                            <button
                              type="button"
                              onClick={() =>
                                setEditing({
                                  ...editing,
                                  authUsers: editing.authUsers.filter((u) => u.id !== user.id),
                                })
                              }
                              className="p-1.5 text-slate-400 hover:text-red-600"
                              aria-label="Benutzer entfernen"
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          </div>

                          <input
                            type="text"
                            value={user.allowedIps.join(', ')}
                            onChange={(e) =>
                              setEditing({
                                ...editing,
                                authUsers: editing.authUsers.map((u) =>
                                  u.id === user.id
                                    ? {
                                        ...u,
                                        allowedIps: e.target.value
                                          .split(/[\s,;]+/)
                                          .map((s) => s.trim())
                                          .filter(Boolean),
                                      }
                                    : u
                                ),
                              })
                            }
                            placeholder="Optionale IP/CIDR-Bindung für diesen Benutzer (z. B. 10.8.0.0/24)"
                            className="w-full px-3 py-1.5 font-mono text-[11.5px] bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                          />
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* 2. Benutzerebene: SSO Forward Auth */}
              {editing.authMode === 'forward_auth' && editing.sso && (
                <div className="space-y-4 p-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-slate-50/50 dark:bg-slate-950/40">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                      2. SSO Forward Auth — Externes Auth-Gateway prüfen
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] text-slate-500 mr-1">Vorlage:</span>
                      {(
                        [
                          ['authelia', 'Authelia'],
                          ['authentik', 'Authentik Outpost'],
                          ['oauth2_proxy', 'oauth2-proxy'],
                        ] as const
                      ).map(([presetKey, label]) => (
                        <button
                          key={presetKey}
                          type="button"
                          onClick={() => updateSso(createForwardAuthPreset(presetKey))}
                          className={`px-2.5 py-1 text-[11px] font-medium rounded-md border transition-colors ${
                            editing.sso?.preset === presetKey
                              ? 'border-orange-600 bg-orange-50 dark:bg-orange-950/40 text-orange-800 dark:text-orange-300'
                              : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:border-slate-400'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    FerroProxy sendet vor jeder Upstream-Anfrage einen internen Subrequest an die
                    Verify-URL (inkl. Cookie & <code className="font-mono">X-Forwarded-*</code>). Bei
                    HTTP 200 werden die geprüften Identity-Header an das Backend übergeben; bei HTTP
                    401 folgt ein 302-Redirect zum SSO-Login.
                  </p>

                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Interne Verify-URL (Auth-Subrequest)
                    </span>
                    <input
                      type="text"
                      value={editing.sso.verifyUrl}
                      onChange={(e) => updateSso({ verifyUrl: e.target.value })}
                      placeholder="http://authelia:9091/api/authz/forward-auth"
                      className="w-full px-3 py-2 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                  </label>

                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Sign-In-Portal-URL (302 Redirect bei fehlender Session)
                    </span>
                    <input
                      type="text"
                      value={editing.sso.signInUrl}
                      onChange={(e) => updateSso({ signInUrl: e.target.value })}
                      placeholder="https://auth.meinedomain.de/?rd=$scheme://$host$request_uri"
                      className="w-full px-3 py-2 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                  </label>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <label className="block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Übernommene Identity-Header (kommagetrennt)
                      </span>
                      <input
                        type="text"
                        value={editing.sso.copyHeaders.join(', ')}
                        onChange={(e) =>
                          updateSso({
                            copyHeaders: e.target.value
                              .split(/[,;\s]+/)
                              .map((s) => s.trim())
                              .filter(Boolean),
                          })
                        }
                        placeholder="Remote-User, Remote-Email, Remote-Groups"
                        className="w-full px-3 py-2 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                      />
                    </label>
                    <label className="block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Erlaubte SSO-Benutzer / E-Mails (optional)
                      </span>
                      <input
                        type="text"
                        value={editing.sso.allowedUsers.join(', ')}
                        onChange={(e) =>
                          updateSso({
                            allowedUsers: e.target.value
                              .split(/[,;\s]+/)
                              .map((s) => s.trim())
                              .filter(Boolean),
                          })
                        }
                        placeholder="leer = alle authentifizierten Konten"
                        className="w-full px-3 py-2 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                      />
                    </label>
                  </div>

                  <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={editing.sso.stripIncomingHeaders}
                      onChange={(e) => updateSso({ stripIncomingHeaders: e.target.checked })}
                      className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                    />
                    Eingehende Identity-Header vom Client vor der Prüfung verwerfen (Header-Spoofing-Schutz)
                  </label>
                </div>
              )}

              {/* 2. Benutzerebene: SSO OIDC */}
              {editing.authMode === 'oidc' && editing.sso && (
                <div className="space-y-4 p-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-slate-50/50 dark:bg-slate-950/40">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                      2. SSO via OpenID Connect (OIDC Authorization Code Flow)
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] text-slate-500 mr-1">Vorlage:</span>
                      {(
                        [
                          ['keycloak', 'Keycloak'],
                          ['authentik', 'Authentik OIDC'],
                          ['custom', 'Microsoft Entra ID'],
                        ] as const
                      ).map(([presetKey, label]) => (
                        <button
                          key={presetKey}
                          type="button"
                          onClick={() => updateSso(createOidcPreset(presetKey))}
                          className={`px-2.5 py-1 text-[11px] font-medium rounded-md border transition-colors ${
                            editing.sso?.preset === presetKey
                              ? 'border-orange-600 bg-orange-50 dark:bg-orange-950/40 text-orange-800 dark:text-orange-300'
                              : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:border-slate-400'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      OIDC Issuer-URL (Discovery <code className="font-mono">/.well-known/openid-configuration</code>)
                    </span>
                    <input
                      type="text"
                      value={editing.sso.issuerUrl || ''}
                      onChange={(e) => updateSso({ issuerUrl: e.target.value })}
                      placeholder="https://sso.meinedomain.de/realms/master"
                      className="w-full px-3 py-2 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                  </label>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <label className="block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Client-ID
                      </span>
                      <input
                        type="text"
                        value={editing.sso.clientId || ''}
                        onChange={(e) => updateSso({ clientId: e.target.value })}
                        placeholder="ferroproxy"
                        className="w-full px-3 py-2 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                      />
                    </label>
                    <div className="block">
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                          Client-Secret (verschlüsselt gespeichert)
                        </span>
                        {editing.sso.hasStoredClientSecret && !clearStoredOidcSecret && (
                          <button
                            type="button"
                            onClick={() => {
                              setClearStoredOidcSecret(true);
                              setOidcSecretDraft('');
                            }}
                            className="text-[11px] text-red-600 dark:text-red-400 hover:underline"
                          >
                            Entfernen
                          </button>
                        )}
                      </div>
                      <input
                        type="password"
                        autoComplete="new-password"
                        value={oidcSecretDraft}
                        onChange={(e) => {
                          setOidcSecretDraft(e.target.value);
                          if (e.target.value.trim()) setClearStoredOidcSecret(false);
                        }}
                        placeholder={
                          editing.sso.hasStoredClientSecret && !clearStoredOidcSecret
                            ? '•••••••••••• (leer lassen zum Beibehalten)'
                            : 'Client-Secret aus Keycloak / Authentik / IdP'
                        }
                        className="w-full px-3 py-2 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                      />
                      <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                        {editing.sso.hasStoredClientSecret && !clearStoredOidcSecret
                          ? 'Aktuell AES-256-GCM verschlüsselt auf dem Server hinterlegt.'
                          : clearStoredOidcSecret
                            ? 'Gespeichertes Secret wird beim Speichern entfernt.'
                            : 'Wird serverseitig mit AES-256-GCM verschlüsselt abgelegt und nie im Klartext zurückgegeben.'}
                      </p>
                    </div>
                  </div>

                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Optional: Fallback-Umgebungsvariable (nur falls kein Secret oben hinterlegt)
                    </span>
                    <input
                      type="text"
                      value={editing.sso.clientSecretEnv || ''}
                      onChange={(e) => updateSso({ clientSecretEnv: e.target.value })}
                      placeholder="Leer lassen oder z. B. FERROPROXY_OIDC_SECRET"
                      className="w-full px-3 py-2 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                  </label>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <label className="block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Callback-Pfad
                      </span>
                      <input
                        type="text"
                        value={editing.sso.callbackPath || ''}
                        onChange={(e) => updateSso({ callbackPath: e.target.value })}
                        placeholder="/_ferroproxy/oidc/callback"
                        className="w-full px-3 py-2 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                      />
                    </label>
                    <label className="block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Scopes
                      </span>
                      <input
                        type="text"
                        value={(editing.sso.scopes ?? ['openid', 'profile', 'email']).join(' ')}
                        onChange={(e) =>
                          updateSso({
                            scopes: e.target.value
                              .split(/[\s,]+/)
                              .map((s) => s.trim())
                              .filter(Boolean),
                          })
                        }
                        placeholder="openid profile email groups"
                        className="w-full px-3 py-2 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                      />
                    </label>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <label className="block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Upstream Identity-Header
                      </span>
                      <input
                        type="text"
                        value={editing.sso.copyHeaders.join(', ')}
                        onChange={(e) =>
                          updateSso({
                            copyHeaders: e.target.value
                              .split(/[,;\s]+/)
                              .map((s) => s.trim())
                              .filter(Boolean),
                          })
                        }
                        placeholder="Remote-User, Remote-Email, Remote-Groups"
                        className="w-full px-3 py-2 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                      />
                    </label>
                    <label className="block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                        Erlaubte Benutzer / E-Mails (optional)
                      </span>
                      <input
                        type="text"
                        value={editing.sso.allowedUsers.join(', ')}
                        onChange={(e) =>
                          updateSso({
                            allowedUsers: e.target.value
                              .split(/[,;\s]+/)
                              .map((s) => s.trim())
                              .filter(Boolean),
                          })
                        }
                        placeholder="leer = alle authentifizierten Konten"
                        className="w-full px-3 py-2 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg"
                      />
                    </label>
                  </div>

                  <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={editing.sso.stripIncomingHeaders}
                      onChange={(e) => updateSso({ stripIncomingHeaders: e.target.checked })}
                      className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                    />
                    Eingehende Identity-Header vom Client vor der Prüfung verwerfen (Header-Spoofing-Schutz)
                  </label>

                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    Sicherheitshinweis: Das OIDC Client-Secret wird niemals in{' '}
                    <code className="font-mono">ferroproxy.toml</code> gespeichert, sondern zur
                    Laufzeit aus der angegebenen Umgebungsvariable (auch in{' '}
                    <code className="font-mono">docker-compose.yml</code> referenziert) gelesen.
                  </p>
                </div>
              )}
            </div>
            <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-3 bg-slate-50/60 dark:bg-slate-900">
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="px-4 py-2 text-sm font-medium text-slate-600 dark:text-slate-300"
              >
                Abbrechen
              </button>
              <button
                type="submit"
                className="px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 rounded-lg"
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

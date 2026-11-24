import React, { useState } from 'react';
import { Edit3, Plus, Shield, Trash2, Users, X } from 'lucide-react';
import type { AdminSecurityConfig, AdminUser } from '../types/proxy';

interface UsersAccessControlViewProps {
  users: AdminUser[];
  currentUser: AdminUser;
  adminSecurity: AdminSecurityConfig;
  clientIp: string;
  onSaveUser: (user: AdminUser & { password?: string }) => Promise<string | null>;
  onDeleteUser: (id: string) => Promise<string | null>;
  onSaveAdminSecurity: (sec: AdminSecurityConfig) => Promise<string | null>;
}

const emptyAdmin = (): AdminUser & { password: string } => ({
  id: `admin-${Date.now()}`,
  name: '',
  email: '',
  enabled: true,
  allowedIps: [],
  createdAt: new Date().toISOString().slice(0, 10),
  password: '',
});

export const UsersAccessControlView: React.FC<UsersAccessControlViewProps> = ({
  users,
  currentUser,
  adminSecurity,
  clientIp,
  onSaveUser,
  onDeleteUser,
  onSaveAdminSecurity,
}) => {
  const [tab, setTab] = useState<'admins' | 'ip-security'>('admins');
  const [editing, setEditing] = useState<(AdminUser & { password: string }) | null>(null);
  const [allowedIpsInput, setAllowedIpsInput] = useState('');
  const [modalError, setModalError] = useState<string | null>(null);

  // Admin IP Security local form state
  const [enforceIp, setEnforceIp] = useState(adminSecurity.enforceIpAllowlist);
  const [cidrList, setCidrList] = useState<string[]>(adminSecurity.allowedCidrs);
  const [newCidr, setNewCidr] = useState('');
  const [sessionTtl, setSessionTtl] = useState(adminSecurity.sessionTtlHours);
  const [originsText, setOriginsText] = useState(adminSecurity.allowedOrigins.join(', '));
  const [secError, setSecError] = useState<string | null>(null);

  const openEditor = (user?: AdminUser) => {
    const target = user
      ? {
          ...user,
          allowedIps: [...user.allowedIps],
          password: '',
        }
      : emptyAdmin();
    setEditing(target);
    setAllowedIpsInput(target.allowedIps.join(', '));
    setModalError(null);
  };

  const handleSaveUserSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    setModalError(null);
    const allowedIps = allowedIpsInput
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    const err = await onSaveUser({
      ...editing,
      allowedIps,
      password: editing.password.trim() || undefined,
    });
    if (err) {
      setModalError(err);
      return;
    }
    setEditing(null);
  };

  const addCidr = () => {
    const clean = newCidr.trim();
    if (!clean || cidrList.includes(clean)) return;
    setCidrList([...cidrList, clean]);
    setNewCidr('');
  };

  const handleSaveSecurity = async (e: React.FormEvent) => {
    e.preventDefault();
    setSecError(null);
    const allowedOrigins = originsText
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const err = await onSaveAdminSecurity({
      enforceIpAllowlist: enforceIp,
      allowedCidrs: cidrList,
      sessionTtlHours: sessionTtl,
      allowedOrigins,
    });
    if (err) setSecError(err);
  };

  return (
    <div className="space-y-5">
      {/* Sub-navigation tabs */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg w-fit">
          <button
            onClick={() => setTab('admins')}
            className={`inline-flex items-center gap-2 px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              tab === 'admins'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Users className="w-3.5 h-3.5" />
            Admin-Konten ({users.length})
          </button>
          <button
            onClick={() => setTab('ip-security')}
            className={`inline-flex items-center gap-2 px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              tab === 'ip-security'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Shield className="w-3.5 h-3.5" />
            Admin-IP-Ebene & Sitzungen
          </button>
        </div>

        {tab === 'admins' && (
          <button
            onClick={() => openEditor()}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-4 h-4" />
            Admin hinzufügen
          </button>
        )}
      </div>

      {tab === 'admins' && (
        <div className="space-y-4">
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Verwalten Sie einen oder mehrere gleichberechtigte Admin-Zugänge — ohne Gruppen oder
            komplexe Rollenmatrizen. Optional lässt sich jedes Admin-Konto zusätzlich auf bestimmte
            IP-Adressen oder CIDR-Netze einschränken.
          </p>

          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-3 px-5">Administrator</th>
                    <th className="py-3 px-4">IP-Einschränkung (Kontoebene)</th>
                    <th className="py-3 px-4">Erstellt / Letzter Login</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-5 text-right">Aktionen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                  {users.map((user) => {
                    const isSelf = user.id === currentUser.id;
                    return (
                      <tr
                        key={user.id}
                        className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                      >
                        <td className="py-3.5 px-5">
                          <div className="font-medium text-slate-900 dark:text-slate-100">
                            {user.name} {isSelf ? '(Sie)' : ''}
                          </div>
                          <div className="font-mono text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                            {user.email}
                          </div>
                        </td>
                        <td className="py-3.5 px-4 font-mono text-xs text-slate-600 dark:text-slate-400">
                          {user.allowedIps.length === 0
                            ? 'Alle (globale Admin-IP-Regel gilt)'
                            : user.allowedIps.join(', ')}
                        </td>
                        <td className="py-3.5 px-4 font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                          {user.createdAt}
                          {user.lastLoginAt ? ` · Login ${user.lastLoginAt}` : ''}
                        </td>
                        <td className="py-3.5 px-4 text-xs font-medium whitespace-nowrap">
                          <span
                            className={
                              user.enabled
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-red-700 dark:text-red-400'
                            }
                          >
                            {user.enabled ? 'Aktiv' : 'Deaktiviert'}
                          </span>
                        </td>
                        <td className="py-3.5 px-5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            <button
                              onClick={() => openEditor(user)}
                              aria-label={`${user.email} bearbeiten`}
                              className="p-2 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
                            >
                              <Edit3 className="w-4 h-4" />
                            </button>
                            {!isSelf && (
                              <button
                                onClick={() => void onDeleteUser(user.id)}
                                aria-label={`${user.email} löschen`}
                                className="p-2 text-slate-500 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-md"
                              >
                                <Trash2 className="w-4 h-4" />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === 'ip-security' && (
        <form
          onSubmit={handleSaveSecurity}
          className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6 max-w-3xl"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Globale IP-Zugriffskontrolle für die Admin-API (:81)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Erzwingt vor jeder Authentifizierung eine IPv4/IPv6-CIDR-Prüfung (sowohl im
              laufenden Server als auch in <code className="font-mono">src/auth.rs</code>). Ihre
              aktuell erkannte IP ist{' '}
              <code className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                {clientIp}
              </code>
              .
            </p>
          </div>

          {secError && (
            <div className="p-3 text-xs font-medium text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 rounded-lg">
              {secError}
            </div>
          )}

          <label className="flex items-start gap-3 p-3.5 border border-slate-200 dark:border-slate-800 rounded-lg cursor-pointer">
            <input
              type="checkbox"
              checked={enforceIp}
              onChange={(e) => setEnforceIp(e.target.checked)}
              className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
            />
            <span>
              <span className="block text-sm font-medium text-slate-900 dark:text-slate-100">
                Globale Admin-IP-Allowlist erzwingen
              </span>
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                Blockiert Anmeldungen und API-Aufrufe von nicht gelisteten IP-Bereichen mit HTTP 403.
              </span>
            </span>
          </label>

          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                Erlaubte Admin-CIDR-Blöcke
              </span>
              {!cidrList.includes(`${clientIp}/32`) && (
                <button
                  type="button"
                  onClick={() => setCidrList([`${clientIp}/32`, ...cidrList])}
                  className="text-xs font-medium text-orange-700 dark:text-orange-400 hover:underline"
                >
                  + Aktuelle IP ({clientIp}/32) hinzufügen
                </button>
              )}
            </div>

            <div className="flex gap-2">
              <input
                type="text"
                value={newCidr}
                onChange={(e) => setNewCidr(e.target.value)}
                placeholder="z. B. 10.8.0.0/24 oder 2001:db8::/32"
                className="flex-1 px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              />
              <button
                type="button"
                onClick={addCidr}
                className="px-3.5 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-slate-700 hover:bg-slate-800 rounded-lg whitespace-nowrap"
              >
                Hinzufügen
              </button>
            </div>

            <ul className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
              {cidrList.map((cidr) => (
                <li
                  key={cidr}
                  className="px-3.5 py-2.5 flex items-center justify-between font-mono text-xs"
                >
                  <span className="text-slate-800 dark:text-slate-200">{cidr}</span>
                  <button
                    type="button"
                    onClick={() => setCidrList(cidrList.filter((c) => c !== cidr))}
                    className="text-slate-400 hover:text-red-600 font-sans"
                  >
                    Entfernen
                  </button>
                </li>
              ))}
            </ul>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label className="block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                JWT-Sitzungsdauer (Stunden)
              </span>
              <input
                type="number"
                min={1}
                max={168}
                value={sessionTtl}
                onChange={(e) => setSessionTtl(Number(e.target.value) || 12)}
                className="w-full px-3 py-2 font-mono text-sm tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              />
            </label>

            <label className="block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Erlaubte CORS-Origins (Rust Admin-API)
              </span>
              <input
                type="text"
                value={originsText}
                onChange={(e) => setOriginsText(e.target.value)}
                placeholder="https://proxy.meinedomain.de"
                className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              />
            </label>
          </div>

          <div className="flex justify-end pt-2">
            <button
              type="submit"
              className="px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors"
            >
              Sicherheitseinstellungen speichern
            </button>
          </div>
        </form>
      )}

      {/* Admin Editor Modal */}
      {editing && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-[1px]">
          <form
            onSubmit={handleSaveUserSubmit}
            className="w-full max-w-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden flex flex-col max-h-[90vh]"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                {users.some((u) => u.id === editing.id)
                  ? 'Admin-Konto bearbeiten'
                  : 'Neues Admin-Konto anlegen'}
              </h2>
              <button type="button" onClick={() => setEditing(null)} className="p-1 text-slate-500">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto space-y-4 flex-1">
              {modalError && (
                <div className="p-3 text-xs font-medium text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 rounded-lg">
                  {modalError}
                </div>
              )}

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Name
                </span>
                <input
                  type="text"
                  required
                  value={editing.name}
                  onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                  placeholder="z. B. Max Mustermann"
                  className="w-full px-3.5 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  E-Mail (Login)
                </span>
                <input
                  type="email"
                  required
                  value={editing.email}
                  onChange={(e) => setEditing({ ...editing, email: e.target.value })}
                  placeholder="admin2@meinedomain.de"
                  className="w-full px-3.5 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Passwort{' '}
                  {users.some((u) => u.id === editing.id)
                    ? '(leer lassen = unverändert)'
                    : '(mind. 8 Zeichen)'}
                </span>
                <input
                  type="password"
                  value={editing.password}
                  onChange={(e) => setEditing({ ...editing, password: e.target.value })}
                  placeholder="••••••••••••"
                  className="w-full px-3.5 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Optionale IP / CIDR-Freigaben für dieses Konto (leer = uneingeschränkt)
                </span>
                <input
                  type="text"
                  value={allowedIpsInput}
                  onChange={(e) => setAllowedIpsInput(e.target.value)}
                  placeholder="10.8.0.0/24, 192.168.10.0/24"
                  className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="inline-flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300 cursor-pointer pt-1">
                <input
                  type="checkbox"
                  checked={editing.enabled}
                  disabled={editing.id === currentUser.id}
                  onChange={(e) => setEditing({ ...editing, enabled: e.target.checked })}
                  className="rounded border-slate-300 text-orange-700 focus:ring-orange-600 disabled:opacity-50"
                />
                Admin-Konto aktiv (Anmeldung erlaubt)
              </label>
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

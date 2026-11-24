import React, { useState } from 'react';
import { Lock, Moon, Shield, Sun, UserPlus } from 'lucide-react';
import type { AdminUser, ProxyState } from '../types/proxy';

interface LoginViewProps {
  needsBootstrap: boolean;
  clientIp: string;
  enforceIpAllowlist: boolean;
  darkMode: boolean;
  onToggleDark: () => void;
  onAuthenticated: (payload: {
    token: string;
    user: AdminUser;
    clientIp: string;
    state: ProxyState;
  }) => void;
}

export const LoginView: React.FC<LoginViewProps> = ({
  needsBootstrap,
  clientIp,
  enforceIpAllowlist,
  darkMode,
  onToggleDark,
  onAuthenticated,
}) => {
  const [name, setName] = useState('Administrator');
  const [email, setEmail] = useState('admin@meinedomain.de');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [allowedIpsInput, setAllowedIpsInput] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (needsBootstrap) {
      if (password.length < 8) {
        setError('Das Passwort muss mindestens 8 Zeichen lang sein.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Die eingegebenen Passwörter stimmen nicht überein.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const endpoint = needsBootstrap ? '/api/v1/auth/bootstrap' : '/api/v1/auth/login';
      const body = needsBootstrap
        ? {
            name: name.trim(),
            email: email.trim(),
            password,
            allowedIps: allowedIpsInput
              .split(/[\s,;]+/)
              .map((s) => s.trim())
              .filter(Boolean),
          }
        : { email: email.trim(), password };

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = (await res.json()) as {
        token?: string;
        user?: AdminUser;
        clientIp?: string;
        state?: ProxyState;
        error?: string;
      };

      if (!res.ok || !data.token || !data.user || !data.state) {
        setError(data.error || 'Anmeldung fehlgeschlagen.');
        return;
      }

      onAuthenticated({
        token: data.token,
        user: data.user,
        clientIp: data.clientIp || clientIp,
        state: data.state,
      });
    } catch {
      setError('Verbindung zum FerroProxy-Server fehlgeschlagen.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col">
      {/* Top Bar */}
      <header className="h-16 px-6 sm:px-10 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="flex items-center gap-2.5">
          <svg width="28" height="28" viewBox="0 0 28 28" fill="none" aria-hidden="true">
            <rect width="28" height="28" rx="6" className="fill-orange-700 dark:fill-orange-600" />
            <path
              d="M8 9.5H20M8 14H16.5M8 18.5H13"
              stroke="white"
              strokeWidth="2.2"
              strokeLinecap="round"
            />
            <circle cx="19" cy="18.5" r="2.2" fill="white" />
          </svg>
          <span className="font-display font-bold text-base tracking-tight whitespace-nowrap">
            FerroProxy
          </span>
        </div>

        <button
          onClick={onToggleDark}
          aria-label={darkMode ? 'Helles Design aktivieren' : 'Dunkles Design aktivieren'}
          className="p-2 text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg transition-colors"
        >
          {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
        </button>
      </header>

      {/* Main Split Layout */}
      <main className="flex-1 flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-12 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          {/* Left Context Column */}
          <div className="lg:col-span-5 p-8 bg-slate-50/70 dark:bg-slate-950/50 border-b lg:border-b-0 lg:border-r border-slate-200 dark:border-slate-800 flex flex-col justify-between gap-8">
            <div className="space-y-4">
              <div className="inline-flex items-center gap-2 text-xs font-semibold text-orange-700 dark:text-orange-400">
                <Shield className="w-4 h-4" />
                <span>Benutzer- & IP-Zugriffskontrolle</span>
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                {needsBootstrap
                  ? 'Administrator-Konto einrichten'
                  : 'Anmeldung am Proxy Manager'}
              </h1>
              <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                {needsBootstrap
                  ? 'Erstellen Sie das erste Administrator-Konto. Das Passwort wird serverseitig mit Salt gehasht und schützt ab sofort alle Admin-Routen sowie den Rust-Konfigurationsexport.'
                  : 'Melden Sie sich mit Ihrem FerroProxy-Admin-Konto an. Jede Anfrage wird serverseitig anhand Ihres Kontos und der hinterlegten IP/CIDR-Regeln geprüft.'}
              </p>
            </div>

            <dl className="space-y-2.5 text-xs border-t border-slate-200 dark:border-slate-800 pt-5">
              <div className="flex items-center justify-between gap-2">
                <dt className="text-slate-500 dark:text-slate-400">Erkannte Client-IP</dt>
                <dd className="font-mono font-medium text-slate-800 dark:text-slate-200 tabular-nums">
                  {clientIp}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-slate-500 dark:text-slate-400">Globale IP-Allowlist</dt>
                <dd className="font-medium text-slate-800 dark:text-slate-200">
                  {enforceIpAllowlist ? 'Aktiv' : 'Deaktiviert'}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt className="text-slate-500 dark:text-slate-400">Sitzungsschutz</dt>
                <dd className="font-mono text-slate-700 dark:text-slate-300">
                  Bearer HS256 · scrypt / Argon2id
                </dd>
              </div>
            </dl>
          </div>

          {/* Right Form Column */}
          <form onSubmit={handleSubmit} className="lg:col-span-7 p-8 space-y-5">
            <div>
              <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                {needsBootstrap ? 'Ersteinrichtung abschließen' : 'Zugangsdaten eingeben'}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                {needsBootstrap
                  ? 'Nach dem Anlegen wird der Einrichtungs-Endpunkt automatisch gesperrt.'
                  : 'Weitere Admin-Konten und IP-Regeln können nach der Anmeldung verwaltet werden.'}
              </p>
            </div>

            {error && (
              <div
                role="alert"
                className="p-3 text-xs font-medium text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 rounded-lg"
              >
                {error}
              </div>
            )}

            {needsBootstrap && (
              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Name des Administrators
                </span>
                <input
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="w-full px-3.5 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                />
              </label>
            )}

            <label className="block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                E-Mail-Adresse
              </span>
              <input
                type="email"
                required
                autoComplete="username"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@meinedomain.de"
                className="w-full px-3.5 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
              />
            </label>

            <label className="block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Passwort {needsBootstrap ? '(mind. 8 Zeichen)' : ''}
              </span>
              <input
                type="password"
                required
                minLength={needsBootstrap ? 8 : 1}
                autoComplete={needsBootstrap ? 'new-password' : 'current-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full px-3.5 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
              />
            </label>

            {needsBootstrap && (
              <>
                <label className="block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Passwort bestätigen
                  </span>
                  <input
                    type="password"
                    required
                    minLength={8}
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full px-3.5 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                  />
                </label>

                <label className="block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Optionale IP/CIDR-Einschränkung für dieses Konto (leer = alle IPs)
                  </span>
                  <input
                    type="text"
                    value={allowedIpsInput}
                    onChange={(e) => setAllowedIpsInput(e.target.value)}
                    placeholder={`z. B. ${clientIp}/32, 10.8.0.0/24`}
                    className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                  />
                </label>
              </>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 disabled:opacity-60 rounded-lg transition-colors"
            >
              {needsBootstrap ? <UserPlus className="w-4 h-4" /> : <Lock className="w-4 h-4" />}
              {submitting
                ? 'Wird geprüft…'
                : needsBootstrap
                  ? 'Administrator anlegen & anmelden'
                  : 'Anmelden'}
            </button>
          </form>
        </div>
      </main>
    </div>
  );
};

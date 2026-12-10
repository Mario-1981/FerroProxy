import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowLeft,
  Globe,
  KeyRound,
  Lock,
  Moon,
  Shield,
  Smartphone,
  Sun,
  UserPlus,
} from 'lucide-react';
import type { AdminUser, ProxyState } from '../types/proxy';
import { PWAInstallButton } from './PWAInstallButton';
import {
  authenticateSecurityKey,
  isWebAuthnSupported,
  mapWebAuthnError,
  type WebAuthnAuthenticationOptionsJSON,
} from '../utils/webauthn';

interface LoginViewProps {
  needsBootstrap: boolean;
  clientIp: string;
  enforceIpAllowlist: boolean;
  ssoStatus: { enabled: boolean; providerName: string };
  darkMode: boolean;
  onToggleDark: () => void;
  onAuthenticated: (payload: {
    token: string;
    user: AdminUser;
    clientIp: string;
    twoFaEmergencyDisabled?: boolean;
    requires2faSetup?: boolean;
    state: ProxyState;
  }) => void;
  onSsoComplete: () => void;
}

interface Pending2faState {
  challengeToken: string;
  user: { id: string; name: string; email: string };
  methods: {
    totp: boolean;
    webauthn: boolean;
    backupCodesRemaining: number;
  };
  webauthnOptions: WebAuthnAuthenticationOptionsJSON | null;
}

export const LoginView: React.FC<LoginViewProps> = ({
  needsBootstrap,
  clientIp,
  enforceIpAllowlist,
  ssoStatus,
  darkMode,
  onToggleDark,
  onAuthenticated,
  onSsoComplete,
}) => {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [allowedIpsInput, setAllowedIpsInput] = useState('');
  const [rememberMe, setRememberMe] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [ssoBusy, setSsoBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ssoPopupRef = useRef<Window | null>(null);

  // Schritt 2: 2FA-Challenge (Authenticator-App / USB-Key)
  const [pending2fa, setPending2fa] = useState<Pending2faState | null>(null);
  const [active2faTab, setActive2faTab] = useState<'totp' | 'webauthn'>('totp');
  const [totpCode, setTotpCode] = useState('');
  const [verifyingKey, setVerifyingKey] = useState(false);

  // Fehler aus direkter SSO-Weiterleitung (?sso_error=...) anzeigen und aus URL entfernen
  useEffect(() => {
    try {
      const url = new URL(window.location.href);
      const ssoErr = url.searchParams.get('sso_error');
      if (ssoErr) {
        setError(ssoErr);
        url.searchParams.delete('sso_error');
        window.history.replaceState({}, '', url.pathname + url.search + url.hash);
      }
    } catch {
      // ignore
    }
  }, []);

  // Popup-Rückmeldung (strict same-origin) für Iframe-Umgebungen
  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      if (ssoPopupRef.current && event.source !== ssoPopupRef.current) return;
      const data = event.data as { type?: string; error?: string } | null;
      if (!data || typeof data !== 'object') return;
      if (data.type === 'FERROPROXY_SSO_SUCCESS') {
        ssoPopupRef.current = null;
        setSsoBusy(false);
        setError(null);
        onSsoComplete();
      } else if (data.type === 'FERROPROXY_SSO_ERROR') {
        ssoPopupRef.current = null;
        setSsoBusy(false);
        setError(data.error || 'SSO-Anmeldung fehlgeschlagen.');
      }
    };
    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, [onSsoComplete]);

  const handleSsoLogin = async () => {
    setError(null);
    setSsoBusy(true);
    try {
      const res = await fetch(`/api/v1/auth/sso/url?rememberMe=${rememberMe ? '1' : '0'}`, {
        credentials: 'same-origin',
        headers: { 'X-Requested-With': 'FerroProxy' },
      });
      const data = (await res.json()) as { url?: string; error?: string };
      if (!res.ok || !data.url) {
        setError(data.error || 'SSO-Anmeldung konnte nicht gestartet werden.');
        setSsoBusy(false);
        return;
      }

      const inIframe = (() => {
        try {
          return window.self !== window.top;
        } catch {
          return true;
        }
      })();

      if (inIframe) {
        const popup = window.open(
          data.url,
          'ferroproxy_admin_sso',
          'width=560,height=720,resizable=yes,scrollbars=yes'
        );
        if (!popup) {
          setError('Popup wurde vom Browser blockiert. Bitte Popups für diese Seite zulassen.');
          setSsoBusy(false);
          return;
        }
        ssoPopupRef.current = popup;
        const timer = window.setInterval(() => {
          if (popup.closed) {
            window.clearInterval(timer);
            if (ssoPopupRef.current === popup) {
              ssoPopupRef.current = null;
              setSsoBusy(false);
              onSsoComplete();
            }
          }
        }, 500);
      } else {
        window.location.assign(data.url);
      }
    } catch {
      setError('Verbindung zum FerroProxy-Server fehlgeschlagen.');
      setSsoBusy(false);
    }
  };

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
            rememberMe,
            allowedIps: allowedIpsInput
              .split(/[\s,;]+/)
              .map((s) => s.trim())
              .filter(Boolean),
          }
        : { email: email.trim(), password, rememberMe };

      const res = await fetch(endpoint, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'FerroProxy',
        },
        body: JSON.stringify(body),
      });
      const data = (await res.json()) as {
        requires2fa?: boolean;
        challengeToken?: string;
        methods?: { totp: boolean; webauthn: boolean; backupCodesRemaining: number };
        webauthnOptions?: WebAuthnAuthenticationOptionsJSON | null;
        token?: string;
        user?: AdminUser;
        clientIp?: string;
        twoFaEmergencyDisabled?: boolean;
        requires2faSetup?: boolean;
        state?: ProxyState;
        error?: string;
      };

      if (!res.ok) {
        setError(data.error || 'Anmeldung fehlgeschlagen.');
        return;
      }

      if (data.requires2fa && data.challengeToken && data.user && data.methods) {
        setPending2fa({
          challengeToken: data.challengeToken,
          user: { id: data.user.id, name: data.user.name, email: data.user.email },
          methods: data.methods,
          webauthnOptions: data.webauthnOptions || null,
        });
        setActive2faTab(data.methods.webauthn && !data.methods.totp ? 'webauthn' : 'totp');
        setTotpCode('');
        setPassword('');
        return;
      }

      if (!data.token || !data.user || !data.state) {
        setError(data.error || 'Anmeldung fehlgeschlagen.');
        return;
      }

      onAuthenticated({
        token: data.token,
        user: data.user,
        clientIp: data.clientIp || clientIp,
        twoFaEmergencyDisabled: Boolean(data.twoFaEmergencyDisabled),
        requires2faSetup: Boolean(data.requires2faSetup),
        state: data.state,
      });
    } catch {
      setError('Verbindung zum FerroProxy-Server fehlgeschlagen.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerifyTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pending2fa) return;
    setError(null);
    setSubmitting(true);
    try {
      const res = await fetch('/api/v1/auth/2fa/verify-totp', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'FerroProxy',
        },
        body: JSON.stringify({
          challengeToken: pending2fa.challengeToken,
          code: totpCode.trim(),
          rememberMe,
        }),
      });
      const data = (await res.json()) as {
        token?: string;
        user?: AdminUser;
        clientIp?: string;
        state?: ProxyState;
        error?: string;
      };
      if (!res.ok || !data.token || !data.user || !data.state) {
        setError(data.error || '2FA-Code ungültig.');
        return;
      }
      onAuthenticated({
        token: data.token,
        user: data.user,
        clientIp: data.clientIp || clientIp,
        state: data.state,
      });
    } catch {
      setError('Verbindung zum Server fehlgeschlagen.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerifyWebAuthn = async () => {
    if (!pending2fa || !pending2fa.webauthnOptions) return;
    setError(null);
    setVerifyingKey(true);
    try {
      const assertion = await authenticateSecurityKey(pending2fa.webauthnOptions);
      const res = await fetch('/api/v1/auth/2fa/verify-webauthn', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'FerroProxy',
        },
        body: JSON.stringify({
          challengeToken: pending2fa.challengeToken,
          credential: assertion,
          rememberMe,
        }),
      });
      const data = (await res.json()) as {
        token?: string;
        user?: AdminUser;
        clientIp?: string;
        state?: ProxyState;
        error?: string;
      };
      if (!res.ok || !data.token || !data.user || !data.state) {
        setError(data.error || 'USB-Sicherheitsschlüssel wurde abgewiesen.');
        return;
      }
      onAuthenticated({
        token: data.token,
        user: data.user,
        clientIp: data.clientIp || clientIp,
        state: data.state,
      });
    } catch (err) {
      setError(mapWebAuthnError(err));
    } finally {
      setVerifyingKey(false);
    }
  };

  const cancel2fa = () => {
    setPending2fa(null);
    setTotpCode('');
    setError(null);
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

        <div className="flex items-center gap-2">
          <PWAInstallButton />
          <button
            onClick={onToggleDark}
            aria-label={darkMode ? 'Helles Design aktivieren' : 'Dunkles Design aktivieren'}
            className="p-2 text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg transition-colors"
          >
            {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        </div>
      </header>

      {/* Main Split Layout */}
      <main className="flex-1 flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-12 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          {/* Left Context Column */}
          <div className="lg:col-span-5 p-8 bg-slate-50/70 dark:bg-slate-950/50 border-b lg:border-b-0 lg:border-r border-slate-200 dark:border-slate-800 flex flex-col justify-between gap-8">
            <div className="space-y-4">
              <div className="inline-flex items-center gap-2 text-xs font-semibold text-orange-700 dark:text-orange-400">
                <Shield className="w-4 h-4" />
                <span>
                  {pending2fa
                    ? 'Zwei-Faktor-Authentifizierung'
                    : 'Benutzer-, 2FA- & IP-Zugriffskontrolle'}
                </span>
              </div>
              <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                {pending2fa
                  ? 'Zweiten Faktor bestätigen'
                  : needsBootstrap
                    ? 'Administrator-Konto einrichten'
                    : 'Anmeldung am Proxy Manager'}
              </h1>
              <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                {pending2fa
                  ? `Passwort für „${pending2fa.user.email}“ wurde bestätigt. Schließen Sie die Anmeldung per Authenticator-App (TOTP) oder USB-Sicherheitsschlüssel (FIDO2) ab.`
                  : needsBootstrap
                    ? 'Erstellen Sie das Administrator-Konto für FerroProxy. Das Passwort wird serverseitig mit Salt gehasht. Nach dem Login können Sie direkt eine Authenticator-App und USB-Sicherheitsschlüssel aktivieren.'
                    : 'Melden Sie sich mit Ihrem FerroProxy-Admin-Konto an. Jede Anfrage wird serverseitig anhand Ihres Kontos, optionaler 2FA und der IP/CIDR-Regeln geprüft.'}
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
                <dt className="text-slate-500 dark:text-slate-400">2FA-Verfahren</dt>
                <dd className="font-mono text-slate-700 dark:text-slate-300">
                  TOTP (RFC 6238) · FIDO2 USB
                </dd>
              </div>
            </dl>
          </div>

          {/* Right Form Column */}
          {pending2fa ? (
            <div className="lg:col-span-7 p-8 space-y-5">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                    Zwei-Faktor-Prüfung
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                    Konto: <span className="font-mono">{pending2fa.user.email}</span>
                  </p>
                </div>
                <button
                  type="button"
                  onClick={cancel2fa}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  Zurück
                </button>
              </div>

              {pending2fa.methods.totp && pending2fa.methods.webauthn && (
                <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg">
                  <button
                    type="button"
                    onClick={() => {
                      setActive2faTab('totp');
                      setError(null);
                    }}
                    className={`flex-1 inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium rounded-md transition-colors ${
                      active2faTab === 'totp'
                        ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    <Smartphone className="w-3.5 h-3.5" />
                    Authenticator-App
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setActive2faTab('webauthn');
                      setError(null);
                    }}
                    className={`flex-1 inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium rounded-md transition-colors ${
                      active2faTab === 'webauthn'
                        ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    USB-Sicherheitsschlüssel
                  </button>
                </div>
              )}

              {error && (
                <div
                  role="alert"
                  className="p-3 text-xs font-medium text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 rounded-lg"
                >
                  {error}
                </div>
              )}

              {active2faTab === 'totp' && pending2fa.methods.totp && (
                <form onSubmit={handleVerifyTotp} className="space-y-4">
                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      6-stelliger Einmalcode (oder 8-stelliger Backup-Code)
                    </span>
                    <input
                      type="text"
                      required
                      autoFocus
                      autoComplete="one-time-code"
                      inputMode="text"
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value)}
                      placeholder="123 456 oder XXXX-XXXX"
                      className="w-full px-3.5 py-2.5 font-mono text-base tracking-widest text-center bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-orange-600"
                    />
                  </label>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Öffnen Sie Ihre Authenticator-App (z. B. Aegis, 2FAS, Bitwarden, Google
                    Authenticator) oder verwenden Sie einen Ihrer {pending2fa.methods.backupCodesRemaining}{' '}
                    verbleibenden Backup-Codes.
                  </p>
                  <button
                    type="submit"
                    disabled={submitting || totpCode.trim().length < 6}
                    className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 disabled:opacity-60 rounded-lg transition-colors"
                  >
                    <Smartphone className="w-4 h-4" />
                    {submitting ? 'Code wird geprüft…' : 'Code bestätigen & anmelden'}
                  </button>
                </form>
              )}

              {active2faTab === 'webauthn' && pending2fa.methods.webauthn && (
                <div className="space-y-4">
                  <div className="p-5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-center space-y-2.5">
                    <div className="w-11 h-11 mx-auto rounded-lg bg-orange-100 dark:bg-orange-950/60 text-orange-700 dark:text-orange-400 flex items-center justify-center">
                      <KeyRound className="w-5 h-5" />
                    </div>
                    <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                      USB-Sicherheitsschlüssel (FIDO2 / WebAuthn)
                    </p>
                    <p className="text-xs text-slate-500 dark:text-slate-400 max-w-sm mx-auto">
                      Stecken Sie Ihren YubiKey, Nitrokey, SoloKey oder Titan Key ein und klicken
                      Sie unten auf prüfen. Berühren Sie den Schlüssel, sobald er blinkt.
                    </p>
                  </div>

                  {!isWebAuthnSupported() && (
                    <p className="text-xs text-amber-700 dark:text-amber-400">
                      Dieser Browser unterstützt keine WebAuthn-Sicherheitsschlüssel.
                    </p>
                  )}

                  <button
                    type="button"
                    disabled={verifyingKey || !isWebAuthnSupported()}
                    onClick={() => void handleVerifyWebAuthn()}
                    className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 disabled:opacity-60 rounded-lg transition-colors"
                  >
                    <KeyRound className="w-4 h-4" />
                    {verifyingKey
                      ? 'Warte auf USB-Sicherheitsschlüssel…'
                      : 'USB-Sicherheitsschlüssel jetzt prüfen'}
                  </button>
                </div>
              )}
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="lg:col-span-7 p-8 space-y-5">
              <div>
                <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                  {needsBootstrap ? 'Ersteinrichtung abschließen' : 'Zugangsdaten eingeben'}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  {needsBootstrap
                    ? 'Nach dem Anlegen wird der Einrichtungs-Endpunkt automatisch gesperrt.'
                    : 'Zugangsdaten, 2FA (App & USB-Key) und IP-Regeln können nach der Anmeldung verwaltet werden.'}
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

              {!needsBootstrap && ssoStatus.enabled && (
                <div className="space-y-4">
                  <button
                    type="button"
                    disabled={ssoBusy || submitting}
                    onClick={() => void handleSsoLogin()}
                    className="w-full inline-flex items-center justify-center gap-2.5 px-4 py-2.5 text-sm font-medium text-slate-900 dark:text-slate-100 bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 border border-slate-300 dark:border-slate-700 disabled:opacity-60 rounded-lg transition-colors"
                  >
                    <Globe className="w-4 h-4 text-orange-700 dark:text-orange-400" />
                    {ssoBusy
                      ? `Weiterleitung zu ${ssoStatus.providerName}…`
                      : `Mit ${ssoStatus.providerName} (SSO) anmelden`}
                  </button>

                  <div className="relative flex items-center">
                    <div className="flex-1 border-t border-slate-200 dark:border-slate-800" />
                    <span className="px-3 text-[11px] text-slate-400 dark:text-slate-500">
                      oder mit lokalem Admin-Passwort
                    </span>
                    <div className="flex-1 border-t border-slate-200 dark:border-slate-800" />
                  </div>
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
                    placeholder="Administrator"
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

              <label className="flex items-center gap-2.5 cursor-pointer select-none pt-0.5">
                <input
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(e) => setRememberMe(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 dark:border-slate-700 accent-orange-700"
                />
                <span className="text-xs text-slate-600 dark:text-slate-300">
                  Angemeldet bleiben (30 Tage per sicherem Sitzungs-Cookie)
                </span>
              </label>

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
          )}
        </div>
      </main>
    </div>
  );
};

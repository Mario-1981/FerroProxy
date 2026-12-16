import React, { useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Globe,
  KeyRound,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Terminal,
  Trash2,
  User,
} from 'lucide-react';
import type {
  AdminSecurityConfig,
  AdminSsoConfig,
  AdminUser,
  ProxyState,
} from '../types/proxy';
import {
  isWebAuthnSupported,
  mapWebAuthnError,
  registerSecurityKey,
  type WebAuthnRegistrationOptionsJSON,
} from '../utils/webauthn';

interface UsersAccessControlViewProps {
  currentUser: AdminUser;
  adminSecurity: AdminSecurityConfig;
  clientIp: string;
  authToken: string;
  twoFaEmergencyDisabled?: boolean;
  onSaveUser: (user: AdminUser & { password?: string }) => Promise<string | null>;
  onSaveAdminSecurity: (sec: AdminSecurityConfig) => Promise<string | null>;
  onSaveAdminSso: (sso: AdminSsoConfig) => Promise<string | null>;
  onSyncAuthState: (
    nextState: ProxyState,
    nextUser?: AdminUser,
    message?: string,
    upgradedToken?: string
  ) => void;
}

export const UsersAccessControlView: React.FC<UsersAccessControlViewProps> = ({
  currentUser,
  adminSecurity,
  clientIp,
  authToken,
  twoFaEmergencyDisabled = false,
  onSaveUser,
  onSaveAdminSecurity,
  onSaveAdminSso,
  onSyncAuthState,
}) => {
  const [tab, setTab] = useState<'admin' | 'sso' | '2fa' | 'ip-security'>(
    twoFaEmergencyDisabled ? '2fa' : 'admin'
  );
  const [copiedEmergencyCmd, setCopiedEmergencyCmd] = useState(false);

  // Single-admin profile form state
  const [adminName, setAdminName] = useState(currentUser.name);
  const [adminEmail, setAdminEmail] = useState(currentUser.email);
  const [adminPassword, setAdminPassword] = useState('');
  const [allowedIpsInput, setAllowedIpsInput] = useState(currentUser.allowedIps.join(', '));
  const [profileError, setProfileError] = useState<string | null>(null);
  const [profileBusy, setProfileBusy] = useState(false);

  useEffect(() => {
    setAdminName(currentUser.name);
    setAdminEmail(currentUser.email);
    setAllowedIpsInput(currentUser.allowedIps.join(', '));
  }, [currentUser.id, currentUser.name, currentUser.email, currentUser.allowedIps]);

  // Admin IP & 2FA Policy form state
  const [enforceIp, setEnforceIp] = useState(adminSecurity.enforceIpAllowlist);
  const [require2fa, setRequire2fa] = useState(Boolean(adminSecurity.require2fa));
  const [cidrList, setCidrList] = useState<string[]>(adminSecurity.allowedCidrs);
  const [newCidr, setNewCidr] = useState('');
  const [sessionTtl, setSessionTtl] = useState(adminSecurity.sessionTtlHours);
  const [originsText, setOriginsText] = useState(adminSecurity.allowedOrigins.join(', '));
  const [secError, setSecError] = useState<string | null>(null);

  // TOTP Setup & Disable state
  const [totpSetup, setTotpSetup] = useState<{
    secret: string;
    otpauthUri: string;
    qrDataUrl: string;
  } | null>(null);
  const [totpConfirmCode, setTotpConfirmCode] = useState('');
  const [totpBusy, setTotpBusy] = useState(false);
  const [totpError, setTotpError] = useState<string | null>(null);
  const [freshBackupCodes, setFreshBackupCodes] = useState<string[] | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [copiedBackups, setCopiedBackups] = useState(false);
  const [showDisableTotp, setShowDisableTotp] = useState(false);
  const [disablePassword, setDisablePassword] = useState('');

  // Admin-SSO (OIDC) form state
  const currentSso = adminSecurity.sso;
  const [ssoEnabled, setSsoEnabled] = useState(Boolean(currentSso?.enabled));
  const [ssoProviderName, setSsoProviderName] = useState(currentSso?.providerName || 'SSO');
  const [ssoIssuerUrl, setSsoIssuerUrl] = useState(currentSso?.issuerUrl || '');
  const [ssoClientId, setSsoClientId] = useState(currentSso?.clientId || '');
  const [ssoSecretDraft, setSsoSecretDraft] = useState('');
  const [ssoClearSecret, setSsoClearSecret] = useState(false);
  const [ssoClientSecretEnv, setSsoClientSecretEnv] = useState(currentSso?.clientSecretEnv || '');
  const [ssoScopesText, setSsoScopesText] = useState(
    (currentSso?.scopes && currentSso.scopes.length > 0
      ? currentSso.scopes
      : ['openid', 'profile', 'email', 'groups']
    ).join(' ')
  );
  const [ssoGroupsClaim, setSsoGroupsClaim] = useState(currentSso?.groupsClaim || 'groups');
  const [ssoAllowedGroupsText, setSsoAllowedGroupsText] = useState(
    (currentSso?.allowedGroups || []).join(', ')
  );
  const [ssoAllowedEmailsText, setSsoAllowedEmailsText] = useState(
    (currentSso?.allowedEmails || []).join(', ')
  );
  const [ssoAllowAll, setSsoAllowAll] = useState(Boolean(currentSso?.allowAllAuthenticated));
  const [ssoPublicBaseUrl, setSsoPublicBaseUrl] = useState(currentSso?.publicBaseUrl || '');
  const [ssoError, setSsoError] = useState<string | null>(null);
  const [ssoBusy, setSsoBusy] = useState(false);
  const [ssoTesting, setSsoTesting] = useState(false);
  const [ssoTestResult, setSsoTestResult] = useState<{
    ok: boolean;
    message: string;
    details?: string;
  } | null>(null);
  const [copiedCallbackUrl, setCopiedCallbackUrl] = useState(false);

  useEffect(() => {
    const s = adminSecurity.sso;
    setSsoEnabled(Boolean(s?.enabled));
    setSsoProviderName(s?.providerName || 'SSO');
    setSsoIssuerUrl(s?.issuerUrl || '');
    setSsoClientId(s?.clientId || '');
    setSsoClientSecretEnv(s?.clientSecretEnv || '');
    setSsoScopesText(
      (s?.scopes && s.scopes.length > 0 ? s.scopes : ['openid', 'profile', 'email', 'groups']).join(
        ' '
      )
    );
    setSsoGroupsClaim(s?.groupsClaim || 'groups');
    setSsoAllowedGroupsText((s?.allowedGroups || []).join(', '));
    setSsoAllowedEmailsText((s?.allowedEmails || []).join(', '));
    setSsoAllowAll(Boolean(s?.allowAllAuthenticated));
    setSsoPublicBaseUrl(s?.publicBaseUrl || '');
  }, [adminSecurity.sso]);

  // WebAuthn USB Security Key state
  const [keyName, setKeyName] = useState('YubiKey 5C NFC');
  const [keyAttachment, setKeyAttachment] = useState<'cross-platform' | 'any'>('cross-platform');
  const [keyBusy, setKeyBusy] = useState(false);
  const [keyError, setKeyError] = useState<string | null>(null);

  const isEnvAdmin = currentUser.id === 'usr-env-admin';
  const currentKeys = currentUser.securityKeys || [];
  const currentHas2fa = Boolean(currentUser.totpEnabled || currentKeys.length > 0);
  const twoFaParts = [
    ...(currentUser.totpEnabled ? ['App (TOTP)'] : []),
    ...(currentKeys.length > 0 ? [`USB (${currentKeys.length})`] : []),
  ];

  const effectiveCallbackBase =
    ssoPublicBaseUrl.trim().replace(/\/+$/, '') ||
    (typeof window !== 'undefined' ? window.location.origin : '');
  const ssoCallbackUrl = `${effectiveCallbackBase}/api/v1/auth/sso/callback`;

  const applySsoPreset = (preset: 'authentik' | 'keycloak' | 'authelia' | 'pocketid' | 'entra') => {
    setSsoTestResult(null);
    setSsoError(null);
    if (preset === 'authentik') {
      setSsoProviderName('Authentik');
      setSsoGroupsClaim('groups');
      setSsoScopesText('openid profile email groups');
      if (!ssoIssuerUrl.trim()) {
        setSsoIssuerUrl('https://auth.meinedomain.de/application/o/ferroproxy/');
      }
    } else if (preset === 'keycloak') {
      setSsoProviderName('Keycloak');
      setSsoGroupsClaim('realm_access.roles');
      setSsoScopesText('openid profile email');
      if (!ssoIssuerUrl.trim()) {
        setSsoIssuerUrl('https://sso.meinedomain.de/realms/master');
      }
    } else if (preset === 'authelia') {
      setSsoProviderName('Authelia');
      setSsoGroupsClaim('groups');
      setSsoScopesText('openid profile email groups');
      if (!ssoIssuerUrl.trim()) {
        setSsoIssuerUrl('https://auth.meinedomain.de');
      }
    } else if (preset === 'pocketid') {
      setSsoProviderName('Pocket ID');
      setSsoGroupsClaim('groups');
      setSsoScopesText('openid profile email groups');
      if (!ssoIssuerUrl.trim()) {
        setSsoIssuerUrl('https://id.meinedomain.de');
      }
    } else {
      setSsoProviderName('Microsoft Entra ID');
      setSsoGroupsClaim('groups');
      setSsoScopesText('openid profile email');
      if (!ssoIssuerUrl.trim()) {
        setSsoIssuerUrl('https://login.microsoftonline.com/<TENANT-ID>/v2.0');
      }
    }
  };

  const handleTestSsoDiscovery = async () => {
    setSsoTestResult(null);
    setSsoError(null);
    const trimmedIssuer = ssoIssuerUrl.trim();
    if (!trimmedIssuer) {
      setSsoTestResult({ ok: false, message: 'Bitte zuerst eine OIDC Issuer-URL eingeben.' });
      return;
    }
    setSsoTesting(true);
    try {
      const res = await fetch('/api/v1/admin-sso/test', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${authToken}`,
          'Content-Type': 'application/json',
          'X-Requested-With': 'FerroProxy',
        },
        body: JSON.stringify({ issuerUrl: trimmedIssuer }),
      });
      const data = (await res.json()) as {
        ok?: boolean;
        issuer?: string;
        authorizationEndpoint?: string;
        tokenEndpoint?: string;
        jwksUri?: string;
        error?: string;
      };
      if (!res.ok || !data.ok) {
        setSsoTestResult({
          ok: false,
          message: data.error || 'OIDC Discovery fehlgeschlagen.',
        });
        return;
      }
      setSsoTestResult({
        ok: true,
        message: `OIDC Discovery erfolgreich (${data.issuer})`,
        details: `Auth: ${data.authorizationEndpoint} · JWKS: ${data.jwksUri}`,
      });
    } catch {
      setSsoTestResult({
        ok: false,
        message: 'Verbindung zum FerroProxy-Server fehlgeschlagen.',
      });
    } finally {
      setSsoTesting(false);
    }
  };

  const handleSaveAdminSsoSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSsoError(null);
    setSsoBusy(true);
    try {
      const scopes = ssoScopesText
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const allowedGroups = ssoAllowedGroupsText
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const allowedEmails = ssoAllowedEmailsText
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      const err = await onSaveAdminSso({
        enabled: ssoEnabled,
        providerName: ssoProviderName.trim() || 'SSO',
        issuerUrl: ssoIssuerUrl.trim(),
        clientId: ssoClientId.trim(),
        hasStoredClientSecret: Boolean(adminSecurity.sso?.hasStoredClientSecret),
        clientSecret: ssoSecretDraft.trim() || undefined,
        clearClientSecret: ssoClearSecret || undefined,
        clientSecretEnv: ssoClientSecretEnv.trim() || undefined,
        scopes: scopes.length > 0 ? scopes : ['openid', 'profile', 'email', 'groups'],
        groupsClaim: ssoGroupsClaim.trim() || 'groups',
        allowedGroups,
        allowedEmails,
        allowAllAuthenticated: ssoAllowAll,
        publicBaseUrl: ssoPublicBaseUrl.trim() || undefined,
      });
      if (err) {
        setSsoError(err);
        return;
      }
      setSsoSecretDraft('');
      setSsoClearSecret(false);
    } finally {
      setSsoBusy(false);
    }
  };

  const handleSaveProfileSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setProfileError(null);
    setProfileBusy(true);
    try {
      const allowedIps = allowedIpsInput
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      const err = await onSaveUser({
        ...currentUser,
        name: adminName.trim(),
        email: adminEmail.trim(),
        enabled: true,
        allowedIps,
        password: adminPassword.trim() || undefined,
      });
      if (err) {
        setProfileError(err);
        return;
      }
      setAdminPassword('');
    } finally {
      setProfileBusy(false);
    }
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
      require2fa,
    });
    if (err) setSecError(err);
  };

  // --- Authenticator-App (TOTP) Handlers ---
  const handleStartTotpSetup = async () => {
    setTotpError(null);
    setFreshBackupCodes(null);
    setTotpBusy(true);
    try {
      const res = await fetch('/api/v1/auth/2fa/totp/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${authToken}` },
      });
      const data = (await res.json()) as {
        secret?: string;
        otpauthUri?: string;
        qrDataUrl?: string;
        error?: string;
      };
      if (!res.ok || !data.secret || !data.qrDataUrl || !data.otpauthUri) {
        setTotpError(data.error || 'TOTP-Einrichtung konnte nicht gestartet werden.');
        return;
      }
      setTotpSetup({
        secret: data.secret,
        otpauthUri: data.otpauthUri,
        qrDataUrl: data.qrDataUrl,
      });
      setTotpConfirmCode('');
    } catch {
      setTotpError('Verbindung zum Server fehlgeschlagen.');
    } finally {
      setTotpBusy(false);
    }
  };

  const handleConfirmTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    setTotpError(null);
    setTotpBusy(true);
    try {
      const res = await fetch('/api/v1/auth/2fa/totp/confirm', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${authToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ code: totpConfirmCode.trim() }),
      });
      const data = (await res.json()) as {
        backupCodes?: string[];
        token?: string;
        user?: AdminUser;
        state?: ProxyState;
        error?: string;
      };
      if (!res.ok || !data.state) {
        setTotpError(data.error || 'Bestätigung fehlgeschlagen.');
        return;
      }
      setTotpSetup(null);
      setTotpConfirmCode('');
      setFreshBackupCodes(data.backupCodes || null);
      onSyncAuthState(
        data.state,
        data.user,
        'Authenticator-App (TOTP) erfolgreich aktiviert',
        data.token
      );
    } catch {
      setTotpError('Verbindung zum Server fehlgeschlagen.');
    } finally {
      setTotpBusy(false);
    }
  };

  const handleDisableTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    setTotpError(null);
    setTotpBusy(true);
    try {
      const res = await fetch('/api/v1/auth/2fa/totp/disable', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${authToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ password: disablePassword }),
      });
      const data = (await res.json()) as {
        user?: AdminUser;
        state?: ProxyState;
        error?: string;
      };
      if (!res.ok || !data.state) {
        setTotpError(data.error || 'Deaktivierung fehlgeschlagen.');
        return;
      }
      setDisablePassword('');
      setShowDisableTotp(false);
      setFreshBackupCodes(null);
      onSyncAuthState(data.state, data.user, 'Authenticator-App (TOTP) deaktiviert');
    } catch {
      setTotpError('Verbindung zum Server fehlgeschlagen.');
    } finally {
      setTotpBusy(false);
    }
  };

  // --- USB Security Key (WebAuthn / FIDO2) Handlers ---
  const handleRegisterUsbKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setKeyError(null);
    if (!isWebAuthnSupported()) {
      setKeyError('Dieser Browser unterstützt keine WebAuthn / FIDO2 Sicherheitsschlüssel.');
      return;
    }
    setKeyBusy(true);
    try {
      const optRes = await fetch('/api/v1/auth/2fa/webauthn/register/options', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${authToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ attachment: keyAttachment }),
      });
      const optData = (await optRes.json()) as {
        options?: WebAuthnRegistrationOptionsJSON;
        error?: string;
      };
      if (!optRes.ok || !optData.options) {
        setKeyError(optData.error || 'WebAuthn-Optionen konnten nicht geladen werden.');
        return;
      }

      const credential = await registerSecurityKey(optData.options);

      const verRes = await fetch('/api/v1/auth/2fa/webauthn/register/verify', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${authToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: keyName.trim() || 'USB-Sicherheitsschlüssel',
          credential,
        }),
      });
      const verData = (await verRes.json()) as {
        token?: string;
        user?: AdminUser;
        state?: ProxyState;
        error?: string;
      };
      if (!verRes.ok || !verData.state) {
        setKeyError(verData.error || 'Registrierung fehlgeschlagen.');
        return;
      }

      setKeyName('');
      onSyncAuthState(
        verData.state,
        verData.user,
        'USB-Sicherheitsschlüssel registriert',
        verData.token
      );
    } catch (err) {
      setKeyError(mapWebAuthnError(err));
    } finally {
      setKeyBusy(false);
    }
  };

  const handleRemoveUsbKey = async (keyId: string) => {
    setKeyError(null);
    setKeyBusy(true);
    try {
      const res = await fetch(`/api/v1/auth/2fa/webauthn/${encodeURIComponent(keyId)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${authToken}` },
      });
      const data = (await res.json()) as {
        user?: AdminUser;
        state?: ProxyState;
        error?: string;
      };
      if (!res.ok || !data.state) {
        setKeyError(data.error || 'Schlüssel konnte nicht entfernt werden.');
        return;
      }
      onSyncAuthState(data.state, data.user, 'USB-Sicherheitsschlüssel entfernt');
    } catch {
      setKeyError('Verbindung zum Server fehlgeschlagen.');
    } finally {
      setKeyBusy(false);
    }
  };

  const copyText = (text: string, onCopied: (val: boolean) => void) => {
    void navigator.clipboard.writeText(text).then(() => {
      onCopied(true);
      setTimeout(() => onCopied(false), 2000);
    });
  };

  return (
    <div className="space-y-5">
      {twoFaEmergencyDisabled && (
        <div
          role="alert"
          className="p-4 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-xl flex items-start gap-3"
        >
          <ShieldAlert className="w-5 h-5 text-red-700 dark:text-red-400 shrink-0 mt-0.5" />
          <div className="text-xs text-red-900 dark:text-red-200 space-y-1">
            <p className="font-semibold">
              2FA-Notfallmodus über Umgebungsvariable aktiv (FERROPROXY_DISABLE_2FA)
            </p>
            <p>
              Die Zwei-Faktor-Prüfung bei der Anmeldung ist derzeit per Linux-Konsole deaktiviert.
              Richten Sie jetzt Ihre Authenticator-App oder Ihren USB-Key neu ein, entfernen Sie
              anschließend <code className="font-mono font-semibold">FERROPROXY_DISABLE_2FA</code>{' '}
              und starten Sie FerroProxy neu.
            </p>
          </div>
        </div>
      )}

      {adminSecurity.require2fa && !currentHas2fa && (
        <div className="p-4 bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="text-xs text-amber-900 dark:text-amber-200">
            <span className="font-semibold">2FA-Richtlinie aktiv:</span> Für Ihr Admin-Konto (
            <span className="font-mono">{currentUser.email}</span>) ist noch kein zweiter Faktor
            hinterlegt. Richten Sie jetzt eine Authenticator-App oder einen USB-Key ein.
          </div>
          <button
            type="button"
            onClick={() => setTab('2fa')}
            className="px-3 py-1.5 text-xs font-medium text-white bg-amber-700 hover:bg-amber-800 rounded-lg whitespace-nowrap shrink-0"
          >
            2FA jetzt einrichten
          </button>
        </div>
      )}

      {/* Sub-navigation tabs */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg w-fit">
          <button
            onClick={() => setTab('admin')}
            className={`inline-flex items-center gap-2 px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              tab === 'admin'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <User className="w-3.5 h-3.5" />
            Admin-Konto
          </button>
          <button
            onClick={() => setTab('sso')}
            className={`inline-flex items-center gap-2 px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              tab === 'sso'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Globe className="w-3.5 h-3.5" />
            Admin-SSO (OIDC)
          </button>
          <button
            onClick={() => setTab('2fa')}
            className={`inline-flex items-center gap-2 px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              tab === '2fa'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <KeyRound className="w-3.5 h-3.5" />
            2FA (App & USB-Key)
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
      </div>

      {/* TAB 1: SINGLE ADMIN ACCOUNT */}
      {tab === 'admin' && (
        <div className="max-w-2xl space-y-5">
          <p className="text-sm text-slate-600 dark:text-slate-400">
            FerroProxy läuft im Einzel-Admin-Modus mit genau einem Administrator-Konto. Zugangsdaten,
            Zwei-Faktor-Schutz (App & USB-Key) und IP-Einschränkungen lassen sich zentral hier verwalten.
          </p>

          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
            <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  {currentUser.name}
                </h2>
                <p className="font-mono text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  {currentUser.email}
                </p>
                <p className="font-mono text-[11px] text-slate-400 dark:text-slate-500 mt-1 tabular-nums">
                  Erstellt {currentUser.createdAt}
                  {currentUser.lastLoginAt ? ` · Letzter Login ${currentUser.lastLoginAt}` : ''}
                </p>
              </div>
              <div className="text-xs font-medium">
                {currentHas2fa ? (
                  <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
                    <ShieldCheck className="w-4 h-4" />
                    2FA: {twoFaParts.join(' · ')}
                  </span>
                ) : (
                  <button
                    type="button"
                    onClick={() => setTab('2fa')}
                    className="text-orange-700 dark:text-orange-400 hover:underline"
                  >
                    2FA einrichten →
                  </button>
                )}
              </div>
            </div>

            {isEnvAdmin ? (
              <div className="p-4 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-xs text-slate-600 dark:text-slate-400 space-y-1.5">
                <p className="font-semibold text-slate-800 dark:text-slate-200">
                  Verwaltung über Umgebungsvariablen aktiv
                </p>
                <p>
                  E-Mail und Passwort dieses Admin-Kontos werden über{' '}
                  <code className="font-mono">FERROPROXY_ADMIN_EMAIL</code> und{' '}
                  <code className="font-mono">FERROPROXY_ADMIN_PASSWORD</code> vorgegeben. 2FA und
                  IP-Sicherheitsregeln lassen sich weiterhin in den anderen Tabs konfigurieren.
                </p>
              </div>
            ) : (
              <form onSubmit={handleSaveProfileSubmit} className="space-y-4">
                {profileError && (
                  <div
                    role="alert"
                    className="p-3 text-xs font-medium text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 rounded-lg"
                  >
                    {profileError}
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      Name
                    </span>
                    <input
                      type="text"
                      required
                      value={adminName}
                      onChange={(e) => setAdminName(e.target.value)}
                      placeholder="Administrator"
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
                      value={adminEmail}
                      onChange={(e) => setAdminEmail(e.target.value)}
                      placeholder="admin@meinedomain.de"
                      className="w-full px-3.5 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                  </label>
                </div>

                <label className="block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Neues Passwort (leer lassen = unverändert, mind. 8 Zeichen)
                  </span>
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={adminPassword}
                    onChange={(e) => setAdminPassword(e.target.value)}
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
                  <span className="block text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                    Aktuelle IP: <code className="font-mono">{clientIp}</code> (Aussperrungsschutz prüft
                    automatisch vor dem Speichern).
                  </span>
                </label>

                <div className="flex justify-end pt-2">
                  <button
                    type="submit"
                    disabled={profileBusy}
                    className="px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 disabled:opacity-60 rounded-lg transition-colors"
                  >
                    {profileBusy ? 'Speichert…' : 'Änderungen speichern'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: ADMIN SSO (OIDC) */}
      {tab === 'sso' && (
        <form
          onSubmit={handleSaveAdminSsoSubmit}
          className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6 max-w-3xl"
        >
          <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Admin-Anmeldung über Single Sign-On (OpenID Connect)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 leading-relaxed">
                Jeder berechtigte SSO-Benutzer (passende Gruppe oder E-Mail-Regel) wird direkt als
                das zentrale Admin-Konto (<span className="font-mono">{currentUser.email}</span>)
                angemeldet. Die tatsächliche SSO-Identität wird im Audit-Log festgehalten; die
                lokale Passwort-Anmeldung bleibt als Notfall-Zugang erhalten.
              </p>
            </div>
            <span
              className={`text-xs font-medium whitespace-nowrap ${
                adminSecurity.sso?.enabled
                  ? 'text-emerald-700 dark:text-emerald-400'
                  : 'text-slate-400'
              }`}
            >
              {adminSecurity.sso?.enabled ? 'Aktiv' : 'Inaktiv'}
            </span>
          </div>

          {ssoError && (
            <div
              role="alert"
              className="p-3 text-xs font-medium text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 rounded-lg"
            >
              {ssoError}
            </div>
          )}

          <label className="flex items-start gap-3 p-3.5 border border-slate-200 dark:border-slate-800 rounded-lg cursor-pointer">
            <input
              type="checkbox"
              checked={ssoEnabled}
              onChange={(e) => setSsoEnabled(e.target.checked)}
              className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
            />
            <span>
              <span className="block text-sm font-medium text-slate-900 dark:text-slate-100">
                Admin-SSO per OpenID Connect aktivieren
              </span>
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                Blendet auf der Anmeldeseite die Schaltfläche „Mit {ssoProviderName.trim() || 'SSO'}{' '}
                anmelden“ ein und nutzt OIDC Authorization Code Flow mit PKCE (S256) sowie
                JWKS-Signaturprüfung (inkl. Post-Quantum ML-DSA-65 & ML-DSA-87 für z. B. Pocket ID).
              </span>
            </span>
          </label>

          {/* Callback URL to register at IdP */}
          <div className="p-3.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Redirect / Callback-URI (beim OIDC-Anbieter eintragen)
              </span>
              <button
                type="button"
                onClick={() => copyText(ssoCallbackUrl, setCopiedCallbackUrl)}
                className="inline-flex items-center gap-1 text-xs font-medium text-orange-700 dark:text-orange-400 hover:underline shrink-0"
              >
                {copiedCallbackUrl ? (
                  <>
                    <Check className="w-3.5 h-3.5" /> Kopiert
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" /> Kopieren
                  </>
                )}
              </button>
            </div>
            <code className="block font-mono text-xs text-slate-800 dark:text-slate-200 break-all">
              {ssoCallbackUrl}
            </code>
          </div>

          {/* Quick presets */}
          <div className="space-y-2">
            <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Schnellvorlage für gängige Identity Provider
            </span>
            <div className="flex flex-wrap gap-2">
              {(
                [
                  ['authentik', 'Authentik'],
                  ['keycloak', 'Keycloak'],
                  ['authelia', 'Authelia'],
                  ['pocketid', 'Pocket ID'],
                  ['entra', 'Entra ID'],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => applySsoPreset(key)}
                  className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors"
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label className="block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Anbietername (auf Login-Button)
              </span>
              <input
                type="text"
                maxLength={60}
                value={ssoProviderName}
                onChange={(e) => setSsoProviderName(e.target.value)}
                placeholder="z. B. Authentik oder Keycloak"
                className="w-full px-3.5 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              />
            </label>

            <label className="block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                OIDC Client-ID
              </span>
              <input
                type="text"
                value={ssoClientId}
                onChange={(e) => setSsoClientId(e.target.value)}
                placeholder="ferroproxy-admin"
                className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              />
            </label>
          </div>

          <div className="space-y-2">
            <label className="block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                OIDC Issuer-URL (für <code className="font-mono">.well-known/openid-configuration</code>)
              </span>
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  type="url"
                  value={ssoIssuerUrl}
                  onChange={(e) => {
                    setSsoIssuerUrl(e.target.value);
                    setSsoTestResult(null);
                  }}
                  placeholder="https://auth.meinedomain.de/application/o/ferroproxy/"
                  className="flex-1 px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
                <button
                  type="button"
                  disabled={ssoTesting || !ssoIssuerUrl.trim()}
                  onClick={() => void handleTestSsoDiscovery()}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 disabled:opacity-50 rounded-lg whitespace-nowrap transition-colors"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${ssoTesting ? 'animate-spin' : ''}`} />
                  {ssoTesting ? 'Prüfe…' : 'Discovery testen'}
                </button>
              </div>
            </label>

            {ssoTestResult && (
              <div
                className={`p-3 rounded-lg border text-xs ${
                  ssoTestResult.ok
                    ? 'bg-emerald-50/70 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-900 text-emerald-900 dark:text-emerald-200'
                    : 'bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900 text-red-800 dark:text-red-300'
                }`}
              >
                <div className="flex items-center gap-1.5 font-medium">
                  {ssoTestResult.ok && <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />}
                  <span>{ssoTestResult.message}</span>
                </div>
                {ssoTestResult.details && (
                  <p className="font-mono text-[11px] mt-1 opacity-85 break-all">
                    {ssoTestResult.details}
                  </p>
                )}
              </div>
            )}
          </div>

          {/* Encrypted Client Secret */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="admin-sso-secret"
                  className="text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Client-Secret (verschlüsselt gespeichert)
                </label>
                {adminSecurity.sso?.hasStoredClientSecret && !ssoClearSecret && (
                  <button
                    type="button"
                    onClick={() => {
                      setSsoClearSecret(true);
                      setSsoSecretDraft('');
                    }}
                    className="text-[11px] font-medium text-red-700 dark:text-red-400 hover:underline"
                  >
                    Entfernen
                  </button>
                )}
              </div>
              <input
                id="admin-sso-secret"
                type="password"
                autoComplete="new-password"
                value={ssoSecretDraft}
                onChange={(e) => {
                  setSsoSecretDraft(e.target.value);
                  if (e.target.value) setSsoClearSecret(false);
                }}
                placeholder={
                  adminSecurity.sso?.hasStoredClientSecret && !ssoClearSecret
                    ? '•••••••• (verschlüsselt hinterlegt – leer = unverändert)'
                    : 'Optional bei Public PKCE-Client, sonst Secret eingeben'
                }
                className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              />
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                {ssoClearSecret
                  ? 'Gespeichertes Client-Secret wird beim Speichern entfernt.'
                  : adminSecurity.sso?.hasStoredClientSecret
                    ? 'Verschlüsselt (AES-256-GCM) in auth.json abgelegt.'
                    : 'Wird serverseitig mit AES-256-GCM verschlüsselt gespeichert.'}
              </p>
            </div>

            <label className="block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Fallback-Umgebungsvariable (optional)
              </span>
              <input
                type="text"
                value={ssoClientSecretEnv}
                onChange={(e) => setSsoClientSecretEnv(e.target.value)}
                placeholder="z. B. FERROPROXY_ADMIN_OIDC_SECRET"
                className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              />
              <span className="block text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                Nur nötig, falls das Secret nicht im Feld links hinterlegt wird.
              </span>
            </label>
          </div>

          {/* Authorization rules */}
          <div className="space-y-4 pt-4 border-t border-slate-200 dark:border-slate-800">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Admin-Berechtigungsregeln (SSO → Admin-Konto)
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Legen Sie fest, welche SSO-Benutzer als FerroProxy-Admin zugelassen werden. Trifft
                eine Gruppe oder E-Mail-Regel zu, erhält der Benutzer eine Admin-Sitzung.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Berechtigte SSO-Gruppen / Rollen (kommagetrennt)
                </span>
                <input
                  type="text"
                  value={ssoAllowedGroupsText}
                  onChange={(e) => setSsoAllowedGroupsText(e.target.value)}
                  placeholder="ferroproxy-admins, infra-ops"
                  className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Gruppen-Claim im Token / UserInfo
                </span>
                <input
                  type="text"
                  value={ssoGroupsClaim}
                  onChange={(e) => setSsoGroupsClaim(e.target.value)}
                  placeholder="groups oder realm_access.roles"
                  className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>
            </div>

            <label className="block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Berechtigte E-Mail-Adressen oder Domain-Muster (kommagetrennt)
              </span>
              <input
                type="text"
                value={ssoAllowedEmailsText}
                onChange={(e) => setSsoAllowedEmailsText(e.target.value)}
                placeholder="admin@firma.de, *@ops.firma.de"
                className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              />
            </label>

            <label className="flex items-start gap-3 p-3.5 border border-slate-200 dark:border-slate-800 rounded-lg cursor-pointer">
              <input
                type="checkbox"
                checked={ssoAllowAll}
                onChange={(e) => setSsoAllowAll(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
              />
              <span>
                <span className="block text-xs font-medium text-slate-900 dark:text-slate-100">
                  Alle authentifizierten Benutzer dieses OIDC-Clients als Admin erlauben
                </span>
                <span className="block text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  Nur aktivieren, wenn der Identity Provider selbst (z. B. über eine eigene
                  Applikations-Richtlinie in Authentik/Keycloak) bereits genau auf Admins
                  beschränkt ist.
                </span>
              </span>
            </label>
          </div>

          {/* Advanced OIDC fields */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-slate-200 dark:border-slate-800">
            <label className="block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                OIDC Scopes (leerzeichengetrennt)
              </span>
              <input
                type="text"
                value={ssoScopesText}
                onChange={(e) => setSsoScopesText(e.target.value)}
                placeholder="openid profile email groups"
                className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              />
            </label>

            <label className="block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Optionale öffentliche Admin-URL (für Callback-URI)
              </span>
              <input
                type="url"
                value={ssoPublicBaseUrl}
                onChange={(e) => setSsoPublicBaseUrl(e.target.value)}
                placeholder="https://proxy.meinedomain.de"
                className="w-full px-3.5 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              />
            </label>
          </div>

          <div className="flex justify-end pt-2">
            <button
              type="submit"
              disabled={ssoBusy}
              className="px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 disabled:opacity-60 rounded-lg transition-colors"
            >
              {ssoBusy ? 'Speichert…' : 'Admin-SSO speichern'}
            </button>
          </div>
        </form>
      )}

      {/* TAB 2: 2FA (AUTHENTICATOR APP & USB SECURITY KEYS) */}
      {tab === '2fa' && (
        <div className="space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Zwei-Faktor-Authentifizierung für {currentUser.name}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Konto <span className="font-mono">{currentUser.email}</span> · Sie können
                Authenticator-App und USB-Sicherheitsschlüssel auch parallel nutzen (empfohlen als
                Redundanz).
              </p>
            </div>
            <div className="text-xs font-medium">
              {currentHas2fa ? (
                <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
                  <ShieldCheck className="w-4 h-4" />
                  2FA aktiv
                </span>
              ) : (
                <span className="text-slate-500 dark:text-slate-400">Noch nicht aktiviert</span>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6 items-start">
            {/* CARD A: AUTHENTICATOR APP (TOTP) */}
            <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
              <div className="flex items-start justify-between gap-4">
                <div className="flex items-start gap-3">
                  <div className="p-2 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 shrink-0">
                    <Smartphone className="w-5 h-5" />
                  </div>
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Authenticator-App (TOTP)
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      RFC 6238 Einmalcodes alle 30 Sekunden — kompatibel mit Aegis, 2FAS,
                      Bitwarden, 1Password, Apple Passwörter & Google Authenticator.
                    </p>
                  </div>
                </div>
                <span
                  className={`text-xs font-medium whitespace-nowrap ${
                    currentUser.totpEnabled
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-slate-400'
                  }`}
                >
                  {currentUser.totpEnabled ? 'Aktiv' : 'Inaktiv'}
                </span>
              </div>

              {totpError && (
                <div
                  role="alert"
                  className="p-3 text-xs font-medium text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 rounded-lg"
                >
                  {totpError}
                </div>
              )}

              {/* One-time Recovery Codes after enrollment */}
              {freshBackupCodes && (
                <div className="p-4 bg-emerald-50/70 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-900 rounded-lg space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-emerald-900 dark:text-emerald-200">
                      Einmalige Wiederherstellungscodes (jetzt sichern!)
                    </span>
                    <button
                      type="button"
                      onClick={() => copyText(freshBackupCodes.join('\n'), setCopiedBackups)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-emerald-800 dark:text-emerald-300 hover:underline"
                    >
                      {copiedBackups ? (
                        <>
                          <Check className="w-3.5 h-3.5" /> Kopiert
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" /> Alle kopieren
                        </>
                      )}
                    </button>
                  </div>
                  <p className="text-xs text-emerald-800/90 dark:text-emerald-300/90">
                    Diese 8 Codes werden nur einmal im Klartext angezeigt und serverseitig gehasht
                    gespeichert. Bewahren Sie sie sicher im Passwort-Manager auf.
                  </p>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                    {freshBackupCodes.map((code) => (
                      <div
                        key={code}
                        className="px-2.5 py-1.5 font-mono text-xs text-center bg-white dark:bg-slate-900 border border-emerald-200 dark:border-emerald-800 rounded text-slate-900 dark:text-slate-100"
                      >
                        {code}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Active State */}
              {currentUser.totpEnabled && !totpSetup && (
                <div className="space-y-4">
                  <dl className="grid grid-cols-2 gap-3 p-3.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-xs">
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Verfahren</dt>
                      <dd className="font-mono font-medium text-slate-800 dark:text-slate-200 mt-0.5">
                        SHA-1 · 6 Stellen · 30 s
                      </dd>
                    </div>
                    <div>
                      <dt className="text-slate-500 dark:text-slate-400">Backup-Codes übrig</dt>
                      <dd className="font-mono font-medium text-slate-800 dark:text-slate-200 mt-0.5 tabular-nums">
                        {currentUser.backupCodesRemaining ?? 0} von 8
                      </dd>
                    </div>
                  </dl>

                  {!showDisableTotp ? (
                    <div className="flex flex-wrap items-center gap-3">
                      <button
                        type="button"
                        disabled={totpBusy}
                        onClick={() => void handleStartTotpSetup()}
                        className="px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors"
                      >
                        Neu koppeln (Secret rotieren)
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setShowDisableTotp(true);
                          setTotpError(null);
                        }}
                        className="px-3.5 py-2 text-xs font-medium text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-lg transition-colors"
                      >
                        Authenticator-App deaktivieren
                      </button>
                    </div>
                  ) : (
                    <form
                      onSubmit={handleDisableTotp}
                      className="p-4 bg-red-50/50 dark:bg-red-950/20 border border-red-200 dark:border-red-900 rounded-lg space-y-3"
                    >
                      <p className="text-xs font-medium text-red-900 dark:text-red-200">
                        Bitte aktuelles Admin-Passwort bestätigen, um TOTP und alle Backup-Codes zu
                        entfernen:
                      </p>
                      <input
                        type="password"
                        required
                        value={disablePassword}
                        onChange={(e) => setDisablePassword(e.target.value)}
                        placeholder="Aktuelles Passwort"
                        className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                      />
                      <div className="flex items-center justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => {
                            setShowDisableTotp(false);
                            setDisablePassword('');
                          }}
                          className="px-3 py-1.5 text-xs text-slate-600 dark:text-slate-300"
                        >
                          Abbrechen
                        </button>
                        <button
                          type="submit"
                          disabled={totpBusy}
                          className="px-3.5 py-1.5 text-xs font-medium text-white bg-red-700 hover:bg-red-800 rounded-lg"
                        >
                          Jetzt deaktivieren
                        </button>
                      </div>
                    </form>
                  )}
                </div>
              )}

              {/* Inactive State (Start Setup) */}
              {!currentUser.totpEnabled && !totpSetup && (
                <button
                  type="button"
                  disabled={totpBusy}
                  onClick={() => void handleStartTotpSetup()}
                  className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 disabled:opacity-60 rounded-lg transition-colors"
                >
                  <Smartphone className="w-4 h-4" />
                  {totpBusy ? 'QR-Code wird erzeugt…' : 'Authenticator-App einrichten'}
                </button>
              )}

              {/* Active Setup Wizard */}
              {totpSetup && (
                <form
                  onSubmit={handleConfirmTotp}
                  className="space-y-4 pt-2 border-t border-slate-200 dark:border-slate-800"
                >
                  <div className="flex flex-col sm:flex-row items-center gap-5">
                    <div className="p-2.5 bg-white border border-slate-200 rounded-lg shrink-0">
                      <img
                        src={totpSetup.qrDataUrl}
                        alt="TOTP QR-Code für Authenticator-App"
                        width={176}
                        height={176}
                        className="w-44 h-44 block"
                      />
                    </div>
                    <div className="space-y-2.5 flex-1 min-w-0">
                      <p className="text-xs font-medium text-slate-900 dark:text-slate-100">
                        1. QR-Code mit Ihrer Authenticator-App scannen
                      </p>
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        Falls kein Scanner verfügbar ist, geben Sie folgenden Base32-Schlüssel
                        manuell ein:
                      </p>
                      <div className="flex items-center gap-2">
                        <code className="flex-1 px-2.5 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded break-all">
                          {totpSetup.secret}
                        </code>
                        <button
                          type="button"
                          onClick={() => copyText(totpSetup.secret, setCopiedSecret)}
                          className="p-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md shrink-0"
                          aria-label="Geheimschlüssel kopieren"
                        >
                          {copiedSecret ? (
                            <Check className="w-4 h-4 text-emerald-600" />
                          ) : (
                            <Copy className="w-4 h-4" />
                          )}
                        </button>
                      </div>
                    </div>
                  </div>

                  <div className="space-y-2">
                    <label className="block">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        2. Aktuellen 6-stelligen Code aus der App zur Bestätigung eingeben
                      </span>
                      <input
                        type="text"
                        required
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        value={totpConfirmCode}
                        onChange={(e) => setTotpConfirmCode(e.target.value)}
                        placeholder="123 456"
                        className="w-full px-3.5 py-2 font-mono text-sm tracking-widest bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                      />
                    </label>
                  </div>

                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setTotpSetup(null);
                        setTotpError(null);
                      }}
                      className="px-3.5 py-2 text-xs font-medium text-slate-600 dark:text-slate-300"
                    >
                      Abbrechen
                    </button>
                    <button
                      type="submit"
                      disabled={totpBusy || totpConfirmCode.replace(/\s+/g, '').length < 6}
                      className="px-4 py-2 text-xs font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 disabled:opacity-60 rounded-lg"
                    >
                      {totpBusy ? 'Wird geprüft…' : 'Code bestätigen & aktivieren'}
                    </button>
                  </div>
                </form>
              )}
            </section>

            {/* CARD B: USB SECURITY KEY (FIDO2 / WEBAUTHN) */}
            <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
              <div className="flex items-start justify-between gap-4">
                <div className="flex items-start gap-3">
                  <div className="p-2 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 shrink-0">
                    <KeyRound className="w-5 h-5" />
                  </div>
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      USB-Sicherheitsschlüssel (FIDO2 / WebAuthn)
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      Phishing-resistente Hardware-Authentifizierung für YubiKey, Nitrokey, SoloKey,
                      Google Titan Key oder Plattform-Passkeys (ES256 / RS256).
                    </p>
                  </div>
                </div>
                <span
                  className={`text-xs font-medium whitespace-nowrap tabular-nums ${
                    currentKeys.length > 0
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-slate-400'
                  }`}
                >
                  {currentKeys.length} registriert
                </span>
              </div>

              {keyError && (
                <div
                  role="alert"
                  className="p-3 text-xs font-medium text-red-800 dark:text-red-300 bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 rounded-lg"
                >
                  {keyError}
                </div>
              )}

              <form onSubmit={handleRegisterUsbKey} className="space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Bezeichnung des Schlüssels
                    </span>
                    <input
                      type="text"
                      required
                      maxLength={60}
                      value={keyName}
                      onChange={(e) => setKeyName(e.target.value)}
                      placeholder="z. B. YubiKey 5C (Schlüsselbund)"
                      className="w-full px-3 py-2 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                    />
                  </label>
                  <label className="block">
                    <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                      Gerätetyp
                    </span>
                    <select
                      value={keyAttachment}
                      onChange={(e) =>
                        setKeyAttachment(e.target.value as 'cross-platform' | 'any')
                      }
                      className="w-full px-3 py-2 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                    >
                      <option value="cross-platform">Externer USB / NFC Key (empfohlen)</option>
                      <option value="any">Alle FIDO2-Geräte (inkl. TouchID / Hello)</option>
                    </select>
                  </label>
                </div>

                <button
                  type="submit"
                  disabled={keyBusy || !isWebAuthnSupported()}
                  className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 disabled:opacity-60 rounded-lg transition-colors"
                >
                  <KeyRound className="w-4 h-4" />
                  {keyBusy
                    ? 'USB-Sicherheitsschlüssel jetzt berühren…'
                    : 'USB-Sicherheitsschlüssel registrieren'}
                </button>
              </form>

              {currentKeys.length > 0 ? (
                <ul className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
                  {currentKeys.map((k) => (
                    <li key={k.id} className="px-4 py-3 flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                          {k.name}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
                          {k.algorithm} · {k.transports.join('/')} · Hinzugefügt {k.createdAt}
                          {k.lastUsedAt ? ` · Zuletzt ${k.lastUsedAt}` : ''} · Zähler {k.signCount}
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={keyBusy}
                        onClick={() => void handleRemoveUsbKey(k.id)}
                        aria-label={`${k.name} entfernen`}
                        className="p-2 text-slate-400 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-md shrink-0"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-slate-500 dark:text-slate-400 pt-1">
                  Noch kein Hardware-Schlüssel hinterlegt. Tipp: Registrieren Sie idealerweise einen
                  primären USB-Key und einen zweiten Backup-Key oder eine Authenticator-App.
                </p>
              )}
            </section>
          </div>

          {/* Emergency Linux Console Recovery Card */}
          <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-3.5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <Terminal className="w-4 h-4 text-slate-500 dark:text-slate-400 shrink-0" />
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Notfall-Deaktivierung über Linux-Konsole (Umgebungsvariable)
                </h3>
              </div>
              <button
                type="button"
                onClick={() =>
                  copyText(
                    `FERROPROXY_DISABLE_2FA=true FERROPROXY_DISABLE_2FA_EMAIL="${currentUser.email}" ./ferroproxy --config ./ferroproxy.toml`,
                    setCopiedEmergencyCmd
                  )
                }
                className="inline-flex items-center gap-1.5 text-xs font-medium text-orange-700 dark:text-orange-400 hover:underline self-start sm:self-auto"
              >
                {copiedEmergencyCmd ? (
                  <>
                    <Check className="w-3.5 h-3.5" /> Befehl kopiert
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" /> Befehl kopieren
                  </>
                )}
              </button>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Sollten Smartphone, Backup-Codes und USB-Key gleichzeitig verloren gehen, lässt sich
              die 2FA-Prüfung per SSH/Linux-Konsole temporär umgehen. Passwort- und
              IP-Allowlist-Prüfung bleiben dabei aktiv.
            </p>
            <pre className="p-3.5 bg-slate-950 text-slate-100 rounded-lg font-mono text-xs overflow-x-auto leading-relaxed">
{`# Gezielt nur für Ihr Konto (empfohlen):
FERROPROXY_DISABLE_2FA=true FERROPROXY_DISABLE_2FA_EMAIL="${currentUser.email}" ./ferroproxy --config ./ferroproxy.toml

# Für systemd / docker-compose:
export FERROPROXY_DISABLE_2FA=true`}
            </pre>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              Nach erfolgreicher Anmeldung 2FA oben neu einrichten, danach{' '}
              <code className="font-mono">FERROPROXY_DISABLE_2FA</code> wieder entfernen (
              <code className="font-mono">unset FERROPROXY_DISABLE_2FA</code>) und den Dienst neu
              starten.
            </p>
          </section>
        </div>
      )}

      {/* TAB 3: ADMIN IP SECURITY & POLICIES */}
      {tab === 'ip-security' && (
        <form
          onSubmit={handleSaveSecurity}
          className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6 max-w-3xl"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Globale Admin-Sicherheit & IP-Zugriffskontrolle (:81)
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

          <div className="space-y-3">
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
                  Blockiert Anmeldungen und API-Aufrufe von nicht gelisteten IP-Bereichen mit HTTP
                  403.
                </span>
              </span>
            </label>

            <label className="flex items-start gap-3 p-3.5 border border-slate-200 dark:border-slate-800 rounded-lg cursor-pointer">
              <input
                type="checkbox"
                checked={require2fa}
                onChange={(e) => setRequire2fa(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
              />
              <span>
                <span className="block text-sm font-medium text-slate-900 dark:text-slate-100">
                  2FA-Pflicht für das Admin-Konto aktivieren (<code className="font-mono">require_2fa</code>)
                </span>
                <span className="block text-xs text-slate-500 dark:text-slate-400">
                  Erzwingt eine eingerichtete Authenticator-App oder einen USB-Key für das
                  Admin-Konto und exportiert <code className="font-mono">require_2fa = true</code> in
                  die Rust-Konfiguration.
                </span>
              </span>
            </label>
          </div>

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
    </div>
  );
};

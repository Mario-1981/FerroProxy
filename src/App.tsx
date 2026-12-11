import { Suspense, lazy, useCallback, useEffect, useState } from 'react';
import { Menu, Moon, Sun } from 'lucide-react';
import { LoginView } from './components/LoginView';
import { OfflineIndicator } from './components/OfflineIndicator';
import { OverviewView } from './components/OverviewView';
import { PWAInstallButton } from './components/PWAInstallButton';
import { Sidebar } from './components/Sidebar';
import type {
  AccessList,
  AdminSecurityConfig,
  AdminSsoConfig,
  AdminUser,
  CertApiConfig,
  CrowdSecConfig,
  DefaultPageConfig,
  GeoIpConfig,
  NavSection,
  ProxyHost,
  ProxyRuntimeStatus,
  ProxyState,
  RedirectionHost,
  StreamRule,
  TlsCertificate,
  WellKnownEntry,
} from './types/proxy';
import type {
  CertCreatePayload,
  CreateCertTokenPayload,
  SaveCertSyncSourcePayload,
} from './components/CertificatesView';

// On-Demand Code-Splitting: sekundäre Ansichten & 120KB Rust-Quellcode-Bundle erst bei Bedarf laden
const ProxyHostsView = lazy(() =>
  import('./components/ProxyHostsView').then((m) => ({ default: m.ProxyHostsView }))
);
const RedirectionsView = lazy(() =>
  import('./components/RedirectionsView').then((m) => ({ default: m.RedirectionsView }))
);
const StreamsView = lazy(() =>
  import('./components/StreamsView').then((m) => ({ default: m.StreamsView }))
);
const WellKnownView = lazy(() =>
  import('./components/WellKnownView').then((m) => ({ default: m.WellKnownView }))
);
const DefaultPageView = lazy(() =>
  import('./components/DefaultPageView').then((m) => ({ default: m.DefaultPageView }))
);
const CertificatesView = lazy(() =>
  import('./components/CertificatesView').then((m) => ({ default: m.CertificatesView }))
);
const AccessListsView = lazy(() =>
  import('./components/AccessListsView').then((m) => ({ default: m.AccessListsView }))
);
const CrowdSecView = lazy(() =>
  import('./components/CrowdSecView').then((m) => ({ default: m.CrowdSecView }))
);
const GeoIpView = lazy(() =>
  import('./components/GeoIpView').then((m) => ({ default: m.GeoIpView }))
);
const UsersAccessControlView = lazy(() =>
  import('./components/UsersAccessControlView').then((m) => ({ default: m.UsersAccessControlView }))
);
const RoutingTesterView = lazy(() =>
  import('./components/RoutingTesterView').then((m) => ({ default: m.RoutingTesterView }))
);

const THEME_KEY = 'ferroproxy_theme_v1';

const SECTION_LABELS: Record<NavSection, string> = {
  overview: 'Übersicht',
  hosts: 'Proxy-Hosts',
  redirections: 'Weiterleitungen',
  streams: 'TCP/UDP-Streams',
  'well-known': 'Custom .well-known',
  'default-page': 'Default-Seite (Fallback)',
  certificates: 'SSL-Zertifikate',
  access: 'Zugriffslisten',
  crowdsec: 'CrowdSec Bouncer',
  geoip: 'GeoIP-Blocker',
  users: 'Admin, SSO, 2FA & IP-Zugriff',
  tester: 'Routing-Tester',
};

export default function App() {
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem(THEME_KEY) === 'dark';
    } catch {
      return false;
    }
  });

  // Auth token kept strictly in React memory (never persisted in localStorage/sessionStorage)
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [currentUser, setCurrentUser] = useState<AdminUser | null>(null);
  const [clientIp, setClientIp] = useState<string>('127.0.0.1');
  const [needsBootstrap, setNeedsBootstrap] = useState<boolean>(false);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [storageError, setStorageError] = useState<string | null>(null);
  const [enforceIpAllowlist, setEnforceIpAllowlist] = useState<boolean>(false);
  const [ssoStatus, setSsoStatus] = useState<{ enabled: boolean; providerName: string }>({
    enabled: false,
    providerName: 'SSO',
  });
  const [twoFaEmergencyDisabled, setTwoFaEmergencyDisabled] = useState<boolean>(false);
  const [requires2faSetup, setRequires2faSetup] = useState<boolean>(false);
  const [authLoading, setAuthLoading] = useState<boolean>(true);

  const [state, setState] = useState<ProxyState | null>(null);
  const [proxyStatus, setProxyStatus] = useState<ProxyRuntimeStatus | null>(null);
  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
    const themeMeta = document.querySelector('meta[name="theme-color"]');
    if (themeMeta) {
      themeMeta.setAttribute('content', darkMode ? '#0f172a' : '#ffffff');
    }
    try {
      localStorage.setItem(THEME_KEY, darkMode ? 'dark' : 'light');
    } catch {
      // Ignore storage errors
    }
  }, [darkMode]);

  const fetchProxyStatus = useCallback(async (tokenOverride?: string | null) => {
    const activeToken = tokenOverride ?? authToken;
    if (!activeToken) return;
    try {
      const res = await fetch('/api/v1/proxy/status', {
        credentials: 'same-origin',
        headers: {
          Authorization: `Bearer ${activeToken}`,
          'X-Requested-With': 'FerroProxy',
        },
      });
      if (res.ok) {
        const status = (await res.json()) as ProxyRuntimeStatus;
        setProxyStatus(status);
      }
    } catch {
      // Ignored — handled via offline banner
    }
  }, [authToken]);

  const fetchAuthStatus = useCallback(async (tryRestoreSession = true) => {
    setAuthLoading(true);
    setStatusError(null);
    setStorageError(null);
    const retryDelaysMs = [0, 1200, 2500, 4000];
    try {
      for (let attempt = 0; attempt < retryDelaysMs.length; attempt += 1) {
        if (retryDelaysMs[attempt] > 0) {
          await new Promise((resolve) => setTimeout(resolve, retryDelaysMs[attempt]));
        }
        try {
          if (tryRestoreSession) {
            const meRes = await fetch('/api/v1/auth/me', {
              credentials: 'same-origin',
              cache: 'no-store',
              headers: { 'X-Requested-With': 'FerroProxy' },
            });
            if (meRes.ok) {
              const meData = (await meRes.json()) as {
                token?: string;
                user?: AdminUser;
                clientIp?: string;
                twoFaEmergencyDisabled?: boolean;
                requires2faSetup?: boolean;
                state?: ProxyState;
              };
              if (meData.token && meData.user && meData.state) {
                setAuthToken(meData.token);
                setCurrentUser(meData.user);
                setClientIp(meData.clientIp || '127.0.0.1');
                setTwoFaEmergencyDisabled(Boolean(meData.twoFaEmergencyDisabled));
                setRequires2faSetup(Boolean(meData.requires2faSetup));
                setState(meData.state);
                setNeedsBootstrap(false);
                setStatusError(null);
                setStorageError(null);
                if (meData.requires2faSetup || meData.twoFaEmergencyDisabled) {
                  setActiveSection('users');
                }
                if (!meData.requires2faSetup) {
                  void fetchProxyStatus(meData.token);
                }
                return;
              }
            }
          }

          const res = await fetch('/api/v1/auth/status', {
            credentials: 'same-origin',
            cache: 'no-store',
          });
          if (res.ok) {
            const data = (await res.json()) as {
              needsBootstrap?: boolean;
              storageError?: string | null;
              clientIp?: string;
              enforceIpAllowlist?: boolean;
              sso?: { enabled: boolean; providerName: string };
            };
            if (typeof data.needsBootstrap === 'boolean') {
              setNeedsBootstrap(Boolean(data.needsBootstrap) && !data.storageError);
              setStorageError(data.storageError || null);
              setClientIp(data.clientIp || '127.0.0.1');
              setEnforceIpAllowlist(Boolean(data.enforceIpAllowlist));
              setSsoStatus(data.sso || { enabled: false, providerName: 'SSO' });
              setStatusError(null);
              return;
            }
          }
        } catch {
          // Transient network / container restart error — retry below
        }
      }

      // Server konnte nach mehreren Versuchen nicht erreicht werden — niemals fälschlich in die Ersteinrichtung fallen!
      setNeedsBootstrap(false);
      setStatusError(
        'Der FerroProxy-Server startet gerade neu oder ist vorübergehend nicht erreichbar. Bestehende Konfigurationen bleiben unverändert.'
      );
    } finally {
      setAuthLoading(false);
    }
  }, [fetchProxyStatus]);

  useEffect(() => {
    void fetchAuthStatus(true);
    // Run only once on initial mount to restore persisted HttpOnly cookie session
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((curr) => (curr === msg ? null : curr)), 3000);
  };

  const apiRequest = async (
    url: string,
    method: 'GET' | 'POST' | 'PUT' | 'DELETE',
    body?: unknown
  ): Promise<{ ok: boolean; data?: ProxyState; error?: string }> => {
    if (!authToken) {
      return { ok: false, error: 'Nicht angemeldet.' };
    }
    try {
      const res = await fetch(url, {
        method,
        credentials: 'same-origin',
        headers: {
          Authorization: `Bearer ${authToken}`,
          'X-Requested-With': 'FerroProxy',
          ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      if (res.status === 401) {
        setAuthToken(null);
        setCurrentUser(null);
        setState(null);
        void fetchAuthStatus(false);
        return { ok: false, error: 'Sitzung abgelaufen. Bitte erneut anmelden.' };
      }
      const json = (await res.json().catch(() => ({}))) as ProxyState & { error?: string };
      if (!res.ok) {
        const errText = json.error || `Anfrage fehlgeschlagen (${res.status})`;
        showToast(errText);
        return { ok: false, error: errText };
      }
      setState(json);
      if (currentUser) {
        const refreshed = json.users?.find((u) => u.id === currentUser.id);
        if (refreshed) setCurrentUser(refreshed);
      }
      void fetchProxyStatus(authToken);
      return { ok: true, data: json };
    } catch {
      const errText = 'Server nicht erreichbar.';
      showToast(errText);
      return { ok: false, error: errText };
    }
  };

  const handleAuthenticated = (payload: {
    token: string;
    user: AdminUser;
    clientIp: string;
    twoFaEmergencyDisabled?: boolean;
    requires2faSetup?: boolean;
    state: ProxyState;
  }) => {
    setAuthToken(payload.token);
    setCurrentUser(payload.user);
    setClientIp(payload.clientIp);
    setTwoFaEmergencyDisabled(Boolean(payload.twoFaEmergencyDisabled));
    setRequires2faSetup(Boolean(payload.requires2faSetup));
    setState(payload.state);
    setNeedsBootstrap(false);
    setActiveSection(payload.twoFaEmergencyDisabled || payload.requires2faSetup ? 'users' : 'overview');
    if (!payload.requires2faSetup) {
      void fetchProxyStatus(payload.token);
    }
    showToast(
      payload.requires2faSetup
        ? '2FA-Pflicht aktiv: Bitte richten Sie zuerst 2FA ein'
        : payload.twoFaEmergencyDisabled
          ? 'Angemeldet im 2FA-Notfallmodus (FERROPROXY_DISABLE_2FA aktiv)'
          : `Willkommen, ${payload.user.name}`
    );
  };

  const handleLogout = async () => {
    if (authToken) {
      await fetch('/api/v1/auth/logout', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          Authorization: `Bearer ${authToken}`,
          'X-Requested-With': 'FerroProxy',
        },
      }).catch(() => {});
    }
    setAuthToken(null);
    setCurrentUser(null);
    setTwoFaEmergencyDisabled(false);
    setRequires2faSetup(false);
    setState(null);
    setProxyStatus(null);
    void fetchAuthStatus(false);
  };

  if (authLoading) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex items-center justify-center text-sm text-slate-500 dark:text-slate-400">
        Verbinde mit FerroProxy-Server…
      </div>
    );
  }

  if (statusError || storageError) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex items-center justify-center p-4">
        <div className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4 shadow-sm">
          <h1 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            {storageError
              ? 'Datenverzeichnis vorübergehend geschützt'
              : 'FerroProxy-Server startet neu'}
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
            {storageError || statusError}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Die Ersteinrichtung wird in diesem Zustand bewusst nicht gestartet, um bestehende
            Einstellungen zu schützen.
          </p>
          <div className="pt-1 flex items-center gap-3">
            <button
              type="button"
              onClick={() => void fetchAuthStatus(true)}
              className="px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors"
            >
              Erneut verbinden
            </button>
          </div>
        </div>
        <OfflineIndicator />
      </div>
    );
  }

  if (!authToken || !currentUser || !state) {
    return (
      <>
        <LoginView
          needsBootstrap={needsBootstrap}
          clientIp={clientIp}
          enforceIpAllowlist={enforceIpAllowlist}
          ssoStatus={ssoStatus}
          darkMode={darkMode}
          onToggleDark={() => setDarkMode((d) => !d)}
          onAuthenticated={handleAuthenticated}
          onSsoComplete={() => void fetchAuthStatus(true)}
        />
        <OfflineIndicator />
      </>
    );
  }

  // Handlers backed by authenticated Express API
  const handleSaveHost = async (host: ProxyHost) => {
    const res = await apiRequest('/api/v1/hosts', 'POST', host);
    if (res.ok) showToast(`Proxy-Host „${host.domainNames[0]}“ gespeichert`);
  };

  const handleDeleteHost = async (id: string) => {
    const res = await apiRequest(`/api/v1/hosts/${encodeURIComponent(id)}`, 'DELETE');
    if (res.ok) showToast('Proxy-Host gelöscht');
  };

  const handleToggleHost = async (id: string) => {
    await apiRequest(`/api/v1/hosts/${encodeURIComponent(id)}/toggle`, 'POST');
  };

  const handleSaveRedirection = async (item: RedirectionHost) => {
    const res = await apiRequest('/api/v1/redirections', 'POST', item);
    if (res.ok) showToast(`Weiterleitung „${item.domainNames[0]}“ gespeichert`);
  };

  const handleDeleteRedirection = async (id: string) => {
    const res = await apiRequest(`/api/v1/redirections/${encodeURIComponent(id)}`, 'DELETE');
    if (res.ok) showToast('Weiterleitung gelöscht');
  };

  const handleToggleRedirection = async (id: string) => {
    await apiRequest(`/api/v1/redirections/${encodeURIComponent(id)}/toggle`, 'POST');
  };

  const handleSaveStream = async (item: StreamRule) => {
    const res = await apiRequest('/api/v1/streams', 'POST', item);
    if (res.ok) showToast(`Stream „${item.name}“ gespeichert`);
  };

  const handleDeleteStream = async (id: string) => {
    const res = await apiRequest(`/api/v1/streams/${encodeURIComponent(id)}`, 'DELETE');
    if (res.ok) showToast('Stream gelöscht');
  };

  const handleToggleStream = async (id: string) => {
    await apiRequest(`/api/v1/streams/${encodeURIComponent(id)}/toggle`, 'POST');
  };

  const handleSaveWellKnown = async (entry: WellKnownEntry): Promise<string | null> => {
    const res = await apiRequest('/api/v1/well-known', 'POST', entry);
    if (res.ok) {
      showToast(`/.well-known/${entry.path} gespeichert`);
      return null;
    }
    return res.error || 'Fehler beim Speichern.';
  };

  const handleDeleteWellKnown = async (id: string) => {
    const res = await apiRequest(`/api/v1/well-known/${encodeURIComponent(id)}`, 'DELETE');
    if (res.ok) showToast('.well-known-Eintrag gelöscht');
  };

  const handleToggleWellKnown = async (id: string) => {
    await apiRequest(`/api/v1/well-known/${encodeURIComponent(id)}/toggle`, 'POST');
  };

  const handleSaveDefaultPage = async (cfg: DefaultPageConfig): Promise<string | null> => {
    const res = await apiRequest('/api/v1/default-page', 'PUT', cfg);
    if (res.ok) {
      showToast(
        cfg.mode === 'redirect'
          ? 'Default-Seite (Weiterleitung) gespeichert'
          : cfg.mode === 'html'
            ? 'Default-Seite (HTML) gespeichert'
            : 'Default-Seite auf Standard 404 gesetzt'
      );
      return null;
    }
    return res.error || 'Default-Seite konnte nicht gespeichert werden.';
  };

  const handleSaveCertificate = async (cert: CertCreatePayload): Promise<string | null> => {
    const res = await apiRequest('/api/v1/certificates', 'POST', cert);
    if (res.ok) {
      showToast(
        cert.provider === 'letsencrypt'
          ? `Let’s Encrypt Zertifikat für ${cert.domainNames[0]} ausgestellt`
          : `Zertifikat „${cert.niceName}“ hinterlegt`
      );
      return null;
    }
    return res.error || 'Zertifikat konnte nicht ausgestellt werden.';
  };

  const handleDeleteCertificate = async (id: string) => {
    const res = await apiRequest(`/api/v1/certificates/${encodeURIComponent(id)}`, 'DELETE');
    if (res.ok) showToast('Zertifikat gelöscht');
  };

  const handleRenewCertificate = async (id: string): Promise<string | null> => {
    const res = await apiRequest(`/api/v1/certificates/${encodeURIComponent(id)}/renew`, 'POST');
    if (res.ok) {
      showToast('Let’s Encrypt Zertifikat erfolgreich verlängert');
      return null;
    }
    return res.error || 'Zertifikat konnte nicht verlängert werden.';
  };

  const handleSaveCertApiConfig = async (
    cfg: Pick<CertApiConfig, 'enabled' | 'allowPrivateKeyExport' | 'allowedCidrs'>
  ): Promise<string | null> => {
    const res = await apiRequest('/api/v1/cert-api/config', 'PUT', cfg);
    if (res.ok) {
      showToast('Zertifikats-API gespeichert');
      return null;
    }
    return res.error || 'Fehler beim Speichern.';
  };

  const handleCreateCertApiToken = async (
    payload: CreateCertTokenPayload
  ): Promise<{ ok: boolean; error?: string; plaintextToken?: string; state?: ProxyState }> => {
    try {
      const response = await fetch('/api/v1/cert-api/tokens', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${authToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      });
      const data = await response.json();
      if (!response.ok) {
        return { ok: false, error: data.error || 'Token konnte nicht erzeugt werden.' };
      }
      if (data.state) setState(data.state as ProxyState);
      showToast(`API-Token „${payload.name}“ erstellt`);
      return { ok: true, plaintextToken: data.plaintextToken, state: data.state };
    } catch {
      return { ok: false, error: 'Verbindung zum Server fehlgeschlagen.' };
    }
  };

  const handleToggleCertApiToken = async (id: string) => {
    await apiRequest(`/api/v1/cert-api/tokens/${encodeURIComponent(id)}/toggle`, 'POST');
  };

  const handleDeleteCertApiToken = async (id: string) => {
    const res = await apiRequest(`/api/v1/cert-api/tokens/${encodeURIComponent(id)}`, 'DELETE');
    if (res.ok) showToast('API-Token widerrufen');
  };

  const handleToggleCertSyncEnabled = async (enabled: boolean): Promise<string | null> => {
    const res = await apiRequest('/api/v1/cert-sync/config', 'PUT', { enabled });
    if (res.ok) {
      showToast(enabled ? 'FerroProxy-Cert-Sync aktiviert' : 'FerroProxy-Cert-Sync pausiert');
      return null;
    }
    return res.error || 'Fehler beim Speichern.';
  };

  const handleSaveCertSyncSource = async (
    payload: SaveCertSyncSourcePayload
  ): Promise<string | null> => {
    const res = await apiRequest('/api/v1/cert-sync/sources', 'POST', payload);
    if (res.ok) {
      showToast(`Remote-FerroProxy „${payload.name}“ gespeichert`);
      return null;
    }
    return res.error || 'Fehler beim Speichern.';
  };

  const handleToggleCertSyncSource = async (id: string) => {
    await apiRequest(`/api/v1/cert-sync/sources/${encodeURIComponent(id)}/toggle`, 'POST');
  };

  const handleDeleteCertSyncSource = async (id: string) => {
    const res = await apiRequest(`/api/v1/cert-sync/sources/${encodeURIComponent(id)}`, 'DELETE');
    if (res.ok) showToast('Remote-FerroProxy entfernt');
  };

  const handleRunCertSyncSource = async (
    id: string
  ): Promise<{ ok: boolean; message?: string; error?: string }> => {
    try {
      const response = await fetch(`/api/v1/cert-sync/sources/${encodeURIComponent(id)}/run`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          Authorization: `Bearer ${authToken}`,
          'X-Requested-With': 'FerroProxy',
        },
      });
      const data = await response.json();
      if (data.state) setState(data.state as ProxyState);
      if (!response.ok) {
        return { ok: false, error: data.error || 'Synchronisation fehlgeschlagen.' };
      }
      showToast(data.message || 'Zertifikate synchronisiert');
      return { ok: true, message: data.message };
    } catch {
      return { ok: false, error: 'Verbindung zum Server fehlgeschlagen.' };
    }
  };

  const handleSaveAccessList = async (acl: AccessList) => {
    const res = await apiRequest('/api/v1/access-lists', 'POST', acl);
    if (res.ok) showToast(`Zugriffsliste „${acl.name}“ gespeichert`);
  };

  const handleDeleteAccessList = async (id: string) => {
    const res = await apiRequest(`/api/v1/access-lists/${encodeURIComponent(id)}`, 'DELETE');
    if (res.ok) showToast('Zugriffsliste gelöscht');
  };

  const handleSaveUser = async (user: AdminUser & { password?: string }): Promise<string | null> => {
    const res = await apiRequest('/api/v1/users', 'POST', user);
    if (res.ok) {
      showToast(`Admin-Konto „${user.email}“ gespeichert`);
      return null;
    }
    return res.error || 'Fehler beim Speichern.';
  };

  const handleSyncAuthState = (
    nextState: ProxyState,
    nextUser?: AdminUser,
    message?: string,
    upgradedToken?: string
  ) => {
    setState(nextState);
    if (upgradedToken) {
      setAuthToken(upgradedToken);
      setRequires2faSetup(false);
      void fetchProxyStatus(upgradedToken);
    }
    if (nextUser) {
      setCurrentUser(nextUser);
    } else if (currentUser) {
      const refreshed = nextState.users.find((u) => u.id === currentUser.id);
      if (refreshed) setCurrentUser(refreshed);
    }
    if (message) showToast(message);
  };

  const handleSaveAdminSecurity = async (sec: AdminSecurityConfig): Promise<string | null> => {
    const res = await apiRequest('/api/v1/admin-security', 'PUT', sec);
    if (res.ok) {
      setEnforceIpAllowlist(sec.enforceIpAllowlist);
      showToast('Admin-Sicherheit gespeichert');
      return null;
    }
    return res.error || 'Fehler beim Speichern.';
  };

  const handleSaveAdminSso = async (sso: AdminSsoConfig): Promise<string | null> => {
    const res = await apiRequest('/api/v1/admin-sso', 'PUT', sso);
    if (res.ok) {
      setSsoStatus({
        enabled: Boolean(sso.enabled && sso.issuerUrl && sso.clientId),
        providerName: sso.providerName || 'SSO',
      });
      showToast(sso.enabled ? `Admin-SSO (${sso.providerName || 'OIDC'}) gespeichert` : 'Admin-SSO deaktiviert');
      return null;
    }
    return res.error || 'Fehler beim Speichern der Admin-SSO-Konfiguration.';
  };

  const handleSaveCrowdSec = async (
    cfg: CrowdSecConfig & { apiKey?: string }
  ): Promise<string | null> => {
    const res = await apiRequest('/api/v1/crowdsec', 'PUT', cfg);
    if (res.ok) {
      showToast(cfg.enabled ? 'CrowdSec Bouncer gespeichert' : 'CrowdSec Bouncer deaktiviert');
      return null;
    }
    return res.error || 'Fehler beim Speichern.';
  };

  const handleSaveGeoIp = async (
    cfg: GeoIpConfig & { maxmindLicenseKey?: string }
  ): Promise<string | null> => {
    const res = await apiRequest('/api/v1/geoip', 'PUT', cfg);
    if (res.ok) {
      showToast(cfg.enabled ? 'GeoIP-Blocker gespeichert' : 'GeoIP-Blocker deaktiviert');
      return null;
    }
    return res.error || 'Fehler beim Speichern.';
  };

  const handleUpdatePorts = async (httpPort: number, httpsPort: number, adminPort: number) => {
    const res = await apiRequest('/api/v1/ports', 'PUT', { httpPort, httpsPort, adminPort });
    if (res.ok) showToast(`Proxy-Ports aktualisiert (HTTP :${httpPort} / HTTPS :${httpsPort})`);
  };

  const handleReloadProxy = async () => {
    if (!authToken) return;
    try {
      const res = await fetch('/api/v1/proxy/reload', {
        method: 'POST',
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (res.ok) {
        const status = (await res.json()) as ProxyRuntimeStatus;
        setProxyStatus(status);
        showToast('Live-Proxy-Konfiguration neu geladen');
      } else {
        showToast('Proxy-Reload fehlgeschlagen');
      }
    } catch {
      showToast('Server nicht erreichbar.');
    }
  };

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      <Sidebar
        activeSection={requires2faSetup ? 'users' : activeSection}
        onSelectSection={(sec) => {
          if (requires2faSetup && sec !== 'users') {
            showToast('2FA-Pflicht aktiv: Bitte zuerst Authenticator-App oder Sicherheitsschlüssel einrichten.');
            setActiveSection('users');
            return;
          }
          setActiveSection(sec);
        }}
        state={state}
        currentUser={currentUser}
        clientIp={clientIp}
        onLogout={() => void handleLogout()}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 sticky top-0 z-30 bg-white/95 dark:bg-slate-900/95 backdrop-blur-xs border-b border-slate-200 dark:border-slate-800 px-4 sm:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Menü öffnen"
              className="lg:hidden p-2 -ml-2 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg"
            >
              <Menu className="w-5 h-5" />
            </button>
            <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm truncate">
              <span className="text-slate-400 dark:text-slate-500 hidden sm:inline">
                FerroProxy
              </span>
              <span
                aria-hidden="true"
                className="text-slate-300 dark:text-slate-700 hidden sm:inline"
              >
                /
              </span>
              <span className="font-display font-semibold text-slate-900 dark:text-slate-100 truncate">
                {SECTION_LABELS[requires2faSetup ? 'users' : activeSection]}
              </span>
            </nav>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <PWAInstallButton />
            <button
              onClick={() => setDarkMode((d) => !d)}
              title={darkMode ? 'Helles Design' : 'Dunkles Design'}
              aria-label={darkMode ? 'Helles Design aktivieren' : 'Dunkles Design aktivieren'}
              className="p-2 text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg transition-colors"
            >
              {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
          </div>
        </header>

        <main className="flex-1 w-full max-w-[1320px] mx-auto px-4 sm:px-8 py-7">
          {proxyStatus?.persistenceError && (
            <div
              role="alert"
              className="mb-6 p-4 rounded-xl border border-red-300 dark:border-red-800 bg-red-50 dark:bg-red-950/40 text-sm text-red-900 dark:text-red-200"
            >
              <strong>Speicher-Warnung (/data):</strong> {proxyStatus.persistenceError}
            </div>
          )}
          {requires2faSetup && (
            <div
              role="alert"
              className="mb-6 p-4 rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 text-sm text-amber-900 dark:text-amber-200"
            >
              <strong>2FA-Pflicht aktiv:</strong> Für das Admin-Konto ist eine Zwei-Faktor-Authentifizierung
              vorgeschrieben. Bitte richten Sie unten eine <strong>Authenticator-App (TOTP)</strong> oder
              einen <strong>Passkey / Sicherheitsschlüssel</strong> ein, um alle weiteren Bereiche freizuschalten.
            </div>
          )}
          <Suspense
            fallback={
              <div className="py-12 text-center text-xs text-slate-500 dark:text-slate-400">
                Ansicht wird geladen…
              </div>
            }
          >
            {!requires2faSetup && activeSection === 'overview' && (
              <OverviewView
                state={state}
                proxyStatus={proxyStatus}
                onNavigate={setActiveSection}
                onUpdatePorts={handleUpdatePorts}
                onReloadProxy={handleReloadProxy}
              />
            )}
            {!requires2faSetup && activeSection === 'hosts' && (
              <ProxyHostsView
                hosts={state.proxyHosts}
                certificates={state.certificates}
                accessLists={state.accessLists}
                onSaveHost={(h) => void handleSaveHost(h)}
                onDeleteHost={(id) => void handleDeleteHost(id)}
                onToggleHost={(id) => void handleToggleHost(id)}
              />
            )}
            {!requires2faSetup && activeSection === 'redirections' && (
              <RedirectionsView
                redirections={state.redirectionHosts}
                certificates={state.certificates}
                onSave={(r) => void handleSaveRedirection(r)}
                onDelete={(id) => void handleDeleteRedirection(id)}
                onToggle={(id) => void handleToggleRedirection(id)}
              />
            )}
            {!requires2faSetup && activeSection === 'streams' && (
              <StreamsView
                streams={state.streams}
                onSave={(s) => void handleSaveStream(s)}
                onDelete={(id) => void handleDeleteStream(id)}
                onToggle={(id) => void handleToggleStream(id)}
              />
            )}
            {!requires2faSetup && activeSection === 'well-known' && (
              <WellKnownView
                entries={state.wellKnownEntries || []}
                proxyHosts={state.proxyHosts}
                redirectionHosts={state.redirectionHosts}
                onSave={handleSaveWellKnown}
                onDelete={(id) => void handleDeleteWellKnown(id)}
                onToggle={(id) => void handleToggleWellKnown(id)}
              />
            )}
            {!requires2faSetup && activeSection === 'default-page' && (
              <DefaultPageView
                defaultPage={
                  state.defaultPage || {
                    mode: 'not_found',
                    scope: 'all_unmatched',
                    redirectUrl: '',
                    redirectCode: 302,
                    preservePath: false,
                    htmlStatusCode: 404,
                    htmlContent: '',
                  }
                }
                proxyHosts={state.proxyHosts}
                redirectionHosts={state.redirectionHosts}
                certificates={state.certificates}
                onSave={handleSaveDefaultPage}
              />
            )}
            {!requires2faSetup && activeSection === 'certificates' && (
              <CertificatesView
                certificates={state.certificates}
                certApi={
                  state.certApi || {
                    enabled: true,
                    allowPrivateKeyExport: true,
                    allowedCidrs: [],
                    tokens: [],
                  }
                }
                certSync={state.certSync || { enabled: false, sources: [] }}
                hosts={state.proxyHosts}
                onSave={handleSaveCertificate}
                onDelete={(id) => void handleDeleteCertificate(id)}
                onRenew={handleRenewCertificate}
                onSaveCertApiConfig={handleSaveCertApiConfig}
                onCreateCertApiToken={handleCreateCertApiToken}
                onToggleCertApiToken={(id) => void handleToggleCertApiToken(id)}
                onDeleteCertApiToken={(id) => void handleDeleteCertApiToken(id)}
                onToggleCertSyncEnabled={handleToggleCertSyncEnabled}
                onSaveCertSyncSource={handleSaveCertSyncSource}
                onToggleCertSyncSource={(id) => void handleToggleCertSyncSource(id)}
                onDeleteCertSyncSource={(id) => void handleDeleteCertSyncSource(id)}
                onRunCertSyncSource={handleRunCertSyncSource}
              />
            )}
            {!requires2faSetup && activeSection === 'access' && (
              <AccessListsView
                accessLists={state.accessLists}
                hosts={state.proxyHosts}
                onSave={(a) => void handleSaveAccessList(a)}
                onDelete={(id) => void handleDeleteAccessList(id)}
              />
            )}
            {!requires2faSetup && activeSection === 'crowdsec' && (
              <CrowdSecView
                crowdsec={state.crowdsec}
                authToken={authToken}
                onSave={handleSaveCrowdSec}
              />
            )}
            {!requires2faSetup && activeSection === 'geoip' && (
              <GeoIpView
                geoIp={state.geoIp}
                authToken={authToken}
                onSave={handleSaveGeoIp}
              />
            )}
            {(requires2faSetup || activeSection === 'users') && (
              <UsersAccessControlView
                currentUser={currentUser}
                adminSecurity={state.adminSecurity}
                clientIp={clientIp}
                authToken={authToken}
                twoFaEmergencyDisabled={twoFaEmergencyDisabled}
                onSaveUser={handleSaveUser}
                onSaveAdminSecurity={handleSaveAdminSecurity}
                onSaveAdminSso={handleSaveAdminSso}
                onSyncAuthState={handleSyncAuthState}
              />
            )}
            {!requires2faSetup && activeSection === 'tester' && <RoutingTesterView state={state} />}
          </Suspense>
        </main>
      </div>

      <OfflineIndicator />

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 px-4 py-2.5 text-sm font-medium text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-900 rounded-lg shadow-lg"
        >
          {toast}
        </div>
      )}
    </div>
  );
}

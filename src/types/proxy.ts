export type Scheme = 'http' | 'https';

export interface AdminSecurityKeyInfo {
  id: string; // Base64URL Credential-ID
  name: string; // z. B. "YubiKey 5C NFC"
  algorithm: 'ES256' | 'RS256';
  transports: string[];
  createdAt: string;
  lastUsedAt?: string;
  signCount: number;
  publicKeySpki?: string; // Öffentlicher Schlüssel (Base64URL SPKI DER) für Rust/TOML-Export
}

export interface AdminUser {
  id: string;
  name: string;
  email: string;
  enabled: boolean;
  allowedIps: string[]; // Leere Liste = keine kontospezifische IP-Beschränkung
  createdAt: string;
  lastLoginAt?: string;
  totpEnabled?: boolean;
  backupCodesRemaining?: number;
  securityKeys?: AdminSecurityKeyInfo[];
}

export interface AdminSsoConfig {
  enabled: boolean;
  providerName: string;
  issuerUrl: string;
  clientId: string;
  hasStoredClientSecret?: boolean;
  clientSecret?: string; // Nur beim Speichern übermittelt, niemals im State/Response gespeichert
  clearClientSecret?: boolean; // Nur beim Speichern übermittelt
  clientSecretEnv?: string; // Optionaler Fallback über Umgebungsvariable
  scopes: string[];
  groupsClaim: string; // Standard: 'groups' (unterstützt auch Pfad wie 'realm_access.roles')
  allowedGroups: string[]; // z. B. ['ferroproxy-admins']
  allowedEmails: string[]; // z. B. ['admin@firma.de', '*@ops.firma.de']
  allowAllAuthenticated?: boolean; // Nur aktivieren, wenn IdP den Zugriff bereits auf diese App einschränkt
  publicBaseUrl?: string; // Optionale externe Admin-URL (z. B. https://proxy.meinedomain.de)
}

export interface AdminSecurityConfig {
  enforceIpAllowlist: boolean;
  allowedCidrs: string[];
  sessionTtlHours: number;
  allowedOrigins: string[];
  require2fa?: boolean;
  sso?: AdminSsoConfig;
}

export interface CustomLocation {
  id: string;
  path: string;
  forwardScheme: Scheme;
  forwardHost: string;
  forwardPort: number;
  stripPrefix: boolean;
  customHeaders: Record<string, string>;
}

export type BotProtectionMode = 'challenge' | 'strict';

export interface BotProtectionConfig {
  enabled: boolean;
  difficulty: number; // Führende Hex-Nullen für SHA-256 PoW (3..6, Standard 4 wie Anubis)
  mode: BotProtectionMode; // 'challenge' = PoW für alle; 'strict' = bekannte KI-Scraper sofort 403
  cookieTtlHours: number; // Gültigkeit des signierten Pass-Cookies
  bypassPaths: string[]; // Pfade ohne PoW (z. B. /.well-known/, /api/, /info/refs)
  bypassCidrs: string[]; // Vertrauenswürdige IP/CIDR-Bereiche ohne PoW
  blockedUserAgents: string[]; // Bekannte KI-Scraper / aggressive Crawler
  allowedUserAgents: string[]; // Erlaubte Bots (z. B. Monitoring / Suchmaschinen)
  allowLinkPreviews: boolean; // OpenGraph-Vorschauen (Discord, Telegram, Mastodon, Slack) zulassen
}

export type HostGeoIpMode = 'inherit' | 'disabled' | 'allowlist' | 'blocklist';

export interface HostGeoIpOverride {
  mode: HostGeoIpMode;
  countries: string[];
}

export type ForwardPathMode = 'root' | 'redirect' | 'prefix';

export interface ProxyHost {
  id: string;
  domainNames: string[];
  forwardScheme: Scheme;
  forwardHost: string;
  forwardPort: number;
  forwardPath?: string; // Optionaler Ziel-Pfad auf dem Upstream-Server, z. B. "/status/coratis"
  forwardPathMode?: ForwardPathMode; // 'redirect' = / -> 302 Ziel-Pfad (Standard), 'root' = nur / intern umschreiben, 'prefix' = Präfix vor alle Pfade
  enabled: boolean;
  certificateId: string | null;
  forceSsl: boolean;
  http2Support: boolean;
  hstsEnabled: boolean;
  hstsSubdomains: boolean;
  websocketSupport: boolean;
  cacheAssets: boolean;
  blockExploits: boolean;
  accessListId: string | null;
  crowdsecEnabled?: boolean;
  geoIp?: HostGeoIpOverride;
  botProtection?: BotProtectionConfig;
  locations: CustomLocation[];
  customHeaders: Record<string, string>;
  createdAt: string;
}

export type GeoIpMode = 'blocklist' | 'allowlist';
export type GeoIpProvider = 'maxmind_geolite2' | 'dbip_lite' | 'custom_mmdb';
export type GeoIpUnknownAction = 'allow' | 'block';
export type GeoIpBlockStatus = 403 | 451 | 429;

export interface GeoIpConfig {
  enabled: boolean;
  provider: GeoIpProvider;
  dbPath: string;
  asnDbPath: string;
  mode: GeoIpMode;
  countries: string[];
  blockedAsns: number[];
  bypassCidrs: string[];
  allowPrivateIps: boolean;
  unknownCountryAction: GeoIpUnknownAction;
  blockHttpStatus: GeoIpBlockStatus;
  injectCountryHeader: boolean;
  countryHeaderName: string;
  autoUpdateContainer: boolean;
  maxmindAccountId?: string;
  hasMaxMindLicenseKey?: boolean;
}

export interface GeoIpRuntimeStatus {
  countryDbLoaded: boolean;
  countryDbPath: string;
  countryDbBuildDate: string | null;
  countryDbType: string | null;
  countryDbSizeBytes: number | null;
  asnDbLoaded: boolean;
  asnDbBuildDate: string | null;
  lastUpdatedAt: string | null;
  lastUpdateError: string | null;
  updating: boolean;
  blockedRequestsTotal: number;
}

export interface GeoIpLookupResponse {
  ip: string;
  isPrivate: boolean;
  countryCode: string | null;
  countryName: string | null;
  asn: number | null;
  asnOrg: string | null;
  databaseLoaded: boolean;
  blocked?: boolean;
  reason?: string;
}

export type CrowdSecMode = 'stream' | 'live';
export type CrowdSecDecisionType = 'ban' | 'captcha';
export type CrowdSecCaptchaAction = 'pow_challenge' | 'ban';

export interface CrowdSecDecision {
  id: string;
  scope: 'ip' | 'range';
  value: string;
  type: CrowdSecDecisionType;
  origin: 'crowdsec' | 'CAPI' | 'cscli' | 'lists';
  scenario: string;
  duration: string;
}

export interface CrowdSecConfig {
  enabled: boolean;
  lapiUrl: string;
  apiKeyEnv: string;
  mode: CrowdSecMode;
  updateFrequencySecs: number;
  banHttpStatus: 403 | 429;
  captchaAction: CrowdSecCaptchaAction;
  failOpen: boolean;
  appsecEnabled: boolean;
  appsecUrl: string;
  whitelistCidrs: string[];
  decisions: CrowdSecDecision[];
}

export type RedirectCode = 301 | 302 | 307 | 308;

export interface RedirectionHost {
  id: string;
  domainNames: string[];
  forwardScheme: 'http' | 'https' | '$scheme';
  forwardDomainName: string;
  httpCode: RedirectCode;
  preservePath: boolean;
  certificateId: string | null;
  forceSsl: boolean;
  blockExploits: boolean;
  enabled: boolean;
  createdAt: string;
}

export interface StreamRule {
  id: string;
  name: string;
  incomingPort: number;
  forwardingHost: string;
  forwardingPort: number;
  tcpForwarding: boolean;
  udpForwarding: boolean;
  enabled: boolean;
  createdAt: string;
}

export type CertificateProvider = 'letsencrypt' | 'custom' | 'synced';
export type AcmeChallenge = 'http-01' | 'dns-01';
export type DnsProvider = 'cloudflare' | 'hetzner' | 'duckdns';

export interface TlsCertificate {
  id: string;
  niceName: string;
  provider: CertificateProvider;
  domainNames: string[];
  acmeEmail?: string;
  acmeChallenge?: AcmeChallenge;
  acmeStaging?: boolean;
  dnsProvider?: DnsProvider;
  hasDnsToken?: boolean;
  issuer?: string;
  autoRenew: boolean;
  issuedAt: string;
  expiresAt: string;
  fingerprint: string;
  certPath: string;
  keyPath: string;
  syncedFromSourceId?: string;
  syncedFromName?: string;
  hasPemMaterial?: boolean;
}

export interface CertApiToken {
  id: string;
  name: string;
  tokenPrefix: string; // Sichtbares Präfix zur Zuordnung, z. B. "fp_cert_9f2a..."
  tokenHash: string; // SHA-256 Hex-Hash (Klartext wird nie gespeichert)
  allowedDomains: string[]; // Leer = Zugriff auf alle Zertifikate
  allowedIps: string[]; // Optionale CIDR-Allowlist pro Token
  includePrivateKey: boolean; // Steuert Abruf von privkey.pem und Combined Bundle
  enabled: boolean;
  createdAt: string;
  expiresAt?: string;
  lastUsedAt?: string;
}

export interface CertApiConfig {
  enabled: boolean;
  allowPrivateKeyExport: boolean;
  allowedCidrs: string[];
  tokens: CertApiToken[];
}

export type CertSyncStatus = 'idle' | 'ok' | 'error';

export interface CertSyncSource {
  id: string;
  name: string;
  baseUrl: string;
  hasToken: boolean; // Zeigt an, ob ein API-Token verschlüsselt (AES-256-GCM) auf dem Server hinterlegt ist
  domainFilter: string[]; // Leer = alle vom Hub freigegebenen Zertifikate übernehmen
  syncIntervalMins: number;
  allowSelfSignedTls: boolean;
  enabled: boolean;
  lastSyncAt?: string;
  lastSyncStatus: CertSyncStatus;
  lastSyncMessage?: string;
  syncedCount: number;
}

export interface CertSyncConfig {
  enabled: boolean;
  sources: CertSyncSource[];
}

export interface AccessClientRule {
  id: string;
  directive: 'allow' | 'deny';
  address: string; // IPv4/IPv6 oder CIDR z. B. 10.0.0.0/8, all
  comment?: string;
}

export interface BasicAuthUser {
  id: string;
  username: string;
  passwordHash: string;
  password?: string;
  enabled: boolean;
  allowedIps: string[]; // Optionale IP/CIDR-Einschränkung auf Benutzerebene
}

export type AccessAuthMode = 'none' | 'basic' | 'forward_auth' | 'oidc';

export type SsoPreset = 'authelia' | 'authentik' | 'oauth2_proxy' | 'keycloak' | 'custom';

export interface AccessSsoConfig {
  preset: SsoPreset;
  verifyUrl: string;
  signInUrl: string;
  copyHeaders: string[];
  issuerUrl?: string;
  clientId?: string;
  clientSecretEnv?: string;
  hasStoredClientSecret?: boolean;
  /** Nur beim Speichern übertragen — wird serverseitig AES-256-GCM verschlüsselt und nie zurückgegeben */
  clientSecret?: string;
  clearClientSecret?: boolean;
  scopes?: string[];
  callbackPath?: string;
  allowedUsers: string[];
  stripIncomingHeaders: boolean;
}

export interface AccessList {
  id: string;
  name: string;
  authMode: AccessAuthMode;
  satisfyAny: boolean;
  passAuth: boolean;
  clients: AccessClientRule[];
  authUsers: BasicAuthUser[];
  sso?: AccessSsoConfig;
  createdAt: string;
}

export type WellKnownResponseMode = 'inline' | 'redirect';

export interface WellKnownEntry {
  id: string;
  path: string; // Relativer Pfad unter /.well-known/, z. B. "security.txt" oder "matrix/server"
  domains: string[]; // Leer = Global für alle Domains, sonst z. B. ["meinedomain.de"]
  responseMode: WellKnownResponseMode;
  contentType: string;
  body: string;
  redirectUrl: string;
  redirectCode: RedirectCode;
  corsEnabled: boolean;
  cacheControlSecs: number;
  bypassSecurity: boolean; // Vor Redirects, GeoIP, CrowdSec, Anubis PoW & Auth ausliefern
  customHeaders: Record<string, string>;
  description?: string;
  enabled: boolean;
  createdAt: string;
}

export type DefaultPageMode = 'html' | 'redirect' | 'not_found';
export type DefaultPageScope = 'all_unmatched' | 'known_zones_only';
export type DefaultPageHtmlStatus = 200 | 404 | 410 | 451 | 503;

export interface DefaultPageConfig {
  mode: DefaultPageMode;
  scope: DefaultPageScope;
  redirectUrl: string;
  redirectCode: RedirectCode;
  preservePath: boolean;
  htmlStatusCode: DefaultPageHtmlStatus;
  htmlContent: string;
}

export interface AuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  clientIp: string;
  action: string;
  resourceType:
    | 'Proxy-Host'
    | 'Weiterleitung'
    | 'Stream'
    | 'Well-Known'
    | 'Default-Seite'
    | 'Zertifikat'
    | 'Zugriffsliste'
    | 'Benutzer'
    | 'Sicherheit'
    | 'CrowdSec'
    | 'GeoIP'
    | 'System';
  target: string;
}

export interface ProxyState {
  httpPort: number;
  httpsPort: number;
  adminPort: number;
  adminSecurity: AdminSecurityConfig;
  crowdsec: CrowdSecConfig;
  geoIp: GeoIpConfig;
  users: AdminUser[];
  proxyHosts: ProxyHost[];
  redirectionHosts: RedirectionHost[];
  streams: StreamRule[];
  wellKnownEntries: WellKnownEntry[];
  defaultPage: DefaultPageConfig;
  certificates: TlsCertificate[];
  certApi: CertApiConfig;
  certSync: CertSyncConfig;
  accessLists: AccessList[];
  auditLog: AuditEntry[];
}

export interface ProxyListenerStatus {
  port: number;
  listening: boolean;
  error: string | null;
}

export interface StreamListenerStatus {
  id: string;
  incomingPort: number;
  protocol: 'tcp' | 'udp';
  target: string;
  listening: boolean;
  error: string | null;
}

export interface ProxyRuntimeStatus {
  enabled: boolean;
  http: ProxyListenerStatus;
  https: ProxyListenerStatus;
  streams: StreamListenerStatus[];
  loadedTlsDomains: number;
  hasFallbackCert: boolean;
  persistenceActive: boolean;
  persistenceError: string | null;
  dataDir: string | null;
  totalProxiedRequests: number;
}

export type NavSection =
  | 'overview'
  | 'hosts'
  | 'redirections'
  | 'streams'
  | 'well-known'
  | 'default-page'
  | 'certificates'
  | 'access'
  | 'crowdsec'
  | 'geoip'
  | 'users'
  | 'tester';

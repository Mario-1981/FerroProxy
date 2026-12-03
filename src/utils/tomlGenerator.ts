import type { ProxyState } from '../types/proxy';

function escapeToml(str: string): string {
  return str
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
}

function sanitizeYamlComment(str: string): string {
  return str.replace(/[\r\n\x00-\x1f\x7f]+/g, ' ').trim();
}

function tomlStringArray(items: string[]): string {
  return `[${items.map((item) => `"${escapeToml(item)}"`).join(', ')}]`;
}

export function generateFerroProxyToml(state: ProxyState): string {
  const lines: string[] = [
    '# FerroProxy Konfiguration (automatisch generiert)',
    '# Speichern unter ./ferroproxy.toml und mit `ferroproxy --config ferroproxy.toml` starten.',
    '',
    '[server]',
    `http_listen = "0.0.0.0:${state.httpPort}"`,
    `https_listen = "0.0.0.0:${state.httpsPort}"`,
    `admin_listen = "0.0.0.0:${state.adminPort}"`,
    'config_path = "./ferroproxy.toml"',
    'acme_directory = "https://acme-v02.api.letsencrypt.org/directory"',
    'request_timeout_secs = 60',
    '',
    '[admin_security]',
    `enforce_ip_allowlist = ${state.adminSecurity.enforceIpAllowlist}`,
    `allowed_cidrs = ${tomlStringArray(state.adminSecurity.allowedCidrs)}`,
    `session_ttl_hours = ${state.adminSecurity.sessionTtlHours}`,
    `allowed_origins = ${tomlStringArray(state.adminSecurity.allowedOrigins)}`,
    `require_2fa = ${Boolean(state.adminSecurity.require2fa)}`,
    '',
    '[crowdsec]',
    `enabled = ${state.crowdsec.enabled}`,
    `lapi_url = "${escapeToml(state.crowdsec.lapiUrl)}"`,
    `api_key_env = "${escapeToml(state.crowdsec.apiKeyEnv)}"`,
    `mode = "${state.crowdsec.mode}"`,
    `update_frequency_secs = ${state.crowdsec.updateFrequencySecs}`,
    `ban_http_status = ${state.crowdsec.banHttpStatus}`,
    `captcha_action = "${state.crowdsec.captchaAction}"`,
    `fail_open = ${state.crowdsec.failOpen}`,
    `appsec_enabled = ${state.crowdsec.appsecEnabled}`,
    `appsec_url = "${escapeToml(state.crowdsec.appsecUrl)}"`,
    `whitelist_cidrs = ${tomlStringArray(state.crowdsec.whitelistCidrs)}`,
    '',
    '[geoip]',
    `enabled = ${state.geoIp.enabled}`,
    `provider = "${state.geoIp.provider}"`,
    `db_path = "${escapeToml(state.geoIp.dbPath)}"`,
    ...(state.geoIp.asnDbPath ? [`asn_db_path = "${escapeToml(state.geoIp.asnDbPath)}"`] : []),
    `mode = "${state.geoIp.mode}"`,
    `countries = ${tomlStringArray(state.geoIp.countries)}`,
    `blocked_asns = [${state.geoIp.blockedAsns.join(', ')}]`,
    `bypass_cidrs = ${tomlStringArray(state.geoIp.bypassCidrs)}`,
    `allow_private_ips = ${state.geoIp.allowPrivateIps}`,
    `unknown_country_action = "${state.geoIp.unknownCountryAction}"`,
    `block_http_status = ${state.geoIp.blockHttpStatus}`,
    `inject_country_header = ${state.geoIp.injectCountryHeader}`,
    `country_header_name = "${escapeToml(state.geoIp.countryHeaderName)}"`,
    '',
    '[default_page]',
    `mode = "${state.defaultPage?.mode || 'not_found'}"`,
    `scope = "${state.defaultPage?.scope || 'all_unmatched'}"`,
    `redirect_url = "${escapeToml(state.defaultPage?.redirectUrl || '')}"`,
    `redirect_code = ${state.defaultPage?.redirectCode || 302}`,
    `preserve_path = ${Boolean(state.defaultPage?.preservePath)}`,
    `html_status_code = ${state.defaultPage?.htmlStatusCode || 404}`,
    `html_content = "${escapeToml(state.defaultPage?.htmlContent || '')}"`,
    '',
  ];

  // Admin-Konten (einfach 1..N Admins inkl. 2FA: TOTP via Env & USB-Sicherheitsschlüssel)
  for (const user of state.users) {
    const safeEnvSuffix = user.id.replace(/[^A-Za-z0-9]+/g, '_').toUpperCase();
    lines.push('[[admins]]');
    lines.push(`id = "${escapeToml(user.id)}"`);
    lines.push(`name = "${escapeToml(user.name)}"`);
    lines.push(`email = "${escapeToml(user.email)}"`);
    lines.push(`enabled = ${user.enabled}`);
    lines.push('password_hash = "$argon2id$v=19$m=19456,t=2,p=1$set_via_bootstrap_or_api"');
    lines.push(`allowed_ips = ${tomlStringArray(user.allowedIps)}`);
    lines.push(`totp_enabled = ${Boolean(user.totpEnabled)}`);
    if (user.totpEnabled) {
      lines.push(`totp_secret_env = "FERROPROXY_TOTP_${safeEnvSuffix}"`);
    }
    for (const key of user.securityKeys || []) {
      lines.push('');
      lines.push('  [[admins.webauthn_keys]]');
      lines.push(`  id = "${escapeToml(key.id)}"`);
      lines.push(`  name = "${escapeToml(key.name)}"`);
      lines.push(`  algorithm = "${key.algorithm}"`);
      if (key.publicKeySpki) {
        lines.push(`  public_key_spki = "${escapeToml(key.publicKeySpki)}"`);
      }
      lines.push(`  sign_count = ${key.signCount}`);
    }
    lines.push('');
  }

  for (const cert of state.certificates) {
    lines.push('[[certificates]]');
    lines.push(`id = "${escapeToml(cert.id)}"`);
    lines.push(`nice_name = "${escapeToml(cert.niceName)}"`);
    lines.push(`provider = "${cert.provider}"`);
    lines.push(`domain_names = ${tomlStringArray(cert.domainNames)}`);
    if (cert.acmeEmail) lines.push(`acme_email = "${escapeToml(cert.acmeEmail)}"`);
    if (cert.acmeChallenge) lines.push(`acme_challenge = "${cert.acmeChallenge}"`);
    lines.push(`auto_renew = ${cert.autoRenew}`);
    lines.push(`cert_path = "${escapeToml(cert.certPath)}"`);
    lines.push(`key_path = "${escapeToml(cert.keyPath)}"`);
    lines.push(`expires_at = "${escapeToml(cert.expiresAt)}"`);
    if (cert.syncedFromSourceId) {
      lines.push(`synced_from_source_id = "${escapeToml(cert.syncedFromSourceId)}"`);
    }
    lines.push('');
  }

  // Zertifikats-Verteilungs-API (Pull-API für externe Tools & Sekundär-FerroProxy)
  if (state.certApi) {
    lines.push('[cert_api]');
    lines.push(`enabled = ${state.certApi.enabled}`);
    lines.push(`allow_private_key_export = ${state.certApi.allowPrivateKeyExport}`);
    lines.push(`allowed_cidrs = ${tomlStringArray(state.certApi.allowedCidrs)}`);
    lines.push('');
    for (const tok of state.certApi.tokens) {
      lines.push('  [[cert_api.tokens]]');
      lines.push(`  id = "${escapeToml(tok.id)}"`);
      lines.push(`  name = "${escapeToml(tok.name)}"`);
      lines.push(`  token_prefix = "${escapeToml(tok.tokenPrefix)}"`);
      lines.push(`  token_hash = "${escapeToml(tok.tokenHash)}"`);
      lines.push(`  allowed_domains = ${tomlStringArray(tok.allowedDomains)}`);
      lines.push(`  allowed_ips = ${tomlStringArray(tok.allowedIps)}`);
      lines.push(`  include_private_key = ${tok.includePrivateKey}`);
      lines.push(`  enabled = ${tok.enabled}`);
      if (tok.expiresAt) lines.push(`  expires_at = "${escapeToml(tok.expiresAt)}"`);
      lines.push('');
    }
  }

  // FerroProxy-zu-FerroProxy Zertifikats-Synchronisation (Sekundär-Knoten)
  if (state.certSync) {
    lines.push('[cert_sync]');
    lines.push(`enabled = ${state.certSync.enabled}`);
    lines.push('');
    for (const src of state.certSync.sources) {
      lines.push('  [[cert_sync.sources]]');
      lines.push(`  id = "${escapeToml(src.id)}"`);
      lines.push(`  name = "${escapeToml(src.name)}"`);
      lines.push(`  base_url = "${escapeToml(src.baseUrl)}"`);
      lines.push(`  token_env = "${escapeToml(src.tokenEnv)}"`);
      lines.push(`  domain_filter = ${tomlStringArray(src.domainFilter)}`);
      lines.push(`  sync_interval_mins = ${src.syncIntervalMins}`);
      lines.push(`  target_dir = "${escapeToml(src.targetDir)}"`);
      lines.push(`  allow_self_signed_tls = ${src.allowSelfSignedTls}`);
      lines.push(`  enabled = ${src.enabled}`);
      lines.push('');
    }
  }

  for (const acl of state.accessLists) {
    lines.push('[[access_lists]]');
    lines.push(`id = "${escapeToml(acl.id)}"`);
    lines.push(`name = "${escapeToml(acl.name)}"`);
    lines.push(`auth_mode = "${acl.authMode}"`);
    lines.push(`satisfy_any = ${acl.satisfyAny}`);
    lines.push(`pass_auth = ${acl.passAuth}`);
    lines.push('');
    for (const client of acl.clients) {
      lines.push('  [[access_lists.clients]]');
      lines.push(`  directive = "${client.directive}"`);
      lines.push(`  address = "${escapeToml(client.address)}"`);
      if (client.comment) lines.push(`  comment = "${escapeToml(client.comment)}"`);
    }
    for (const user of acl.authUsers) {
      lines.push('  [[access_lists.auth_users]]');
      lines.push(`  username = "${escapeToml(user.username)}"`);
      lines.push(`  password_hash = "${escapeToml(user.passwordHash)}"`);
      lines.push(`  enabled = ${user.enabled}`);
      lines.push(`  allowed_ips = ${tomlStringArray(user.allowedIps)}`);
    }
    if ((acl.authMode === 'forward_auth' || acl.authMode === 'oidc') && acl.sso) {
      lines.push('');
      lines.push('  [access_lists.sso]');
      lines.push(`  preset = "${escapeToml(acl.sso.preset)}"`);
      if (acl.authMode === 'forward_auth') {
        lines.push(`  verify_url = "${escapeToml(acl.sso.verifyUrl)}"`);
        if (acl.sso.signInUrl) lines.push(`  sign_in_url = "${escapeToml(acl.sso.signInUrl)}"`);
      } else {
        if (acl.sso.issuerUrl) lines.push(`  issuer_url = "${escapeToml(acl.sso.issuerUrl)}"`);
        if (acl.sso.clientId) lines.push(`  client_id = "${escapeToml(acl.sso.clientId)}"`);
        if (acl.sso.clientSecretEnv) {
          lines.push(`  client_secret_env = "${escapeToml(acl.sso.clientSecretEnv)}"`);
        }
        if (acl.sso.scopes?.length) lines.push(`  scopes = ${tomlStringArray(acl.sso.scopes)}`);
        if (acl.sso.callbackPath) {
          lines.push(`  callback_path = "${escapeToml(acl.sso.callbackPath)}"`);
        }
      }
      lines.push(`  copy_headers = ${tomlStringArray(acl.sso.copyHeaders)}`);
      lines.push(`  allowed_users = ${tomlStringArray(acl.sso.allowedUsers)}`);
      lines.push(`  strip_incoming_headers = ${acl.sso.stripIncomingHeaders}`);
    }
    lines.push('');
  }

  for (const host of state.proxyHosts) {
    lines.push('[[proxy_hosts]]');
    lines.push(`id = "${escapeToml(host.id)}"`);
    lines.push(`domain_names = ${tomlStringArray(host.domainNames)}`);
    lines.push(`forward_scheme = "${host.forwardScheme}"`);
    lines.push(`forward_host = "${escapeToml(host.forwardHost)}"`);
    lines.push(`forward_port = ${host.forwardPort}`);
    lines.push(`enabled = ${host.enabled}`);
    if (host.certificateId) lines.push(`certificate_id = "${escapeToml(host.certificateId)}"`);
    lines.push(`force_ssl = ${host.forceSsl}`);
    lines.push(`http2_support = ${host.http2Support}`);
    lines.push(`hsts_enabled = ${host.hstsEnabled}`);
    lines.push(`hsts_subdomains = ${host.hstsSubdomains}`);
    lines.push(`websocket_support = ${host.websocketSupport}`);
    lines.push(`cache_assets = ${host.cacheAssets}`);
    lines.push(`block_exploits = ${host.blockExploits}`);
    lines.push(`crowdsec_enabled = ${host.crowdsecEnabled !== false}`);
    if (host.accessListId) lines.push(`access_list_id = "${escapeToml(host.accessListId)}"`);
    if (host.geoIp && host.geoIp.mode !== 'inherit') {
      lines.push('');
      lines.push('  [proxy_hosts.geoip]');
      lines.push(`  mode = "${host.geoIp.mode}"`);
      if (host.geoIp.mode === 'allowlist' || host.geoIp.mode === 'blocklist') {
        lines.push(`  countries = ${tomlStringArray(host.geoIp.countries)}`);
      }
    }
    if (host.botProtection?.enabled) {
      const bp = host.botProtection;
      lines.push('');
      lines.push('  [proxy_hosts.bot_protection]');
      lines.push(`  enabled = ${bp.enabled}`);
      lines.push(`  difficulty = ${bp.difficulty}`);
      lines.push(`  mode = "${bp.mode}"`);
      lines.push(`  cookie_ttl_hours = ${bp.cookieTtlHours}`);
      lines.push(`  allow_link_previews = ${bp.allowLinkPreviews}`);
      lines.push(`  bypass_paths = ${tomlStringArray(bp.bypassPaths)}`);
      lines.push(`  bypass_cidrs = ${tomlStringArray(bp.bypassCidrs)}`);
      lines.push(`  blocked_user_agents = ${tomlStringArray(bp.blockedUserAgents)}`);
      lines.push(`  allowed_user_agents = ${tomlStringArray(bp.allowedUserAgents)}`);
    }
    const headerEntries = Object.entries(host.customHeaders);
    if (headerEntries.length > 0) {
      lines.push('');
      lines.push('  [proxy_hosts.custom_headers]');
      for (const [k, v] of headerEntries) {
        lines.push(`  "${escapeToml(k)}" = "${escapeToml(v)}"`);
      }
    }
    for (const loc of host.locations) {
      lines.push('');
      lines.push('  [[proxy_hosts.locations]]');
      lines.push(`  path = "${escapeToml(loc.path)}"`);
      lines.push(`  forward_scheme = "${loc.forwardScheme}"`);
      lines.push(`  forward_host = "${escapeToml(loc.forwardHost)}"`);
      lines.push(`  forward_port = ${loc.forwardPort}`);
      lines.push(`  strip_prefix = ${loc.stripPrefix}`);
    }
    lines.push('');
  }

  for (const redir of state.redirectionHosts) {
    lines.push('[[redirection_hosts]]');
    lines.push(`id = "${escapeToml(redir.id)}"`);
    lines.push(`domain_names = ${tomlStringArray(redir.domainNames)}`);
    lines.push(`forward_scheme = "${redir.forwardScheme}"`);
    lines.push(`forward_domain_name = "${escapeToml(redir.forwardDomainName)}"`);
    lines.push(`http_code = ${redir.httpCode}`);
    lines.push(`preserve_path = ${redir.preservePath}`);
    if (redir.certificateId) lines.push(`certificate_id = "${escapeToml(redir.certificateId)}"`);
    lines.push(`force_ssl = ${redir.forceSsl}`);
    lines.push(`block_exploits = ${redir.blockExploits}`);
    lines.push(`enabled = ${redir.enabled}`);
    lines.push('');
  }

  for (const stream of state.streams) {
    lines.push('[[streams]]');
    lines.push(`id = "${escapeToml(stream.id)}"`);
    lines.push(`name = "${escapeToml(stream.name)}"`);
    lines.push(`incoming_port = ${stream.incomingPort}`);
    lines.push(`forwarding_host = "${escapeToml(stream.forwardingHost)}"`);
    lines.push(`forwarding_port = ${stream.forwardingPort}`);
    lines.push(`tcp_forwarding = ${stream.tcpForwarding}`);
    lines.push(`udp_forwarding = ${stream.udpForwarding}`);
    lines.push(`enabled = ${stream.enabled}`);
    lines.push('');
  }

  for (const wk of state.wellKnownEntries || []) {
    lines.push('[[well_known]]');
    lines.push(`id = "${escapeToml(wk.id)}"`);
    lines.push(`path = "${escapeToml(wk.path)}"`);
    lines.push(`domains = ${tomlStringArray(wk.domains)}`);
    lines.push(`response_mode = "${wk.responseMode}"`);
    if (wk.responseMode === 'redirect') {
      lines.push(`redirect_url = "${escapeToml(wk.redirectUrl)}"`);
      lines.push(`redirect_code = ${wk.redirectCode}`);
    } else {
      lines.push(`content_type = "${escapeToml(wk.contentType)}"`);
      lines.push(`body = "${escapeToml(wk.body)}"`);
    }
    lines.push(`cors_enabled = ${wk.corsEnabled}`);
    lines.push(`cache_control_secs = ${wk.cacheControlSecs}`);
    lines.push(`bypass_security = ${wk.bypassSecurity}`);
    if (wk.description) {
      lines.push(`description = "${escapeToml(wk.description)}"`);
    }
    lines.push(`enabled = ${wk.enabled}`);
    const wkHeaders = Object.entries(wk.customHeaders || {});
    if (wkHeaders.length > 0) {
      lines.push('');
      lines.push('  [well_known.custom_headers]');
      for (const [k, v] of wkHeaders) {
        lines.push(`  "${escapeToml(k)}" = "${escapeToml(v)}"`);
      }
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function generateDockerComposeYaml(state: ProxyState): string {
  const portLines: string[] = [
    `      - "${state.httpPort}:${state.httpPort}"`,
    `      - "${state.httpsPort}:${state.httpsPort}"`,
    `      - "${state.adminPort}:${state.adminPort}"`,
  ];

  for (const stream of state.streams) {
    if (!stream.enabled) continue;
    const safeName = sanitizeYamlComment(stream.name);
    if (stream.tcpForwarding) {
      portLines.push(`      - "${stream.incomingPort}:${stream.incomingPort}/tcp" # ${safeName}`);
    }
    if (stream.udpForwarding) {
      portLines.push(`      - "${stream.incomingPort}:${stream.incomingPort}/udp" # ${safeName}`);
    }
  }

  const oidcEnvVars = Array.from(
    new Set(
      state.accessLists
        .filter((a) => a.authMode === 'oidc' && a.sso?.clientSecretEnv)
        .map((a) => a.sso!.clientSecretEnv!)
    )
  );

  const totpEnvVars = state.users
    .filter((u) => u.totpEnabled)
    .map((u) => `FERROPROXY_TOTP_${u.id.replace(/[^A-Za-z0-9]+/g, '_').toUpperCase()}`);

  const certSyncEnvVars = Array.from(
    new Set(
      (state.certSync?.sources || [])
        .filter((s) => s.enabled && s.tokenEnv)
        .map((s) => s.tokenEnv)
    )
  );

  const envLines = [
    '      - RUST_LOG=ferroproxy=info,tower_http=info',
    '      - FERROPROXY_JWT_SECRET=${FERROPROXY_JWT_SECRET:?Bitte JWT-Secret setzen}',
    '      # Notfall-Bypass über Linux-Konsole (nach 2FA-Wiederherstellung unbedingt wieder entfernen):',
    '      # - FERROPROXY_DISABLE_2FA=true',
    '      # - FERROPROXY_DISABLE_2FA_EMAIL=admin@meinedomain.de',
    ...totpEnvVars.map(
      (envName) => `      - ${envName}=\${${envName}:?Bitte Base32 TOTP-Secret für Admin setzen}`
    ),
    ...(state.crowdsec.enabled && state.crowdsec.apiKeyEnv
      ? [
          `      - ${state.crowdsec.apiKeyEnv}=\${${state.crowdsec.apiKeyEnv}:?Bitte CrowdSec Bouncer-Key (cscli bouncers add) setzen}`,
        ]
      : []),
    ...oidcEnvVars.map((envName) => `      - ${envName}=\${${envName}:?Bitte OIDC-Secret setzen}`),
    ...certSyncEnvVars.map(
      (envName) => `      - ${envName}=\${${envName}:?Bitte FerroProxy Cert-Sync API-Token setzen}`
    ),
  ];

  const crowdsecService = state.crowdsec.enabled
    ? `
  crowdsec:
    image: crowdsecurity/crowdsec:latest
    container_name: crowdsec
    restart: unless-stopped
    environment:
      - COLLECTIONS=crowdsecurity/http-cve crowdsecurity/base-http-scenarios${state.crowdsec.appsecEnabled ? ' crowdsecurity/appsec-virtual-patching crowdsecurity/appsec-generic-rules' : ''}
    volumes:
      - ./data/crowdsec/config:/etc/crowdsec
      - ./data/crowdsec/data:/var/lib/crowdsec/data
    expose:
      - "8080"${state.crowdsec.appsecEnabled ? '\n      - "7422"' : ''}
`
    : '';

  const geoipService =
    state.geoIp.enabled && state.geoIp.autoUpdateContainer
      ? `
  geoipupdate:
    image: ghcr.io/maxmind/geoipupdate:latest
    container_name: ferroproxy-geoipupdate
    restart: unless-stopped
    environment:
      - GEOIPUPDATE_ACCOUNT_ID=\${MAXMIND_ACCOUNT_ID:?Bitte MaxMind Account-ID setzen}
      - GEOIPUPDATE_LICENSE_KEY=\${MAXMIND_LICENSE_KEY:?Bitte MaxMind License-Key setzen}
      - GEOIPUPDATE_EDITION_IDS=GeoLite2-Country${state.geoIp.asnDbPath ? ' GeoLite2-ASN' : ''}
      - GEOIPUPDATE_FREQUENCY=72
    volumes:
      - ./data/geoip:/usr/share/GeoIP
`
      : '';

  const geoipVolumeLine = state.geoIp.enabled
    ? '\n      - ./data/geoip:/data/geoip:ro'
    : '';

  return `services:
  ferroproxy:
    build:
      context: .
      dockerfile: Dockerfile
    image: ferroproxy:alpine3.24
    container_name: ferroproxy
    restart: unless-stopped
    user: "10001:10001"
    read_only: true
    mem_limit: 96m
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    security_opt:
      - no-new-privileges:true
    ports:
${portLines.join('\n')}
    volumes:
      - ./data/config:/data/config
      - ./ferroproxy.toml:/data/config/ferroproxy.toml
      - ./data/certs:/data/certs${geoipVolumeLine}
    tmpfs:
      - /tmp:size=8m
    environment:
      - TZ=Europe/Berlin
      - FERROPROXY_CONFIG=/data/config/ferroproxy.toml
${envLines.join('\n')}
    healthcheck:
      test: ["/usr/local/bin/ferroproxy", "--healthcheck", "127.0.0.1:${state.adminPort}"]
      interval: 30s
      timeout: 3s
      retries: 3
${crowdsecService}${geoipService}`;
}

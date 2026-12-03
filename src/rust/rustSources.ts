import type { ProxyState } from '../types/proxy';
import { generateDockerComposeYaml, generateFerroProxyToml } from '../utils/tomlGenerator';

export interface RustProjectFile {
  path: string;
  language: 'toml' | 'rust' | 'dockerfile' | 'yaml' | 'markdown' | 'shell';
  description: string;
  content: string;
}

const CARGO_TOML = `[package]
name = "ferroproxy"
version = "0.2.0"
edition = "2021"
description = "Leichtgewichtiger Reverse Proxy Manager in Rust mit Admin-Anmeldung (Argon2id + JWT), IP-CIDR-Kontrolle, GeoIP (mmap), CrowdSec, PoW, SNI TLS und TCP/UDP Streams"

[dependencies]
anyhow = "1.0"
arc-swap = "1.7"
argon2 = "0.5"
axum = { version = "0.8", default-features = false, features = ["http1", "json", "tokio"] }
base64 = "0.22"
bytes = "1.9"
dashmap = "6.1"
hex = "0.4"
http = "1.2"
http-body-util = "0.1"
hyper = { version = "1.5", default-features = false, features = ["http1", "http2", "server", "client"] }
hyper-util = { version = "0.1", default-features = false, features = ["tokio", "server-auto", "client-legacy", "http1", "http2"] }
ipnet = "2.10"
jsonwebtoken = "9.3"
maxminddb = { version = "0.24", features = ["mmap"] }
rand_core = { version = "0.6", features = ["getrandom"] }
rcgen = "0.13"
ring = "0.17"
rustls = { version = "0.23", default-features = false, features = ["ring", "std", "tls12"] }
rustls-pemfile = "2.2"
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
sha2 = "0.10"
tokio = { version = "1.42", default-features = false, features = ["rt-multi-thread", "net", "io-util", "time", "signal", "sync", "macros"] }
tokio-rustls = { version = "0.26", default-features = false, features = ["ring", "tls12"] }
tokio-util = { version = "0.7", default-features = false }
toml = "0.8"
tower-http = { version = "0.6", default-features = false, features = ["cors"] }
tracing = "0.1"
tracing-subscriber = { version = "0.3", default-features = false, features = ["fmt", "env-filter"] }

[profile.release]
opt-level = "z"
lto = "fat"
codegen-units = 1
panic = "abort"
strip = "symbols"
`;

const SRC_MAIN_RS = `mod access;
mod api;
mod auth;
mod config;
mod crowdsec;
mod geoip;
mod pow;
mod proxy;
mod stream;
mod tls;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};

use crate::auth::JwtSigner;
use crate::config::AppConfig;
use crate::crowdsec::CrowdSecBouncer;
use crate::geoip::GeoIpFilter;
use crate::proxy::{ProxyContext, handle_request};
use crate::stream::StreamManager;
use crate::tls::{AcmeChallengeStore, DynamicCertResolver};

enum CliAction {
    Run { config: PathBuf },
    Healthcheck { addr: String },
}

/// Zero-Dependency CLI-Parser (ersetzt clap und spart ~15 transitive Crates).
fn parse_cli() -> Result<CliAction> {
    let mut args = std::env::args().skip(1);
    let mut config = PathBuf::from("ferroproxy.toml");

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => {
                let val = args.next().ok_or_else(|| anyhow!("Fehlender Pfad nach {arg}"))?;
                config = PathBuf::from(val);
            }
            "--healthcheck" => {
                let addr = args.next().unwrap_or_else(|| "127.0.0.1:81".to_string());
                return Ok(CliAction::Healthcheck { addr });
            }
            "-h" | "--help" => {
                println!("FerroProxy — Leichtgewichtiger Reverse Proxy Manager in Rust");
                println!("Aufruf: ferroproxy [-c|--config <pfad>] [--healthcheck <host:port>]");
                std::process::exit(0);
            }
            other => return Err(anyhow!("Unbekanntes Argument: {other}")),
        }
    }

    Ok(CliAction::Run { config })
}

/// Schneller synchroner Healthcheck für \`FROM scratch\`-Container (ohne wget/curl und ohne Tokio-Overhead).
fn run_healthcheck(target: &str) -> Result<()> {
    let addr = target
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| anyhow!("Ungültige Healthcheck-Adresse: {target}"))?;
    let timeout = Duration::from_secs(2);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(b"GET /api/v1/health HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf)?;
    let head = std::str::from_utf8(&buf[..n]).unwrap_or_default();
    if head.starts_with("HTTP/1.0 200") || head.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        Err(anyhow!("Healthcheck fehlgeschlagen: {head}"))
    }
}

fn main() -> Result<()> {
    match parse_cli()? {
        CliAction::Healthcheck { addr } => {
            if let Err(err) = run_healthcheck(&addr) {
                eprintln!("{err}");
                std::process::exit(1);
            }
            Ok(())
        }
        CliAction::Run { config } => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(run_server(config))
        }
    }
}

async fn run_server(config_path: PathBuf) -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ferroproxy=info".into()),
        )
        .init();

    let _ = rustls::crypto::ring::default_provider().install_default();

    let cfg = AppConfig::load_or_default(&config_path)?;
    info!(path = %config_path.display(), "FerroProxy Konfiguration geladen");
    if auth::is_2fa_emergency_bypass_active() {
        tracing::warn!(
            "SICHERHEITSHINWEIS: FERROPROXY_DISABLE_2FA ist aktiv — Admin-2FA ist im Notfall-Modus deaktiviert! Nach der Wiederherstellung Variable sofort entfernen und Dienst neu starten."
        );
    }

    let shared_config = Arc::new(ArcSwap::from_pointee(cfg.clone()));
    let acme_store = Arc::new(AcmeChallengeStore::new());
    let cert_resolver = Arc::new(DynamicCertResolver::from_config(&cfg)?);
    let stream_manager = Arc::new(StreamManager::new());
    let jwt_signer = Arc::new(JwtSigner::from_env_or_random());
    let crowdsec = Arc::new(CrowdSecBouncer::new());
    let geoip = Arc::new(GeoIpFilter::from_config(&cfg.geoip));

    // Layer-4 TCP/UDP Streams starten
    stream_manager.reconcile(&cfg.streams).await;

    let ctx = Arc::new(ProxyContext::new(
        shared_config.clone(),
        acme_store.clone(),
        cert_resolver.clone(),
        stream_manager.clone(),
        jwt_signer,
        crowdsec.clone(),
        geoip,
        config_path,
    ));

    // CrowdSec LAPI Stream-Poller im Hintergrund starten (aktualisiert DashMap-Cache asynchron)
    crowdsec.spawn_stream_poller(shared_config.clone(), ctx.auth_client.clone());

    // FerroProxy-zu-FerroProxy Zertifikats-Sync im Hintergrund starten (falls konfiguriert)
    tls::spawn_cert_sync_loop(ctx.clone());

    // 1. Gesicherte Admin REST API mit JWT + Admin-Konten + IP-CIDR-Kontrolle (:81)
    let admin_addr: SocketAddr = cfg.server.admin_listen.parse()?;
    let api_ctx = ctx.clone();
    tokio::spawn(async move {
        if let Err(err) = api::serve_admin_api(admin_addr, api_ctx).await {
            error!(?err, "Admin-API beendet");
        }
    });

    // 2. HTTP Listener (:80)
    let http_addr: SocketAddr = cfg.server.http_listen.parse()?;
    let http_ctx = ctx.clone();
    let http_task = tokio::spawn(async move {
        if let Err(err) = serve_http(http_addr, http_ctx).await {
            error!(?err, "HTTP-Listener fehlgeschlagen");
        }
    });

    // 3. HTTPS Listener mit dynamischem SNI-Resolver (:443)
    let https_addr: SocketAddr = cfg.server.https_listen.parse()?;
    let https_ctx = ctx.clone();
    let https_task = tokio::spawn(async move {
        if let Err(err) = serve_https(https_addr, cert_resolver, https_ctx).await {
            error!(?err, "HTTPS-Listener fehlgeschlagen");
        }
    });

    info!(
        http = %http_addr,
        https = %https_addr,
        admin = %admin_addr,
        "FerroProxy läuft"
    );

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Beendigungssignal erhalten — fahre FerroProxy sauber herunter");
        }
        _ = http_task => warn!("HTTP-Task unerwartet beendet"),
        _ = https_task => warn!("HTTPS-Task unerwartet beendet"),
    }

    stream_manager.shutdown_all().await;
    Ok(())
}

async fn serve_http(addr: SocketAddr, ctx: Arc<ProxyContext>) -> Result<()> {
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let service = hyper::service::service_fn(move |req| {
                handle_request(req, peer.ip(), false, ctx.clone())
            });
            if let Err(err) = AutoConnBuilder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(io, service)
                .await
            {
                tracing::debug!(?err, %peer, "HTTP-Verbindung geschlossen");
            }
        });
    }
}

async fn serve_https(
    addr: SocketAddr,
    resolver: Arc<DynamicCertResolver>,
    ctx: Arc<ProxyContext>,
) -> Result<()> {
    let mut tls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind(addr).await?;

    loop {
        let (tcp, peer) = listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let ctx = ctx.clone();

        tokio::spawn(async move {
            match acceptor.accept(tcp).await {
                Ok(tls_stream) => {
                    let io = TokioIo::new(tls_stream);
                    let service = hyper::service::service_fn(move |req| {
                        handle_request(req, peer.ip(), true, ctx.clone())
                    });
                    if let Err(err) = AutoConnBuilder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(io, service)
                        .await
                    {
                        tracing::debug!(?err, %peer, "HTTPS-Verbindung geschlossen");
                    }
                }
                Err(err) => {
                    tracing::debug!(?err, %peer, "TLS-Handshake abgebrochen");
                }
            }
        });
    }
}
`;

const SRC_AUTH_RS = `use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::http::{HeaderMap, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ipnet::IpNet;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use rand_core::{OsRng, RngCore};
use ring::{constant_time, hmac, signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::config::{AdminSecurityConfig, AdminUser, AppConfig, WebAuthnKey};

/// Aktueller Unix-Timestamp in Sekunden ohne externe Zeit-Crate (spart \`chrono\`).
pub fn unix_timestamp() -> usize {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as usize)
        .unwrap_or(0)
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: String,
    pub email: String,
    #[serde(default = "default_session_purpose")]
    pub purpose: String, // "session" | "2fa_pending"
    #[serde(default)]
    pub challenge: Option<String>, // Einmalige WebAuthn-Challenge bei "2fa_pending"
    pub iat: usize,
    pub exp: usize,
}

fn default_session_purpose() -> String {
    "session".into()
}

pub struct JwtSigner {
    encoding: EncodingKey,
    decoding: DecodingKey,
}

impl JwtSigner {
    /// Lädt FERROPROXY_JWT_SECRET aus der Umgebung oder erzeugt einen zufälligen 32-Byte-Schlüssel.
    pub fn from_env_or_random() -> Self {
        let secret_bytes = match std::env::var("FERROPROXY_JWT_SECRET") {
            Ok(val) if val.len() >= 32 => val.into_bytes(),
            _ => {
                warn!("FERROPROXY_JWT_SECRET nicht gesetzt — verwende ephemere Zufalls-Signierung");
                let mut buf = vec![0u8; 32];
                OsRng.fill_bytes(&mut buf);
                buf
            }
        };
        Self {
            encoding: EncodingKey::from_secret(&secret_bytes),
            decoding: DecodingKey::from_secret(&secret_bytes),
        }
    }

    pub fn issue_token(&self, admin: &AdminUser, ttl_hours: u64) -> Result<String> {
        let now = unix_timestamp();
        let claims = Claims {
            sub: admin.id.clone(),
            email: admin.email.clone(),
            purpose: "session".into(),
            challenge: None,
            iat: now,
            exp: now + (ttl_hours.max(1) as usize) * 3600,
        };
        encode(&Header::new(Algorithm::HS256), &claims, &self.encoding)
            .map_err(|e| anyhow!("JWT-Signierung fehlgeschlagen: {e}"))
    }

    /// Kurzlebiges 2FA-Zwischentoken (5 Min.), streng von regulären Session-JWTs isoliert.
    pub fn issue_pending_2fa_token(
        &self,
        admin: &AdminUser,
        webauthn_challenge: Option<String>,
    ) -> Result<String> {
        let now = unix_timestamp();
        let claims = Claims {
            sub: admin.id.clone(),
            email: admin.email.clone(),
            purpose: "2fa_pending".into(),
            challenge: webauthn_challenge,
            iat: now,
            exp: now + 300,
        };
        encode(&Header::new(Algorithm::HS256), &claims, &self.encoding)
            .map_err(|e| anyhow!("2FA-Token-Signierung fehlgeschlagen: {e}"))
    }

    pub fn verify_token(&self, token: &str) -> Result<Claims> {
        let validation = Validation::new(Algorithm::HS256);
        let data = decode::<Claims>(token, &self.decoding, &validation)?;
        if data.claims.purpose != "session" {
            return Err(anyhow!("Ungültiger Token-Zweck (2FA noch ausstehend)"));
        }
        Ok(data.claims)
    }

    pub fn verify_pending_2fa_token(&self, token: &str) -> Result<Claims> {
        let validation = Validation::new(Algorithm::HS256);
        let data = decode::<Claims>(token, &self.decoding, &validation)?;
        if data.claims.purpose != "2fa_pending" {
            return Err(anyhow!("Ungültiger 2FA-Challenge-Token"));
        }
        Ok(data.claims)
    }

    pub fn sign_claims<T: Serialize>(&self, claims: &T) -> Result<String> {
        encode(&Header::new(Algorithm::HS256), claims, &self.encoding)
            .map_err(|e| anyhow!("JWT-Signierung fehlgeschlagen: {e}"))
    }

    pub fn verify_claims<T: serde::de::DeserializeOwned>(&self, token: &str) -> Result<T> {
        let validation = Validation::new(Algorithm::HS256);
        let data = decode::<T>(token, &self.decoding, &validation)?;
        Ok(data.claims)
    }
}

/// Erzeugt eine kryptografische 32-Byte Base64URL-Challenge für WebAuthn / FIDO2
pub fn random_webauthn_challenge() -> String {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Minimaler RFC-4648 Base32-Decoder ohne externe Crate
fn decode_base32(input: &str) -> Option<Vec<u8>> {
    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    for ch in input.bytes() {
        if ch == b' ' || ch == b'-' || ch == b'=' {
            continue;
        }
        let digit = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'a'..=b'z' => (ch - b'a') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => return None,
        };
        value = (value << 5) | digit;
        bits += 5;
        if bits >= 8 {
            out.push(((value >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

/// Prüft, ob der Notfall-Bypass \`FERROPROXY_DISABLE_2FA\` über die Linux-Konsole aktiv ist
pub fn is_2fa_emergency_bypass_active() -> bool {
    match std::env::var("FERROPROXY_DISABLE_2FA") {
        Ok(val) => matches!(val.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        Err(_) => false,
    }
}

/// Prüft, ob 2FA per Env-Variable für eine bestimmte Admin-E-Mail im Notfall abgeschaltet ist
pub fn is_2fa_emergency_disabled_for(email: &str) -> bool {
    if !is_2fa_emergency_bypass_active() {
        return false;
    }
    match std::env::var("FERROPROXY_DISABLE_2FA_EMAIL") {
        Ok(filter) if !filter.trim().is_empty() => {
            let target = email.trim().to_ascii_lowercase();
            filter
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .any(|allowed| !allowed.is_empty() && allowed == target)
        }
        _ => true,
    }
}

/// Prüft einen 6-stelligen RFC-6238 TOTP-Code (±30s Toleranz) über das bereits enthaltene \`ring\`
pub fn verify_totp_rfc6238(secret_base32: &str, raw_code: &str) -> bool {
    let code: String = raw_code.chars().filter(|c| c.is_ascii_digit()).collect();
    if code.len() != 6 {
        return false;
    }
    let Some(secret) = decode_base32(secret_base32) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let now_step = (unix_timestamp() as u64) / 30;
    for delta in [-1i64, 0, 1] {
        let step = (now_step as i64 + delta).max(0) as u64;
        let tag = hmac::sign(&key, &step.to_be_bytes());
        let bytes = tag.as_ref();
        let offset = (bytes[bytes.len() - 1] & 0x0f) as usize;
        let bin = ((bytes[offset] as u32 & 0x7f) << 24)
            | ((bytes[offset + 1] as u32) << 16)
            | ((bytes[offset + 2] as u32) << 8)
            | (bytes[offset + 3] as u32);
        let expected = format!("{:06}", bin % 1_000_000);
        if constant_time::verify_slices_are_equal(code.as_bytes(), expected.as_bytes()).is_ok() {
            return true;
        }
    }
    false
}

/// Verifiziert eine FIDO2 / WebAuthn USB-Key Assertion (ES256 P-256) nativ mit \`ring\` (0 extra Crates)
pub fn verify_webauthn_assertion(
    key: &WebAuthnKey,
    client_data_b64: &str,
    auth_data_b64: &str,
    signature_b64: &str,
    expected_challenge: &str,
    expected_rp_id: &str,
) -> Result<u32> {
    let client_data_raw = URL_SAFE_NO_PAD
        .decode(client_data_b64)
        .map_err(|_| anyhow!("Ungültiges clientDataJSON Base64URL"))?;
    let client_json: serde_json::Value = serde_json::from_slice(&client_data_raw)
        .map_err(|_| anyhow!("Ungültiges clientDataJSON"))?;

    if client_json.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
        return Err(anyhow!("Ungültiger WebAuthn-Typ"));
    }
    let challenge = client_json
        .get("challenge")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if constant_time::verify_slices_are_equal(challenge.as_bytes(), expected_challenge.as_bytes()).is_err() {
        return Err(anyhow!("WebAuthn-Challenge ungültig"));
    }

    let auth_data = URL_SAFE_NO_PAD
        .decode(auth_data_b64)
        .map_err(|_| anyhow!("Ungültige authenticatorData"))?;
    if auth_data.len() < 37 {
        return Err(anyhow!("authenticatorData zu kurz"));
    }
    let expected_rp_hash = Sha256::digest(expected_rp_id.as_bytes());
    if constant_time::verify_slices_are_equal(&auth_data[..32], expected_rp_hash.as_slice()).is_err() {
        return Err(anyhow!("RP-ID-Hash stimmt nicht überein"));
    }
    if (auth_data[32] & 0x01) == 0 {
        return Err(anyhow!("Benutzerpräsenz (UP-Bit) nicht gesetzt"));
    }
    let new_sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if (key.sign_count > 0 || new_sign_count > 0) && new_sign_count <= key.sign_count {
        return Err(anyhow!("Verdächtiger Signaturzähler (möglicher Klon-Key)"));
    }

    let spki = URL_SAFE_NO_PAD
        .decode(&key.public_key_spki)
        .map_err(|_| anyhow!("Ungültiger gespeicherter SPKI Public Key"))?;
    // Bei ES256 (P-256) liegen die 65 Bytes (0x04 || X || Y) am Ende des 91-Byte SPKI-DER
    if key.algorithm != "ES256" || spki.len() < 65 {
        return Err(anyhow!("Nur ES256 (P-256) FIDO2-Schlüssel werden im nativen Binary verifiziert"));
    }
    let uncompressed_point = &spki[spki.len() - 65..];
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|_| anyhow!("Ungültige Signatur-Kodierung"))?;

    let client_hash = Sha256::digest(&client_data_raw);
    let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(client_hash.as_slice());

    let verifier = signature::UnparsedPublicKey::new(
        &signature::ECDSA_P256_SHA256_ASN1,
        uncompressed_point,
    );
    verifier
        .verify(&signed_payload, &sig_bytes)
        .map_err(|_| anyhow!("Kryptografische USB-Key-Signatur ungültig"))?;

    Ok(new_sign_count)
}

/// Hasht ein Passwort sicher mit Argon2id und kryptografischem Salt
pub fn hash_password(plain: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(plain.as_bytes(), &salt)
        .map_err(|e| anyhow!("Argon2id-Hash fehlgeschlagen: {e}"))?;
    Ok(hash.to_string())
}

/// Prüft ein Passwort in konstanter Zeit gegen einen Argon2id-PHC-Hash
pub fn verify_password(plain: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(plain.as_bytes(), &parsed)
        .is_ok()
}

/// Prüft ob eine Client-IP in einer Liste von IPv4/IPv6-CIDRs enthalten ist
pub fn ip_allowed_by_cidrs(client_ip: IpAddr, cidrs: &[String]) -> bool {
    if cidrs.is_empty() {
        return true;
    }
    cidrs.iter().any(|entry| {
        let trimmed = entry.trim();
        if trimmed.eq_ignore_ascii_case("all") {
            return true;
        }
        if let Ok(net) = trimmed.parse::<IpNet>() {
            return net.contains(&client_ip);
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return ip == client_ip;
        }
        false
    })
}

pub fn check_global_admin_ip(
    sec: &AdminSecurityConfig,
    client_ip: IpAddr,
) -> Result<(), (StatusCode, String)> {
    if sec.enforce_ip_allowlist
        && (sec.allowed_cidrs.is_empty() || !ip_allowed_by_cidrs(client_ip, &sec.allowed_cidrs))
    {
        return Err((
            StatusCode::FORBIDDEN,
            format!("Admin-Zugriff für IP {client_ip} durch globale Allowlist blockiert"),
        ));
    }
    Ok(())
}

/// Vollständige Admin-Zugriffsprüfung: Globale IP-Allowlist -> Bearer JWT -> Admin aktiv -> Konto-IP-Allowlist
pub fn authorize_admin_request(
    cfg: &AppConfig,
    signer: &JwtSigner,
    headers: &HeaderMap,
    client_ip: IpAddr,
) -> Result<AdminUser, (StatusCode, String)> {
    check_global_admin_ip(&cfg.admin_security, client_ip)?;

    let raw_auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or((StatusCode::UNAUTHORIZED, "Authorization Bearer Token fehlt".into()))?;

    let token = raw_auth
        .strip_prefix("Bearer ")
        .ok_or((StatusCode::UNAUTHORIZED, "Ungültiges Authorization-Schema".into()))?;

    let claims = signer
        .verify_token(token)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "Ungültiges oder abgelaufenes JWT".into()))?;

    let admin = cfg
        .admins
        .iter()
        .find(|u| u.id == claims.sub)
        .cloned()
        .ok_or((StatusCode::UNAUTHORIZED, "Admin-Konto existiert nicht mehr".into()))?;

    if !admin.enabled {
        return Err((StatusCode::FORBIDDEN, "Admin-Konto ist deaktiviert".into()));
    }

    if !admin.allowed_ips.is_empty() && !ip_allowed_by_cidrs(client_ip, &admin.allowed_ips) {
        return Err((
            StatusCode::FORBIDDEN,
            format!("Admin '{}' ist für IP {client_ip} nicht freigegeben", admin.email),
        ));
    }

    Ok(admin)
}
`;

const SRC_CONFIG_RS = `use std::collections::HashMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub admin_security: AdminSecurityConfig,
    #[serde(default)]
    pub admins: Vec<AdminUser>,
    #[serde(default)]
    pub proxy_hosts: Vec<ProxyHost>,
    #[serde(default)]
    pub redirection_hosts: Vec<RedirectionHost>,
    #[serde(default)]
    pub streams: Vec<StreamRule>,
    #[serde(default)]
    pub well_known: Vec<WellKnownEntry>,
    #[serde(default)]
    pub default_page: DefaultPageConfig,
    #[serde(default)]
    pub certificates: Vec<TlsCertificate>,
    #[serde(default)]
    pub cert_api: CertApiConfig,
    #[serde(default)]
    pub cert_sync: CertSyncConfig,
    #[serde(default)]
    pub access_lists: Vec<AccessList>,
    #[serde(default)]
    pub crowdsec: CrowdSecConfig,
    #[serde(default)]
    pub geoip: GeoIpConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoIpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_geoip_provider")]
    pub provider: String, // "maxmind_geolite2" | "dbip_lite" | "custom_mmdb"
    #[serde(default = "default_geoip_db_path")]
    pub db_path: String,
    #[serde(default)]
    pub asn_db_path: Option<String>,
    #[serde(default = "default_geoip_mode")]
    pub mode: String, // "blocklist" | "allowlist"
    #[serde(default)]
    pub countries: Vec<String>, // ISO 3166-1 Alpha-2, z. B. ["DE", "AT", "CH"]
    #[serde(default)]
    pub blocked_asns: Vec<u32>,
    #[serde(default)]
    pub bypass_cidrs: Vec<String>,
    #[serde(default = "default_true")]
    pub allow_private_ips: bool,
    #[serde(default = "default_geoip_unknown")]
    pub unknown_country_action: String, // "allow" | "block"
    #[serde(default = "default_geoip_status")]
    pub block_http_status: u16, // 403 | 451 | 429
    #[serde(default = "default_true")]
    pub inject_country_header: bool,
    #[serde(default = "default_geoip_header")]
    pub country_header_name: String,
}

impl Default for GeoIpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: default_geoip_provider(),
            db_path: default_geoip_db_path(),
            asn_db_path: None,
            mode: default_geoip_mode(),
            countries: Vec::new(),
            blocked_asns: Vec::new(),
            bypass_cidrs: vec!["127.0.0.1/32".into(), "::1/128".into()],
            allow_private_ips: true,
            unknown_country_action: default_geoip_unknown(),
            block_http_status: default_geoip_status(),
            inject_country_header: true,
            country_header_name: default_geoip_header(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostGeoIpConfig {
    #[serde(default = "default_host_geoip_mode")]
    pub mode: String, // "inherit" | "disabled" | "allowlist" | "blocklist"
    #[serde(default)]
    pub countries: Vec<String>,
}

fn default_geoip_provider() -> String { "maxmind_geolite2".into() }
fn default_geoip_db_path() -> String { "/data/geoip/GeoLite2-Country.mmdb".into() }
fn default_geoip_mode() -> String { "blocklist".into() }
fn default_geoip_unknown() -> String { "allow".into() }
fn default_geoip_status() -> u16 { 403 }
fn default_geoip_header() -> String { "X-GeoIP-Country".into() }
fn default_host_geoip_mode() -> String { "inherit".into() }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrowdSecConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_cs_lapi")]
    pub lapi_url: String,
    #[serde(default = "default_cs_key_env")]
    pub api_key_env: String, // Nur Name der Umgebungsvariable (z. B. CROWDSEC_LAPI_KEY)
    #[serde(default = "default_cs_mode")]
    pub mode: String, // "stream" | "live"
    #[serde(default = "default_cs_interval")]
    pub update_frequency_secs: u64,
    #[serde(default = "default_cs_ban_status")]
    pub ban_http_status: u16, // 403 | 429
    #[serde(default = "default_cs_captcha")]
    pub captcha_action: String, // "pow_challenge" | "ban"
    #[serde(default = "default_true")]
    pub fail_open: bool,
    #[serde(default)]
    pub appsec_enabled: bool,
    #[serde(default = "default_cs_appsec")]
    pub appsec_url: String,
    #[serde(default)]
    pub whitelist_cidrs: Vec<String>,
}

impl Default for CrowdSecConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            lapi_url: default_cs_lapi(),
            api_key_env: default_cs_key_env(),
            mode: default_cs_mode(),
            update_frequency_secs: default_cs_interval(),
            ban_http_status: default_cs_ban_status(),
            captcha_action: default_cs_captcha(),
            fail_open: true,
            appsec_enabled: false,
            appsec_url: default_cs_appsec(),
            whitelist_cidrs: vec!["127.0.0.1/32".into(), "::1/128".into()],
        }
    }
}

fn default_cs_lapi() -> String { "http://crowdsec:8080".into() }
fn default_cs_key_env() -> String { "CROWDSEC_LAPI_KEY".into() }
fn default_cs_mode() -> String { "stream".into() }
fn default_cs_interval() -> u64 { 10 }
fn default_cs_ban_status() -> u16 { 403 }
fn default_cs_captcha() -> String { "pow_challenge".into() }
fn default_cs_appsec() -> String { "http://crowdsec:7422".into() }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_http_listen")]
    pub http_listen: String,
    #[serde(default = "default_https_listen")]
    pub https_listen: String,
    #[serde(default = "default_admin_listen")]
    pub admin_listen: String,
    #[serde(default = "default_config_path")]
    pub config_path: String,
    #[serde(default = "default_acme_dir")]
    pub acme_directory: String,
    #[serde(default = "default_timeout")]
    pub request_timeout_secs: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            http_listen: default_http_listen(),
            https_listen: default_https_listen(),
            admin_listen: default_admin_listen(),
            config_path: default_config_path(),
            acme_directory: default_acme_dir(),
            request_timeout_secs: default_timeout(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSecurityConfig {
    #[serde(default)]
    pub enforce_ip_allowlist: bool,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default = "default_session_ttl")]
    pub session_ttl_hours: u64,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub require_2fa: bool,
}

impl Default for AdminSecurityConfig {
    fn default() -> Self {
        Self {
            enforce_ip_allowlist: false,
            allowed_cidrs: vec!["127.0.0.1/32".into(), "::1/128".into()],
            session_ttl_hours: default_session_ttl(),
            allowed_origins: Vec::new(),
            require_2fa: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnKey {
    pub id: String,              // Base64URL Credential-ID
    pub name: String,            // z. B. "YubiKey 5C NFC"
    #[serde(default = "default_webauthn_alg")]
    pub algorithm: String,       // "ES256" | "RS256"
    #[serde(default)]
    pub public_key_spki: String, // Öffentlicher Schlüssel (Base64URL SPKI DER)
    #[serde(default)]
    pub sign_count: u32,
}

fn default_webauthn_alg() -> String { "ES256".into() }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUser {
    pub id: String,
    pub name: String,
    pub email: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub password_hash: String, // Argon2id PHC String
    #[serde(default)]
    pub allowed_ips: Vec<String>, // Optionale IP/CIDR-Einschränkung pro Admin-Konto
    #[serde(default)]
    pub totp_enabled: bool,
    #[serde(default)]
    pub totp_secret_env: Option<String>, // Env-Name für Base32-TOTP-Secret (kein Klartext in TOML)
    #[serde(default)]
    pub webauthn_keys: Vec<WebAuthnKey>,
}

fn default_http_listen() -> String { "0.0.0.0:80".into() }
fn default_https_listen() -> String { "0.0.0.0:443".into() }
fn default_admin_listen() -> String { "0.0.0.0:81".into() }
fn default_config_path() -> String { "./ferroproxy.toml".into() }
fn default_acme_dir() -> String { "https://acme-v02.api.letsencrypt.org/directory".into() }
fn default_timeout() -> u64 { 60 }
fn default_session_ttl() -> u64 { 12 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyHost {
    pub id: String,
    pub domain_names: Vec<String>,
    pub forward_scheme: String,
    pub forward_host: String,
    pub forward_port: u16,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub certificate_id: Option<String>,
    #[serde(default)]
    pub force_ssl: bool,
    #[serde(default = "default_true")]
    pub http2_support: bool,
    #[serde(default)]
    pub hsts_enabled: bool,
    #[serde(default)]
    pub hsts_subdomains: bool,
    #[serde(default)]
    pub websocket_support: bool,
    #[serde(default)]
    pub cache_assets: bool,
    #[serde(default)]
    pub block_exploits: bool,
    #[serde(default = "default_true")]
    pub crowdsec_enabled: bool,
    pub access_list_id: Option<String>,
    #[serde(default)]
    pub geoip: Option<HostGeoIpConfig>,
    #[serde(default)]
    pub bot_protection: Option<BotProtectionConfig>,
    #[serde(default)]
    pub locations: Vec<CustomLocation>,
    #[serde(default)]
    pub custom_headers: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotProtectionConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_pow_difficulty")]
    pub difficulty: u8, // Anzahl führender Hex-Nullen (3..6, Standard 4 wie Anubis)
    #[serde(default = "default_pow_mode")]
    pub mode: String, // "challenge" | "strict"
    #[serde(default = "default_pow_ttl")]
    pub cookie_ttl_hours: u64,
    #[serde(default = "default_true")]
    pub allow_link_previews: bool,
    #[serde(default)]
    pub bypass_paths: Vec<String>,
    #[serde(default)]
    pub bypass_cidrs: Vec<String>,
    #[serde(default)]
    pub blocked_user_agents: Vec<String>,
    #[serde(default)]
    pub allowed_user_agents: Vec<String>,
}

fn default_pow_difficulty() -> u8 { 4 }
fn default_pow_mode() -> String { "strict".into() }
fn default_pow_ttl() -> u64 { 24 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomLocation {
    pub path: String,
    pub forward_scheme: String,
    pub forward_host: String,
    pub forward_port: u16,
    #[serde(default)]
    pub strip_prefix: bool,
    #[serde(default)]
    pub custom_headers: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectionHost {
    pub id: String,
    pub domain_names: Vec<String>,
    pub forward_scheme: String,
    pub forward_domain_name: String,
    pub http_code: u16,
    #[serde(default = "default_true")]
    pub preserve_path: bool,
    pub certificate_id: Option<String>,
    #[serde(default)]
    pub force_ssl: bool,
    #[serde(default)]
    pub block_exploits: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamRule {
    pub id: String,
    pub name: String,
    pub incoming_port: u16,
    pub forwarding_host: String,
    pub forwarding_port: u16,
    #[serde(default = "default_true")]
    pub tcp_forwarding: bool,
    #[serde(default)]
    pub udp_forwarding: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsCertificate {
    pub id: String,
    pub nice_name: String,
    pub provider: String,
    pub domain_names: Vec<String>,
    pub acme_email: Option<String>,
    pub acme_challenge: Option<String>,
    #[serde(default = "default_true")]
    pub auto_renew: bool,
    pub cert_path: String,
    pub key_path: String,
    pub expires_at: Option<String>,
    #[serde(default)]
    pub synced_from_source_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertApiToken {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub token_prefix: String,
    pub token_hash: String, // SHA-256 Hex-Hash (niemals Klartext speichern)
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default = "default_true")]
    pub include_private_key: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertApiConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub allow_private_key_export: bool,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub tokens: Vec<CertApiToken>,
}

impl Default for CertApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_private_key_export: true,
            allowed_cidrs: Vec::new(),
            tokens: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertSyncSource {
    pub id: String,
    pub name: String,
    pub base_url: String,
    pub token_env: String, // Name der Umgebungsvariable für das Bearer-Token
    #[serde(default)]
    pub domain_filter: Vec<String>,
    #[serde(default = "default_cert_sync_interval")]
    pub sync_interval_mins: u64,
    #[serde(default = "default_cert_sync_dir")]
    pub target_dir: String,
    #[serde(default)]
    pub allow_self_signed_tls: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CertSyncConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub sources: Vec<CertSyncSource>,
}

fn default_cert_sync_interval() -> u64 { 60 }
fn default_cert_sync_dir() -> String { "/data/certs/synced".to_string() }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessList {
    pub id: String,
    pub name: String,
    #[serde(default = "default_auth_mode")]
    pub auth_mode: String, // "none" | "basic" | "forward_auth" | "oidc"
    #[serde(default)]
    pub satisfy_any: bool,
    #[serde(default)]
    pub pass_auth: bool,
    #[serde(default)]
    pub clients: Vec<AccessClientRule>,
    #[serde(default)]
    pub auth_users: Vec<BasicAuthUser>,
    #[serde(default)]
    pub sso: Option<AccessSsoConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessSsoConfig {
    #[serde(default)]
    pub preset: String, // "authelia" | "authentik" | "oauth2_proxy" | "keycloak" | "custom"
    #[serde(default)]
    pub verify_url: String,
    #[serde(default)]
    pub sign_in_url: String,
    #[serde(default)]
    pub copy_headers: Vec<String>,
    #[serde(default)]
    pub issuer_url: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret_env: Option<String>, // Nur Name der Umgebungsvariable, nie Klartext!
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub callback_path: Option<String>,
    #[serde(default)]
    pub allowed_users: Vec<String>,
    #[serde(default = "default_true")]
    pub strip_incoming_headers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessClientRule {
    pub directive: String, // "allow" | "deny"
    pub address: String,   // CIDR oder "all"
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicAuthUser {
    pub username: String,
    pub password_hash: String, // Argon2id-Hash
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_ips: Vec<String>, // Benutzerspezifische IP-CIDR-Regeln
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WellKnownEntry {
    pub id: String,
    pub path: String, // Relativer Pfad unter /.well-known/, z. B. "security.txt" oder "matrix/server"
    #[serde(default)]
    pub domains: Vec<String>, // Leer = Global für alle Domains
    #[serde(default = "default_well_known_mode")]
    pub response_mode: String, // "inline" | "redirect"
    #[serde(default = "default_well_known_ct")]
    pub content_type: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub redirect_url: String,
    #[serde(default = "default_well_known_redirect_code")]
    pub redirect_code: u16,
    #[serde(default)]
    pub cors_enabled: bool,
    #[serde(default = "default_well_known_cache")]
    pub cache_control_secs: u64,
    #[serde(default = "default_true")]
    pub bypass_security: bool,
    #[serde(default)]
    pub custom_headers: HashMap<String, String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefaultPageConfig {
    #[serde(default = "default_page_mode")]
    pub mode: String, // "html" | "redirect" | "not_found"
    #[serde(default = "default_page_scope")]
    pub scope: String, // "all_unmatched" | "known_zones_only"
    #[serde(default)]
    pub redirect_url: String,
    #[serde(default = "default_well_known_redirect_code")]
    pub redirect_code: u16,
    #[serde(default)]
    pub preserve_path: bool,
    #[serde(default = "default_page_html_status")]
    pub html_status_code: u16,
    #[serde(default)]
    pub html_content: String,
}

impl Default for DefaultPageConfig {
    fn default() -> Self {
        Self {
            mode: default_page_mode(),
            scope: default_page_scope(),
            redirect_url: String::new(),
            redirect_code: 302,
            preserve_path: false,
            html_status_code: 404,
            html_content: String::new(),
        }
    }
}

fn default_true() -> bool { true }
fn default_auth_mode() -> String { "basic".to_string() }
fn default_well_known_mode() -> String { "inline".to_string() }
fn default_well_known_ct() -> String { "text/plain; charset=utf-8".to_string() }
fn default_well_known_redirect_code() -> u16 { 302 }
fn default_well_known_cache() -> u64 { 3600 }
fn default_page_mode() -> String { "not_found".to_string() }
fn default_page_scope() -> String { "all_unmatched".to_string() }
fn default_page_html_status() -> u16 { 404 }

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            admin_security: AdminSecurityConfig::default(),
            admins: Vec::new(),
            proxy_hosts: Vec::new(),
            redirection_hosts: Vec::new(),
            streams: Vec::new(),
            well_known: Vec::new(),
            default_page: DefaultPageConfig::default(),
            certificates: Vec::new(),
            cert_api: CertApiConfig::default(),
            cert_sync: CertSyncConfig::default(),
            access_lists: Vec::new(),
            crowdsec: CrowdSecConfig::default(),
            geoip: GeoIpConfig::default(),
        }
    }
}

impl AppConfig {
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("Konnte {} nicht lesen", path.display()))?;
        let parsed: AppConfig = toml::from_str(&raw)
            .with_context(|| format!("Ungültige TOML-Syntax in {}", path.display()))?;
        Ok(parsed)
    }

    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let serialized = toml::to_string_pretty(self)?;
        let tmp_path = path.with_extension("toml.tmp");
        if fs::write(&tmp_path, &serialized).is_ok() {
            if fs::rename(&tmp_path, path).is_ok() {
                return Ok(());
            }
            let _ = fs::remove_file(&tmp_path);
        }
        // Fallback für Read-Only-Container mit einzeln gemounteter ferroproxy.toml
        fs::write(path, serialized)?;
        Ok(())
    }
}

pub fn is_safe_file_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\\0') || trimmed.contains("..") {
        return false;
    }
    !Path::new(trimmed)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let h = host
        .split(':')
        .next()
        .unwrap_or(host)
        .trim()
        .to_ascii_lowercase();

    if p == h {
        return true;
    }
    if let Some(rest) = p.strip_prefix("*.") {
        let dot_suffix = format!(".{rest}");
        return h.ends_with(&dot_suffix) && h.len() > dot_suffix.len();
    }
    false
}

pub fn normalize_well_known_path(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("/.well-known/") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix(".well-known/") {
        s = rest;
    }
    let s = s.trim_matches('/');
    if s.is_empty() || s.len() > 200 || s.contains("..") || s.contains("//") || s.contains('\\\\') {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'~' | b'/'))
    {
        return None;
    }
    if s.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
        return None;
    }
    Some(s.to_string())
}

pub fn is_safe_well_known_content_type(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 120 || trimmed.contains('\\r') || trimmed.contains('\\n') {
        return false;
    }
    let base = trimmed.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    !matches!(
        base.as_str(),
        "" | "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
    ) && base.contains('/')
}
`;

const SRC_PROXY_RS = `use std::convert::Infallible;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, CONNECTION, HOST, LOCATION, UPGRADE};
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use tokio::io::copy_bidirectional;
use tracing::{debug, warn};

use crate::access::{AccessDecision, evaluate_access_list_async};
use crate::auth::JwtSigner;
use crate::config::{
    AppConfig, BotProtectionConfig, WellKnownEntry, domain_matches,
    is_safe_well_known_content_type, normalize_well_known_path,
};
use crate::crowdsec::{CrowdSecBouncer, CrowdSecVerdict};
use crate::geoip::{GeoIpFilter, GeoIpVerdict};
use crate::pow::{PowDecision, evaluate_pow};
use crate::stream::StreamManager;
use crate::tls::{AcmeChallengeStore, DynamicCertResolver};

pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

pub struct ProxyContext {
    pub config: Arc<ArcSwap<AppConfig>>,
    pub config_write_lock: tokio::sync::Mutex<()>,
    pub acme_store: Arc<AcmeChallengeStore>,
    pub cert_resolver: Arc<DynamicCertResolver>,
    pub stream_manager: Arc<StreamManager>,
    pub jwt_signer: Arc<JwtSigner>,
    pub crowdsec: Arc<CrowdSecBouncer>,
    pub geoip: Arc<GeoIpFilter>,
    pub config_path: PathBuf,
    pub client: Client<HttpConnector, Incoming>,
    pub auth_client: Client<HttpConnector, Empty<Bytes>>,
}

impl ProxyContext {
    pub fn new(
        config: Arc<ArcSwap<AppConfig>>,
        acme_store: Arc<AcmeChallengeStore>,
        cert_resolver: Arc<DynamicCertResolver>,
        stream_manager: Arc<StreamManager>,
        jwt_signer: Arc<JwtSigner>,
        crowdsec: Arc<CrowdSecBouncer>,
        geoip: Arc<GeoIpFilter>,
        config_path: PathBuf,
    ) -> Self {
        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_nodelay(true);
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(16)
            .build(connector);

        let mut auth_connector = HttpConnector::new();
        auth_connector.enforce_http(false);
        auth_connector.set_nodelay(true);
        let auth_client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(8)
            .build(auth_connector);

        Self {
            config,
            config_write_lock: tokio::sync::Mutex::new(()),
            acme_store,
            cert_resolver,
            stream_manager,
            jwt_signer,
            crowdsec,
            geoip,
            config_path,
            client,
            auth_client,
        }
    }
}

pub async fn handle_request(
    mut req: Request<Incoming>,
    client_ip: IpAddr,
    is_tls: bool,
    ctx: Arc<ProxyContext>,
) -> Result<Response<ProxyBody>, Infallible> {
    let path = req.uri().path().to_string();

    if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
        if let Some(key_auth) = ctx.acme_store.get(token) {
            return Ok(text_response(StatusCode::OK, key_auth));
        }
    }

    let host_header = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().host())
        .unwrap_or_default()
        .to_string();

    let clean_host = host_header
        .split(':')
        .next()
        .unwrap_or(&host_header)
        .to_ascii_lowercase();

    let cfg = ctx.config.load();

    // Benutzerdefinierte /.well-known/* Einträge (RFC 8615) mit bypass_security = true vor Redirects & Schutzfiltern
    if let Some(wk) = find_well_known_entry(&cfg.well_known, &clean_host, &path, true) {
        return Ok(build_well_known_response(wk, req.method()));
    }

    // Weiterleitungs-Hosts prüfen
    if let Some(redir) = cfg
        .redirection_hosts
        .iter()
        .find(|r| r.enabled && r.domain_names.iter().any(|d| domain_matches(d, &clean_host)))
    {
        let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
        if redir.block_exploits && contains_exploit_pattern(pq) {
            return Ok(text_response(StatusCode::FORBIDDEN, "Blocked by Exploit Filter"));
        }

        let scheme = if redir.forward_scheme == "$scheme" {
            if is_tls { "https" } else { "http" }
        } else {
            &redir.forward_scheme
        };

        let target = if redir.preserve_path {
            format!("{scheme}://{}{pq}", redir.forward_domain_name)
        } else {
            format!("{scheme}://{}", redir.forward_domain_name)
        };

        let status = StatusCode::from_u16(redir.http_code).unwrap_or(StatusCode::MOVED_PERMANENTLY);
        return Ok(redirect_response(status, &target));
    }

    // Proxy-Host auflösen — nicht vergebene Subdomains & Hauptdomains an Default-Seite übergeben
    let Some(host_cfg) = cfg
        .proxy_hosts
        .iter()
        .find(|h| h.enabled && h.domain_names.iter().any(|d| domain_matches(d, &clean_host)))
        .cloned()
    else {
        let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
        return Ok(build_default_page_response(&cfg, &clean_host, pq, req.method()));
    };

    // Force SSL -> 301 Redirect auf HTTPS
    if !is_tls && host_cfg.force_ssl {
        let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
        let target = format!("https://{clean_host}{pq}");
        return Ok(redirect_response(StatusCode::MOVED_PERMANENTLY, &target));
    }

    let pq_for_check = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or(&path);
    if host_cfg.block_exploits && contains_exploit_pattern(pq_for_check) {
        warn!(%client_ip, %clean_host, %path, "Verdächtige Anfrage blockiert");
        return Ok(text_response(StatusCode::FORBIDDEN, "Forbidden"));
    }

    // Client-gesendeten PoW-Bestätigungsheader immer verwerfen (Anti-Spoofing)
    req.headers_mut().remove(HeaderName::from_static("x-ferroproxy-pow"));

    // GeoIP-Blocker (lokale MaxMind / DB-IP MMDB-Prüfung inkl. Pro-Host-Override & Anti-Spoofing)
    if cfg.geoip.enabled {
        // Client-gesendeten GeoIP-Header immer entfernen, um Spoofing zu verhindern
        if let Ok(hdr_name) = HeaderName::from_bytes(cfg.geoip.country_header_name.as_bytes()) {
            req.headers_mut().remove(&hdr_name);
        }
        match ctx.geoip.evaluate(&cfg.geoip, host_cfg.geoip.as_ref(), client_ip) {
            GeoIpVerdict::Allow { country } => {
                if cfg.geoip.inject_country_header {
                    if let (Some(iso), Ok(hdr_name)) = (
                        country,
                        HeaderName::from_bytes(cfg.geoip.country_header_name.as_bytes()),
                    ) {
                        if let Ok(val) = HeaderValue::from_str(&iso) {
                            req.headers_mut().insert(hdr_name, val);
                        }
                    }
                }
            }
            GeoIpVerdict::Block { status, reason } => {
                warn!(%client_ip, %clean_host, %reason, "Durch GeoIP-Blocker abgewiesen");
                let code = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
                return Ok(text_response(code, "Blocked by GeoIP Policy"));
            }
        }
    }

    // CrowdSec LAPI Bouncer + optionales AppSec WAF
    if cfg.crowdsec.enabled && host_cfg.crowdsec_enabled {
        let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
        let method_str = req.method().as_str().to_string();
        match ctx
            .crowdsec
            .check_request(
                &cfg.crowdsec,
                client_ip,
                &method_str,
                &clean_host,
                pq,
                req.headers(),
                &ctx.auth_client,
            )
            .await
        {
            CrowdSecVerdict::Allow => {}
            CrowdSecVerdict::Ban { status, scenario } => {
                warn!(%client_ip, %clean_host, %scenario, "Durch CrowdSec Bouncer blockiert");
                let code = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
                return Ok(text_response(code, "Blocked by CrowdSec Bouncer"));
            }
            CrowdSecVerdict::Captcha { scenario } => {
                debug!(%client_ip, %clean_host, %scenario, "CrowdSec Captcha -> Anubis SHA-256 PoW");
                let forced_pow = BotProtectionConfig {
                    enabled: true,
                    difficulty: host_cfg.bot_protection.as_ref().map(|b| b.difficulty).unwrap_or(4),
                    mode: "challenge".into(),
                    cookie_ttl_hours: host_cfg.bot_protection.as_ref().map(|b| b.cookie_ttl_hours).unwrap_or(24),
                    allow_link_previews: false,
                    bypass_paths: vec!["/.well-known/".into()],
                    bypass_cidrs: Vec::new(),
                    blocked_user_agents: Vec::new(),
                    allowed_user_agents: Vec::new(),
                };
                match evaluate_pow(
                    &forced_pow,
                    client_ip,
                    is_tls,
                    &clean_host,
                    &path,
                    pq,
                    req.headers(),
                    &ctx.jwt_signer,
                ) {
                    PowDecision::Allow { .. } => {}
                    PowDecision::Response(resp) => return Ok(resp),
                    PowDecision::DenyScraper => {
                        return Ok(text_response(StatusCode::FORBIDDEN, "Blocked by CrowdSec Challenge"));
                    }
                }
            }
        }
    }

    // Anubis-ähnlicher SHA-256 Proof-of-Work Bot-Schutz
    if let Some(pow_cfg) = host_cfg.bot_protection.as_ref().filter(|b| b.enabled) {
        let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
        match evaluate_pow(
            pow_cfg,
            client_ip,
            is_tls,
            &clean_host,
            &path,
            pq,
            req.headers(),
            &ctx.jwt_signer,
        ) {
            PowDecision::Allow { verified_cookie } => {
                if verified_cookie {
                    req.headers_mut().insert(
                        HeaderName::from_static("x-ferroproxy-pow"),
                        HeaderValue::from_static("verified"),
                    );
                }
            }
            PowDecision::Response(resp) => return Ok(resp),
            PowDecision::DenyScraper => {
                return Ok(text_response(StatusCode::FORBIDDEN, "Blocked by FerroProxy Bot Protection"));
            }
        }
    }

    // Zugriffsliste (IP-CIDR + Basic Auth / SSO Forward Auth / OIDC)
    if let Some(acl_id) = &host_cfg.access_list_id {
        if let Some(acl) = cfg.access_lists.iter().find(|a| &a.id == acl_id) {
            let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
            let method_str = req.method().as_str().to_string();
            match evaluate_access_list_async(
                acl,
                client_ip,
                is_tls,
                &method_str,
                &clean_host,
                pq,
                req.headers(),
                &ctx.auth_client,
            )
            .await
            {
                AccessDecision::Allow {
                    strip_auth_header,
                    strip_headers,
                    inject_headers,
                } => {
                    if strip_auth_header {
                        req.headers_mut().remove(http::header::AUTHORIZATION);
                    }
                    // Client-gesendete Identity-Header immer vor der SSO-Übernahme verwerfen
                    for hdr in strip_headers {
                        if let Ok(name) = HeaderName::from_bytes(hdr.as_bytes()) {
                            req.headers_mut().remove(name);
                        }
                    }
                    for (k, v) in inject_headers {
                        if let (Ok(name), Ok(val)) = (
                            HeaderName::from_bytes(k.as_bytes()),
                            HeaderValue::from_str(&v),
                        ) {
                            req.headers_mut().insert(name, val);
                        }
                    }
                }
                AccessDecision::DenyForbidden => {
                    return Ok(text_response(StatusCode::FORBIDDEN, "Access Denied"));
                }
                AccessDecision::RequireBasicAuth(realm) => {
                    let mut resp = text_response(StatusCode::UNAUTHORIZED, "Authentication Required");
                    if let Ok(val) = HeaderValue::from_str(&format!("Basic realm=\\"{realm}\\"")) {
                        resp.headers_mut().insert(http::header::WWW_AUTHENTICATE, val);
                    }
                    return Ok(resp);
                }
                AccessDecision::RedirectSso(location) => {
                    return Ok(redirect_response(StatusCode::FOUND, &location));
                }
            }
        }
    }

    // Geschützte /.well-known/* Einträge (bypass_security = false) nach GeoIP/CrowdSec/PoW/ACL ausliefern
    if let Some(wk) = find_well_known_entry(&cfg.well_known, &clean_host, &path, false) {
        return Ok(build_well_known_response(wk, req.method()));
    }

    // Custom Location (Longest-Prefix-Match)
    let mut locations = host_cfg.locations.clone();
    locations.sort_by(|a, b| b.path.len().cmp(&a.path.len()));
    let matched_loc = locations.into_iter().find(|loc| path.starts_with(&loc.path));

    let (target_scheme, target_host, target_port, upstream_path, extra_headers) =
        if let Some(loc) = matched_loc {
            let rewritten = if loc.strip_prefix {
                let stripped = path.strip_prefix(&loc.path).unwrap_or("/");
                if stripped.starts_with('/') { stripped.to_string() } else { format!("/{stripped}") }
            } else {
                path.clone()
            };
            let mut hdrs = host_cfg.custom_headers.clone();
            hdrs.extend(loc.custom_headers);
            (loc.forward_scheme, loc.forward_host, loc.forward_port, rewritten, hdrs)
        } else {
            (
                host_cfg.forward_scheme.clone(),
                host_cfg.forward_host.clone(),
                host_cfg.forward_port,
                path.clone(),
                host_cfg.custom_headers.clone(),
            )
        };

    let query = req.uri().query().map(|q| format!("?{q}")).unwrap_or_default();
    let upstream_uri_str = format!("{target_scheme}://{target_host}:{target_port}{upstream_path}{query}");
    let Ok(upstream_uri) = upstream_uri_str.parse::<Uri>() else {
        return Ok(text_response(StatusCode::BAD_GATEWAY, "Ungültige Upstream-URI"));
    };

    let is_ws_upgrade = req
        .headers()
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);

    if is_ws_upgrade && !host_cfg.websocket_support {
        req.headers_mut().remove(UPGRADE);
        req.headers_mut().remove(CONNECTION);
    }

    *req.uri_mut() = upstream_uri;
    let headers = req.headers_mut();
    if let Ok(ip_val) = HeaderValue::from_str(&client_ip.to_string()) {
        headers.insert(HeaderName::from_static("x-real-ip"), ip_val.clone());
        // Edge-Proxy setzt X-Forwarded-For sauber auf die echte Socket-IP (verhindert Header-Spoofing)
        headers.insert(HeaderName::from_static("x-forwarded-for"), ip_val);
    }
    headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(if is_tls { "https" } else { "http" }),
    );
    if let Ok(host_val) = HeaderValue::from_str(&clean_host) {
        headers.insert(HeaderName::from_static("x-forwarded-host"), host_val);
    }

    let client_upgrade = if is_ws_upgrade && host_cfg.websocket_support {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    match ctx.client.request(req).await {
        Ok(mut upstream_resp) => {
            if upstream_resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                if let Some(on_client) = client_upgrade {
                    let on_upstream = hyper::upgrade::on(&mut upstream_resp);
                    tokio::spawn(async move {
                        if let (Ok(c), Ok(u)) = tokio::try_join!(on_client, on_upstream) {
                            let mut c_io = hyper_util::rt::TokioIo::new(c);
                            let mut u_io = hyper_util::rt::TokioIo::new(u);
                            let _ = copy_bidirectional(&mut c_io, &mut u_io).await;
                        }
                    });
                }
            }

            let resp_headers = upstream_resp.headers_mut();
            resp_headers.insert(http::header::SERVER, HeaderValue::from_static("FerroProxy/Rust"));

            if is_tls && host_cfg.hsts_enabled {
                let hsts_val = if host_cfg.hsts_subdomains {
                    "max-age=63072000; includeSubDomains; preload"
                } else {
                    "max-age=31536000"
                };
                resp_headers.insert(
                    http::header::STRICT_TRANSPORT_SECURITY,
                    HeaderValue::from_static(hsts_val),
                );
            }

            if host_cfg.cache_assets {
                resp_headers
                    .entry(http::header::CACHE_CONTROL)
                    .or_insert(HeaderValue::from_static("public, max-age=86400"));
            }

            for (k, v) in extra_headers {
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    resp_headers.insert(name, val);
                }
            }

            let (parts, body) = upstream_resp.into_parts();
            Ok(Response::from_parts(parts, body.boxed()))
        }
        Err(err) => {
            debug!(?err, %upstream_uri_str, "Upstream nicht erreichbar");
            Ok(text_response(
                StatusCode::BAD_GATEWAY,
                "502 Bad Gateway — Upstream derzeit nicht erreichbar",
            ))
        }
    }
}

fn contains_exploit_pattern(path_and_query: &str) -> bool {
    let lower = path_and_query.to_ascii_lowercase();
    lower.contains("../")
        || lower.contains("..\\\\")
        || lower.contains("..%2f")
        || lower.contains("%2e%2e")
        || lower.contains("<script")
        || lower.contains("union select")
        || lower.contains("union%20select")
        || lower.contains("/.env")
        || lower.contains("wp-login.php")
}

fn text_response(status: StatusCode, msg: impl Into<Bytes>) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(http::header::SERVER, "FerroProxy/Rust")
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(msg.into()).map_err(|never| match never {}).boxed())
        .expect("Statischer text_response Builder ist stets gültig")
}

fn redirect_response(status: StatusCode, location: &str) -> Response<ProxyBody> {
    let Ok(loc_val) = HeaderValue::from_str(location) else {
        return text_response(StatusCode::BAD_REQUEST, "Ungültiges Weiterleitungsziel");
    };
    Response::builder()
        .status(status)
        .header(LOCATION, loc_val)
        .header(http::header::SERVER, "FerroProxy/Rust")
        .body(Empty::<Bytes>::new().map_err(|never| match never {}).boxed())
        .expect("Validierter redirect_response Builder ist stets gültig")
}

fn find_well_known_entry<'a>(
    entries: &'a [WellKnownEntry],
    clean_host: &str,
    path: &str,
    bypass_security: bool,
) -> Option<&'a WellKnownEntry> {
    let raw_sub = path.strip_prefix("/.well-known/")?;
    let normalized = normalize_well_known_path(raw_sub)?;
    let domain_match = entries.iter().find(|e| {
        e.enabled
            && e.bypass_security == bypass_security
            && e.path == normalized
            && !e.domains.is_empty()
            && e.domains.iter().any(|d| domain_matches(d, clean_host))
    });
    if domain_match.is_some() {
        return domain_match;
    }
    entries.iter().find(|e| {
        e.enabled
            && e.bypass_security == bypass_security
            && e.path == normalized
            && e.domains.is_empty()
    })
}

fn build_well_known_response(entry: &WellKnownEntry, method: &http::Method) -> Response<ProxyBody> {
    if entry.cors_enabled && *method == http::Method::OPTIONS {
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(http::header::SERVER, "FerroProxy/Rust")
            .header("access-control-allow-origin", "*")
            .header("access-control-allow-methods", "GET, HEAD, OPTIONS")
            .header("access-control-allow-headers", "Content-Type, Authorization")
            .body(Empty::<Bytes>::new().map_err(|never| match never {}).boxed())
            .expect("CORS preflight response builder ist stets gültig");
    }

    if *method != http::Method::GET && *method != http::Method::HEAD {
        return text_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
    }

    let mut builder = Response::builder()
        .header(http::header::SERVER, "FerroProxy/Rust")
        .header("x-content-type-options", "nosniff");

    let cache_val = if entry.cache_control_secs > 0 {
        format!("public, max-age={}", entry.cache_control_secs)
    } else {
        "no-cache".to_string()
    };
    builder = builder.header(http::header::CACHE_CONTROL, cache_val);

    if entry.cors_enabled {
        builder = builder.header("access-control-allow-origin", "*");
    }

    for (k, v) in &entry.custom_headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "set-cookie"
                | "content-type"
                | "location"
                | "transfer-encoding"
                | "content-length"
                | "x-content-type-options"
                | "access-control-allow-credentials"
        ) {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(hn, hv);
        }
    }

    if entry.response_mode == "redirect" {
        let target = entry.redirect_url.trim();
        let valid_target = !target.is_empty()
            && !target.chars().any(|c| c.is_control() || c.is_whitespace())
            && ((target.starts_with('/') && !target.starts_with("//"))
                || target.starts_with("https://")
                || target.starts_with("http://"));
        let status = StatusCode::from_u16(entry.redirect_code).unwrap_or(StatusCode::FOUND);
        if valid_target {
            if let Ok(loc) = HeaderValue::from_str(target) {
                return builder
                    .status(status)
                    .header(LOCATION, loc)
                    .body(Empty::<Bytes>::new().map_err(|never| match never {}).boxed())
                    .unwrap_or_else(|_| text_response(StatusCode::BAD_REQUEST, "Ungültiges Weiterleitungsziel"));
            }
        }
        return text_response(StatusCode::BAD_REQUEST, "Ungültiges Weiterleitungsziel");
    }

    let ct = if is_safe_well_known_content_type(&entry.content_type) {
        HeaderValue::from_str(&entry.content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("text/plain; charset=utf-8"))
    } else {
        HeaderValue::from_static("text/plain; charset=utf-8")
    };
    let body = if *method == http::Method::HEAD {
        Empty::<Bytes>::new().map_err(|never| match never {}).boxed()
    } else {
        Full::new(Bytes::from(entry.body.clone()))
            .map_err(|never| match never {})
            .boxed()
    };
    builder
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, ct)
        .body(body)
        .unwrap_or_else(|_| text_response(StatusCode::INTERNAL_SERVER_ERROR, "Well-Known Fehler"))
}

fn extract_apex_zone(domain: &str) -> Option<String> {
    let clean = domain
        .trim()
        .to_ascii_lowercase()
        .split(':')
        .next()
        .unwrap_or("")
        .trim_start_matches("*.")
        .to_string();
    let parts: Vec<&str> = clean.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 || parts.last().is_some_and(|p| p.chars().all(|c| c.is_ascii_digit())) {
        return None;
    }
    Some(format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]))
}

fn host_in_known_zones(cfg: &AppConfig, clean_host: &str) -> bool {
    let check_domain = |d: &str| {
        if let Some(zone) = extract_apex_zone(d) {
            return clean_host == zone || clean_host.ends_with(&format!(".{zone}"));
        }
        false
    };
    cfg.proxy_hosts.iter().any(|h| h.domain_names.iter().any(|d| check_domain(d)))
        || cfg.redirection_hosts.iter().any(|r| r.domain_names.iter().any(|d| check_domain(d)))
        || cfg.certificates.iter().any(|c| c.domain_names.iter().any(|d| check_domain(d)))
}

fn escape_html_placeholder(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn build_default_page_response(
    cfg: &AppConfig,
    clean_host: &str,
    path_and_query: &str,
    method: &http::Method,
) -> Response<ProxyBody> {
    let dp = &cfg.default_page;
    if dp.mode == "not_found" {
        return text_response(
            StatusCode::NOT_FOUND,
            "404 Not Found — Kein passender Proxy-Host konfiguriert.",
        );
    }
    if dp.scope == "known_zones_only" && !host_in_known_zones(cfg, clean_host) {
        return text_response(
            StatusCode::NOT_FOUND,
            "404 Not Found — Kein passender Proxy-Host konfiguriert.",
        );
    }

    if dp.mode == "redirect" {
        let base = dp.redirect_url.trim();
        let valid_url = !base.is_empty()
            && base.len() <= 1024
            && !base.chars().any(|c| c.is_control() || c.is_whitespace())
            && (base.starts_with("https://") || base.starts_with("http://"));
        if valid_url {
            let target = if dp.preserve_path {
                let clean_pq: String = path_and_query
                    .trim_start_matches('/')
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect();
                format!("{}/{}", base.trim_end_matches('/'), clean_pq)
            } else {
                base.to_string()
            };
            let status = match dp.redirect_code {
                301 => StatusCode::MOVED_PERMANENTLY,
                307 => StatusCode::TEMPORARY_REDIRECT,
                308 => StatusCode::PERMANENT_REDIRECT,
                _ => StatusCode::FOUND,
            };
            return redirect_response(status, &target);
        }
    }

    if dp.mode == "html" && !dp.html_content.trim().is_empty() {
        let status = match dp.html_status_code {
            200 => StatusCode::OK,
            410 => StatusCode::GONE,
            451 => StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
            503 => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::NOT_FOUND,
        };
        let rendered = dp
            .html_content
            .replace("{{host}}", &escape_html_placeholder(clean_host))
            .replace("{{path}}", &escape_html_placeholder(path_and_query));
        let body = if *method == http::Method::HEAD {
            Empty::<Bytes>::new().map_err(|never| match never {}).boxed()
        } else {
            Full::new(Bytes::from(rendered))
                .map_err(|never| match never {})
                .boxed()
        };
        return Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(http::header::CACHE_CONTROL, "no-cache")
            .header("X-Content-Type-Options", "nosniff")
            .header("Referrer-Policy", "no-referrer")
            .header("X-Frame-Options", "SAMEORIGIN")
            .header("Server", "FerroProxy/Rust")
            .body(body)
            .unwrap_or_else(|_| text_response(StatusCode::NOT_FOUND, "404 Not Found"));
    }

    text_response(
        StatusCode::NOT_FOUND,
        "404 Not Found — Kein passender Proxy-Host konfiguriert.",
    )
}
`;

const SRC_TLS_RS = `use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use dashmap::DashMap;
use rcgen::generate_simple_self_signed;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::PrivateKeyDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tracing::{info, warn};

use crate::config::AppConfig;

pub struct AcmeChallengeStore {
    tokens: DashMap<String, String>,
}

impl AcmeChallengeStore {
    pub fn new() -> Self {
        Self {
            tokens: DashMap::new(),
        }
    }

    pub fn insert(&self, token: String, key_auth: String) {
        self.tokens.insert(token, key_auth);
    }

    pub fn get(&self, token: &str) -> Option<String> {
        self.tokens.get(token).map(|v| v.value().clone())
    }
}

#[derive(Debug)]
pub struct DynamicCertResolver {
    certs: DashMap<String, Arc<CertifiedKey>>,
    fallback: Arc<CertifiedKey>,
}

impl DynamicCertResolver {
    pub fn from_config(cfg: &AppConfig) -> Result<Self> {
        let fallback = build_self_signed_fallback()?;
        let resolver = Self {
            certs: DashMap::new(),
            fallback,
        };
        resolver.reload_from_config(cfg);
        Ok(resolver)
    }

    pub fn reload_from_config(&self, cfg: &AppConfig) {
        self.certs.clear();
        for cert in &cfg.certificates {
            match load_certified_key(Path::new(&cert.cert_path), Path::new(&cert.key_path)) {
                Ok(key) => {
                    let key = Arc::new(key);
                    for domain in &cert.domain_names {
                        self.certs.insert(domain.to_ascii_lowercase(), key.clone());
                    }
                    info!(name = %cert.nice_name, domains = ?cert.domain_names, "TLS-Zertifikat geladen");
                }
                Err(err) => {
                    warn!(name = %cert.nice_name, cert_path = %cert.cert_path, ?err, "Fallback-Zertifikat aktiv");
                }
            }
        }
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            let host = sni.to_ascii_lowercase();
            if let Some(exact) = self.certs.get(&host) {
                return Some(exact.value().clone());
            }
            if let Some((_, rest)) = host.split_once('.') {
                let wildcard = format!("*.{rest}");
                if let Some(wc) = self.certs.get(&wildcard) {
                    return Some(wc.value().clone());
                }
            }
        }
        Some(self.fallback.clone())
    }
}

fn load_certified_key(cert_path: &Path, key_path: &Path) -> Result<CertifiedKey> {
    if !crate::config::is_safe_file_path(&cert_path.to_string_lossy())
        || !crate::config::is_safe_file_path(&key_path.to_string_lossy())
    {
        anyhow::bail!("Unsicherer Zertifikats- oder Schlüsselpfad abgewiesen");
    }
    let cert_file = File::open(cert_path)?;
    let mut cert_reader = BufReader::new(cert_file);
    let cert_chain = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let key_file = File::open(key_path)?;
    let mut key_reader = BufReader::new(key_file);
    let key_der = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow::anyhow!("Kein privater Schlüssel in {}", key_path.display()))?;

    let signing_key = any_supported_type(&key_der)?;
    Ok(CertifiedKey::new(cert_chain, signing_key))
}

fn build_self_signed_fallback() -> Result<Arc<CertifiedKey>> {
    let generated = generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_der = generated.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(generated.key_pair.serialize_der().into());
    let signing_key = any_supported_type(&key_der)?;
    Ok(Arc::new(CertifiedKey::new(vec![cert_der], signing_key)))
}

#[derive(serde::Deserialize)]
struct SyncBundleResponse {
    #[serde(default)]
    certificates: Vec<SyncedBundleCert>,
}

#[derive(serde::Deserialize)]
struct SyncedBundleCert {
    id: String,
    #[serde(rename = "niceName")]
    nice_name: Option<String>,
    #[serde(rename = "domainNames", default)]
    domain_names: Vec<String>,
    #[serde(rename = "expiresAt")]
    expires_at: Option<String>,
    #[serde(rename = "fullchainPem")]
    fullchain_pem: String,
    #[serde(rename = "privkeyPem")]
    privkey_pem: Option<String>,
}

/// Hintergrund-Aufgabe: Synchronisiert periodisch Zertifikate von primären FerroProxy-Instanzen
/// und lädt den SNI-Resolver atomar ohne Neustart neu.
pub fn spawn_cert_sync_loop(ctx: Arc<crate::proxy::ProxyContext>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
        loop {
            interval.tick().await;
            let cfg_snapshot = ctx.config.load();
            if !cfg_snapshot.cert_sync.enabled || cfg_snapshot.cert_sync.sources.is_empty() {
                continue;
            }
            for source in &cfg_snapshot.cert_sync.sources {
                if !source.enabled {
                    continue;
                }
                if let Err(err) = sync_from_remote_source(&ctx, source).await {
                    warn!(source = %source.name, ?err, "FerroProxy Cert-Sync fehlgeschlagen");
                }
            }
        }
    });
}

async fn sync_from_remote_source(
    ctx: &Arc<crate::proxy::ProxyContext>,
    source: &crate::config::CertSyncSource,
) -> Result<()> {
    let Ok(token) = std::env::var(&source.token_env) else {
        anyhow::bail!("Umgebungsvariable {} für Cert-Sync-Token nicht gesetzt", source.token_env);
    };
    if token.trim().is_empty() {
        anyhow::bail!("Cert-Sync-Token in {} ist leer", source.token_env);
    }
    let base = source.base_url.trim_end_matches('/');
    let url = if source.domain_filter.is_empty() {
        format!("{base}/api/v1/cert-export/bundle/sync")
    } else {
        format!("{base}/api/v1/cert-export/bundle/sync?domains={}", source.domain_filter.join(","))
    };

    let req = http::Request::builder()
        .method(http::Method::GET)
        .uri(&url)
        .header(http::header::AUTHORIZATION, format!("Bearer {}", token.trim()))
        .header(http::header::ACCEPT, "application/json")
        .body(http_body_util::Empty::<bytes::Bytes>::new())?;

    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        ctx.auth_client.request(req),
    )
    .await??;

    if !resp.status().is_success() {
        anyhow::bail!("Remote-FerroProxy antwortete mit HTTP {}", resp.status());
    }

    use http_body_util::BodyExt;
    let body_bytes = resp.into_body().collect().await?.to_bytes();
    let bundle: SyncBundleResponse = serde_json::from_slice(&body_bytes)?;

    let mut updated = 0usize;
    let _guard = ctx.config_write_lock.lock().await;
    let mut next_cfg = (**ctx.config.load()).clone();

    for item in bundle.certificates {
        let Some(primary_domain) = item.domain_names.first() else { continue };
        let Some(privkey_pem) = item.privkey_pem.as_deref() else { continue };
        if !item.fullchain_pem.contains("-----BEGIN CERTIFICATE-----")
            || !privkey_pem.contains("PRIVATE KEY-----")
        {
            continue;
        }
        let slug: String = primary_domain
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
            .collect();
        let target_dir = format!("{}/{}", source.target_dir.trim_end_matches('/'), slug);
        let cert_path = format!("{target_dir}/fullchain.pem");
        let key_path = format!("{target_dir}/privkey.pem");
        if !crate::config::is_safe_file_path(&cert_path) || !crate::config::is_safe_file_path(&key_path) {
            continue;
        }
        std::fs::create_dir_all(&target_dir)?;
        write_pem_atomic(Path::new(&cert_path), item.fullchain_pem.as_bytes(), false)?;
        write_pem_atomic(Path::new(&key_path), privkey_pem.as_bytes(), true)?;

        let synced_id = format!("cert-sync-{}-{}", source.id, item.id);
        let cert_entry = crate::config::TlsCertificate {
            id: synced_id.clone(),
            nice_name: format!(
                "{} (Sync: {})",
                item.nice_name.unwrap_or_else(|| primary_domain.clone()),
                source.name
            ),
            provider: "synced".into(),
            domain_names: item.domain_names,
            acme_email: None,
            acme_challenge: None,
            auto_renew: false,
            cert_path,
            key_path,
            expires_at: item.expires_at,
            synced_from_source_id: Some(source.id.clone()),
        };

        if let Some(existing) = next_cfg.certificates.iter_mut().find(|c| c.id == synced_id) {
            *existing = cert_entry;
        } else {
            next_cfg.certificates.push(cert_entry);
        }
        updated += 1;
    }

    if updated > 0 {
        let _ = next_cfg.save_atomic(&ctx.config_path);
        ctx.cert_resolver.reload_from_config(&next_cfg);
        ctx.config.store(Arc::new(next_cfg));
        info!(source = %source.name, count = updated, "Zertifikate per FerroProxy-Sync aktualisiert");
    }
    Ok(())
}

fn write_pem_atomic(dest: &Path, data: &[u8], secret_key: bool) -> Result<()> {
    let tmp = dest.with_extension("pem.tmp");
    std::fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if secret_key { 0o600 } else { 0o644 };
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    }
    std::fs::rename(&tmp, dest)?;
    Ok(())
}
`;

const SRC_ACCESS_RS = `use std::net::IpAddr;

use base64::Engine;
use bytes::Bytes;
use http::header::{HeaderName, AUTHORIZATION, COOKIE, LOCATION};
use http::{HeaderMap, Request, StatusCode, Uri};
use http_body_util::Empty;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use ipnet::IpNet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::Deserialize;
use tracing::warn;

use crate::auth::{ip_allowed_by_cidrs, verify_password};
use crate::config::{AccessList, AccessSsoConfig};

pub enum AccessDecision {
    Allow {
        strip_auth_header: bool,
        strip_headers: Vec<String>,
        inject_headers: Vec<(String, String)>,
    },
    DenyForbidden,
    RequireBasicAuth(String),
    RedirectSso(String),
}

enum UserAuthOutcome {
    NotProvided,
    Valid,
    InvalidCredentials,
    DisabledOrIpBlocked,
}

#[derive(Debug, Deserialize)]
struct OidcSessionClaims {
    sub: String,
    #[allow(dead_code)]
    exp: usize,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
}

/// Auswertung auf IP-Ebene (Allow/Deny CIDR) + Benutzerebene (Basic Auth, SSO Forward Auth oder OIDC)
#[allow(clippy::too_many_arguments)]
pub async fn evaluate_access_list_async(
    acl: &AccessList,
    client_ip: IpAddr,
    is_tls: bool,
    method: &str,
    host: &str,
    request_uri: &str,
    headers: &HeaderMap,
    auth_client: &Client<HttpConnector, Empty<Bytes>>,
) -> AccessDecision {
    let ip_allowed = evaluate_ip_rules(acl, client_ip);

    match acl.auth_mode.as_str() {
        "none" => {
            if ip_allowed {
                AccessDecision::Allow {
                    strip_auth_header: false,
                    strip_headers: Vec::new(),
                    inject_headers: Vec::new(),
                }
            } else {
                AccessDecision::DenyForbidden
            }
        }
        "forward_auth" => {
            if !ip_allowed && !acl.satisfy_any {
                return AccessDecision::DenyForbidden;
            }
            let Some(sso) = acl.sso.as_ref() else {
                return AccessDecision::DenyForbidden;
            };
            evaluate_forward_auth(
                acl,
                sso,
                ip_allowed,
                client_ip,
                is_tls,
                method,
                host,
                request_uri,
                headers,
                auth_client,
            )
            .await
        }
        "oidc" => {
            if !ip_allowed && !acl.satisfy_any {
                return AccessDecision::DenyForbidden;
            }
            let Some(sso) = acl.sso.as_ref() else {
                return AccessDecision::DenyForbidden;
            };
            evaluate_oidc_session(acl, sso, ip_allowed, is_tls, host, request_uri, headers)
        }
        _ => evaluate_basic_access(acl, ip_allowed, client_ip, headers),
    }
}

fn evaluate_basic_access(
    acl: &AccessList,
    ip_allowed: bool,
    client_ip: IpAddr,
    headers: &HeaderMap,
) -> AccessDecision {
    let has_users = !acl.auth_users.is_empty();
    let user_outcome = evaluate_basic_auth(acl, client_ip, headers);

    if matches!(user_outcome, UserAuthOutcome::DisabledOrIpBlocked) {
        return AccessDecision::DenyForbidden;
    }

    let user_valid = matches!(user_outcome, UserAuthOutcome::Valid);

    if acl.satisfy_any {
        if ip_allowed || (has_users && user_valid) {
            return AccessDecision::Allow {
                strip_auth_header: !acl.pass_auth,
                strip_headers: Vec::new(),
                inject_headers: Vec::new(),
            };
        }
    } else if ip_allowed && (!has_users || user_valid) {
        return AccessDecision::Allow {
            strip_auth_header: !acl.pass_auth,
            strip_headers: Vec::new(),
            inject_headers: Vec::new(),
        };
    }

    if !ip_allowed && (!acl.satisfy_any || !has_users) {
        return AccessDecision::DenyForbidden;
    }

    AccessDecision::RequireBasicAuth(acl.name.clone())
}

/// Forward-Auth-Subrequest an Authelia, Authentik Outpost oder oauth2-proxy
#[allow(clippy::too_many_arguments)]
async fn evaluate_forward_auth(
    acl: &AccessList,
    sso: &AccessSsoConfig,
    ip_allowed: bool,
    client_ip: IpAddr,
    is_tls: bool,
    method: &str,
    host: &str,
    request_uri: &str,
    headers: &HeaderMap,
    auth_client: &Client<HttpConnector, Empty<Bytes>>,
) -> AccessDecision {
    let strip_headers = if sso.strip_incoming_headers {
        sso.copy_headers.clone()
    } else {
        Vec::new()
    };

    if acl.satisfy_any && ip_allowed {
        return AccessDecision::Allow {
            strip_auth_header: false,
            strip_headers,
            inject_headers: Vec::new(),
        };
    }

    let Ok(verify_uri) = sso.verify_url.parse::<Uri>() else {
        warn!(url = %sso.verify_url, "Ungültige Forward-Auth Verify-URL");
        return AccessDecision::DenyForbidden;
    };

    let proto = if is_tls { "https" } else { "http" };
    let mut sub_builder = Request::builder()
        .method("GET")
        .uri(verify_uri)
        .header("X-Forwarded-Method", method)
        .header("X-Forwarded-Proto", proto)
        .header("X-Forwarded-Host", host)
        .header("X-Forwarded-Uri", request_uri)
        .header("X-Forwarded-For", client_ip.to_string())
        .header("X-Real-IP", client_ip.to_string());

    if let Some(cookie) = headers.get(COOKIE) {
        sub_builder = sub_builder.header(COOKIE, cookie.clone());
    }
    if let Some(auth) = headers.get(AUTHORIZATION) {
        sub_builder = sub_builder.header(AUTHORIZATION, auth.clone());
    }

    let Ok(sub_req) = sub_builder.body(Empty::<Bytes>::new()) else {
        return AccessDecision::DenyForbidden;
    };

    match auth_client.request(sub_req).await {
        Ok(resp) if resp.status().is_success() => {
            let mut inject_headers = Vec::new();
            let mut detected_identities = Vec::new();

            for hdr_name in &sso.copy_headers {
                if let Ok(parsed_name) = HeaderName::from_bytes(hdr_name.as_bytes()) {
                    if let Some(val) = resp.headers().get(&parsed_name).and_then(|v| v.to_str().ok()) {
                        let lower = hdr_name.to_ascii_lowercase();
                        if lower.contains("user") || lower.contains("email") {
                            detected_identities.push(val.to_ascii_lowercase());
                        }
                        inject_headers.push((hdr_name.clone(), val.to_string()));
                    }
                }
            }

            if !sso.allowed_users.is_empty() {
                let authorized = sso.allowed_users.iter().any(|allowed| {
                    let needle = allowed.trim().to_ascii_lowercase();
                    detected_identities.iter().any(|id| id == &needle)
                });
                if !authorized {
                    return AccessDecision::DenyForbidden;
                }
            }

            AccessDecision::Allow {
                strip_auth_header: false,
                strip_headers,
                inject_headers,
            }
        }
        Ok(resp) if resp.status() == StatusCode::FORBIDDEN => AccessDecision::DenyForbidden,
        Ok(resp) => {
            if let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) {
                return AccessDecision::RedirectSso(loc.to_string());
            }
            let target = expand_sso_redirect(&sso.sign_in_url, proto, host, request_uri);
            AccessDecision::RedirectSso(target)
        }
        Err(err) => {
            warn!(?err, url = %sso.verify_url, "Forward-Auth Subrequest fehlgeschlagen");
            AccessDecision::DenyForbidden
        }
    }
}

/// OIDC-Session-Prüfung (Cookie + HS256-Signatur über Env-Secret; sonst Redirect zum Identity Provider)
fn evaluate_oidc_session(
    acl: &AccessList,
    sso: &AccessSsoConfig,
    ip_allowed: bool,
    is_tls: bool,
    host: &str,
    request_uri: &str,
    headers: &HeaderMap,
) -> AccessDecision {
    let strip_headers = if sso.strip_incoming_headers {
        sso.copy_headers.clone()
    } else {
        Vec::new()
    };

    if acl.satisfy_any && ip_allowed {
        return AccessDecision::Allow {
            strip_auth_header: false,
            strip_headers,
            inject_headers: Vec::new(),
        };
    }

    let secret_env = sso
        .client_secret_env
        .as_deref()
        .unwrap_or("FERROPROXY_OIDC_SECRET");
    let session_secret = std::env::var(secret_env).unwrap_or_default();

    if !session_secret.is_empty() {
        if let Some(token) = extract_cookie(headers, "ferroproxy_sso") {
            let mut validation = Validation::new(Algorithm::HS256);
            validation.validate_exp = true;
            if let Ok(data) = decode::<OidcSessionClaims>(
                &token,
                &DecodingKey::from_secret(session_secret.as_bytes()),
                &validation,
            ) {
                let principal = data.claims.email.clone().unwrap_or_else(|| data.claims.sub.clone());
                if !sso.allowed_users.is_empty()
                    && !sso
                        .allowed_users
                        .iter()
                        .any(|u| u.eq_ignore_ascii_case(&principal) || u.eq_ignore_ascii_case(&data.claims.sub))
                {
                    return AccessDecision::DenyForbidden;
                }

                let mut inject_headers = Vec::new();
                for hdr_name in &sso.copy_headers {
                    let lower = hdr_name.to_ascii_lowercase();
                    if lower.contains("group") {
                        inject_headers.push((hdr_name.clone(), data.claims.groups.join(",")));
                    } else if lower.contains("email") {
                        inject_headers.push((hdr_name.clone(), principal.clone()));
                    } else {
                        inject_headers.push((hdr_name.clone(), data.claims.sub.clone()));
                    }
                }

                return AccessDecision::Allow {
                    strip_auth_header: false,
                    strip_headers,
                    inject_headers,
                };
            }
        }
    }

    let proto = if is_tls { "https" } else { "http" };
    let issuer = sso.issuer_url.as_deref().unwrap_or("https://sso.example.de");
    let client_id = sso.client_id.as_deref().unwrap_or("ferroproxy");
    let callback = sso.callback_path.as_deref().unwrap_or("/_ferroproxy/oidc/callback");
    let scopes = if sso.scopes.is_empty() {
        "openid profile email".to_string()
    } else {
        sso.scopes.join(" ")
    };
    let redirect_uri = format!("{proto}://{host}{callback}");
    let auth_url = format!(
        "{}/protocol/openid-connect/auth?client_id={}&response_type=code&scope={}&redirect_uri={}&state={}",
        issuer.trim_end_matches('/'),
        percent_encode_query_component(client_id),
        percent_encode_query_component(&scopes),
        percent_encode_query_component(&redirect_uri),
        percent_encode_query_component(request_uri)
    );
    AccessDecision::RedirectSso(auth_url)
}

fn percent_encode_query_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn expand_sso_redirect(template: &str, scheme: &str, host: &str, request_uri: &str) -> String {
    template
        .replace("$scheme", scheme)
        .replace("$host", host)
        .replace("$request_uri", &percent_encode_query_component(request_uri))
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn evaluate_ip_rules(acl: &AccessList, client_ip: IpAddr) -> bool {
    if acl.clients.is_empty() {
        return true;
    }
    for rule in &acl.clients {
        if ip_matches_rule(client_ip, &rule.address) {
            return rule.directive.eq_ignore_ascii_case("allow");
        }
    }
    false
}

fn ip_matches_rule(client_ip: IpAddr, address: &str) -> bool {
    let trimmed = address.trim();
    if trimmed.eq_ignore_ascii_case("all") {
        return true;
    }
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return net.contains(&client_ip);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip == client_ip;
    }
    false
}

fn evaluate_basic_auth(acl: &AccessList, client_ip: IpAddr, headers: &HeaderMap) -> UserAuthOutcome {
    let Some(raw) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return UserAuthOutcome::NotProvided;
    };

    let Some(encoded) = raw.strip_prefix("Basic ") else {
        return UserAuthOutcome::InvalidCredentials;
    };

    let Ok(decoded_bytes) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
        return UserAuthOutcome::InvalidCredentials;
    };
    let Ok(decoded) = String::from_utf8(decoded_bytes) else {
        return UserAuthOutcome::InvalidCredentials;
    };

    let Some((username, password)) = decoded.split_once(':') else {
        return UserAuthOutcome::InvalidCredentials;
    };

    let Some(user) = acl.auth_users.iter().find(|u| u.username == username) else {
        return UserAuthOutcome::InvalidCredentials;
    };

    if !user.enabled {
        return UserAuthOutcome::DisabledOrIpBlocked;
    }

    if !user.allowed_ips.is_empty() && !ip_allowed_by_cidrs(client_ip, &user.allowed_ips) {
        return UserAuthOutcome::DisabledOrIpBlocked;
    }

    if verify_password(password, &user.password_hash) {
        UserAuthOutcome::Valid
    } else {
        UserAuthOutcome::InvalidCredentials
    }
}
`;

const SRC_POW_RS = `use std::net::IpAddr;

use bytes::Bytes;
use http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE, USER_AGENT,
};
use http::{HeaderMap, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::{JwtSigner, ip_allowed_by_cidrs, unix_timestamp};
use crate::config::BotProtectionConfig;
use crate::proxy::ProxyBody;

const POW_COOKIE_NAME: &str = "ferroproxy_pow";
const POW_VERIFY_PATH: &str = "/_ferroproxy/pow/verify";

pub enum PowDecision {
    Allow { verified_cookie: bool },
    Response(Response<ProxyBody>),
    DenyScraper,
}

#[derive(Debug, Serialize, Deserialize)]
struct PowChallengeClaims {
    host: String,
    seed: String,
    diff: u8,
    exp: usize,
}

#[derive(Debug, Serialize, Deserialize)]
struct PowPassClaims {
    host: String,
    diff: u8,
    exp: usize,
}

/// Prüft eingehende Requests mit Anubis-ähnlichem SHA-256 Proof-of-Work & KI-Scraper-Regeln.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_pow(
    cfg: &BotProtectionConfig,
    client_ip: IpAddr,
    is_tls: bool,
    host: &str,
    path: &str,
    path_and_query: &str,
    headers: &HeaderMap,
    signer: &JwtSigner,
) -> PowDecision {
    let difficulty = cfg.difficulty.clamp(3, 6);

    // 1. PoW-Verifizierungs-Endpunkt verarbeiten (stateless, kein Speicher-Flooding durch Bots)
    if path == POW_VERIFY_PATH {
        return handle_pow_verify(cfg, difficulty, is_tls, host, path_and_query, signer);
    }

    // 2. Pfad-Bypass mit striktem Präfix-Abgleich (kein Substring-Bypass möglich)
    if cfg
        .bypass_paths
        .iter()
        .any(|bp| !bp.is_empty() && path.starts_with(bp))
    {
        return PowDecision::Allow { verified_cookie: false };
    }

    // 3. Vertrauenswürdige IP/CIDR-Netze (z. B. LAN/VPN)
    if !cfg.bypass_cidrs.is_empty() && ip_allowed_by_cidrs(client_ip, &cfg.bypass_cidrs) {
        return PowDecision::Allow { verified_cookie: false };
    }

    let ua = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let ua_lower = ua.to_ascii_lowercase();

    // 4. Erlaubte Bots & optionale OpenGraph Link-Vorschauen
    if cfg
        .allowed_user_agents
        .iter()
        .any(|pat| !pat.trim().is_empty() && ua_lower.contains(&pat.trim().to_ascii_lowercase()))
    {
        return PowDecision::Allow { verified_cookie: false };
    }

    if cfg.allow_link_previews {
        const PREVIEW_BOTS: [&str; 6] = [
            "discordbot",
            "slackbot",
            "telegrambot",
            "whatsapp",
            "mastodon",
            "bluesky",
        ];
        if PREVIEW_BOTS.iter().any(|b| ua_lower.contains(b)) {
            return PowDecision::Allow { verified_cookie: false };
        }
    }

    // 5. Bekannte KI-Scraper erkennen
    let is_known_scraper = cfg
        .blocked_user_agents
        .iter()
        .any(|pat| !pat.trim().is_empty() && ua_lower.contains(&pat.trim().to_ascii_lowercase()));

    if is_known_scraper && cfg.mode.eq_ignore_ascii_case("strict") {
        return PowDecision::DenyScraper;
    }

    // 6. Bestehendes signiertes Pass-Cookie prüfen
    if let Some(cookie_token) = extract_cookie(headers, POW_COOKIE_NAME) {
        if let Ok(claims) = signer.verify_claims::<PowPassClaims>(&cookie_token) {
            if claims.host.eq_ignore_ascii_case(host) && claims.diff >= difficulty {
                return PowDecision::Allow { verified_cookie: true };
            }
        }
    }

    // 7. Stateless signierte PoW-Challenge erzeugen und WebCrypto-Seite ausliefern
    let effective_diff = if is_known_scraper {
        (difficulty + 1).min(6)
    } else {
        difficulty
    };
    let mut seed_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut seed_bytes);
    let challenge = PowChallengeClaims {
        host: host.to_string(),
        seed: hex::encode(seed_bytes),
        diff: effective_diff,
        exp: unix_timestamp() + 180, // 3 Minuten gültig
    };

    let Ok(token) = signer.sign_claims(&challenge) else {
        return PowDecision::DenyScraper;
    };

    let safe_redirect = sanitize_relative_redirect(path_and_query);
    let html = render_challenge_html(&token, effective_diff, &safe_redirect);

    let Ok(resp) = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(CACHE_CONTROL, "no-store, max-age=0")
        .header(
            CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
        )
        .header(
            "X-FerroProxy-PoW",
            format!("challenge; algorithm=sha256; difficulty={effective_diff}"),
        )
        .body(Full::new(Bytes::from(html)).map_err(|n| match n {}).boxed())
    else {
        return PowDecision::DenyScraper;
    };

    PowDecision::Response(resp)
}

fn handle_pow_verify(
    cfg: &BotProtectionConfig,
    min_difficulty: u8,
    is_tls: bool,
    host: &str,
    path_and_query: &str,
    signer: &JwtSigner,
) -> PowDecision {
    let query = path_and_query.split_once('?').map(|(_, q)| q).unwrap_or("");
    let token = query_param(query, "token").unwrap_or_default();
    let nonce = query_param(query, "nonce").unwrap_or_default();
    let redirect_raw = query_param(query, "redirect").unwrap_or_else(|| "/".to_string());

    let Ok(claims) = signer.verify_claims::<PowChallengeClaims>(&token) else {
        return PowDecision::DenyScraper;
    };

    if !claims.host.eq_ignore_ascii_case(host) || claims.diff < min_difficulty {
        return PowDecision::DenyScraper;
    }

    // SHA-256(token + ":" + nonce) muss mindestens claims.diff führende Hex-Nullen haben
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.update(b":");
    hasher.update(nonce.as_bytes());
    let digest = hasher.finalize();

    if !has_leading_hex_zeros(&digest, claims.diff) {
        return PowDecision::DenyScraper;
    }

    let ttl_secs = cfg.cookie_ttl_hours.clamp(1, 168) * 3600;
    let pass_claims = PowPassClaims {
        host: host.to_string(),
        diff: claims.diff,
        exp: unix_timestamp() + (ttl_secs as usize),
    };

    let Ok(pass_jwt) = signer.sign_claims(&pass_claims) else {
        return PowDecision::DenyScraper;
    };

    let secure_attr = if is_tls { "; Secure" } else { "" };
    let set_cookie = format!(
        "{POW_COOKIE_NAME}={pass_jwt}; Path=/; Max-Age={ttl_secs}; HttpOnly; SameSite=Lax{secure_attr}"
    );
    let safe_location = sanitize_relative_redirect(&redirect_raw);

    let Ok(resp) = Response::builder()
        .status(StatusCode::FOUND)
        .header(SET_COOKIE, set_cookie)
        .header(LOCATION, safe_location)
        .header(CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
    else {
        return PowDecision::DenyScraper;
    };

    PowDecision::Response(resp)
}

pub fn has_leading_hex_zeros(digest: &[u8], hex_zeros: u8) -> bool {
    let full_bytes = (hex_zeros / 2) as usize;
    let half_byte = (hex_zeros % 2) == 1;
    if digest.len() < full_bytes + usize::from(half_byte) {
        return false;
    }
    if digest[..full_bytes].iter().any(|&b| b != 0) {
        return false;
    }
    if half_byte && (digest[full_bytes] & 0xF0) != 0 {
        return false;
    }
    true
}

/// Verhindert Open-Redirects: erlaubt ausschließlich relative Pfade, die mit genau einem "/" beginnen.
fn sanitize_relative_redirect(raw: &str) -> String {
    let decoded = percent_decode(raw);
    if decoded.starts_with('/') && !decoded.starts_with("//") && !decoded.contains('\\r') && !decoded.contains('\\n') {
        decoded
    } else {
        "/".to_string()
    }
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn render_challenge_html(token: &str, difficulty: u8, redirect: &str) -> String {
    let token_json = serde_json::to_string(token)
        .unwrap_or_else(|_| String::from("\\"\\""))
        .replace('<', "\\\\u003c");
    let redirect_json = serde_json::to_string(redirect)
        .unwrap_or_else(|_| String::from("\\"/\\""))
        .replace('<', "\\\\u003c");
    format!(
        r#"<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sicherheitsprüfung — FerroProxy</title>
<style>
body{{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0}}
.card{{max-width:420px;padding:28px;border:1px solid #334155;border-radius:14px;background:#1e293b}}
h1{{font-size:18px;margin:0 0 8px}}
p{{font-size:13px;color:#94a3b8;line-height:1.5;margin:0 0 16px}}
.meta{{font-family:ui-monospace,monospace;font-size:12px;color:#fb923c}}
</style>
</head>
<body>
<div class="card">
  <h1>Verbindung wird geprüft…</h1>
  <p>Dein Browser löst eine kurze SHA-256 Proof-of-Work-Aufgabe zum Schutz vor automatisierten Scrapern. Du wirst gleich automatisch weitergeleitet.</p>
  <div id="status" class="meta">Berechne Nachweis (Schwierigkeit {difficulty})…</div>
</div>
<script>
(async () => {{
  const token = {token_json};
  const redirect = {redirect_json};
  const diff = {difficulty};
  const prefix = "0".repeat(diff);
  const enc = new TextEncoder();
  const statusEl = document.getElementById("status");
  let nonce = 0;
  while (true) {{
    const buf = await crypto.subtle.digest("SHA-256", enc.encode(token + ":" + nonce));
    const hex = Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
    if (hex.startsWith(prefix)) {{
      statusEl.textContent = "Verifiziert nach " + nonce + " Versuchen — Weiterleitung…";
      window.location.replace("/_ferroproxy/pow/verify?token=" + encodeURIComponent(token) + "&nonce=" + nonce + "&redirect=" + encodeURIComponent(redirect));
      return;
    }}
    nonce++;
    if (nonce % 5000 === 0) {{
      statusEl.textContent = "Prüfe… (" + nonce.toLocaleString("de-DE") + " Hashes)";
      await new Promise(r => setTimeout(r, 0));
    }}
  }}
}})();
</script>
</body>
</html>"#
    )
}
`;

const SRC_CROWDSEC_RS = `use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use dashmap::DashMap;
use http::header::USER_AGENT;
use http::{HeaderMap, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Empty};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use ipnet::IpNet;
use serde::Deserialize;
use tracing::{debug, info, warn};

use crate::auth::ip_allowed_by_cidrs;
use crate::config::{AppConfig, CrowdSecConfig};

#[derive(Debug, Clone)]
pub struct CachedDecision {
    pub decision_type: String, // "ban" | "captcha"
    pub scenario: String,
}

pub enum CrowdSecVerdict {
    Allow,
    Ban { status: u16, scenario: String },
    Captcha { scenario: String },
}

#[derive(Debug, Deserialize)]
struct StreamResponse {
    #[serde(default)]
    new: Option<Vec<LapiDecision>>,
    #[serde(default)]
    deleted: Option<Vec<LapiDecision>>,
}

#[derive(Debug, Deserialize)]
struct LapiDecision {
    #[serde(default)]
    scope: String,
    #[serde(default)]
    value: String,
    #[serde(rename = "type", default)]
    decision_type: String,
    #[serde(default)]
    scenario: String,
}

pub struct CrowdSecBouncer {
    ip_decisions: DashMap<IpAddr, CachedDecision>,
    cidr_decisions: RwLock<Vec<(IpNet, CachedDecision)>>,
}

impl CrowdSecBouncer {
    pub fn new() -> Self {
        Self {
            ip_decisions: DashMap::new(),
            cidr_decisions: RwLock::new(Vec::new()),
        }
    }

    /// Hintergrund-Task für den CrowdSec LAPI Stream-Modus (0-ms Prüfung aus dem RAM-Cache)
    pub fn spawn_stream_poller(
        self: Arc<Self>,
        config: Arc<ArcSwap<AppConfig>>,
        http_client: Client<HttpConnector, Empty<Bytes>>,
    ) {
        tokio::spawn(async move {
            let mut startup = true;
            loop {
                let cfg = config.load();
                let cs = &cfg.crowdsec;
                let interval_secs = cs.update_frequency_secs.clamp(5, 300);

                if cs.enabled && cs.mode.eq_ignore_ascii_case("stream") {
                    match self.poll_stream_once(cs, startup, &http_client).await {
                        Ok((added, removed)) => {
                            if startup || added > 0 || removed > 0 {
                                info!(added, removed, "CrowdSec LAPI Stream synchronisiert");
                            }
                            startup = false;
                        }
                        Err(err) => {
                            warn!(?err, url = %cs.lapi_url, "CrowdSec LAPI Stream-Abruf fehlgeschlagen");
                        }
                    }
                } else {
                    startup = true;
                }

                tokio::time::sleep(Duration::from_secs(interval_secs)).await;
            }
        });
    }

    async fn poll_stream_once(
        &self,
        cs: &CrowdSecConfig,
        startup: bool,
        http_client: &Client<HttpConnector, Empty<Bytes>>,
    ) -> anyhow::Result<(usize, usize)> {
        let api_key = std::env::var(&cs.api_key_env).unwrap_or_default();
        if api_key.is_empty() {
            anyhow::bail!("Umgebungsvariable {} ist nicht gesetzt", cs.api_key_env);
        }

        let endpoint = format!(
            "{}/v1/decisions/stream?startup={}",
            cs.lapi_url.trim_end_matches('/'),
            if startup { "true" } else { "false" }
        );
        let uri: Uri = endpoint.parse()?;
        let req = Request::builder()
            .method("GET")
            .uri(uri)
            .header("X-Api-Key", api_key)
            .header(USER_AGENT, "ferroproxy-crowdsec-bouncer/0.2")
            .body(Empty::<Bytes>::new())?;

        let resp = http_client.request(req).await?;
        if !resp.status().is_success() {
            anyhow::bail!("LAPI antwortete mit HTTP {}", resp.status());
        }

        let body_bytes = resp.into_body().collect().await?.to_bytes();
        let parsed: StreamResponse = serde_json::from_slice(&body_bytes)?;

        let mut removed = 0usize;
        if let Some(del_list) = parsed.deleted {
            for dec in del_list {
                if let Ok(ip) = dec.value.parse::<IpAddr>() {
                    if self.ip_decisions.remove(&ip).is_some() {
                        removed += 1;
                    }
                } else if let Ok(net) = dec.value.parse::<IpNet>() {
                    if let Ok(mut guard) = self.cidr_decisions.write() {
                        let before = guard.len();
                        guard.retain(|(existing, _)| *existing != net);
                        removed += before.saturating_sub(guard.len());
                    }
                }
            }
        }

        let mut added = 0usize;
        if let Some(new_list) = parsed.new {
            for dec in new_list {
                let entry = CachedDecision {
                    decision_type: dec.decision_type.to_ascii_lowercase(),
                    scenario: dec.scenario,
                };
                if dec.scope.eq_ignore_ascii_case("range") || dec.value.contains('/') {
                    if let Ok(net) = dec.value.parse::<IpNet>() {
                        if let Ok(mut guard) = self.cidr_decisions.write() {
                            guard.retain(|(existing, _)| *existing != net);
                            guard.push((net, entry));
                            added += 1;
                        }
                    }
                } else if let Ok(ip) = dec.value.parse::<IpAddr>() {
                    self.ip_decisions.insert(ip, entry);
                    added += 1;
                }
            }
        }

        Ok((added, removed))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn check_request(
        &self,
        cs: &CrowdSecConfig,
        client_ip: IpAddr,
        method: &str,
        host: &str,
        uri_pq: &str,
        headers: &HeaderMap,
        http_client: &Client<HttpConnector, Empty<Bytes>>,
    ) -> CrowdSecVerdict {
        if !cs.enabled {
            return CrowdSecVerdict::Allow;
        }

        if !cs.whitelist_cidrs.is_empty() && ip_allowed_by_cidrs(client_ip, &cs.whitelist_cidrs) {
            return CrowdSecVerdict::Allow;
        }

        // 1. Entscheidungs-Lookup (Stream-Cache oder Live-LAPI)
        let decision = if cs.mode.eq_ignore_ascii_case("live") {
            match self.query_live_lapi(cs, client_ip, http_client).await {
                Ok(found) => found,
                Err(err) => {
                    warn!(?err, "CrowdSec Live-LAPI nicht erreichbar");
                    if cs.fail_open {
                        None
                    } else {
                        return CrowdSecVerdict::Ban {
                            status: cs.ban_http_status,
                            scenario: "crowdsec/lapi-unreachable".into(),
                        };
                    }
                }
            }
        } else {
            self.lookup_cached(client_ip)
        };

        if let Some(dec) = decision {
            if dec.decision_type == "captcha" && cs.captcha_action.eq_ignore_ascii_case("pow_challenge") {
                return CrowdSecVerdict::Captcha { scenario: dec.scenario };
            }
            return CrowdSecVerdict::Ban {
                status: cs.ban_http_status,
                scenario: dec.scenario,
            };
        }

        // 2. Optional: CrowdSec AppSec WAF Prüfung (Port 7422)
        if cs.appsec_enabled {
            if let Some(verdict) = self
                .check_appsec(cs, client_ip, method, host, uri_pq, headers, http_client)
                .await
            {
                return verdict;
            }
        }

        CrowdSecVerdict::Allow
    }

    fn lookup_cached(&self, client_ip: IpAddr) -> Option<CachedDecision> {
        if let Some(entry) = self.ip_decisions.get(&client_ip) {
            return Some(entry.value().clone());
        }
        if let Ok(guard) = self.cidr_decisions.read() {
            for (net, dec) in guard.iter() {
                if net.contains(&client_ip) {
                    return Some(dec.clone());
                }
            }
        }
        None
    }

    async fn query_live_lapi(
        &self,
        cs: &CrowdSecConfig,
        client_ip: IpAddr,
        http_client: &Client<HttpConnector, Empty<Bytes>>,
    ) -> anyhow::Result<Option<CachedDecision>> {
        let api_key = std::env::var(&cs.api_key_env).unwrap_or_default();
        if api_key.is_empty() {
            anyhow::bail!("CrowdSec API-Key Env {} fehlt", cs.api_key_env);
        }
        let endpoint = format!(
            "{}/v1/decisions?ip={}",
            cs.lapi_url.trim_end_matches('/'),
            client_ip
        );
        let req = Request::builder()
            .method("GET")
            .uri(endpoint.parse::<Uri>()?)
            .header("X-Api-Key", api_key)
            .body(Empty::<Bytes>::new())?;

        let resp = http_client.request(req).await?;
        let bytes = resp.into_body().collect().await?.to_bytes();
        let list: Option<Vec<LapiDecision>> = serde_json::from_slice(&bytes).unwrap_or(None);
        Ok(list.and_then(|v| v.into_iter().next()).map(|d| CachedDecision {
            decision_type: d.decision_type.to_ascii_lowercase(),
            scenario: d.scenario,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn check_appsec(
        &self,
        cs: &CrowdSecConfig,
        client_ip: IpAddr,
        method: &str,
        host: &str,
        uri_pq: &str,
        headers: &HeaderMap,
        http_client: &Client<HttpConnector, Empty<Bytes>>,
    ) -> Option<CrowdSecVerdict> {
        let api_key = std::env::var(&cs.api_key_env).unwrap_or_default();
        let Ok(uri) = cs.appsec_url.parse::<Uri>() else {
            return None;
        };
        let ua = headers.get(USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
        let Ok(req) = Request::builder()
            .method("GET")
            .uri(uri)
            .header("X-Crowdsec-Appsec-Ip", client_ip.to_string())
            .header("X-Crowdsec-Appsec-Host", host)
            .header("X-Crowdsec-Appsec-Verb", method)
            .header("X-Crowdsec-Appsec-Uri", uri_pq)
            .header("X-Crowdsec-Appsec-User-Agent", ua)
            .header("X-Crowdsec-Appsec-Api-Key", api_key)
            .body(Empty::<Bytes>::new())
        else {
            return None;
        };

        match http_client.request(req).await {
            Ok(resp) if resp.status() == StatusCode::FORBIDDEN => Some(CrowdSecVerdict::Ban {
                status: cs.ban_http_status,
                scenario: "crowdsec/appsec-waf".into(),
            }),
            Ok(_) => None,
            Err(err) => {
                debug!(?err, "CrowdSec AppSec-Engine nicht erreichbar");
                if cs.fail_open {
                    None
                } else {
                    Some(CrowdSecVerdict::Ban {
                        status: cs.ban_http_status,
                        scenario: "crowdsec/appsec-unreachable".into(),
                    })
                }
            }
        }
    }
}
`;

const SRC_STREAM_RS = `use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use dashmap::DashMap;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

use crate::config::StreamRule;

pub struct StreamManager {
    active_tokens: Mutex<HashMap<String, CancellationToken>>,
}

impl StreamManager {
    pub fn new() -> Self {
        Self {
            active_tokens: Mutex::new(HashMap::new()),
        }
    }

    pub async fn reconcile(&self, rules: &[StreamRule]) {
        self.shutdown_all().await;
        let mut guard = self.active_tokens.lock().await;

        for rule in rules.iter().filter(|r| r.enabled) {
            let token = CancellationToken::new();
            if rule.tcp_forwarding {
                spawn_tcp_stream(rule.clone(), token.child_token());
            }
            if rule.udp_forwarding {
                spawn_udp_stream(rule.clone(), token.child_token());
            }
            guard.insert(rule.id.clone(), token);
        }
    }

    pub async fn shutdown_all(&self) {
        let mut guard = self.active_tokens.lock().await;
        for (_, token) in guard.drain() {
            token.cancel();
        }
    }
}

const MAX_UDP_SESSIONS: usize = 1024;
const UDP_SESSION_IDLE_SECS: u64 = 60;

fn spawn_tcp_stream(rule: StreamRule, cancel: CancellationToken) {
    tokio::spawn(async move {
        let listen_addr = format!("0.0.0.0:{}", rule.incoming_port);
        let listener = match TcpListener::bind(&listen_addr).await {
            Ok(l) => l,
            Err(err) => {
                error!(port = rule.incoming_port, ?err, "TCP-Stream Bind fehlgeschlagen");
                return;
            }
        };

        let target = format!("{}:{}", rule.forwarding_host, rule.forwarding_port);
        info!(name = %rule.name, listen = %listen_addr, %target, "TCP-Stream aktiv");

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    if let Ok((mut inbound, _)) = accepted {
                        let _ = inbound.set_nodelay(true);
                        let target = target.clone();
                        tokio::spawn(async move {
                            if let Ok(mut outbound) = TcpStream::connect(&target).await {
                                let _ = outbound.set_nodelay(true);
                                let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
                            }
                        });
                    }
                }
            }
        }
    });
}

fn spawn_udp_stream(rule: StreamRule, cancel: CancellationToken) {
    tokio::spawn(async move {
        let listen_addr = format!("0.0.0.0:{}", rule.incoming_port);
        let front = match UdpSocket::bind(&listen_addr).await {
            Ok(s) => Arc::new(s),
            Err(err) => {
                error!(port = rule.incoming_port, ?err, "UDP-Stream Bind fehlgeschlagen");
                return;
            }
        };

        let target = format!("{}:{}", rule.forwarding_host, rule.forwarding_port);
        let sessions: Arc<DashMap<SocketAddr, Arc<UdpSocket>>> = Arc::new(DashMap::new());
        let mut buf = vec![0u8; 65535];

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                recv = front.recv_from(&mut buf) => {
                    if let Ok((len, client_addr)) = recv {
                        let payload = buf[..len].to_vec();
                        let upstream_sock = if let Some(existing) = sessions.get(&client_addr) {
                            existing.value().clone()
                        } else {
                            if sessions.len() >= MAX_UDP_SESSIONS {
                                continue;
                            }
                            let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
                                continue;
                            };
                            if sock.connect(&target).await.is_err() {
                                continue;
                            }
                            let sock = Arc::new(sock);
                            sessions.insert(client_addr, sock.clone());
                            let reply_front = front.clone();
                            let reply_sock = sock.clone();
                            let reply_sessions = sessions.clone();
                            let reply_cancel = cancel.child_token();
                            tokio::spawn(async move {
                                let mut rbuf = vec![0u8; 65535];
                                let idle = std::time::Duration::from_secs(UDP_SESSION_IDLE_SECS);
                                loop {
                                    tokio::select! {
                                        _ = reply_cancel.cancelled() => break,
                                        res = tokio::time::timeout(idle, reply_sock.recv(&mut rbuf)) => {
                                            match res {
                                                Ok(Ok(n)) => {
                                                    let _ = reply_front.send_to(&rbuf[..n], client_addr).await;
                                                }
                                                _ => break,
                                            }
                                        }
                                    }
                                }
                                reply_sessions.remove(&client_addr);
                            });
                            sock
                        };
                        let _ = upstream_sock.send(&payload).await;
                    }
                }
            }
        }
    });
}
`;

const SRC_GEOIP_RS = `use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use arc_swap::ArcSwap;
use maxminddb::{Mmap, Reader, geoip2};
use tracing::{info, warn};

use crate::auth::ip_allowed_by_cidrs;
use crate::config::{GeoIpConfig, HostGeoIpConfig};

#[derive(Debug, Clone)]
pub enum GeoIpVerdict {
    Allow { country: Option<String> },
    Block { status: u16, reason: String },
}

pub struct GeoIpFilter {
    country_reader: ArcSwap<Option<Reader<Mmap>>>,
    asn_reader: ArcSwap<Option<Reader<Mmap>>>,
}

impl GeoIpFilter {
    pub fn from_config(cfg: &GeoIpConfig) -> Self {
        let filter = Self {
            country_reader: ArcSwap::from_pointee(None),
            asn_reader: ArcSwap::from_pointee(None),
        };
        filter.reload_from_config(cfg);
        filter
    }

    /// Bindet lokale .mmdb-Dateien (GeoLite2 / DB-IP Lite + optional ASN) per Zero-Copy mmap lock-free ein (~0 KB Heap-RAM).
    pub fn reload_from_config(&self, cfg: &GeoIpConfig) {
        if !cfg.enabled {
            self.country_reader.store(Arc::new(None));
            self.asn_reader.store(Arc::new(None));
            return;
        }

        if !crate::config::is_safe_file_path(&cfg.db_path) || !cfg.db_path.ends_with(".mmdb") {
            warn!(path = %cfg.db_path, "Unsicherer GeoIP-Datenbankpfad abgewiesen");
            self.country_reader.store(Arc::new(None));
        } else {
            let country_path = Path::new(&cfg.db_path);
            // SAFETY: Die lokale .mmdb-Datei wird nur lesend eingebunden und bei Updates atomar per Rename ersetzt.
            match unsafe { Reader::open_mmap(country_path) } {
                Ok(reader) => {
                    info!(path = %cfg.db_path, "GeoIP Länder-Datenbank (.mmdb) via mmap eingebunden");
                    self.country_reader.store(Arc::new(Some(reader)));
                }
                Err(err) => {
                    warn!(path = %cfg.db_path, ?err, "GeoIP Länder-Datenbank konnte nicht geöffnet werden");
                    self.country_reader.store(Arc::new(None));
                }
            }
        }

        if let Some(asn_path) = cfg.asn_db_path.as_deref().filter(|p| !p.trim().is_empty()) {
            if !crate::config::is_safe_file_path(asn_path) || !asn_path.ends_with(".mmdb") {
                warn!(path = %asn_path, "Unsicherer GeoIP ASN-Datenbankpfad abgewiesen");
                self.asn_reader.store(Arc::new(None));
            } else {
                // SAFETY: Nur lesender Zugriff auf lokale ASN-.mmdb-Datei.
                match unsafe { Reader::open_mmap(Path::new(asn_path)) } {
                    Ok(reader) => {
                        info!(path = %asn_path, "GeoIP ASN-Datenbank (.mmdb) via mmap eingebunden");
                        self.asn_reader.store(Arc::new(Some(reader)));
                    }
                    Err(err) => {
                        warn!(path = %asn_path, ?err, "GeoIP ASN-Datenbank konnte nicht geöffnet werden");
                        self.asn_reader.store(Arc::new(None));
                    }
                }
            }
        } else {
            self.asn_reader.store(Arc::new(None));
        }
    }

    pub fn evaluate(
        &self,
        cfg: &GeoIpConfig,
        host_override: Option<&HostGeoIpConfig>,
        client_ip: IpAddr,
    ) -> GeoIpVerdict {
        if !cfg.enabled {
            return GeoIpVerdict::Allow { country: None };
        }

        let host_mode = host_override.map(|h| h.mode.as_str()).unwrap_or("inherit");
        if host_mode == "disabled" {
            return GeoIpVerdict::Allow { country: None };
        }

        if !cfg.bypass_cidrs.is_empty() && ip_allowed_by_cidrs(client_ip, &cfg.bypass_cidrs) {
            return GeoIpVerdict::Allow { country: None };
        }

        if cfg.allow_private_ips && is_private_or_local(client_ip) {
            return GeoIpVerdict::Allow { country: None };
        }

        // Optionale ASN-Prüfung (Hosting-Provider / Bot-Netze)
        if !cfg.blocked_asns.is_empty() {
            if let Some(reader) = self.asn_reader.load().as_ref() {
                if let Ok(asn_rec) = reader.lookup::<geoip2::Asn>(client_ip) {
                    if let Some(asn) = asn_rec.autonomous_system_number {
                        if cfg.blocked_asns.contains(&asn) {
                            return GeoIpVerdict::Block {
                                status: cfg.block_http_status,
                                reason: format!("ASN AS{asn} gesperrt"),
                            };
                        }
                    }
                }
            }
        }

        let country_code = self.country_reader.load().as_ref().and_then(|reader| {
            reader
                .lookup::<geoip2::Country>(client_ip)
                .ok()
                .and_then(|rec| rec.country)
                .and_then(|c| c.iso_code)
                .map(|code| code.to_ascii_uppercase())
        });

        let Some(iso) = country_code else {
            return if cfg.unknown_country_action == "block" {
                GeoIpVerdict::Block {
                    status: cfg.block_http_status,
                    reason: "Land nicht in MMDB gefunden (unknown_country_action=block)".into(),
                }
            } else {
                GeoIpVerdict::Allow { country: None }
            };
        };

        let (effective_mode, effective_countries): (&str, &[String]) = match host_override {
            Some(ov) if ov.mode == "allowlist" || ov.mode == "blocklist" => {
                (ov.mode.as_str(), &ov.countries)
            }
            _ => (cfg.mode.as_str(), &cfg.countries),
        };

        let in_list = effective_countries
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&iso));
        let blocked = if effective_mode == "allowlist" {
            !in_list
        } else {
            in_list
        };

        if blocked {
            GeoIpVerdict::Block {
                status: cfg.block_http_status,
                reason: format!("Land {iso} durch {effective_mode} blockiert"),
            }
        } else {
            GeoIpVerdict::Allow { country: Some(iso) }
        }
    }
}

fn is_private_or_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}
`;

const SRC_API_RS = `use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower_http::cors::CorsLayer;
use tracing::{info, warn};

use crate::auth::{
    authorize_admin_request, check_global_admin_ip, hash_password, ip_allowed_by_cidrs,
    is_2fa_emergency_disabled_for, random_webauthn_challenge, unix_timestamp, verify_password,
    verify_totp_rfc6238, verify_webauthn_assertion,
};
use crate::config::{
    AccessList, AdminSecurityConfig, AdminUser, AppConfig, CertApiConfig, CertApiToken,
    CertSyncConfig, CertSyncSource, CrowdSecConfig, DefaultPageConfig, GeoIpConfig, ProxyHost,
    RedirectionHost, StreamRule, TlsCertificate, WellKnownEntry, domain_matches, is_safe_file_path,
    is_safe_well_known_content_type, normalize_well_known_path,
};
use crate::proxy::ProxyContext;

#[derive(Deserialize)]
struct BootstrapPayload {
    name: String,
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct LoginPayload {
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct VerifyTotpPayload {
    challenge_token: String,
    code: String,
}

#[derive(Deserialize)]
struct VerifyWebAuthnPayload {
    challenge_token: String,
    credential_id: String,
    client_data_json: String,
    authenticator_data: String,
    signature: String,
}

#[derive(Deserialize)]
struct UpsertAdminPayload {
    id: String,
    name: String,
    email: String,
    enabled: bool,
    password: Option<String>,
    allowed_ips: Vec<String>,
}

pub async fn serve_admin_api(addr: SocketAddr, ctx: Arc<ProxyContext>) -> Result<()> {
    let origins: Vec<HeaderValue> = ctx
        .config
        .load()
        .admin_security
        .allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();

    let cors = if origins.is_empty() {
        CorsLayer::new()
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
            .allow_headers([AUTHORIZATION, CONTENT_TYPE])
    } else {
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
            .allow_headers([AUTHORIZATION, CONTENT_TYPE])
    };

    let app = Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/auth/bootstrap", post(bootstrap_admin))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/2fa/verify-totp", post(verify_login_totp))
        .route("/api/v1/auth/2fa/verify-webauthn", post(verify_login_webauthn))
        .route("/api/v1/auth/me", get(me))
        .route("/api/v1/users", get(list_admins).post(upsert_admin))
        .route("/api/v1/users/{id}", delete(delete_admin))
        .route("/api/v1/admin-security", put(update_admin_security))
        .route("/api/v1/crowdsec", put(update_crowdsec))
        .route("/api/v1/geoip", put(update_geoip))
        .route("/api/v1/hosts", get(list_hosts).post(upsert_host))
        .route("/api/v1/hosts/{id}", delete(delete_host))
        .route("/api/v1/redirections", get(list_redirections).post(upsert_redirection))
        .route("/api/v1/streams", get(list_streams).post(upsert_stream))
        .route("/api/v1/well-known", get(list_well_known).post(upsert_well_known))
        .route("/api/v1/well-known/{id}", delete(delete_well_known))
        .route("/api/v1/default-page", put(update_default_page))
        .route("/api/v1/certificates", get(list_certificates).post(upsert_certificate))
        .route("/api/v1/cert-export", get(cert_export_list))
        .route("/api/v1/cert-export/bundle/sync", get(cert_export_bundle_sync))
        .route("/api/v1/cert-export/{selector}", get(cert_export_single))
        .route("/api/v1/cert-api/config", put(update_cert_api_config))
        .route("/api/v1/cert-api/tokens", post(upsert_cert_api_token))
        .route("/api/v1/cert-api/tokens/{id}", delete(delete_cert_api_token))
        .route("/api/v1/cert-sync/config", put(update_cert_sync_config))
        .route("/api/v1/cert-sync/sources", post(upsert_cert_sync_source))
        .route("/api/v1/cert-sync/sources/{id}", delete(delete_cert_sync_source))
        .route("/api/v1/access-lists", get(list_access_lists).post(upsert_access_list))
        .route("/api/v1/reload", post(reload_from_disk))
        .layer(cors)
        .with_state(ctx);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

/// Einmalige Ersteinrichtung des ersten Administrators, falls noch kein Admin existiert (serialisiert per Lock)
async fn bootstrap_admin(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(payload): Json<BootstrapPayload>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    check_global_admin_ip(&cfg.admin_security, peer.ip())?;

    if !cfg.admins.is_empty() {
        return Err((StatusCode::CONFLICT, "Administrator bereits eingerichtet".into()));
    }
    if payload.password.len() < 8 {
        return Err((StatusCode::BAD_REQUEST, "Passwort muss mind. 8 Zeichen lang sein".into()));
    }

    let password_hash = hash_password(&payload.password)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let admin = AdminUser {
        id: format!("admin-{}", unix_timestamp()),
        name: payload.name,
        email: payload.email.to_ascii_lowercase(),
        enabled: true,
        password_hash,
        allowed_ips: Vec::new(),
        totp_enabled: false,
        totp_secret_env: None,
        webauthn_keys: Vec::new(),
    };

    let token = ctx
        .jwt_signer
        .issue_token(&admin, cfg.admin_security.session_ttl_hours)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    cfg.admins.push(admin.clone());
    apply_and_persist(&ctx, cfg).await?;
    Ok(Json(json!({ "token": token, "email": admin.email })))
}

async fn login(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(payload): Json<LoginPayload>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let cfg = ctx.config.load();
    check_global_admin_ip(&cfg.admin_security, peer.ip())?;

    let email = payload.email.trim().to_ascii_lowercase();
    let admin = cfg
        .admins
        .iter()
        .find(|u| u.email.to_ascii_lowercase() == email)
        .ok_or((StatusCode::UNAUTHORIZED, "Ungültige Zugangsdaten".into()))?;

    if !verify_password(&payload.password, &admin.password_hash) {
        return Err((StatusCode::UNAUTHORIZED, "Ungültige Zugangsdaten".into()));
    }
    if !admin.enabled {
        return Err((StatusCode::FORBIDDEN, "Admin-Konto deaktiviert".into()));
    }
    if !admin.allowed_ips.is_empty() && !ip_allowed_by_cidrs(peer.ip(), &admin.allowed_ips) {
        return Err((
            StatusCode::FORBIDDEN,
            format!("Anmeldung von IP {} für dieses Konto nicht erlaubt", peer.ip()),
        ));
    }

    let two_fa_enrolled = admin.totp_enabled || !admin.webauthn_keys.is_empty();
    let two_fa_bypassed = is_2fa_emergency_disabled_for(&admin.email);

    // Schritt 2 erzwingen, sobald TOTP oder USB-Sicherheitsschlüssel (FIDO2) hinterlegt sind
    // (es sei denn, FERROPROXY_DISABLE_2FA=true wurde per Linux-Konsole im Notfall gesetzt)
    if two_fa_enrolled && !two_fa_bypassed {
        let webauthn_challenge = if !admin.webauthn_keys.is_empty() {
            Some(random_webauthn_challenge())
        } else {
            None
        };
        let challenge_token = ctx
            .jwt_signer
            .issue_pending_2fa_token(admin, webauthn_challenge.clone())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

        return Ok(Json(json!({
            "requires_2fa": true,
            "challenge_token": challenge_token,
            "methods": {
                "totp": admin.totp_enabled,
                "webauthn": !admin.webauthn_keys.is_empty(),
            },
            "webauthn_challenge": webauthn_challenge,
            "allow_credentials": admin.webauthn_keys.iter().map(|k| &k.id).collect::<Vec<_>>(),
        })));
    }

    if two_fa_enrolled && two_fa_bypassed {
        warn!(
            email = %admin.email,
            ip = %peer.ip(),
            "Admin-Login mit aktivem 2FA-Notfall-Bypass (FERROPROXY_DISABLE_2FA)"
        );
    }

    let token = ctx
        .jwt_signer
        .issue_token(admin, cfg.admin_security.session_ttl_hours)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(json!({
        "token": token,
        "two_fa_emergency_disabled": two_fa_bypassed,
        "user": { "id": admin.id, "name": admin.name, "email": admin.email }
    })))
}

async fn verify_login_totp(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(payload): Json<VerifyTotpPayload>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let cfg = ctx.config.load();
    check_global_admin_ip(&cfg.admin_security, peer.ip())?;

    let pending = ctx
        .jwt_signer
        .verify_pending_2fa_token(&payload.challenge_token)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "2FA-Challenge ungültig oder abgelaufen".into()))?;

    let admin = cfg
        .admins
        .iter()
        .find(|u| u.id == pending.sub && u.enabled)
        .ok_or((StatusCode::UNAUTHORIZED, "Admin-Konto nicht gefunden".into()))?;

    let env_name = admin
        .totp_secret_env
        .as_deref()
        .ok_or((StatusCode::BAD_REQUEST, "Kein TOTP-Secret konfiguriert".into()))?;
    let secret = std::env::var(env_name)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, format!("Umgebungsvariable {env_name} nicht gesetzt")))?;

    if !verify_totp_rfc6238(&secret, &payload.code) {
        return Err((StatusCode::UNAUTHORIZED, "Ungültiger 6-stelliger Authenticator-Code".into()));
    }

    let token = ctx
        .jwt_signer
        .issue_token(admin, cfg.admin_security.session_ttl_hours)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(json!({
        "token": token,
        "user": { "id": admin.id, "name": admin.name, "email": admin.email }
    })))
}

async fn verify_login_webauthn(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<VerifyWebAuthnPayload>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    check_global_admin_ip(&cfg.admin_security, peer.ip())?;

    let pending = ctx
        .jwt_signer
        .verify_pending_2fa_token(&payload.challenge_token)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "2FA-Challenge ungültig oder abgelaufen".into()))?;
    let expected_challenge = pending
        .challenge
        .as_deref()
        .ok_or((StatusCode::BAD_REQUEST, "Keine WebAuthn-Challenge im Token".into()))?;

    let rp_id = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| h.split(':').next().unwrap_or("localhost").to_ascii_lowercase())
        .unwrap_or_else(|| "localhost".into());

    let admin = cfg
        .admins
        .iter_mut()
        .find(|u| u.id == pending.sub && u.enabled)
        .ok_or((StatusCode::UNAUTHORIZED, "Admin-Konto nicht gefunden".into()))?;

    let key = admin
        .webauthn_keys
        .iter_mut()
        .find(|k| k.id == payload.credential_id)
        .ok_or((StatusCode::UNAUTHORIZED, "Unbekannter USB-Sicherheitsschlüssel".into()))?;

    let new_count = verify_webauthn_assertion(
        key,
        &payload.client_data_json,
        &payload.authenticator_data,
        &payload.signature,
        expected_challenge,
        &rp_id,
    )
    .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;

    key.sign_count = new_count;
    let admin_snapshot = admin.clone();
    let ttl = cfg.admin_security.session_ttl_hours;
    apply_and_persist(&ctx, cfg).await?;

    let token = ctx
        .jwt_signer
        .issue_token(&admin_snapshot, ttl)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(json!({
        "token": token,
        "user": { "id": admin_snapshot.id, "name": admin_snapshot.name, "email": admin_snapshot.email }
    })))
}

async fn me(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    let cfg = ctx.config.load();
    let admin = authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    Ok(Json(json!({
        "id": admin.id,
        "name": admin.name,
        "email": admin.email,
        "allowed_ips": admin.allowed_ips,
        "totp_enabled": admin.totp_enabled,
        "webauthn_keys": admin.webauthn_keys.len(),
        "two_fa_emergency_disabled": is_2fa_emergency_disabled_for(&admin.email),
    })))
}

async fn list_admins(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Vec<Value>>, (StatusCode, String)> {
    let cfg = ctx.config.load();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    let safe_admins = cfg
        .admins
        .iter()
        .map(|u| {
            json!({
                "id": u.id,
                "name": u.name,
                "email": u.email,
                "enabled": u.enabled,
                "allowed_ips": u.allowed_ips,
                "totp_enabled": u.totp_enabled,
                "webauthn_keys": u.webauthn_keys.len(),
            })
        })
        .collect();
    Ok(Json(safe_admins))
}

async fn upsert_admin(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<UpsertAdminPayload>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    let actor = authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;

    let clean_email = payload.email.trim().to_ascii_lowercase();
    if cfg
        .admins
        .iter()
        .any(|u| u.email.eq_ignore_ascii_case(&clean_email) && u.id != payload.id)
    {
        return Err((StatusCode::CONFLICT, "E-Mail-Adresse wird bereits verwendet".into()));
    }
    if actor.id == payload.id {
        if !payload.enabled {
            return Err((StatusCode::BAD_REQUEST, "Eigenes Admin-Konto kann nicht deaktiviert werden".into()));
        }
        if !payload.allowed_ips.is_empty() && !ip_allowed_by_cidrs(peer.ip(), &payload.allowed_ips) {
            return Err((StatusCode::BAD_REQUEST, "Eigene IP fehlt in den erlaubten IPs des Kontos".into()));
        }
    }

    let existing_admin = cfg.admins.iter().find(|u| u.id == payload.id).cloned();

    let password_hash = match payload.password {
        Some(ref pwd) if pwd.len() >= 8 => {
            hash_password(pwd).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        }
        Some(_) => return Err((StatusCode::BAD_REQUEST, "Passwort zu kurz (min. 8 Zeichen)".into())),
        None => existing_admin
            .as_ref()
            .map(|u| u.password_hash.clone())
            .ok_or((StatusCode::BAD_REQUEST, "Passwort für neues Admin-Konto erforderlich".into()))?,
    };

    let next_admin = AdminUser {
        id: payload.id.clone(),
        name: payload.name,
        email: clean_email,
        enabled: payload.enabled,
        password_hash,
        allowed_ips: payload.allowed_ips,
        totp_enabled: existing_admin.as_ref().map(|u| u.totp_enabled).unwrap_or(false),
        totp_secret_env: existing_admin.as_ref().and_then(|u| u.totp_secret_env.clone()),
        webauthn_keys: existing_admin.map(|u| u.webauthn_keys).unwrap_or_default(),
    };

    if let Some(existing) = cfg.admins.iter_mut().find(|u| u.id == payload.id) {
        *existing = next_admin;
    } else {
        cfg.admins.push(next_admin);
    }
    apply_and_persist(&ctx, cfg).await?;
    Ok(StatusCode::OK)
}

async fn delete_admin(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    let actor = authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    if actor.id == id {
        return Err((StatusCode::BAD_REQUEST, "Eigenes Admin-Konto kann nicht gelöscht werden".into()));
    }
    cfg.admins.retain(|u| u.id != id);
    apply_and_persist(&ctx, cfg).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn update_admin_security(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(sec): Json<AdminSecurityConfig>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    if sec.enforce_ip_allowlist
        && (sec.allowed_cidrs.is_empty() || !ip_allowed_by_cidrs(peer.ip(), &sec.allowed_cidrs))
    {
        return Err((StatusCode::BAD_REQUEST, "Allowlist darf nicht leer sein und muss eigene IP enthalten".into()));
    }
    cfg.admin_security = sec;
    apply_and_persist(&ctx, cfg).await?;
    Ok(StatusCode::OK)
}

async fn update_crowdsec(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(cs): Json<CrowdSecConfig>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    cfg.crowdsec = cs;
    apply_and_persist(&ctx, cfg).await?;
    Ok(StatusCode::OK)
}

async fn update_geoip(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(geo): Json<GeoIpConfig>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    if geo.enabled && (!is_safe_file_path(&geo.db_path) || !geo.db_path.ends_with(".mmdb")) {
        return Err((StatusCode::BAD_REQUEST, "Ungültiger GeoIP .mmdb-Pfad".into()));
    }
    if let Some(ref asn_path) = geo.asn_db_path {
        if !asn_path.trim().is_empty() && (!is_safe_file_path(asn_path) || !asn_path.ends_with(".mmdb")) {
            return Err((StatusCode::BAD_REQUEST, "Ungültiger ASN .mmdb-Pfad".into()));
        }
    }
    cfg.geoip = geo;
    apply_and_persist(&ctx, cfg).await?;
    Ok(StatusCode::OK)
}

async fn list_hosts(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Vec<ProxyHost>>, (StatusCode, String)> {
    let cfg = ctx.config.load();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    Ok(Json(cfg.proxy_hosts.clone()))
}

async fn upsert_host(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(host): Json<ProxyHost>,
) -> Result<Json<ProxyHost>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    if let Some(existing) = cfg.proxy_hosts.iter_mut().find(|h| h.id == host.id) {
        *existing = host.clone();
    } else {
        cfg.proxy_hosts.push(host.clone());
    }
    apply_and_persist(&ctx, cfg).await?;
    Ok(Json(host))
}

async fn delete_host(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    cfg.proxy_hosts.retain(|h| h.id != id);
    apply_and_persist(&ctx, cfg).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_redirections(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Vec<RedirectionHost>>, (StatusCode, String)> {
    let cfg = ctx.config.load();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    Ok(Json(cfg.redirection_hosts.clone()))
}

async fn upsert_redirection(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(item): Json<RedirectionHost>,
) -> Result<Json<RedirectionHost>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    if let Some(existing) = cfg.redirection_hosts.iter_mut().find(|r| r.id == item.id) {
        *existing = item.clone();
    } else {
        cfg.redirection_hosts.push(item.clone());
    }
    apply_and_persist(&ctx, cfg).await?;
    Ok(Json(item))
}

async fn list_streams(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Vec<StreamRule>>, (StatusCode, String)> {
    let cfg = ctx.config.load();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    Ok(Json(cfg.streams.clone()))
}

async fn upsert_stream(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(item): Json<StreamRule>,
) -> Result<Json<StreamRule>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    if let Some(existing) = cfg.streams.iter_mut().find(|s| s.id == item.id) {
        *existing = item.clone();
    } else {
        cfg.streams.push(item.clone());
    }
    apply_and_persist(&ctx, cfg).await?;
    Ok(Json(item))
}

async fn list_well_known(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Vec<WellKnownEntry>>, (StatusCode, String)> {
    let cfg = ctx.config.load();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    Ok(Json(cfg.well_known.clone()))
}

async fn upsert_well_known(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(mut item): Json<WellKnownEntry>,
) -> Result<Json<WellKnownEntry>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    let Some(norm) = normalize_well_known_path(&item.path) else {
        return Err((StatusCode::BAD_REQUEST, "Ungültiger .well-known-Pfad".into()));
    };
    item.path = norm;
    if item.response_mode == "redirect" {
        let target = item.redirect_url.trim();
        let valid_target = !target.is_empty()
            && target.len() <= 1024
            && !target.chars().any(|c| c.is_control() || c.is_whitespace())
            && ((target.starts_with('/') && !target.starts_with("//"))
                || target.starts_with("https://")
                || target.starts_with("http://"));
        if !valid_target {
            return Err((StatusCode::BAD_REQUEST, "Ungültige Weiterleitungs-URL".into()));
        }
    } else if !is_safe_well_known_content_type(&item.content_type) {
        return Err((StatusCode::BAD_REQUEST, "Nicht erlaubter Content-Type".into()));
    }
    if item.body.len() > 65536 {
        return Err((StatusCode::BAD_REQUEST, "Inhalt darf maximal 64 KB groß sein".into()));
    }
    if let Some(existing) = cfg.well_known.iter_mut().find(|w| w.id == item.id) {
        *existing = item.clone();
    } else {
        cfg.well_known.push(item.clone());
    }
    apply_and_persist(&ctx, cfg).await?;
    Ok(Json(item))
}

async fn delete_well_known(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    cfg.well_known.retain(|w| w.id != id);
    apply_and_persist(&ctx, cfg).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn update_default_page(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(next_dp): Json<DefaultPageConfig>,
) -> Result<Json<DefaultPageConfig>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    if next_dp.mode == "redirect" {
        let u = next_dp.redirect_url.trim();
        let valid = !u.is_empty()
            && u.len() <= 1024
            && !u.chars().any(|c| c.is_control() || c.is_whitespace())
            && (u.starts_with("https://") || u.starts_with("http://"));
        if !valid {
            return Err((StatusCode::BAD_REQUEST, "Ungültige Weiterleitungs-URL".into()));
        }
    }
    if next_dp.html_content.len() > 262_144 {
        return Err((StatusCode::BAD_REQUEST, "HTML-Inhalt darf maximal 256 KB groß sein".into()));
    }
    cfg.default_page = next_dp.clone();
    apply_and_persist(&ctx, cfg).await?;
    Ok(Json(next_dp))
}

async fn list_certificates(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Vec<TlsCertificate>>, (StatusCode, String)> {
    let cfg = ctx.config.load();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    Ok(Json(cfg.certificates.clone()))
}

async fn upsert_certificate(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(item): Json<TlsCertificate>,
) -> Result<Json<TlsCertificate>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    if !is_safe_file_path(&item.cert_path) || !is_safe_file_path(&item.key_path) {
        return Err((StatusCode::BAD_REQUEST, "Ungültiger Zertifikats- oder Schlüsselpfad".into()));
    }
    if let Some(existing) = cfg.certificates.iter_mut().find(|c| c.id == item.id) {
        *existing = item.clone();
    } else {
        cfg.certificates.push(item.clone());
    }
    apply_and_persist(&ctx, cfg).await?;
    Ok(Json(item))
}

async fn list_access_lists(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Vec<AccessList>>, (StatusCode, String)> {
    let cfg = ctx.config.load();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    Ok(Json(cfg.access_lists.clone()))
}

async fn upsert_access_list(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(item): Json<AccessList>,
) -> Result<Json<AccessList>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    if let Some(existing) = cfg.access_lists.iter_mut().find(|a| a.id == item.id) {
        *existing = item.clone();
    } else {
        cfg.access_lists.push(item.clone());
    }
    apply_and_persist(&ctx, cfg).await?;
    Ok(Json(item))
}

async fn reload_from_disk(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let current = ctx.config.load();
    authorize_admin_request(&current, &ctx.jwt_signer, &headers, peer.ip())?;
    let loaded = AppConfig::load_or_default(&ctx.config_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    ctx.cert_resolver.reload_from_config(&loaded);
    ctx.geoip.reload_from_config(&loaded.geoip);
    ctx.stream_manager.reconcile(&loaded.streams).await;
    ctx.config.store(Arc::new(loaded));
    info!("Konfiguration ohne Downtime neu geladen");
    Ok(Json(json!({ "reloaded": true })))
}

async fn apply_and_persist(
    ctx: &Arc<ProxyContext>,
    next_cfg: AppConfig,
) -> Result<(), (StatusCode, String)> {
    next_cfg
        .save_atomic(&ctx.config_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    ctx.cert_resolver.reload_from_config(&next_cfg);
    ctx.geoip.reload_from_config(&next_cfg.geoip);
    ctx.stream_manager.reconcile(&next_cfg.streams).await;
    ctx.config.store(Arc::new(next_cfg));
    info!("Konfiguration atomar gespeichert und Hot-Reload durchgeführt");
    Ok(())
}

// =============================================================================
// Zertifikats-Verteilungs-API (Pull-API für externe Tools & Sekundär-FerroProxy)
// =============================================================================
#[derive(Deserialize)]
struct CertExportQuery {
    format: Option<String>,
    domains: Option<String>,
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn authenticate_cert_api_token<'a>(
    cfg: &'a AppConfig,
    headers: &HeaderMap,
    peer_ip: std::net::IpAddr,
) -> Result<&'a CertApiToken, (StatusCode, String)> {
    if !cfg.cert_api.enabled {
        return Err((StatusCode::FORBIDDEN, "Zertifikats-API ist deaktiviert".into()));
    }
    if !cfg.cert_api.allowed_cidrs.is_empty()
        && !ip_allowed_by_cidrs(peer_ip, &cfg.cert_api.allowed_cidrs, false)
    {
        return Err((StatusCode::FORBIDDEN, "IP-Adresse nicht für Zertifikats-API freigegeben".into()));
    }

    let raw_token = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .or_else(|| headers.get("x-cert-api-key").and_then(|v| v.to_str().ok()))
        .map(str::trim)
        .filter(|s| s.len() >= 16)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "API-Token fehlt".into()))?;

    let digest = hex::encode(Sha256::digest(raw_token.as_bytes()));
    let matched = cfg
        .cert_api
        .tokens
        .iter()
        .find(|t| ct_eq_hex(&t.token_hash, &digest))
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "Ungültiges Zertifikats-API-Token".into()))?;

    if !matched.enabled {
        return Err((StatusCode::FORBIDDEN, "API-Token ist deaktiviert".into()));
    }
    if !matched.allowed_ips.is_empty() && !ip_allowed_by_cidrs(peer_ip, &matched.allowed_ips, false) {
        return Err((StatusCode::FORBIDDEN, "Client-IP nicht für dieses Token zugelassen".into()));
    }
    Ok(matched)
}

fn cert_allowed_for_domains(cert: &TlsCertificate, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    cert.domain_names.iter().any(|cd| {
        allowed
            .iter()
            .any(|a| a.eq_ignore_ascii_case(cd) || domain_matches(a, cd) || domain_matches(cd, a))
    })
}

async fn cert_export_list(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, String)> {
    let cfg = ctx.config.load();
    let token = authenticate_cert_api_token(&cfg, &headers, peer.ip())?;
    let privkey_ok = cfg.cert_api.allow_private_key_export && token.include_private_key;

    let items: Vec<Value> = cfg
        .certificates
        .iter()
        .filter(|c| cert_allowed_for_domains(c, &token.allowed_domains))
        .map(|c| {
            json!({
                "id": c.id,
                "niceName": c.nice_name,
                "provider": c.provider,
                "domainNames": c.domain_names,
                "expiresAt": c.expires_at,
                "privateKeyAllowed": privkey_ok
            })
        })
        .collect();

    let mut resp = Json(json!({
        "apiVersion": "v1",
        "count": items.len(),
        "privateKeyAllowed": privkey_ok,
        "certificates": items
    }))
    .into_response();
    resp.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn cert_export_bundle_sync(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<CertExportQuery>,
) -> Result<Response, (StatusCode, String)> {
    let cfg = ctx.config.load();
    let token = authenticate_cert_api_token(&cfg, &headers, peer.ip())?;
    let privkey_ok = cfg.cert_api.allow_private_key_export && token.include_private_key;
    let domain_filter: Vec<String> = query
        .domains
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut out = Vec::new();
    for cert in &cfg.certificates {
        if !cert_allowed_for_domains(cert, &token.allowed_domains) {
            continue;
        }
        if !domain_filter.is_empty() && !cert_allowed_for_domains(cert, &domain_filter) {
            continue;
        }
        if !is_safe_file_path(&cert.cert_path) || !is_safe_file_path(&cert.key_path) {
            continue;
        }
        let Ok(fullchain) = std::fs::read_to_string(&cert.cert_path) else { continue };
        let mut obj = json!({
            "id": cert.id,
            "niceName": cert.nice_name,
            "domainNames": cert.domain_names,
            "expiresAt": cert.expires_at,
            "fullchainPem": fullchain
        });
        if privkey_ok {
            if let Ok(privkey) = std::fs::read_to_string(&cert.key_path) {
                obj["privkeyPem"] = json!(privkey);
            }
        }
        out.push(obj);
    }

    let mut resp = Json(json!({
        "apiVersion": "v1",
        "count": out.len(),
        "privateKeyIncluded": privkey_ok,
        "certificates": out
    }))
    .into_response();
    resp.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn cert_export_single(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(selector): Path<String>,
    Query(query): Query<CertExportQuery>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, String)> {
    let cfg = ctx.config.load();
    let token = authenticate_cert_api_token(&cfg, &headers, peer.ip())?;
    let privkey_ok = cfg.cert_api.allow_private_key_export && token.include_private_key;
    let clean = selector.trim().to_ascii_lowercase();

    let cert = cfg
        .certificates
        .iter()
        .filter(|c| cert_allowed_for_domains(c, &token.allowed_domains))
        .find(|c| {
            c.id.eq_ignore_ascii_case(&clean)
                || c.domain_names.iter().any(|d| d.eq_ignore_ascii_case(&clean) || domain_matches(d, &clean))
        })
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Zertifikat nicht gefunden".into()))?;

    if !is_safe_file_path(&cert.cert_path) || !is_safe_file_path(&cert.key_path) {
        return Err((StatusCode::BAD_REQUEST, "Unsicherer Zertifikatspfad".into()));
    }

    let fullchain = std::fs::read_to_string(&cert.cert_path)
        .map_err(|_| (StatusCode::NOT_FOUND, "Zertifikatsdatei auf Datenträger nicht gefunden".into()))?;
    let format = query.format.unwrap_or_else(|| "json".into()).to_ascii_lowercase();
    let etag_val = format!("\"{}-{}\"", hex::encode(Sha256::digest(fullchain.as_bytes())), format);

    if headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some(etag_val.as_str()) {
        return Ok(StatusCode::NOT_MODIFIED.into_response());
    }

    let mut resp = match format.as_str() {
        "fullchain" | "cert" => (
            [(CONTENT_TYPE, "application/x-pem-file; charset=utf-8"), (CONTENT_DISPOSITION, "inline; filename=\"fullchain.pem\"")],
            fullchain,
        )
            .into_response(),
        "privkey" | "key" => {
            if !privkey_ok {
                return Err((StatusCode::FORBIDDEN, "Abruf privater Schlüssel nicht erlaubt".into()));
            }
            let privkey = std::fs::read_to_string(&cert.key_path)
                .map_err(|_| (StatusCode::NOT_FOUND, "Schlüsseldatei nicht gefunden".into()))?;
            (
                [(CONTENT_TYPE, "application/x-pem-file; charset=utf-8"), (CONTENT_DISPOSITION, "inline; filename=\"privkey.pem\"")],
                privkey,
            )
                .into_response()
        }
        "bundle" | "combined" => {
            if !privkey_ok {
                return Err((StatusCode::FORBIDDEN, "Combined-Bundle nicht erlaubt".into()));
            }
            let privkey = std::fs::read_to_string(&cert.key_path)
                .map_err(|_| (StatusCode::NOT_FOUND, "Schlüsseldatei nicht gefunden".into()))?;
            (
                [(CONTENT_TYPE, "application/x-pem-file; charset=utf-8"), (CONTENT_DISPOSITION, "inline; filename=\"bundle.pem\"")],
                format!("{fullchain}\\n{privkey}"),
            )
                .into_response()
        }
        _ => {
            let mut body = json!({
                "id": cert.id,
                "niceName": cert.nice_name,
                "domainNames": cert.domain_names,
                "expiresAt": cert.expires_at,
                "fullchainPem": fullchain
            });
            if privkey_ok {
                if let Ok(privkey) = std::fs::read_to_string(&cert.key_path) {
                    body["privkeyPem"] = json!(privkey);
                }
            }
            Json(body).into_response()
        }
    };

    resp.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(hv) = HeaderValue::from_str(&etag_val) {
        resp.headers_mut().insert(ETAG, hv);
    }
    Ok(resp)
}

async fn update_cert_api_config(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(next_api): Json<CertApiConfig>,
) -> Result<Json<CertApiConfig>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    cfg.cert_api = next_api.clone();
    apply_and_persist(&ctx, cfg).await?;
    Ok(Json(next_api))
}

async fn upsert_cert_api_token(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(tok): Json<CertApiToken>,
) -> Result<Json<CertApiToken>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    if let Some(existing) = cfg.cert_api.tokens.iter_mut().find(|t| t.id == tok.id) {
        *existing = tok.clone();
    } else {
        cfg.cert_api.tokens.push(tok.clone());
    }
    apply_and_persist(&ctx, cfg).await?;
    Ok(Json(tok))
}

async fn delete_cert_api_token(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    cfg.cert_api.tokens.retain(|t| t.id != id);
    apply_and_persist(&ctx, cfg).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn update_cert_sync_config(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(next_sync): Json<CertSyncConfig>,
) -> Result<Json<CertSyncConfig>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    cfg.cert_sync = next_sync.clone();
    apply_and_persist(&ctx, cfg).await?;
    Ok(Json(next_sync))
}

async fn upsert_cert_sync_source(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(src): Json<CertSyncSource>,
) -> Result<Json<CertSyncSource>, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    if let Some(existing) = cfg.cert_sync.sources.iter_mut().find(|s| s.id == src.id) {
        *existing = src.clone();
    } else {
        cfg.cert_sync.sources.push(src.clone());
    }
    apply_and_persist(&ctx, cfg).await?;
    Ok(Json(src))
}

async fn delete_cert_sync_source(
    State(ctx): State<Arc<ProxyContext>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, (StatusCode, String)> {
    let _write_guard = ctx.config_write_lock.lock().await;
    let mut cfg = (**ctx.config.load()).clone();
    authorize_admin_request(&cfg, &ctx.jwt_signer, &headers, peer.ip())?;
    cfg.cert_sync.sources.retain(|s| s.id != id);
    apply_and_persist(&ctx, cfg).await?;
    Ok(StatusCode::NO_CONTENT)
}
`;

const DOCKERFILE = `# syntax=docker/dockerfile:1
# =============================================================================
# FerroProxy — All-in-One Rust Proxy Container auf Alpine Linux 3.24
# Multi-Stage Build: Kompiliert natives Rust-Binary auf alpine:3.24 und liefert
# ein gehärtetes Non-Root All-in-One Laufzeit-Image mit tini & cap_net_bind_service.
# =============================================================================

FROM alpine:3.24 AS builder

RUN apk add --no-cache rust cargo musl-dev ca-certificates
WORKDIR /build

COPY Cargo.toml ./
COPY src ./src
ENV RUSTFLAGS="-C target-feature=+crt-static"
RUN cargo build --release

# --- Gehärtetes All-in-One Laufzeit-Image auf Alpine 3.24 ---
FROM alpine:3.24 AS runtime

LABEL org.opencontainers.image.title="FerroProxy All-in-One (Rust)" \\
      org.opencontainers.image.description="Leichtgewichtiger Reverse Proxy Manager (HTTP/HTTPS, .well-known, GeoIP, CrowdSec, Anubis PoW, 2FA) auf Alpine 3.24" \\
      org.opencontainers.image.base.name="alpine:3.24"

RUN apk add --no-cache \\
      ca-certificates \\
      tzdata \\
      tini \\
      libcap-setcap \\
 && addgroup -g 10001 -S ferroproxy \\
 && adduser -u 10001 -S -G ferroproxy -H -s /sbin/nologin ferroproxy \\
 && mkdir -p /etc/ferroproxy /data/config /data/certs /data/geoip \\
 && chown -R 10001:10001 /data

COPY --from=builder --chmod=0755 /build/target/release/ferroproxy /usr/local/bin/ferroproxy
COPY --chmod=0644 ferroproxy.toml /etc/ferroproxy/ferroproxy.default.toml
COPY --chmod=0755 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# Privilegierte Ports (:80 / :443 / :81) sicher ohne Root-Rechte binden
RUN setcap 'cap_net_bind_service=+ep' /usr/local/bin/ferroproxy

ENV TZ=Europe/Berlin \\
    FERROPROXY_CONFIG=/data/config/ferroproxy.toml \\
    RUST_LOG=ferroproxy=info,tower_http=info

WORKDIR /data
EXPOSE 80 443 81
VOLUME ["/data"]

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \\
  CMD ["/usr/local/bin/ferroproxy", "--healthcheck", "127.0.0.1:81"]

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
CMD []
`;

const DOCKER_ENTRYPOINT_SH = `#!/bin/sh
set -eu

CONFIG_PATH="\${FERROPROXY_CONFIG:-/data/config/ferroproxy.toml}"
DEFAULT_CONFIG="/etc/ferroproxy/ferroproxy.default.toml"
CONFIG_DIR="$(dirname "$CONFIG_PATH")"

# Verzeichnisse und Standard-Konfiguration beim Erststart initialisieren (sofern beschreibbar)
if [ -w "/data" ] 2>/dev/null; then
  mkdir -p "$CONFIG_DIR" /data/certs /data/geoip
fi

if [ ! -f "$CONFIG_PATH" ] && [ -f "$DEFAULT_CONFIG" ] && [ -w "$CONFIG_DIR" ] 2>/dev/null; then
  cp "$DEFAULT_CONFIG" "$CONFIG_PATH"
  echo "[FerroProxy] Erststart: Standard-Konfiguration nach $CONFIG_PATH kopiert."
fi

if [ ! -f "$CONFIG_PATH" ]; then
  echo "[FerroProxy] Hinweis: Nutze schreibgeschützte Standard-Konfiguration ($DEFAULT_CONFIG)."
  CONFIG_PATH="$DEFAULT_CONFIG"
fi

case "\${FERROPROXY_DISABLE_2FA:-false}" in
  true|TRUE|1|yes|YES)
    echo "[SICHERHEITSHINWEIS] FERROPROXY_DISABLE_2FA ist aktiv — nach 2FA-Wiederherstellung unbedingt deaktivieren!" >&2
    ;;
esac

exec /usr/local/bin/ferroproxy --config "$CONFIG_PATH" "$@"
`;

const DOCKERIGNORE = `target
data
.git
.env
.env.*
*.log
*.zip
`;

const GITHUB_WORKFLOW_DOCKER_YML = `name: Build & Publish FerroProxy Docker Image (Alpine 3.24)

on:
  push:
    branches:
      - main
    tags:
      - 'v*.*.*'
  pull_request:
    branches:
      - main
  workflow_dispatch:
    inputs:
      platforms:
        description: 'Ziel-Architekturen für den Multi-Arch-Build'
        required: false
        default: 'linux/amd64,linux/arm64'
        type: choice
        options:
          - 'linux/amd64,linux/arm64'
          - 'linux/amd64'
          - 'linux/arm64'

concurrency:
  group: docker-\${{ github.workflow }}-\${{ github.ref }}
  cancel-in-progress: \${{ github.event_name == 'pull_request' }}

env:
  REGISTRY: ghcr.io

jobs:
  build-and-publish:
    name: Docker Build & Push (GHCR)
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
      attestations: write
      id-token: write

    steps:
      - name: Repository auschecken
        uses: actions/checkout@v4

      - name: Image-Namen normalisieren (Kleinschreibung)
        run: |
          IMAGE_NAME="$(echo "\${GITHUB_REPOSITORY}" | tr '[:upper:]' '[:lower:]')"
          echo "IMAGE_NAME=\${IMAGE_NAME}" >> "\${GITHUB_ENV}"

      - name: QEMU für Multi-Arch-Builds einrichten
        uses: docker/setup-qemu-action@v3

      - name: Docker Buildx einrichten
        uses: docker/setup-buildx-action@v3

      - name: Bei GitHub Container Registry (GHCR) anmelden
        if: github.event_name != 'pull_request'
        uses: docker/login-action@v3
        with:
          registry: \${{ env.REGISTRY }}
          username: \${{ github.actor }}
          password: \${{ secrets.GITHUB_TOKEN }}

      - name: Docker Tags & OCI-Labels erzeugen
        id: meta
        uses: docker/metadata-action@v5
        with:
          images: \${{ env.REGISTRY }}/\${{ env.IMAGE_NAME }}
          tags: |
            type=ref,event=branch
            type=ref,event=pr
            type=semver,pattern={{version}}
            type=semver,pattern={{major}}.{{minor}}
            type=semver,pattern={{major}}
            type=sha,prefix=sha-
            type=raw,value=latest,enable={{is_default_branch}}
            type=raw,value=alpine3.24,enable={{is_default_branch}}

      - name: All-in-One Container (Alpine 3.24) bauen & veröffentlichen
        id: build
        uses: docker/build-push-action@v6
        with:
          context: .
          file: ./Dockerfile
          platforms: \${{ inputs.platforms || (github.event_name == 'pull_request' && 'linux/amd64' || 'linux/amd64,linux/arm64') }}
          push: \${{ github.event_name != 'pull_request' }}
          tags: \${{ steps.meta.outputs.tags }}
          labels: \${{ steps.meta.outputs.labels }}
          cache-from: type=gha
          cache-to: type=gha,mode=max
          sbom: \${{ github.event_name != 'pull_request' }}
          provenance: \${{ github.event_name != 'pull_request' && 'mode=max' || 'false' }}

      - name: Build-Provenance Attestation erstellen (nur für öffentliche Repos)
        if: github.event_name != 'pull_request' && github.event.repository.private == false
        uses: actions/attest-build-provenance@v2
        with:
          subject-name: \${{ env.REGISTRY }}/\${{ env.IMAGE_NAME }}
          subject-digest: \${{ steps.build.outputs.digest }}
          push-to-registry: true
`;

const README_MD = `# FerroProxy — Leichtgewichtiger Reverse Proxy Manager in Rust

FerroProxy ist eine extrem schlanke, speichersichere Alternative zum Nginx Proxy Manager — geschrieben in nativem asynchronem Rust (\`tokio\`, \`hyper\`, \`axum\`, \`rustls\`, \`argon2\`, \`jsonwebtoken\`), ausgeliefert als gehärteter **All-in-One Docker-Container auf Alpine 3.24 Basis**.

## Funktionen & Leichtgewichts-Architektur

- **Minimales Rust-Binary**: \`opt-level = "z"\`, \`lto = "fat"\`, \`panic = "abort"\`, \`strip = "symbols"\`, keine \`features = ["full"]\`-Wildcards, kein \`clap\`/\`chrono\`-Ballast.
- **All-in-One \`alpine:3.24\` Docker-Image**: Multi-Stage-Build komplett auf \`alpine:3.24\`, Non-Root-Benutzer (\`10001:10001\`), \`cap_net_bind_service\` für Ports 80/443 ohne Root, \`tini\` Signal-Handling, Read-Only Root-Dateisystem, \`mem_limit: 96m\` und nativer \`--healthcheck\`-Flag.
- **Custom \`.well-known\` (RFC 8615)**: Globale oder Domain-spezifische \`/.well-known/*\`-Einträge (statische Antworten oder Weiterleitungen) inkl. CORS und Cache-Control direkt aus Rust.
- **Zero-Copy GeoIP-Blocker** (\`src/geoip.rs\`): Lock-freie, lokale Länder- & ASN-Sperre über \`maxminddb\` mit **Memory-Mapping (\`mmap\`)** (~0 KB Heap-RAM für 8–15 MB \`.mmdb\`-Dateien), globaler Blocklist/Allowlist, Pro-Host-Ausnahmen und Anti-Spoofing.
- **Admin-Anmeldung mit 2FA (App & USB-Key)** (\`src/auth.rs\`): Ein oder mehrere gleichberechtigte Admin-Konten mit Argon2id-Hashing, JWT-Bearer-Tokens, **RFC-6238 TOTP (Authenticator-App)**, **FIDO2 / WebAuthn USB-Sicherheitsschlüsseln (ES256 über \`ring\`, 0 extra Crates)** und globaler + kontospezifischer IP-CIDR-Kontrolle.
- **Zugriffslisten inkl. SSO** (\`src/access.rs\`): IPv4/IPv6-CIDR Allow/Deny, **Basic Auth (Argon2id)**, **SSO Forward Auth** (Authelia, Authentik, oauth2-proxy) und **OpenID Connect (OIDC)** mit Anti-Header-Spoofing.
- **CrowdSec LAPI Bouncer & AppSec WAF** (\`src/crowdsec.rs\`): Nativer Bouncer mit Stream-Modus (0-ms \`DashMap\`-Cache) oder Live-Modus sowie Kopplung von \`captcha\` an den lokalen PoW-Schutz.
- **Anubis-ähnlicher PoW-Bot-Schutz** (\`src/pow.rs\`): Stateless SHA-256 Proof-of-Work gegen KI-Scraper und Headless-Bots pro Host.
- **HTTP/1.1, HTTP/2 & WebSockets** (\`src/proxy.rs\`) mit \`TCP_NODELAY\`, begrenzten Upstream-Connection-Pools, Custom Locations, Force SSL, HSTS und Exploit-Filter.
- **Dynamisches TLS / SNI** (\`src/tls.rs\`) über \`rustls\` (ring) & **Layer-4 TCP/UDP-Streams** (\`src/stream.rs\`).

## Schnellstart mit Docker (Alpine 3.24 All-in-One)

\`\`\`bash
export FERROPROXY_JWT_SECRET="$(openssl rand -hex 32)"
docker compose up -d --build
curl http://127.0.0.1:81/api/v1/health
\`\`\`

## Schnellstart lokal mit Cargo

\`\`\`bash
export FERROPROXY_JWT_SECRET="$(openssl rand -hex 32)"
# Optional für CrowdSec Bouncer (Key mit \`cscli bouncers add ferroproxy-bouncer -o raw\` erzeugen):
export CROWDSEC_LAPI_KEY="dein-crowdsec-bouncer-key"
# Optional bei OIDC-Zugriffslisten:
export FERROPROXY_OIDC_SECRET="dein-oidc-client-secret"
cargo build --release
sudo -E ./target/release/ferroproxy --config ./ferroproxy.toml
\`\`\`

## Ersteinrichtung (Admin anlegen)

\`\`\`bash
curl -X POST http://127.0.0.1:81/api/v1/auth/bootstrap \\
  -H "Content-Type: application/json" \\
  -d '{"name":"Admin","email":"admin@example.de","password":"SicheresPasswort2026!"}'
\`\`\`

## 2FA-Notfall-Wiederherstellung (Linux-Konsole)

Falls Smartphone (Authenticator-App) und USB-Sicherheitsschlüssel verloren gehen, kann die 2FA temporär per Umgebungsvariable abgeschaltet werden (Passwort- und IP-Allowlist-Prüfung bleiben aktiv):

\`\`\`bash
# Global für alle Admins:
FERROPROXY_DISABLE_2FA=true ./target/release/ferroproxy --config ./ferroproxy.toml

# Oder gezielt nur für ein einzelnes Admin-Konto:
FERROPROXY_DISABLE_2FA=true FERROPROXY_DISABLE_2FA_EMAIL="admin@example.de" ./target/release/ferroproxy --config ./ferroproxy.toml
\`\`\`

Nach der Anmeldung in der Web-Konsole die verlorene 2FA-Methode neu einrichten, danach \`FERROPROXY_DISABLE_2FA\` unbedingt wieder entfernen und den Dienst neu starten.
`;

export function buildRustProjectFiles(state: ProxyState): RustProjectFile[] {
  return [
    {
      path: 'ferroproxy.toml',
      language: 'toml',
      description: 'Live synchronisierte TOML-Konfiguration inklusive [admin_security], 2FA (TOTP-Env & FIDO2 USB-Keys), [crowdsec], [geoip], [[well_known]], [[admins]], [[access_lists]] und allen Routen.',
      content: generateFerroProxyToml(state),
    },
    {
      path: 'Cargo.toml',
      language: 'toml',
      description: 'Minimalistisches Cargo-Manifest ohne chrono/clap oder full-Features — nutzt ring (bereits via rustls) für TOTP & WebAuthn ES256 ohne Zusatz-Ballast.',
      content: CARGO_TOML,
    },
    {
      path: 'src/main.rs',
      language: 'rust',
      description: 'Einstiegspunkt mit Zero-Dependency CLI, nativem --healthcheck, TCP_NODELAY, HTTP (:80), HTTPS (:443) und Admin-API (:81).',
      content: SRC_MAIN_RS,
    },
    {
      path: 'src/auth.rs',
      language: 'rust',
      description: 'Admin-Anmeldung (Argon2id + JWT HS256), RFC-6238 TOTP & FIDO2/WebAuthn ES256 Verifizierung (via ring) sowie globale & kontospezifische IP-CIDR-Prüfung.',
      content: SRC_AUTH_RS,
    },
    {
      path: 'src/geoip.rs',
      language: 'rust',
      description: 'Zero-Copy mmap GeoIP-Blocker auf Basis lokaler .mmdb-Datenbanken (~0 KB Heap-RAM): Länder-Allowlist/Blocklist, ASN-Sperren & Pro-Host-Overrides.',
      content: SRC_GEOIP_RS,
    },
    {
      path: 'src/crowdsec.rs',
      language: 'rust',
      description: 'Nativer CrowdSec LAPI Bouncer (Stream-Modus mit DashMap-Cache + Live-Modus) und optionales AppSec WAF.',
      content: SRC_CROWDSEC_RS,
    },
    {
      path: 'src/pow.rs',
      language: 'rust',
      description: 'Anubis-ähnlicher SHA-256 Proof-of-Work Bot-Schutz: Challenge-Generator, WebCrypto-Interstitial, Cookie-Signierung & KI-Scraper-Filter.',
      content: SRC_POW_RS,
    },
    {
      path: 'src/access.rs',
      language: 'rust',
      description: 'Proxy-Zugriffslisten: IP-CIDR Allow/Deny, Basic Auth (Argon2id), SSO Forward Auth (Authelia/Authentik/oauth2-proxy) & OIDC.',
      content: SRC_ACCESS_RS,
    },
    {
      path: 'src/api.rs',
      language: 'rust',
      description: 'Gesicherte Axum REST Admin-API mit /auth/bootstrap, /auth/login, /auth/2fa/*, /well-known, /users und /admin-security.',
      content: SRC_API_RS,
    },
    {
      path: 'src/config.rs',
      language: 'rust',
      description: 'Typisierte Serde/TOML-Datenstrukturen für AdminSecurity, CrowdSecConfig, GeoIpConfig, WellKnownEntry, Admin-Konten, Zugriffslisten, PoW, Hosts und Streams.',
      content: SRC_CONFIG_RS,
    },
    {
      path: 'src/proxy.rs',
      language: 'rust',
      description: 'HTTP/HTTPS Reverse-Proxy-Engine mit Custom .well-known (RFC 8615), Connection-Pools, TCP_NODELAY, GeoIP, CrowdSec, Anubis PoW, SSO, Force SSL und WebSockets.',
      content: SRC_PROXY_RS,
    },
    {
      path: 'src/tls.rs',
      language: 'rust',
      description: 'Dynamischer Rustls SNI-Zertifikats-Resolver mit Wildcard-Fallback, rcgen und ACME HTTP-01 Store.',
      content: SRC_TLS_RS,
    },
    {
      path: 'src/stream.rs',
      language: 'rust',
      description: 'Asynchroner Layer-4 TCP- & UDP-Stream-Proxy mit sauberem Hot-Reload über CancellationToken.',
      content: SRC_STREAM_RS,
    },
    {
      path: 'Dockerfile',
      language: 'dockerfile',
      description: 'All-in-One Multi-Stage-Build komplett auf alpine:3.24 mit Non-Root-Benutzer (10001), tini, cap_net_bind_service und nativem --healthcheck.',
      content: DOCKERFILE,
    },
    {
      path: 'docker-entrypoint.sh',
      language: 'shell',
      description: 'Alpine POSIX Entrypoint-Skript: Initialisiert /data/config/ferroproxy.toml beim Erststart und startet den Proxy sauber unter tini.',
      content: DOCKER_ENTRYPOINT_SH,
    },
    {
      path: '.dockerignore',
      language: 'dockerfile',
      description: 'Schließt Build-Artefakte (target/, data/, .env) für schnelle, saubere Docker-Builds aus.',
      content: DOCKERIGNORE,
    },
    {
      path: 'docker-compose.yml',
      language: 'yaml',
      description: 'Gehärtete All-in-One Alpine 3.24 Docker-Compose-Datei (Non-Root 10001, read_only, mem_limit: 96m, cap_drop: ALL, nativer Healthcheck).',
      content: generateDockerComposeYaml(state),
    },
    {
      path: '.github/workflows/docker-publish.yml',
      language: 'yaml',
      description: 'GitHub Actions Workflow für automatische Multi-Arch-Builds (amd64/arm64) auf Alpine 3.24 mit Push in die GitHub Container Registry (GHCR), SBOM & Attestation.',
      content: GITHUB_WORKFLOW_DOCKER_YML,
    },
    {
      path: 'README.md',
      language: 'markdown',
      description: 'Anleitung für Alpine 3.24 All-in-One Docker-Deployment, Cargo-Build, Ersteinrichtung (/auth/bootstrap) und Sicherheits-Parameter.',
      content: README_MD,
    },
  ];
}

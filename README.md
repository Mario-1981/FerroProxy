# FerroProxy

[![Docker Build & Publish](https://github.com/Mario-1981/FerroProxy/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/Mario-1981/FerroProxy/actions/workflows/docker-publish.yml)
[![Base Image: Alpine 3.24](https://img.shields.io/badge/base-alpine%203.24-0D597F?logo=alpinelinux&logoColor=white)](https://alpinelinux.org/)
[![Multi-Arch: amd64 | arm64](https://img.shields.io/badge/arch-amd64%20%7C%20arm64-2563EB)](#docker-compose-all-in-one)
[![License: MIT](https://img.shields.io/badge/license-MIT-16A34A)](LICENSE)

**FerroProxy** ist ein sicherheitsorientierter, ressourcenschonender All-in-One Reverse Proxy Manager mit deutschsprachiger Web-Oberfläche (inkl. PWA für iPhone, iPad & Android), Live-HTTP/HTTPS-Proxy mit dynamischem TLS/SNI, WebSockets, Layer-4 TCP/UDP-Streams, Zertifikatsverteilungs-API und persistenter Konfiguration unter `/data`.

---

## Inhaltsverzeichnis

- [Funktionen](#funktionen)
- [Schnellstart mit Docker (GHCR)](#schnellstart-mit-docker-ghcr)
- [Docker Compose (All-in-One)](#docker-compose-all-in-one)
- [Konfiguration über Umgebungsvariablen](#konfiguration-über-umgebungsvariablen)
- [Zertifikats-API & FerroProxy-Sync](#zertifikats-api--ferroproxy-sync)
- [Default-Seite (Fallback) & Custom `.well-known`](#default-seite-fallback--custom-well-known)
- [Sicherheit & 2FA-Notfallwiederherstellung](#sicherheit--2fa-notfallwiederherstellung)
- [Ressourcenbedarf](#ressourcenbedarf)
- [Lokale Entwicklung](#lokale-entwicklung)
- [GitHub Actions CI/CD](#github-actions-cicd)
- [Lizenz](#lizenz)

---

## Funktionen

### Routing & Proxy
- **Proxy-Hosts (HTTP/HTTPS):** Multi-Domain-Routing, WebSockets, HSTS, Pfad-Weiterleitungen und individuelle Security-/Upstream-Header.
- **Weiterleitungen & Layer-4-Streams:** HTTP-Redirects (`301`/`302`/`307`/`308`, optional mit Pfaderhalt) sowie TCP-/UDP-Stream-Forwarding.
- **Konfigurierbare Default-Seite (Fallback):** Fängt nicht vergebene Subdomains sowie unkonfigurierte Hauptdomains ab — wahlweise als **externe Weiterleitung**, **eigene HTML-Seite** (inkl. `{{host}}`-/`{{path}}`-Platzhaltern, Vorlagen und isolierter Live-Vorschau) oder **Standard-404** (global oder begrenzt auf bekannte Domain-Zonen).
- **Custom `/.well-known/*`-Einträge:** Beliebige statische Einträge (z. B. `security.txt`, ACME-Challenges, Apple/Android App-Links, OIDC/Matrix) pro Domain oder global, optional mit Sicherheits-Bypass.
- **Installierbare Web-App (PWA):** Vollständig für **iPhone, iPad und Android** eingerichtet (Web App Manifest, Apple-Touch- & Maskable-Icons, Service Worker, In-App-Installationsdialog und Offline-Erkennung).
- **Interaktiver Routing-Tester:** Simuliert eingehende Anfragen Schritt für Schritt durch TLS/SNI, `.well-known`, IP-/GeoIP-/CrowdSec-Regeln, Zugriffslisten, PoW und Fallback-Routing.

### TLS, Let’s Encrypt (ACME v2) & Cluster-Sync
- **Echte Let’s Encrypt Zertifikate (ACME v2 / RFC 8555):** Automatische Ausstellung und Verlängerung (30 Tage vor Ablauf) über **HTTP-01** (`/.well-known/acme-challenge/` auf Port 80, noch vor Force-SSL) oder **DNS-01** inkl. Wildcards (`*.domain.de`) für **Cloudflare**, **Hetzner DNS** und **DuckDNS** sowie optionalem Staging-Testmodus.
- **Dynamisches TLS / SNI & eigene PEMs:** Ausgestellte und eigene Zertifikate werden ohne Container-Neustart sofort im Live-HTTPS-Proxy aktiv.
- **Zertifikats-Verteilungs-API:** Externe Dienste (z. B. Mailserver, Proxmox, HAProxy, Home Assistant) können `fullchain.pem`, `privkey.pem` oder gebündelte PEM-/JSON-Formate sicher per API-Token abrufen — eingeschränkt nach erlaubten Domains, Rechten und Client-IPs/CIDRs.
- **FerroProxy-zu-FerroProxy Sync:** Sekundäre FerroProxy-Instanzen synchronisieren Zertifikate automatisch von einer primären FerroProxy-Instanz, ohne eigene ACME-Challenges ausführen zu müssen.

### Sicherheit & Zugriffskontrolle
- **Admin-Authentifizierung:** Ersteinrichtung über die Web-UI oder per Umgebungsvariablen, Passwort-Hashing, signierte JWT-Sessions, globale & benutzerspezifische **Admin-IP-Allowlists** sowie Brute-Force-Rate-Limiting.
- **Zwei-Faktor-Authentifizierung (2FA):** TOTP (Authenticator-App mit QR-Code) und WebAuthn / Passkeys / FIDO2-Sicherheitsschlüssel.
- **Schutzmodule:** Zugriffslisten (HTTP Basic Auth + IPv4/IPv6-CIDR), **Live-GeoIP-Länder- & ASN-Blocker** (mit automatischem Download & Update von kostenlosem **DB-IP Lite** oder **MaxMind GeoLite2** `.mmdb` unter `/data/geoip`), CrowdSec-Regeln, Exploit-Filter und lückenloses Audit-Log.
- **Persistenz & Zero-Downtime-Reload:** Alle Routen, Zertifikate, Benutzer und 2FA-Daten werden atomar unter `/data/config` gespeichert; jede Änderung in der Web-UI wird ohne Container-Neustart sofort aktiv.

---

## Schnellstart mit Docker (GHCR)

Das vorgefertigte Multi-Arch-Image (`linux/amd64` und `linux/arm64`) basiert auf **Alpine Linux 3.24** und wird automatisch in der GitHub Container Registry veröffentlicht:

```bash
docker run -d \
  --name ferroproxy \
  --restart unless-stopped \
  --read-only \
  --cap-drop ALL \
  --cap-add NET_BIND_SERVICE \
  --cap-add CHOWN \
  --cap-add SETUID \
  --cap-add SETGID \
  --cap-add DAC_OVERRIDE \
  --tmpfs /tmp:size=16m \
  -p 80:80 \
  -p 443:443 \
  -p 3000:3000 \
  -v "$(pwd)/data:/data" \
  -e TZ=Europe/Berlin \
  -e FERROPROXY_JWT_SECRET="$(openssl rand -hex 32)" \
  ghcr.io/mario-1981/ferroproxy:latest
```

Anschließend ist die Web-Oberfläche unter `http://<server-ip>:3000` erreichbar, während der Live-Reverse-Proxy direkt auf Port `80` (HTTP) und `443` (HTTPS/TLS-SNI) lauscht. Beim ersten Aufruf führt ein Assistent durch die Einrichtung des ersten Admin-Kontos.

---

## Docker Compose (All-in-One)

Für den dauerhaften Betrieb empfiehlt sich der Einsatz mit **Docker Compose**. Der All-in-One-Container läuft gehärtet als Non-Root-Benutzer (`UID 10001`), mit schreibgeschütztem Root-Dateisystem, `tini` und integriertem Healthcheck.

### 1. Verzeichnis anlegen und `.env` erzeugen

```bash
mkdir -p ferroproxy/data && cd ferroproxy

cat <<EOF > .env
PORT=3000
FERROPROXY_HTTP_PORT=80
FERROPROXY_HTTPS_PORT=443
TZ=Europe/Berlin
FERROPROXY_JWT_SECRET=$(openssl rand -hex 32)
EOF
```

> **Tipp:** Falls auf demselben Server bereits ein anderer Proxy Port `80`/`443` belegt, setze zum Testen einfach `FERROPROXY_HTTP_PORT=8080` und `FERROPROXY_HTTPS_PORT=8443` — die Ports lassen sich auch jederzeit live in der Web-UI unter **Übersicht → Proxy-Listener** umstellen.

### 2. `docker-compose.yml` anlegen

```yaml
services:
  ferroproxy:
    image: ghcr.io/mario-1981/ferroproxy:latest
    container_name: ferroproxy
    restart: unless-stopped
    read_only: true
    mem_limit: 192m
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
      - CHOWN
      - SETUID
      - SETGID
      - DAC_OVERRIDE
    ports:
      - "${FERROPROXY_HTTP_PORT:-80}:${FERROPROXY_HTTP_PORT:-80}"
      - "${FERROPROXY_HTTPS_PORT:-443}:${FERROPROXY_HTTPS_PORT:-443}"
      - "${PORT:-3000}:${PORT:-3000}"
    volumes:
      - ./data:/data
    tmpfs:
      - /tmp:size=16m
    environment:
      - NODE_ENV=production
      - PORT=${PORT:-3000}
      - TZ=${TZ:-Europe/Berlin}
      - PUID=${PUID:-10001}
      - PGID=${PGID:-10001}
      - FERROPROXY_PROXY_ENABLED=true
      - FERROPROXY_HTTP_PORT=${FERROPROXY_HTTP_PORT:-80}
      - FERROPROXY_HTTPS_PORT=${FERROPROXY_HTTPS_PORT:-443}
      - FERROPROXY_JWT_SECRET=${FERROPROXY_JWT_SECRET:?Bitte FERROPROXY_JWT_SECRET setzen}
      # Optional: Admin-Konto fest vorgeben (leer = Erst-Setup über Web-UI)
      - FERROPROXY_ADMIN_EMAIL=${FERROPROXY_ADMIN_EMAIL:-}
      - FERROPROXY_ADMIN_PASSWORD=${FERROPROXY_ADMIN_PASSWORD:-}
      # Notfall-Wiederherstellung (nach 2FA-Reset wieder auf false setzen)
      - FERROPROXY_DISABLE_2FA=${FERROPROXY_DISABLE_2FA:-false}
      - FERROPROXY_DISABLE_2FA_EMAIL=${FERROPROXY_DISABLE_2FA_EMAIL:-}
```

### 3. Container starten & aktualisieren

```bash
# Starten
docker compose up -d

# Logs prüfen
docker compose logs -f ferroproxy

# Auf die neueste Version aktualisieren
docker compose pull && docker compose up -d
```

**Aus dem geklonten Repository lokal bauen:**

```bash
echo "FERROPROXY_JWT_SECRET=$(openssl rand -hex 32)" > .env
docker compose up -d --build
```

### Persistente Verzeichnisse unter `/data`

| Pfad im Container | Zweck |
|---|---|
| `/data/config` | Persistente Proxy-Konfiguration (`state.json`) & gehashte Admin-/2FA-Daten (`auth.json`) |
| `/data/certs` | TLS-Zertifikate & synchronisierte Zertifikats-Bundles (`.pem`) |
| `/data/geoip` | GeoIP-Datenbanken (z. B. `GeoLite2-Country.mmdb`) |
| `/data/well-known` | Statische Dateien für `/.well-known/*` |

---

## Konfiguration über Umgebungsvariablen

| Variable | Pflicht | Standard | Beschreibung |
|---|---|---|---|
| `PORT` | Nein | `3000` | HTTP-Port der Web-Oberfläche und Admin-API |
| `FERROPROXY_PROXY_ENABLED` | Nein | `true` | Aktiviert den integrierten Live-Reverse-Proxy (HTTP, HTTPS, WebSockets, Streams) |
| `FERROPROXY_HTTP_PORT` | Nein | `80` | Initialer HTTP-Listener-Port des Reverse Proxys |
| `FERROPROXY_HTTPS_PORT` | Nein | `443` | Initialer HTTPS/TLS-SNI-Listener-Port des Reverse Proxys |
| `TZ` | Nein | `Europe/Berlin` | Zeitzone für Zeitstempel und Audit-Logs |
| `PUID` / `PGID` | Nein | `10001` | Benutzer-/Gruppen-ID für den eigentlichen Prozess & automatische `/data`-Rechte |
| `FERROPROXY_DATA_DIR` | Nein | `/data` | Basisverzeichnis für persistente Daten im Container |
| `FERROPROXY_JWT_SECRET` | **Ja (Prod)** | *(zufällig)* | Geheimer Schlüssel zum Signieren von Admin-Sessions (mind. 32 Byte empfohlen, z. B. `openssl rand -hex 32`) |
| `FERROPROXY_ADMIN_EMAIL` | Nein | *(leer)* | Optional: E-Mail-Adresse des initialen Admin-Kontos (überspringt das UI-Erst-Setup) |
| `FERROPROXY_ADMIN_PASSWORD` | Nein | *(leer)* | Optional: Passwort des initialen Admin-Kontos (mind. 8 Zeichen) |
| `FERROPROXY_DISABLE_2FA` | Nein | `false` | Notfall-Bypass für 2FA (`true` / `1`). **Nach Wiederherstellung sofort wieder entfernen!** |
| `FERROPROXY_DISABLE_2FA_EMAIL` | Nein | *(leer)* | Optional: Kommaseparierte Admin-E-Mail(s), auf die `FERROPROXY_DISABLE_2FA` begrenzt wird |

---

## Zertifikats-API & FerroProxy-Sync

Unter **Zertifikate → Zertifikats-API & Sync** lassen sich API-Tokens mit feingranularen Berechtigungen erstellen (Domain-Filter inkl. Wildcards, optionaler Private-Key-Export, IP/CIDR-Allowlist und Ablaufdatum).

### Zertifikate von externen Tools abrufen

```bash
# Verfügbare Zertifikate auflisten
curl -H "Authorization: Bearer <CERT_API_TOKEN>" \
  https://proxy.example.de/api/v1/cert-export

# Fullchain abrufen (per Domain oder Zertifikats-ID)
curl -H "Authorization: Bearer <CERT_API_TOKEN>" \
  "https://proxy.example.de/api/v1/cert-export/app.example.de?format=fullchain" \
  -o fullchain.pem

# Private Key abrufen (erfordert aktivierte Private-Key-Freigabe am Token)
curl -H "Authorization: Bearer <CERT_API_TOKEN>" \
  "https://proxy.example.de/api/v1/cert-export/app.example.de?format=privkey" \
  -o privkey.pem

# Kombiniertes Bundle (z. B. für HAProxy)
curl -H "Authorization: Bearer <CERT_API_TOKEN>" \
  "https://proxy.example.de/api/v1/cert-export/app.example.de?format=bundle" \
  -o haproxy.pem
```

### FerroProxy-zu-FerroProxy Synchronisation

Auf einer sekundären FerroProxy-Instanz unter **Zertifikate → FerroProxy-Sync** einfach die Basis-URL der primären Instanz und den dort erzeugten Token eintragen. Der Sync nutzt den Endpunkt `GET /api/v1/cert-export/bundle/sync` und übernimmt Änderungen per Fingerprint-Prüfung automatisch.

---

## Default-Seite (Fallback) & Custom `.well-known`

- **Default-Seite:** Unter **Verwaltung → Default-Seite** lässt sich festlegen, wie Anfragen an nicht vergebene Subdomains (z. B. `unbekannt.example.de`) oder unkonfigurierte Hauptdomains beantwortet werden:
  1. **Eigene HTML-Seite** (konfigurierbarer HTTP-Status `200`/`404`/`410`/`451`/`503`, Platzhalter `{{host}}` und `{{path}}` automatisch HTML-escaped).
  2. **Externe URL** (`301`/`302`/`307`/`308`, optional mit Pfaderhalt).
  3. **Standard 404** (deaktiviert).
  - *Hinweis zu HTTPS:* Für eine warnungsfreie Auslieferung per `https://` auf beliebigen Subdomains und der Hauptdomain sollte ein Zertifikat hinterlegt sein, das sowohl `example.de` als auch `*.example.de` abdeckt.
- **Custom `.well-known`:** Unter **Routing → .well-known** können beliebige Pfade unter `/.well-known/<pfad>` samt `Content-Type`, Statuscode und Cache-Header definiert und live ausgeliefert werden.

---

## Sicherheit & 2FA-Notfallwiederherstellung

Falls der Zugang zum 2FA-Gerät (TOTP-App oder Passkey) verloren geht, kann 2FA temporär über die Linux-Konsole deaktiviert werden:

1. In der `docker-compose.yml` oder `.env` setzen:
   ```env
   FERROPROXY_DISABLE_2FA=true
   FERROPROXY_DISABLE_2FA_EMAIL=admin@example.de
   ```
2. Container neu starten:
   ```bash
   docker compose up -d
   ```
3. Mit E-Mail und Passwort anmelden und unter **Benutzer & Rollen** das eigene 2FA neu einrichten.
4. `FERROPROXY_DISABLE_2FA` unbedingt wieder auf `false` setzen und den Container erneut starten.

---

## Ressourcenbedarf

| Kennzahl | Typischer Wert |
|---|---|
| **RAM (Leerlauf / Normalbetrieb)** | ca. 50–90 MB |
| **RAM-Limit (Empfehlung)** | 192 MB (`mem_limit: 192m`) |
| **Image-Größe (Alpine 3.24)** | ca. 80–100 MB |
| **CPU (Leerlauf)** | < 1 % |

FerroProxy läuft problemlos auf kleinen VPS-Instanzen, LXC-Containern oder einem Raspberry Pi (`arm64`).

---

## Lokale Entwicklung

Voraussetzung: **Node.js 22+**

```bash
# Abhängigkeiten installieren
npm install --legacy-peer-deps

# Entwicklungsserver starten (Frontend + Express API auf Port 3000)
npm run dev

# Typprüfung (TypeScript)
npm run lint

# Produktions-Build erstellen
npm run build
```

---

## GitHub Actions CI/CD

Der Workflow [`.github/workflows/docker-publish.yml`](.github/workflows/docker-publish.yml) baut das All-in-One-Image automatisch für `linux/amd64` und `linux/arm64` und veröffentlicht es auf **GitHub Container Registry (`ghcr.io`)**:

- **Push auf `main`:** veröffentlicht `:main`, `:latest`, `:alpine3.24` und `:sha-<commit>`.
- **Git-Tags (`v*.*.*`):** veröffentlicht zusätzlich SemVer-Tags (`:1.2.3`, `:1.2`, `:1`).
- **Pull Requests:** führt einen Test-Build (`linux/amd64`) ohne Push aus.
- **Manueller Start (`workflow_dispatch`):** erlaubt die gezielte Auswahl der Ziel-Architekturen.

---

## Lizenz

Dieses Projekt steht unter der **MIT-Lizenz** – siehe [LICENSE](LICENSE) für Details.


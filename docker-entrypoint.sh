#!/bin/sh
set -eu

DATA_DIR="${FERROPROXY_DATA_DIR:-/data}"
PORT_NUM="${PORT:-3000}"

# PUID/PGID strikt numerisch validieren (Standard: 10001)
PUID_VAL="${PUID:-10001}"
PGID_VAL="${PGID:-10001}"
case "$PUID_VAL" in
  ''|*[!0-9]*) PUID_VAL=10001 ;;
esac
case "$PGID_VAL" in
  ''|*[!0-9]*) PGID_VAL=10001 ;;
esac

case "${FERROPROXY_DISABLE_2FA:-false}" in
  true|TRUE|1|yes|YES)
    echo "[SICHERHEITSHINWEIS] FERROPROXY_DISABLE_2FA ist aktiv — nach 2FA-Wiederherstellung unbedingt deaktivieren!" >&2
    ;;
esac

if [ "$(id -u)" -eq 0 ]; then
  # Datenverzeichnisse automatisch anlegen und Besitzer auf PUID:PGID setzen
  mkdir -p \
    "$DATA_DIR/config" \
    "$DATA_DIR/certs" \
    "$DATA_DIR/geoip" \
    "$DATA_DIR/well-known"

  if ! chown -R "${PUID_VAL}:${PGID_VAL}" "$DATA_DIR" 2>/dev/null; then
    echo "[WARNUNG] Konnte Besitzer von ${DATA_DIR} nicht auf ${PUID_VAL}:${PGID_VAL} setzen (CAP_CHOWN fehlt evtl.)." >&2
  fi

  if su-exec "${PUID_VAL}:${PGID_VAL}" true 2>/dev/null; then
    echo "[FerroProxy] All-in-One Container (Alpine 3.24) startet als UID ${PUID_VAL}:${PGID_VAL} auf Port :${PORT_NUM} (TZ=${TZ:-UTC})"
    exec su-exec "${PUID_VAL}:${PGID_VAL}" "$@"
  else
    echo "[WARNUNG] Konnte nicht zu UID ${PUID_VAL}:${PGID_VAL} wechseln (CAP_SETUID/CAP_SETGID fehlen wegen cap_drop: ALL)." >&2
    echo "[WARNUNG] Bitte in docker-compose.yml entweder cap_drop entfernen oder CHOWN, SETUID, SETGID, DAC_OVERRIDE unter cap_add ergänzen." >&2
    echo "[FerroProxy] All-in-One Container (Alpine 3.24) startet direkt auf Port :${PORT_NUM} (TZ=${TZ:-UTC})"
    exec "$@"
  fi
else
  if [ -w "$DATA_DIR" ] 2>/dev/null; then
    mkdir -p \
      "$DATA_DIR/config" \
      "$DATA_DIR/certs" \
      "$DATA_DIR/geoip" \
      "$DATA_DIR/well-known"
  else
    echo "[WARNUNG] ${DATA_DIR} ist für UID $(id -u) nicht beschreibbar — Konfiguration wird NICHT persistent gespeichert!" >&2
    echo "[WARNUNG] Auf dem Docker-Host ausführen: sudo chown -R $(id -u):$(id -g) ./data" >&2
  fi

  echo "[FerroProxy] All-in-One Container (Alpine 3.24) startet als UID $(id -u):$(id -g) auf Port :${PORT_NUM} (TZ=${TZ:-UTC})"
  exec "$@"
fi

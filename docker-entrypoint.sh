#!/bin/sh
set -eu

DATA_DIR="${FERROPROXY_DATA_DIR:-/data}"
PORT_NUM="${PORT:-3000}"

# Datenverzeichnisse anlegen, falls /data beschreibbar gemountet ist
if [ -w "$DATA_DIR" ] 2>/dev/null; then
  mkdir -p \
    "$DATA_DIR/config" \
    "$DATA_DIR/certs" \
    "$DATA_DIR/geoip" \
    "$DATA_DIR/well-known"
fi

echo "[FerroProxy] All-in-One Container (Alpine 3.24) startet auf Port :${PORT_NUM} (TZ=${TZ:-UTC})"

case "${FERROPROXY_DISABLE_2FA:-false}" in
  true|TRUE|1|yes|YES)
    echo "[SICHERHEITSHINWEIS] FERROPROXY_DISABLE_2FA ist aktiv — nach 2FA-Wiederherstellung unbedingt deaktivieren!" >&2
    ;;
esac

exec "$@"

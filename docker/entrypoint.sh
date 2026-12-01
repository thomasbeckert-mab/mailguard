#!/bin/sh
# Startet mailguard als PUID:PGID (Unraid-Standard 99:100), nie als root.
set -e

PUID="${PUID:-99}"
PGID="${PGID:-100}"
CONFIG="${MAILGUARD_CONFIG_DIR:-/config}"

if [ "$(id -u)" = "0" ]; then
  mkdir -p "$CONFIG"
  # Nur den eigenen Datenordner anpassen
  chown -R "$PUID:$PGID" "$CONFIG"
  chmod 0750 "$CONFIG"
  # exec ersetzt die Shell -> uvicorn bekommt SIGTERM direkt (sauberer Shutdown)
  exec setpriv --reuid="$PUID" --regid="$PGID" --clear-groups --inh-caps=-all --no-new-privs "$@"
fi

exec "$@"

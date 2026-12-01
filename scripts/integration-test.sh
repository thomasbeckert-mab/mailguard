#!/usr/bin/env bash
# Integrationstests gegen einen echten IMAP-Server (GreenMail im Container).
#
# Startet GreenMail, wartet bis der Server antwortet, führt die Integrationstests aus und
# entfernt den Container danach wieder – auch bei Fehlern oder Strg+C.
#
# Aufruf:
#   scripts/integration-test.sh                 # GreenMail auf dem Unraid-Server (per SSH)
#   scripts/integration-test.sh -k              # Container danach stehen lassen
#   scripts/integration-test.sh -- -x -v        # weitere Argumente an pytest
#
# Einstellungen (Umgebungsvariablen):
#   MG_DOCKER_SSH   SSH-Ziel mit Docker      (Standard: root@unraid; leer = lokales Docker)
#   MG_IMAP_HOST    Host für die Tests       (Standard: Host aus MG_DOCKER_SSH bzw. localhost)
#   MG_IMAP_PORT    Port auf dem Docker-Host (Standard: 13143)
#   MG_GREENMAIL    Image                    (Standard: greenmail/standalone:2.1.3)
set -euo pipefail

cd "$(dirname "$0")/.."

DOCKER_SSH="${MG_DOCKER_SSH-root@unraid}"
PORT="${MG_IMAP_PORT:-13143}"
IMAGE="${MG_GREENMAIL:-greenmail/standalone:2.1.3}"
NAME="mg-greenmail-it"
KEEP=0
PYTEST_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    -k|--keep) KEEP=1; shift ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    --) shift; PYTEST_ARGS=("$@"); break ;;
    *) echo "Unbekannte Option: $1 (Hilfe: -h)" >&2; exit 2 ;;
  esac
done

if [[ -n "$DOCKER_SSH" ]]; then
  HOST="${MG_IMAP_HOST:-${DOCKER_SSH#*@}}"
  # Argumente quotieren – ssh fügt sie zu einer Zeile zusammen, die der Server neu zerlegt
  docker_cmd() { ssh -o BatchMode=yes -o ConnectTimeout=10 "$DOCKER_SSH" "docker $(printf '%q ' "$@")"; }
else
  HOST="${MG_IMAP_HOST:-localhost}"
  docker_cmd() { docker "$@"; }
fi

PYTHON=".venv/bin/python"
[[ -x "$PYTHON" ]] || PYTHON="python3"

cleanup() {
  if [[ "$KEEP" -eq 1 ]]; then
    echo "==> Container '$NAME' bleibt stehen (entfernen: docker rm -f $NAME)"
  else
    echo "==> Entferne GreenMail-Container"
    docker_cmd rm -f "$NAME" >/dev/null 2>&1 || true
  fi
}

docker_cmd rm -f "$NAME" >/dev/null 2>&1 || true

# Belegten Port verständlich melden (z. B. von einem früher von Hand gestarteten Container)
BUSY="$(docker_cmd ps --filter "publish=$PORT" --format '{{.Names}}' 2>/dev/null || true)"
if [[ -n "$BUSY" ]]; then
  echo "Port $PORT ist schon durch den Container '$BUSY' belegt." >&2
  echo "Entweder ihn entfernen (docker rm -f $BUSY) oder einen anderen Port wählen: MG_IMAP_PORT=13144 $0" >&2
  exit 1
fi

echo "==> Starte GreenMail ($IMAGE) auf ${DOCKER_SSH:-lokal}, Port $PORT"
trap cleanup EXIT  # vor dem Start, damit auch ein Fehlstart aufgeräumt wird
docker_cmd run -d --name "$NAME" -p "$PORT:3143" \
  -e "GREENMAIL_OPTS=-Dgreenmail.setup.test.all -Dgreenmail.hostname=0.0.0.0 -Dgreenmail.auth.disabled -Dgreenmail.verbose=false" \
  "$IMAGE" >/dev/null

echo -n "==> Warte auf IMAP unter $HOST:$PORT "
for _ in $(seq 1 90); do
  if "$PYTHON" - "$HOST" "$PORT" <<'EOF' 2>/dev/null
import socket, sys
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2)
s.settimeout(2)
sys.exit(0 if s.recv(64).startswith(b"* OK") else 1)
EOF
  then
    echo " bereit"
    READY=1
    break
  fi
  echo -n "."
  sleep 1
done
if [[ "${READY:-0}" -ne 1 ]]; then
  echo " nicht erreichbar" >&2
  docker_cmd logs --tail 20 "$NAME" >&2 || true
  exit 1
fi

echo "==> Führe Integrationstests aus"
PYTEST=".venv/bin/pytest"
[[ -x "$PYTEST" ]] || PYTEST="pytest"
MAILGUARD_IT_IMAP="$HOST:$PORT" "$PYTEST" tests/test_integration_imap.py "${PYTEST_ARGS[@]+"${PYTEST_ARGS[@]}"}"

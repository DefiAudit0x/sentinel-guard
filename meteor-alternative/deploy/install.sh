#!/usr/bin/env bash
# Sentinel Guard Meteor-alternative: server install (loopback only).
#
# Idempotent. Refuses: port 4187 in use by something else, an existing
# install whose app files differ from this package, missing B2
# credential paths in b03 mode. Never prints the generated token.
# Does NOT touch the existing Sentinel Guard service, its proxy
# (existing Sentinel Guard proxy must KEEP), or any other
# service. No reboot. No public exposure: binds 127.0.0.1:4187 only.
#
# Usage (on the server, as ubuntu, from the package directory):
#   ./deploy/install.sh \
#     --checkpoint-cred /path/to/checkpoint-cred.json \
#     --witness-cred    /path/to/witness-cred.json \
#     --audit-cred      /path/to/audit-cred.json
# or explicitly, without B03 anchoring (loudly documented, not
# recommended for anything beyond a smoke test):
#   ./deploy/install.sh --local-only
set -euo pipefail

APP_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_ROOT="/home/ubuntu/sentinel-meteor-alt"
APP_DIR="$INSTALL_ROOT/app"
DATA_DIR="$INSTALL_ROOT/data"
ENV_FILE="$INSTALL_ROOT/sentinel.env"
UNIT_SRC="$APP_SRC/deploy/sentinel-meteor-alt.service"
UNIT_DST="/etc/systemd/system/sentinel-meteor-alt.service"
PORT=4187
MODULES=(meteor_alternative.py rpc_reconciliation.py live_transport.py
         service.py b03_anchor.py b2_transport.py http_api.py ui.html)

ANCHOR_MODE=""
CHECKPOINT_CRED="" WITNESS_CRED="" AUDIT_CRED=""
while [ $# -gt 0 ]; do
  case "$1" in
    --checkpoint-cred) CHECKPOINT_CRED="$2"; shift 2 ;;
    --witness-cred)    WITNESS_CRED="$2"; shift 2 ;;
    --audit-cred)      AUDIT_CRED="$2"; shift 2 ;;
    --local-only)      ANCHOR_MODE="local-only"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$ANCHOR_MODE" ]; then
  if [ -n "$CHECKPOINT_CRED" ] && [ -n "$WITNESS_CRED" ] \
     && [ -n "$AUDIT_CRED" ]; then
    ANCHOR_MODE="b03"
  else
    echo "REFUSING: give all three --*-cred paths (b03 mode) or" \
         "explicit --local-only. No silent downgrade." >&2
    exit 2
  fi
fi
if [ "$ANCHOR_MODE" = "b03" ]; then
  for f in "$CHECKPOINT_CRED" "$WITNESS_CRED" "$AUDIT_CRED"; do
    [ -f "$f" ] && [ ! -L "$f" ] || {
      echo "REFUSING: credential file missing or symlink: $f" >&2; exit 2; }
    perms="$(stat -c '%a' "$f")"
    case "$perms" in
      600|400) ;;
      *) echo "REFUSING: credential file $f has mode $perms," \
              "must be 600 or stricter (chmod 600 it first)" >&2; exit 2 ;;
    esac
  done
fi

# Verify package manifest before installing anything.
if [ -f "$APP_SRC/deploy/MANIFEST.sha256" ]; then
  (cd "$APP_SRC" && sha256sum -c deploy/MANIFEST.sha256 >/dev/null) || {
    echo "REFUSING: package manifest verification failed" >&2; exit 2; }
  echo "package manifest verified"
fi

# Port collision check: something already listening on 4187 that is
# not our own service = stop and report, never kill it.
if command -v ss >/dev/null && ss -ltn "sport = :$PORT" | grep -q LISTEN; then
  if ! systemctl is-active --quiet sentinel-meteor-alt 2>/dev/null; then
    echo "REFUSING: port $PORT already in use by another process." >&2
    ss -ltnp "sport = :$PORT" >&2 || true
    exit 2
  fi
  echo "port $PORT held by existing sentinel-meteor-alt (reinstall)"
fi

# Existing install must match this package byte-for-byte, else stop
# (operator decides; never silently overwrite a differing install).
if [ -d "$APP_DIR" ]; then
  for m in "${MODULES[@]}"; do
    if [ -f "$APP_DIR/$m" ] && ! cmp -s "$APP_SRC/$m" "$APP_DIR/$m"; then
      echo "REFUSING: existing install differs at $APP_DIR/$m." >&2
      echo "Back it up / remove it deliberately, then re-run." >&2
      exit 2
    fi
  done
fi

mkdir -p "$APP_DIR" "$DATA_DIR"
chmod 700 "$INSTALL_ROOT" "$DATA_DIR"
for m in "${MODULES[@]}"; do
  install -m 644 "$APP_SRC/$m" "$APP_DIR/$m"
done
echo "app files installed to $APP_DIR (stdlib only, no venv needed)"

# Env file: generate the bearer token ON THE SERVER if absent.
# The token is never printed, never in the package, never in chat.
if [ ! -f "$ENV_FILE" ]; then
  umask 077
  TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  {
    echo "SENTINEL_HTTP_TOKEN=$TOKEN"
    echo "SENTINEL_PORT=$PORT"
    echo "SENTINEL_DB_PATH=$DATA_DIR/ledger.sqlite3"
    echo "SENTINEL_LEDGER_ID=sentinel-ledger"
    echo "SENTINEL_ANCHOR_MODE=$ANCHOR_MODE"
    if [ "$ANCHOR_MODE" = "b03" ]; then
      echo "SENTINEL_B2_CHECKPOINT_CRED=$CHECKPOINT_CRED"
      echo "SENTINEL_B2_WITNESS_CRED=$WITNESS_CRED"
      echo "SENTINEL_B2_AUDIT_CRED=$AUDIT_CRED"
    fi
  } > "$ENV_FILE"
  unset TOKEN
  chmod 600 "$ENV_FILE"
  echo "env file created (0600, token generated on server, not shown)"
else
  chmod 600 "$ENV_FILE"
  echo "env file exists, kept as-is (delete it deliberately to rotate)"
  # Refuse a mode mismatch between existing env and requested mode.
  if ! grep -q "^SENTINEL_ANCHOR_MODE=$ANCHOR_MODE\$" "$ENV_FILE"; then
    echo "REFUSING: existing env anchor mode differs from requested" \
         "$ANCHOR_MODE. Edit $ENV_FILE deliberately, then re-run." >&2
    exit 2
  fi
fi

sudo install -m 644 "$UNIT_SRC" "$UNIT_DST"
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-meteor-alt
echo "service enabled and started"

# Health check (loopback only). /healthz is open; /ui shell is open;
# API routes must 401 without the token.
for i in $(seq 1 20); do
  if curl -fsS "http://127.0.0.1:$PORT/healthz" >/tmp/sentinel-healthz.json 2>/dev/null; then
    break
  fi
  sleep 0.5
  [ "$i" = 20 ] && { echo "HEALTH CHECK FAILED"; \
    sudo systemctl status sentinel-meteor-alt --no-pager || true; exit 1; }
done
cat /tmp/sentinel-healthz.json; echo
grep -q "\"anchor_mode\": \"$ANCHOR_MODE\"" /tmp/sentinel-healthz.json || {
  echo "HEALTH CHECK FAILED: anchor_mode mismatch" >&2; exit 1; }
code="$(curl -s -o /dev/null -w '%{http_code}' \
  "http://127.0.0.1:$PORT/attempts/nonexistent")"
[ "$code" = "401" ] || {
  echo "HEALTH CHECK FAILED: unauthenticated API returned $code," \
       "expected 401" >&2; exit 1; }
curl -fsS -o /dev/null "http://127.0.0.1:$PORT/ui" || {
  echo "HEALTH CHECK FAILED: /ui not served" >&2; exit 1; }
rm -f /tmp/sentinel-healthz.json
echo "health check OK: loopback $PORT, anchor_mode=$ANCHOR_MODE," \
     "API auth-gated, UI served"
echo "Access: SSH tunnel only, e.g."
echo "  ssh -L $PORT:127.0.0.1:$PORT ubuntu@<server>  then http://127.0.0.1:$PORT/ui"
echo "Token: read it on the server from $ENV_FILE (never paste in chat)."

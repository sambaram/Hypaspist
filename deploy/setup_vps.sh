#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# deploy/setup_vps.sh — 1-click VPS provisioning for Hypaspist.
#
# Supports Ubuntu 22.04 / 24.04 (Debian-based). Installs Python 3.12, creates a
# dedicated system user, sets up a virtualenv, installs requirements, installs
# the systemd unit, and (optionally) starts the bot.
#
# Usage (as root, or via sudo):
#     sudo bash deploy/setup_vps.sh
#     sudo bash deploy/setup_vps.sh --start          # also enable + start now
#     sudo bash deploy/setup_vps.sh --dir /opt/hypaspist
#
# It is idempotent: re-running updates the code/deps and restarts the service.
#
# SECURITY: this script never writes secrets for you. It creates a template .env
# (from .env.example) and STOPS, so you paste your own tokens/keys by hand.
# ---------------------------------------------------------------------------
set -euo pipefail

# --- Configurable defaults -------------------------------------------------
INSTALL_DIR="/opt/hypaspist"
SERVICE_NAME="hypaspist"
APP_USER="hypaspist"
PY_VERSION="3.12"
START_NOW="no"

# --- Parse args ------------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    --start) START_NOW="yes"; shift ;;
    --dir)   INSTALL_DIR="$2"; shift 2 ;;
    --python) PY_VERSION="$2"; shift 2 ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//' | head -n 24
      exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

log()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!!!\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mERR\033[0m %s\n' "$*" >&2; exit 1; }

# --- Preconditions ---------------------------------------------------------
[[ "$(id -u)" -eq 0 ]] || die "Run this script as root (sudo bash deploy/setup_vps.sh)."
[[ -f /etc/os-release ]] || die "Cannot detect the OS (/etc/os-release missing)."
# shellcheck disable=SC1091
. /etc/os-release
case "${ID}${VERSION_ID}" in
  ubuntu22.04|ubuntu24.04|debian12) : ;;
  *) warn "Tested on Ubuntu 22.04/24.04 (and Debian 12). Continuing on ${PRETTY_NAME}." ;;
esac

# The repo root is the parent of this script's directory.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
[[ -f "${REPO_ROOT}/bot.py" ]] || die "bot.py not found at ${REPO_ROOT}. Run from the repo."

log "Installing Hypaspist into ${INSTALL_DIR} (Python ${PY_VERSION})"

# --- 1. System packages ----------------------------------------------------
log "Installing system packages…"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  ca-certificates curl git build-essential \
  software-properties-common rsync

# --- 2. Python 3.12 --------------------------------------------------------
have_python() { command -v "python${PY_VERSION}" >/dev/null 2>&1; }
if ! have_python; then
  log "Python ${PY_VERSION} not found; adding the deadsnakes PPA…"
  add-apt-repository -y ppa:deadsnakes/ppa
  apt-get update -y
  apt-get install -y --no-install-recommends \
    "python${PY_VERSION}" "python${PY_VERSION}-venv" "python${PY_VERSION}-dev"
fi
have_python || die "python${PY_VERSION} is still unavailable after install."
log "Using $(python${PY_VERSION} --version)"


# --- 3. Dedicated system user ---------------------------------------------
if ! id -u "${APP_USER}" >/dev/null 2>&1; then
  log "Creating the ${APP_USER} system user…"
  useradd --system --create-home --shell /usr/sbin/nologin "${APP_USER}"
fi

# --- 4. Sync the application ----------------------------------------------
log "Copying the application to ${INSTALL_DIR}…"
mkdir -p "${INSTALL_DIR}"
rsync -a --delete \
  --exclude '.git' --exclude '.venv' --exclude '__pycache__' \
  --exclude '*.db' --exclude '*.db-wal' --exclude '*.db-shm' \
  --exclude '.env' --exclude 'backups' \
  "${REPO_ROOT}/" "${INSTALL_DIR}/"
mkdir -p "${INSTALL_DIR}/backups"

# --- 5. Virtualenv + dependencies -----------------------------------------
log "Creating the virtualenv and installing requirements…"
"python${PY_VERSION}" -m venv "${INSTALL_DIR}/.venv"
"${INSTALL_DIR}/.venv/bin/pip" install --upgrade pip wheel setuptools
"${INSTALL_DIR}/.venv/bin/pip" install -r "${INSTALL_DIR}/requirements.txt"

# --- 6. .env handling (never writes secrets) ------------------------------
if [[ ! -f "${INSTALL_DIR}/.env" ]]; then
  if [[ -f "${INSTALL_DIR}/.env.example" ]]; then
    cp "${INSTALL_DIR}/.env.example" "${INSTALL_DIR}/.env"
    warn "Created ${INSTALL_DIR}/.env from .env.example — FILL IN YOUR SECRETS."
  else
    warn "No .env.example found; create ${INSTALL_DIR}/.env manually."
  fi
fi
chmod 600 "${INSTALL_DIR}/.env" || true

# --- 7. Ownership ----------------------------------------------------------
chown -R "${APP_USER}:${APP_USER}" "${INSTALL_DIR}"

# --- 8. systemd unit -------------------------------------------------------
log "Installing the systemd unit…"
UNIT_SRC="${INSTALL_DIR}/deploy/${SERVICE_NAME}.service"
[[ -f "${UNIT_SRC}" ]] || die "systemd unit not found at ${UNIT_SRC}"
# Point the unit at the real install dir (in case --dir was customised).
sed "s#/opt/hypaspist#${INSTALL_DIR}#g" "${UNIT_SRC}" \
  > "/etc/systemd/system/${SERVICE_NAME}.service"
chmod 644 "/etc/systemd/system/${SERVICE_NAME}.service"
systemctl daemon-reload
systemctl enable "${SERVICE_NAME}"

# --- 9. Optional start -----------------------------------------------------
if [[ "${START_NOW}" == "yes" ]]; then
  log "Starting ${SERVICE_NAME}…"
  systemctl restart "${SERVICE_NAME}"
  sleep 2
  systemctl --no-pager --lines=15 status "${SERVICE_NAME}" || true
else
  log "Service installed but NOT started (run with --start to launch it now)."
fi

# --- Done ------------------------------------------------------------------
cat <<EOF

============================================================
 Hypaspist installed successfully.
============================================================
 Install dir : ${INSTALL_DIR}
 Python      : ${INSTALL_DIR}/.venv/bin/python (${PY_VERSION})
 Service     : ${SERVICE_NAME}.service (auto-restart on crash)

 NEXT STEPS (required — the bot will not start without these):
   1. Edit your secrets:
        sudo nano ${INSTALL_DIR}/.env
      Set TELEGRAM_BOT_TOKEN, SOLANA_RPC_URL, OWNER_FEE_WALLET,
      ENCRYPTION_KEY (auto mode), and NETWORK (+ MAINNET_ACK=yes for mainnet).
      Generate an ENCRYPTION_KEY with:
        ${INSTALL_DIR}/.venv/bin/python -c "import os,base64;print(base64.urlsafe_b64encode(os.urandom(32)).decode())"

   2. Start the bot:
        sudo systemctl restart ${SERVICE_NAME}

   3. Watch the logs:
        sudo journalctl -u ${SERVICE_NAME} -f
EOF

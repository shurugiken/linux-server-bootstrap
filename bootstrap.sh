#!/usr/bin/env bash
# =============================================================================
# bootstrap.sh — Idempotent Ubuntu 24.04 server hardening script
#
# Usage:
#   sudo bash bootstrap.sh
#
# SAFETY: Read this file top-to-bottom before running on any server.
#         Ensure your SSH public key is already on the server, OR set
#         SSH_PUBLIC_KEY below. Disabling password auth without a working
#         key WILL lock you out.
#
# Idempotency: Safe to run multiple times. Each step checks current state
#              before making changes.
# =============================================================================

set -euo pipefail   # Exit on error, unset variable, or pipe failure
IFS=$'\n\t'         # Safer word splitting

# =============================================================================
# CONFIG — Edit these values before running
# =============================================================================

# The non-root sudo user this script will create (or verify exists)
SERVICE_USER="svcuser"

# SSH public key to install for SERVICE_USER.
# If empty, the script will skip key installation (you must add it manually
# before SSH password auth is disabled).
# Example: SSH_PUBLIC_KEY="ssh-ed25519 AAAA... user@host"
SSH_PUBLIC_KEY="${SSH_PUBLIC_KEY:-}"

# SSH port (default 22; change to harden against automated scanners)
SSH_PORT="${SSH_PORT:-22}"

# UFW: space-separated list of additional ports/services to allow beyond SSH
# Example: EXTRA_UFW_RULES="80/tcp 443/tcp"
EXTRA_UFW_RULES="${EXTRA_UFW_RULES:-}"

# fail2ban: max failed attempts before ban
FAIL2BAN_MAXRETRY="${FAIL2BAN_MAXRETRY:-5}"
# fail2ban: ban duration in seconds (3600 = 1 hour)
FAIL2BAN_BANTIME="${FAIL2BAN_BANTIME:-3600}"

# =============================================================================
# HELPERS
# =============================================================================

# Text colors for log output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No color

log_info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }

# Confirm we are running as root
require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    log_error "This script must be run as root (or via sudo)."
    exit 1
  fi
}

# Check if a systemd service is active
service_active() {
  systemctl is-active --quiet "$1"
}

# Check if a systemd service is enabled
service_enabled() {
  systemctl is-enabled --quiet "$1"
}

# =============================================================================
# STEP 1: System update and upgrade
# =============================================================================
update_system() {
  log_info "Updating package lists and upgrading installed packages..."

  export DEBIAN_FRONTEND=noninteractive

  apt-get update -y
  # -y auto-confirms; --with-new-pkgs handles held-back packages
  apt-get upgrade -y --with-new-pkgs
  apt-get autoremove -y

  log_info "System packages up to date."
}

# =============================================================================
# STEP 2: Install base packages
# =============================================================================
install_base_packages() {
  log_info "Installing base packages..."

  local packages=(
    curl
    wget
    git
    ufw
    fail2ban
    unattended-upgrades
    apt-listchanges   # Lets unattended-upgrades report changelogs
    python3
    python3-pip
    python3-venv
  )

  # Only install packages that are not already present (idempotent)
  local to_install=()
  for pkg in "${packages[@]}"; do
    if ! dpkg -s "$pkg" &>/dev/null; then
      to_install+=("$pkg")
    else
      log_info "  ${pkg} already installed, skipping."
    fi
  done

  if [[ ${#to_install[@]} -gt 0 ]]; then
    apt-get install -y "${to_install[@]}"
  fi

  log_info "Base packages ready."
}

# =============================================================================
# STEP 3: Create non-root sudo service user
# =============================================================================
create_service_user() {
  log_info "Ensuring service user '${SERVICE_USER}' exists..."

  # id -u returns 0 if user exists
  if id -u "${SERVICE_USER}" &>/dev/null; then
    log_info "  User '${SERVICE_USER}' already exists, skipping creation."
  else
    useradd \
      --create-home \
      --shell /bin/bash \
      --comment "Non-root service user" \
      "${SERVICE_USER}"
    log_info "  Created user '${SERVICE_USER}'."
  fi

  # Add to sudo group if not already a member
  if ! groups "${SERVICE_USER}" | grep -qw sudo; then
    usermod -aG sudo "${SERVICE_USER}"
    log_info "  Added '${SERVICE_USER}' to sudo group."
  else
    log_info "  '${SERVICE_USER}' already in sudo group."
  fi

  # Install SSH public key if provided
  if [[ -n "${SSH_PUBLIC_KEY}" ]]; then
    local ssh_dir="/home/${SERVICE_USER}/.ssh"
    local auth_keys="${ssh_dir}/authorized_keys"

    mkdir -p "${ssh_dir}"
    chmod 700 "${ssh_dir}"

    # Only append if the key isn't already present
    if ! grep -qF "${SSH_PUBLIC_KEY}" "${auth_keys}" 2>/dev/null; then
      echo "${SSH_PUBLIC_KEY}" >> "${auth_keys}"
      log_info "  SSH public key installed for '${SERVICE_USER}'."
    else
      log_info "  SSH public key already present, skipping."
    fi

    chmod 600 "${auth_keys}"
    chown -R "${SERVICE_USER}:${SERVICE_USER}" "${ssh_dir}"
  else
    log_warn "  SSH_PUBLIC_KEY not set. You must install a key manually before"
    log_warn "  disabling password authentication or you will be locked out."
  fi
}

# =============================================================================
# STEP 4: SSH hardening
# =============================================================================
harden_ssh() {
  log_info "Hardening SSH configuration..."

  local sshd_config="${SSHD_CONFIG:-/etc/ssh/sshd_config}"
  local backup

  backup=$(mktemp "${sshd_config}.bak.XXXXXXXX") || return 1
  cp -p "${sshd_config}" "${backup}" || return 1
  log_info "  Backed up sshd_config to ${backup}"

  # Helper: set (or replace) a directive in sshd_config
  # Usage: set_ssh_option KEY VALUE
  set_ssh_option() {
    local key="$1"
    local value="$2"
    # Remove any existing (commented or uncommented) lines for this key
    sed -i "/^#*\s*${key}\s/d" "${sshd_config}"
    # Append the desired directive
    echo "${key} ${value}" >> "${sshd_config}"
    log_info "    ${key} ${value}"
  }

  log_info "  Applying SSH directives:"

  # Listen on configured port
  set_ssh_option "Port"                    "${SSH_PORT}"

  # Disable root login entirely
  set_ssh_option "PermitRootLogin"         "no"

  # Require public key authentication
  set_ssh_option "PubkeyAuthentication"    "yes"

  # Disable password-based authentication
  set_ssh_option "PasswordAuthentication" "no"

  # Disable challenge-response (keyboard-interactive) auth
  set_ssh_option "ChallengeResponseAuthentication" "no"

  # Disable PAM authentication stack fallback
  set_ssh_option "UsePAM"                  "no"

  # Restrict allowed authentication methods to public key only
  set_ssh_option "AuthenticationMethods"   "publickey"

  # Disable X11 forwarding (not needed on a headless server)
  set_ssh_option "X11Forwarding"           "no"

  # Disable TCP forwarding to prevent tunneling abuse
  set_ssh_option "AllowTcpForwarding"      "no"

  # Disconnect idle sessions after 10 minutes (2 x 300s)
  set_ssh_option "ClientAliveInterval"     "300"
  set_ssh_option "ClientAliveCountMax"     "2"

  # Validate the resulting config before restarting
  if sshd -t -f "${sshd_config}"; then
    log_info "  sshd config validation passed."
    systemctl restart ssh
    log_info "  SSH service restarted."
  else
    log_error "  sshd config validation FAILED. Restoring backup."
    cp -p "${backup}" "${sshd_config}" || return 1
    systemctl restart ssh
    exit 1
  fi

  log_warn "  IMPORTANT: Open a NEW terminal and verify you can SSH in as"
  log_warn "  '${SERVICE_USER}' before closing this session."
}

# =============================================================================
# STEP 5: UFW firewall
# =============================================================================
configure_firewall() {
  log_info "Configuring UFW firewall..."

  # Set default policies: deny all inbound, allow all outbound
  ufw --force default deny incoming
  ufw --force default allow outgoing

  # Always allow SSH (using the configured port)
  if [[ "${SSH_PORT}" == "22" ]]; then
    ufw allow ssh
  else
    ufw allow "${SSH_PORT}/tcp"
  fi
  log_info "  Allowed SSH on port ${SSH_PORT}."

  # Apply any additional rules from EXTRA_UFW_RULES
  if [[ -n "${EXTRA_UFW_RULES}" ]]; then
    local rule
    local -a rules
    IFS=$' \t\n' read -r -d '' -a rules <<< "${EXTRA_UFW_RULES}" || true
    for rule in "${rules[@]}"; do
      # Only add the rule if it isn't already present
      if ! ufw status | grep -qw "${rule}"; then
        ufw allow "${rule}"
        log_info "  Allowed ${rule}."
      else
        log_info "  Rule ${rule} already present, skipping."
      fi
    done
  fi

  # Enable UFW non-interactively (--force skips the yes/no prompt)
  ufw --force enable
  log_info "  UFW enabled."
  ufw status verbose
}

# =============================================================================
# STEP 6: fail2ban
# =============================================================================
configure_fail2ban() {
  log_info "Configuring fail2ban..."

  # Write a local jail config rather than editing jail.conf directly.
  # jail.conf is managed by the package and will be overwritten on upgrade;
  # jail.local is never touched by package updates.
  local jail_local="/etc/fail2ban/jail.local"

  if [[ -f "${jail_local}" ]]; then
    log_info "  ${jail_local} already exists, skipping write."
  else
    cat > "${jail_local}" <<EOF
# /etc/fail2ban/jail.local
# Overrides jail.conf. Preserved across package upgrades.

[DEFAULT]
# Ban IPs for BANTIME seconds after MAXRETRY failures in FINDTIME seconds
bantime  = ${FAIL2BAN_BANTIME}
findtime = 600
maxretry = ${FAIL2BAN_MAXRETRY}

# Backend: auto-detect best journal backend
backend = auto

[sshd]
enabled  = true
port     = ${SSH_PORT}
logpath  = %(sshd_log)s
maxretry = ${FAIL2BAN_MAXRETRY}
EOF
    log_info "  Wrote ${jail_local}."
  fi

  # Enable and start fail2ban
  if ! service_enabled fail2ban; then
    systemctl enable fail2ban
  fi
  if ! service_active fail2ban; then
    systemctl start fail2ban
  else
    systemctl restart fail2ban   # Reload config changes
  fi

  log_info "  fail2ban is active with SSH jail enabled."
}

# =============================================================================
# STEP 7: Unattended-upgrades (automatic security patches)
# =============================================================================
configure_unattended_upgrades() {
  log_info "Configuring unattended-upgrades..."

  # 20auto-upgrades enables the daily cron/systemd timer
  local auto_upgrades="/etc/apt/apt.conf.d/20auto-upgrades"
  if [[ ! -f "${auto_upgrades}" ]]; then
    cat > "${auto_upgrades}" <<'EOF'
// Enable daily apt updates and unattended-upgrades
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
    log_info "  Wrote ${auto_upgrades}."
  else
    log_info "  ${auto_upgrades} already exists, skipping."
  fi

  # 50unattended-upgrades controls which packages are auto-upgraded
  local uu_conf="/etc/apt/apt.conf.d/50unattended-upgrades"
  if [[ ! -f "${uu_conf}" ]]; then
    cat > "${uu_conf}" <<'EOF'
Unattended-Upgrade::Allowed-Origins {
    // Apply OS security updates only (not all package updates)
    "${distro_id}:${distro_codename}";
    "${distro_id}:${distro_codename}-security";
    "${distro_id}ESMApps:${distro_codename}-apps-security";
    "${distro_id}ESM:${distro_codename}-infra-security";
};

// Automatically remove unused dependencies after upgrades
Unattended-Upgrade::Remove-Unused-Dependencies "true";

// Reboot if required (e.g., kernel update), at 2am
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "02:00";

// Email address for upgrade reports (optional)
// Unattended-Upgrade::Mail "admin@example.com";
EOF
    log_info "  Wrote ${uu_conf}."
  else
    log_info "  ${uu_conf} already exists, skipping."
  fi

  # Run dpkg-reconfigure to enable the systemd timers
  dpkg-reconfigure -f noninteractive unattended-upgrades

  log_info "  Unattended-upgrades configured (security patches auto-applied daily)."
}

# =============================================================================
# STEP 8: Reusable function — deploy a Python app as a systemd service
#
# Usage:
#   install_python_app_service \
#     --name            myapp \
#     --user            svcuser \
#     --workdir         /opt/myapp \
#     --exec            "/opt/myapp/venv/bin/python /opt/myapp/main.py" \
#     [--description    "My application"] \
#     [--timer-oncalendar "*:0/15"]   # Omit for a continuous (Type=simple) service
# =============================================================================
install_python_app_service() {
  local app_name=""
  local app_user=""
  local app_workdir=""
  local app_exec=""
  local app_description=""
  local timer_oncalendar=""   # If set, create a .timer unit

  # Parse named arguments
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --name)            app_name="$2";            shift 2 ;;
      --user)            app_user="$2";            shift 2 ;;
      --workdir)         app_workdir="$2";         shift 2 ;;
      --exec)            app_exec="$2";            shift 2 ;;
      --description)     app_description="$2";     shift 2 ;;
      --timer-oncalendar) timer_oncalendar="$2";   shift 2 ;;
      *) log_error "Unknown argument: $1"; return 1 ;;
    esac
  done

  # Validate required parameters
  if [[ -z "${app_name}" || -z "${app_user}" || -z "${app_workdir}" || -z "${app_exec}" ]]; then
    log_error "install_python_app_service: --name, --user, --workdir, and --exec are required."
    return 1
  fi

  [[ -z "${app_description}" ]] && app_description="${app_name} service"

  local systemd_dir="${SYSTEMD_DIR:-/etc/systemd/system}"
  local service_file="${systemd_dir}/${app_name}.service"
  local timer_file="${systemd_dir}/${app_name}.timer"

  log_info "Installing systemd service for '${app_name}'..."

  # Write the .service unit
  cat > "${service_file}" <<EOF
[Unit]
Description=${app_description}
After=network.target
# If a timer drives this service, it should only be started by the timer
$([ -n "${timer_oncalendar}" ] && echo "# (Started by ${app_name}.timer)" || true)

[Service]
Type=simple
User=${app_user}
WorkingDirectory=${app_workdir}
ExecStart=${app_exec}

# Restart the service if it crashes (not if it exits cleanly, e.g., timer-driven)
Restart=$([ -n "${timer_oncalendar}" ] && echo "on-failure" || echo "always")
RestartSec=10

# Security hardening
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=${app_workdir}

[Install]
$([ -n "${timer_oncalendar}" ] && echo "# Enabled by the .timer unit" || echo "WantedBy=multi-user.target")
EOF

  log_info "  Wrote ${service_file}."

  # Optionally write a .timer unit
  if [[ -n "${timer_oncalendar}" ]]; then
    cat > "${timer_file}" <<EOF
[Unit]
Description=Run ${app_description} on schedule

[Timer]
# OnCalendar syntax: see systemd.time(7)
# Examples: daily, hourly, *:0/15 (every 15 min), Mon *-*-* 09:00
OnCalendar=${timer_oncalendar}
# Run missed executions after downtime
Persistent=true

[Install]
WantedBy=timers.target
EOF
    log_info "  Wrote ${timer_file}."
  fi

  # Reload systemd to pick up the new units
  systemctl daemon-reload

  if [[ -n "${timer_oncalendar}" ]]; then
    # Timer-driven: enable and start the .timer; the .service is triggered by the timer
    systemctl enable --now "${app_name}.timer"
    log_info "  ${app_name}.timer enabled and started."
    log_info "  Check status: systemctl status ${app_name}.timer"
  else
    # Continuous service: enable and start the .service directly
    systemctl enable --now "${app_name}.service"
    log_info "  ${app_name}.service enabled and started."
    log_info "  Check logs: journalctl -u ${app_name}.service -f"
  fi
}

# =============================================================================
# MAIN
# =============================================================================
main() {
  log_info "========================================================="
  log_info " linux-server-bootstrap — Ubuntu 24.04 hardening script"
  log_info "========================================================="
  log_info "Started at: $(date)"
  log_info ""

  require_root

  update_system
  install_base_packages
  create_service_user
  harden_ssh
  configure_firewall
  configure_fail2ban
  configure_unattended_upgrades

  log_info ""
  log_info "========================================================="
  log_info " Bootstrap complete at: $(date)"
  log_info "========================================================="
  log_info ""
  log_warn "NEXT STEPS:"
  log_warn "  1. Open a NEW terminal and SSH in as '${SERVICE_USER}' to verify access."
  log_warn "  2. Confirm 'sudo whoami' returns 'root' for that user."
  log_warn "  3. Only then close this root session."
  log_warn "  4. If deploying a Python app: call install_python_app_service (see README)."
  log_info ""
}

# A top-level return succeeds when the file is sourced.
if ! (return 0 2>/dev/null); then
  main "$@"
fi

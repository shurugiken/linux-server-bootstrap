#!/usr/bin/env bash
set -euo pipefail

tmp=$(mktemp -d ./.bootstrap-tests.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT

# Load the functions with the same line endings used on Linux.
source <(tr -d '\r' < bootstrap.sh)

ufw() {
  local IFS=" "
  printf '%s\n' "$*" >> "$tmp/ufw.log"
  if [[ "$1" == allow && ( $# != 2 || "$2" =~ [[:space:]] ) ]]; then
    return 1
  fi
}

sshd() {
  [[ "$#" == 3 && "$1" == -t && "$2" == -f && "$3" == "$SSHD_CONFIG" && "${FAIL_VALIDATION:-0}" == 0 ]]
}

systemctl() {
  [[ "$#" == 2 && "$1" == restart && "$2" == ssh ]]
}

sed() {
  [[ "$1" == "-i" && "$3" == "$SSHD_CONFIG" ]] || return 1
  command sed "$@"
}

test_firewall_rules() {
  local rules="$1"
  shift
  SSH_PORT=22
  EXTRA_UFW_RULES="$rules"
  : > "$tmp/ufw.log"
  configure_firewall > "$tmp/output" || return 1
  local rule
  for rule in "$@"; do
    grep -Fxq "allow $rule" "$tmp/ufw.log" || return 1
  done
  grep -Fxq -- "--force enable" "$tmp/ufw.log"
}

test_ssh_rollback() {
  SSHD_CONFIG="$tmp/sshd_config"
  printf '%s\n' 'PasswordAuthentication yes' > "$SSHD_CONFIG"
  cp "$SSHD_CONFIG" "$tmp/original"
  harden_ssh > "$tmp/output" || return 1
  printf '%s\n' '# Admin edit before the next run' >> "$SSHD_CONFIG"
  cp "$SSHD_CONFIG" "$tmp/before-failure"

  local status=0
  ( FAIL_VALIDATION=1 harden_ssh ) >> "$tmp/output" 2>&1 || status=$?
  [[ "$status" == 1 ]] || return 1
  cmp "$SSHD_CONFIG" "$tmp/before-failure" || return 1

  local backup
  for backup in "$SSHD_CONFIG".bak.*; do
    if cmp -s "$backup" "$tmp/original"; then
      return 0
    fi
  done
  return 1
}

run_app_service() (
  export SYSTEMD_DIR="$1"
  shift
  mkdir -p "$SYSTEMD_DIR" || return 1
  tr -d '\r' < bootstrap.sh > "$SYSTEMD_DIR/bootstrap.sh" || return 1

  systemctl() {
    local IFS=" "
    printf '%s\n' "$*" >> "$SYSTEMD_DIR/systemctl.log"
  }
  export -f systemctl

  bash -c 'source "$1"; install_python_app_service \
    --name myapp --user svcuser --workdir /opt/myapp \
    --exec "/opt/myapp/venv/bin/python /opt/myapp/main.py" "${@:2}"' \
    bash "$SYSTEMD_DIR/bootstrap.sh" "$@" > "$SYSTEMD_DIR/output"
)

test_scheduled_service() {
  local units="$tmp/scheduled"
  run_app_service "$units" --timer-oncalendar "*:0/15" || return 1
  local timer="$units/myapp.timer"
  grep -Fxq 'Persistent=true' "$timer" || return 1
  grep -Fxq 'OnCalendar=*:0/15' "$timer" || return 1
  if grep -q '^Requires=' "$timer"; then
    return 1
  fi
  cmp "$units/systemctl.log" <(printf '%s\n' 'daemon-reload' 'enable --now myapp.timer')
}

test_continuous_service() {
  local units="$tmp/continuous"
  run_app_service "$units" || return 1
  [[ ! -e "$units/myapp.timer" ]] || return 1
  grep -Fxq 'WantedBy=multi-user.target' "$units/myapp.service" || return 1
  cmp "$units/systemctl.log" <(printf '%s\n' 'daemon-reload' 'enable --now myapp.service')
}

test_timer_template() {
  grep -Fxq 'Persistent=true' templates/app.timer || return 1
  ! grep -q '^Requires=' templates/app.timer
}

test_source_guard() {
  local probe="$tmp/source-guard.sh"
  local output
  {
    printf '%s\n' 'main() { echo "direct execution"; }'
    tr -d '\r' < bootstrap.sh | awk '
      footer { print; next }
      /^main\(\) \{$/ { main = 1 }
      main && /^}$/ { footer = 1 }
    '
  } > "$probe" || return 1

  output=$(bash "$probe") || return 1
  [[ "$output" == "direct execution" ]] || return 1
  output=$(bash -c 'source "$0"' "$probe") || return 1
  [[ -z "$output" ]]
}

count=0
failures=0
check() {
  local name="$1"
  shift
  count=$((count + 1))
  if "$@"; then
    printf 'ok %s - %s\n' "$count" "$name"
  else
    printf 'not ok %s - %s\n' "$count" "$name"
    failures=$((failures + 1))
  fi
}

check "space-separated UFW rules" test_firewall_rules "80/tcp 443/tcp" 80/tcp 443/tcp
check "mixed whitespace in UFW rules" test_firewall_rules $'80/tcp \t443/tcp\n8080/tcp' 80/tcp 443/tcp 8080/tcp
check "repeated SSH rollback preserves both configs" test_ssh_rollback
check "scheduled app service writes and enables a persistent timer" test_scheduled_service
check "continuous app service enables only the service" test_continuous_service
check "timer template has no service requirement" test_timer_template
check "sourcing with a matching shell name skips setup" test_source_guard
printf '1..%s\n' "$count"
printf '%s passed, %s failed\n' "$((count - failures))" "$failures"
[[ "$failures" == 0 ]]

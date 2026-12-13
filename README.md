# linux-server-bootstrap

## What it does

An idempotent Bash script that takes a fresh Ubuntu 24.04 server from bare install to a hardened, repeatable baseline in one run. Built as a homelab learning project to practice Linux sysadmin fundamentals: user management, SSH hardening, firewall configuration, intrusion prevention, and automated security patching.

---

## Why This Exists

Every time you spin up a new VPS or bare-metal server, the same checklist applies: lock down SSH, add a firewall, prevent brute-force attacks, keep the OS patched. Doing this manually is error-prone and slow. This script encodes that checklist as repeatable, reviewable code (infrastructure-as-code at the shell level).

Running the same script twice produces the same result (**idempotency**): no double-installed packages, no duplicate users. The script still rewrites SSH settings.

---

## Steps

| Step | What happens | Threat mitigated |
|---|---|---|
| System update/upgrade | `apt-get update && apt-get upgrade -y` | Patches known CVEs on first boot |
| Non-root sudo user | Creates `svcuser` (configurable), grants `sudo` | Eliminates direct root SSH login as an attack surface |
| SSH key installation | Places your public key in the new user's `authorized_keys` | Required before password auth is disabled |
| Disable SSH password auth | Sets `PasswordAuthentication no` in `sshd_config` | Eliminates credential-stuffing and brute-force password attacks |
| Disable SSH root login | Sets `PermitRootLogin no` | Even with a valid password, root cannot log in remotely |
| Restrict SSH to key auth only | Sets `PubkeyAuthentication yes`, `AuthenticationMethods publickey` | Single allowed auth method; closes PAM/keyboard-interactive fallbacks |
| UFW firewall (default deny) | `ufw default deny incoming`, `ufw allow ssh` | Closes all ports by default; only explicitly allowed services are reachable |
| fail2ban | Installs and enables with SSH jail active | Bans IPs that exceed failed login threshold; limits scanning damage |
| Unattended-upgrades | Installs and configures automatic security patches | Keeps kernel and packages current without manual intervention |
| systemd service helper | Function `install_python_app_service` + templates | Standardized, restartable app deployment with timer support |

---

## Prerequisites

- Ubuntu 24.04 LTS server (fresh install or clean VPS)
- Root or sudo access for the initial run
- An SSH public key ready to deploy

---

## Usage

> **Safety warning:** Read `bootstrap.sh` fully before running it on any server. Understand every step. Misconfiguring SSH without first placing your public key will lock you out. Test in a VM or throwaway VPS before using on anything important.

### 1. Copy your SSH public key to the server

Install it in the service account's `authorized_keys` **before** running the script, or set `SSH_PUBLIC_KEY` in the script:

```bash
# On your local machine:
ssh-copy-id root@YOUR_SERVER_IP
# or manually:
cat ~/.ssh/id_ed25519.pub
```

### 2. Transfer and run the script

```bash
# On your local machine:
scp bootstrap.sh root@YOUR_SERVER_IP:/root/
ssh root@YOUR_SERVER_IP

# On the server:
chmod +x /root/bootstrap.sh

# Edit the CONFIG section at the top of the script first:
nano /root/bootstrap.sh

# Then run:
sudo bash /root/bootstrap.sh 2>&1 | tee /root/bootstrap.log
```

### 3. Verify you can log in as the new user BEFORE closing your root session

```bash
# Open a NEW terminal window — do not close your existing session yet:
ssh svcuser@YOUR_SERVER_IP

# Confirm sudo works:
sudo whoami  # should print: root
```

### 4. Deploying a Python app as a systemd service

`bootstrap.sh` has a helper for this called `install_python_app_service`. Loading the script with `source` does not run the server setup, so you can call the helper on its own:

```bash
# Example: run a Python app called "myapp" every 15 minutes
sudo bash -c '
  source /root/bootstrap.sh
  install_python_app_service \
    --name       myapp \
    --user       svcuser \
    --workdir    /opt/myapp \
    --exec       "/opt/myapp/venv/bin/python /opt/myapp/main.py" \
    --timer-oncalendar "*:0/15"  # leave this out for an always-on service
'
```

The function writes the units from inline definitions, reloads systemd, and enables the unit.

---

## File Layout

```
linux-server-bootstrap/
├── README.md
├── bootstrap.sh             # Main provisioning script
├── templates/
│   ├── app.service          # systemd service unit template
│   └── app.timer            # systemd timer unit template
├── tests/
│   └── bootstrap.test.sh    # Runs the functions with stub commands
└── .gitignore
```

---

## Extending the Script

- Open more ports with `EXTRA_UFW_RULES` in the CONFIG section, for example `80/tcp 443/tcp`
- Adjust the fail2ban ban time and threshold in `configure_fail2ban`
- Install additional packages in `install_base_packages`
- The `install_python_app_service` function works for any executable, not just Python

---

## Current limitations

- Password login gets turned off even when no SSH key was given. Set `SSH_PUBLIC_KEY` first or you can lock yourself out.
- It edits `sshd_config` and checks the syntax. On some Ubuntu cloud images, a file in `sshd_config.d` is read first and can keep password login on.
- Existing fail2ban and unattended-upgrades settings are left alone, so changes in the script do not reach a server that already has those files.
- The systemd units come from text inside `bootstrap.sh`. Editing the files in `templates/` changes nothing.

## What's next

- Stop before touching SSH when the service account has no usable key.
- Read back the live settings with `sshd -T` and fail if password login is still on.

## Skills Demonstrated

- Linux system administration (Ubuntu/Debian)
- Bash scripting: `set -euo pipefail`, functions, argument parsing, idempotency guards
- SSH hardening and key-based authentication
- UFW (Uncomplicated Firewall) configuration
- fail2ban intrusion prevention
- systemd service and timer unit authoring
- Security fundamentals: defense in depth, least-privilege, automated patching

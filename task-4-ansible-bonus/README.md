
# Task 4 (Bonus) – Ansible Basics Lab

## Project Overview

This project demonstrates basic Ansible automation using:
- One control machine running Ubuntu on WSL.
- One remote Linux target running Ubuntu 24.04 on WSL.
- SSH key-based authentication.
- One Ansible inventory and one playbook.

## Environment

- Control Node: Ubuntu WSL
- Ansible Core: 2.22.1
- Remote Target: Ubuntu 24.04 WSL
- Remote User: vagrant
- SSH Port: 2222
- Authentication: SSH key
- Privilege Escalation: sudo without password

## Files

- `ansible.cfg`: Ansible configuration.
- `inventory.ini`: Remote host connection settings.
- `basic_setup.yml`: Main automation playbook.
- `files/motd.txt`: MOTD message.
- `screenshots/local_test_ping_and_second_run.txt`: Execution evidence.

## Run

```bash
source .venv/bin/activate
export ANSIBLE_CONFIG="$PWD/ansible.cfg"

ansible all -m ping
ansible-playbook basic_setup.yml --syntax-check
ansible-playbook basic_setup.yml
ansible-playbook basic_setup.yml
```

## What the Playbook Does

1. Gathers system facts.
2. Displays hostname, OS, IP address and uptime.
3. Installs the `tree` package.
4. Creates `/tmp/ansible_lab`.
5. Copies `motd.txt` to the lab directory.
6. Copies the MOTD message to `/etc/motd`.
7. Collects service facts.
8. Detects and reports the SSH service status.

## Execution Results

- Ansible Ping: SUCCESS
- Syntax Check: SUCCESS
- First Playbook Run: `changed=4`, `failed=0`
- Second Playbook Run: `changed=0`, `failed=0`
- Idempotency: PASSED

See `screenshots/local_test_ping_and_second_run.txt` for execution evidence.

## Important Limitation

The practical test was performed against one remote Ubuntu WSL target.

The original requirement specifies two independent Linux VMs. This requirement has not been demonstrated in the current setup.


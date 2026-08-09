# Task 4 - Ansible Basics Lab

This lab uses one inventory and one idempotent playbook to configure two Linux
VMs, display facts, install a package, create a directory, copy a file, and check
the SSH service.

## Required lab images

Prepare two Linux VM images on a network reachable from the Ansible control
machine. Configure them exactly as follows:

| Inventory name | Required IPv4 address | SSH user |
| --- | --- | --- |
| `vm1` | `192.168.56.101` | `ansible` |
| `vm2` | `192.168.56.102` | `ansible` |

Each image needs:

- a running SSH server;
- Python 3 at `/usr/bin/python3`;
- an `ansible` user;
- the control machine's SSH public key in that user's `authorized_keys`;
- sudo access for the `ansible` user.

A VirtualBox host-only network such as `192.168.56.0/24` is suitable. The
control machine should be Linux or WSL with Ansible installed.

## Example Ubuntu VM preparation

Run the equivalent commands on both VM consoles before assigning their static
IP addresses:

```bash
sudo apt update
sudo apt install -y python3 openssh-server
sudo useradd -m -s /bin/bash ansible
sudo usermod -aG sudo ansible
sudo systemctl enable --now ssh
```

Configure safe lab sudo access according to your environment. For a disposable
private lab, a sudoers file can allow the `ansible` user to use sudo without an
interactive password. From the control machine, copy its SSH key to both VMs:

```bash
ssh-copy-id ansible@192.168.56.101
ssh-copy-id ansible@192.168.56.102
```

Verify ordinary SSH access before running Ansible:

```bash
ssh ansible@192.168.56.101
ssh ansible@192.168.56.102
```

## Install Ansible on the control machine

One simple option in Linux or WSL is:

```bash
python3 -m venv .ansible-venv
source .ansible-venv/bin/activate
python3 -m pip install ansible-core
```

## Run the lab

From `task-4-ansible-bonus`:

```bash
ansible all -i inventory.ini -m ping
ansible-playbook -i inventory.ini basic_setup.yml --syntax-check
ansible-playbook -i inventory.ini basic_setup.yml
ansible-playbook -i inventory.ini basic_setup.yml
```

The second playbook execution should report fewer changes, normally
`changed=0`, because the package, directory, and copied file already match the
declared state.

`expected-output.txt` shows the expected command-output format and is clearly
labeled as an example.

## What the playbook does

1. **Gather facts:** Ansible automatically collects OS, hostname, interface, and uptime information.
2. **Display facts:** Prints hostname, OS family, default IP, and uptime for each VM.
3. **Install package:** Uses the cross-platform `package` module to install `tree`.
4. **Create directory:** Ensures `/tmp/ansible_lab` exists with predictable permissions.
5. **Copy file:** Places `files/lab_message.txt` in the lab directory.
6. **Gather services:** Reads the services known by the VM's service manager.
7. **Check SSH:** Reports `sshd.service` or `ssh.service`, or explains that the image uses another name.

## Variables and customization

The package, target directory, and copied-file destination are variables near
the top of `basic_setup.yml`. Change them there rather than editing several
tasks. If a tester uses different VM addresses or SSH username, update only
`inventory.ini`.

## Troubleshooting

- `UNREACHABLE`: verify the VM IP, host-only/bridged networking, SSH service, and key access.
- `Permission denied`: confirm the public key is installed for the `ansible` user.
- `Missing sudo password`: configure permitted lab sudo access or provide the appropriate `--ask-become-pass` option.
- Python interpreter error: confirm `/usr/bin/python3` exists or update the inventory variable.
- Package not found: change `lab_package` to a package available for the chosen Linux distribution.


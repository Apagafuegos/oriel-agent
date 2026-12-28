# Oriel Local Broker Deployment (Mode 2 — Host Holder)

The broker holds vault secrets on the host and lets local agents use them through
placeholders. This directory contains unit files for the three supported platforms.

> **Security warning — read first.** This mode provides **Kernel-Isolated** security
> *only* when agents run as an unprivileged OS user (or inside an unprivileged container/VM)
> separate from `oriel-vault`. If an agent can escalate privileges (`sudo`, `docker`, `lxd`,
> `libvirt`, `wheel`, Windows `Administrators`) or shares a UID with the broker, it falls
> back to *CoT-blind only* because host root can inspect broker memory. `oriel doctor`
> detects these conditions automatically. On root-privileged agent machines use **Mode 1
> (Device + Phone Holder)** instead, or deploy on an isolated VM / SEV-SNP enclave box.

## Linux (systemd)

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin oriel-vault
sudo install -m 0755 oriel-broker /usr/local/bin/oriel-broker
sudo install -m 0644 docs/broker/oriel-broker.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now oriel-broker
```

Socket: `/run/oriel/broker.sock` (mode 0750, owned by `oriel-vault`). Add agent
users to the `oriel-vault` group only if they must connect.

### Non-sudo / unprivileged LXC

Inside an unprivileged LXC container the broker can run as a normal user without
root on the host:

```bash
mkdir -p ~/.oriel/run
oriel-broker --socket ~/.oriel/run/broker.sock
```

Point the agent at it with `ORIEL_BROKER_SOCKET=~/.oriel/run/broker.sock`.
Ensure the agent user differs from the broker user and has no sudo/docker/lxd.

## macOS (launchd)

```bash
sudo dscl . -create /Users/_oriel
sudo dscl . -create /Users/_oriel UserShell /usr/bin/false
sudo dscl . -create /Users/_oriel UniqueID 501
sudo mkdir -p /var/log/oriel /var/run/oriel
sudo chown _oriel /var/log/oriel /var/run/oriel
sudo install -m 0755 oriel-broker /usr/local/bin/oriel-broker
sudo install -m 0644 docs/broker/com.oriel.broker.plist /Library/LaunchDaemons/
sudo launchctl load -w /Library/LaunchDaemons/com.oriel.broker.plist
```

Socket: `/var/run/oriel/broker.sock`.

## Windows (Service)

```powershell
# Elevated PowerShell
.\docs\broker\install-windows-service.ps1
```

Named Pipe: `\\.\pipe\oriel-broker`, run as `NT SERVICE\OrielBroker`.
Agents must run as standard non-Administrator users.

## Verifying isolation

```bash
oriel doctor            # audit current user
oriel doctor --broker-uid $(id -u oriel-vault)
```

`KernelIsolated` means the agent user is unprivileged and separate from the
broker. `CotBlindOnly` means the host is compromised from the agent's viewpoint:
move to Mode 1 (Device + Phone Holder) or an isolated/SEV-SNP enclave.

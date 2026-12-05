# Honeynet Log Collector

## Overview

The log collector is an Ubuntu 24.04 EC2 instance in the private logging subnet of the Honeynet-VPC. It receives events forwarded from the honeypot machines over rsyslog (TCP port `514`) and stores them as log files on the collector. A Streamlit dashboard on the collector provides a view of the collected honeypot activity.

This directory contains the rsyslog configuration files for the collector and the documentation for setting it up.

## Architecture

| Component | Value |
|---|---|
| AWS VPC | `Honeynet-VPC` |
| VPC CIDR | `10.0.0.0/16` |
| DMZ subnet | `Honeynet-DMZ-Honeypots` (`10.0.0.0/24`) |
| Private logging subnet | `Honeynet-Private-Logging` (`10.0.1.0/24`) |
| Collector | Ubuntu 24.04 EC2 instance |
| Collector private IP | `10.0.1.242` |
| Collector public IP | None |
| Log forwarding | rsyslog over TCP port `514` |

The honeypots run in the DMZ subnet and forward their logs to the collector at `10.0.1.242` on TCP port `514`. The collector has no public IP address and is reachable only through the approved SSH connection.

## Configuration Files

The following rsyslog configuration files belong in `/etc/rsyslog.d/` on the collector:

| File | Purpose |
|---|---|
| `10-listener.conf` | Enables the rsyslog TCP listener on port `514`. |
| `20-honeypot.conf` | Routes incoming Cowrie logs to `/var/log/honeypot/cowrie.json`. |
| `21-opencanary.conf` | Configuration for OpenCanary log collection. |

## Log Locations

| Source | Path on the collector |
|---|---|
| Cowrie | `/var/log/honeypot/cowrie.json` |
| OpenCanary | `/var/log/honeypot/opencanary.json` |

> **Note:** Cowrie log forwarding has been tested successfully. OpenCanary forwarding has **not** been independently verified. See [Verification Status](#verification-status).

## Setup

### 1. Launch the instance

Launch an Ubuntu 24.04 EC2 instance in the `Honeynet-Private-Logging` subnet (`10.0.1.0/24`). Do not assign a public IP address to the instance.

### 2. Restrict security group access

Attach a security group that allows inbound access only from authorized sources. At a minimum, this means:

- Allow TCP port `514` only from the honeypot machines that forward logs.
- Allow SSH only from the approved access path.

Do not open the collector to `0.0.0.0/0`. Document the exact rules you apply in your own project records.

### 3. Access the collector

Connect to the collector through the approved SSH connection. The collector has no public IP, so it cannot be reached directly from the internet.

### 4. Copy the rsyslog configuration files

Copy the three configuration files into `/etc/rsyslog.d/` on the collector:

- `10-listener.conf`
- `20-honeypot.conf`
- `21-opencanary.conf`

### 5. Create the log directory

```bash
sudo mkdir -p /var/log/honeypot
sudo chown syslog:adm /var/log/honeypot
```

### 6. Validate and restart rsyslog

```bash
sudo rsyslogd -N1
sudo systemctl restart rsyslog
```

The `rsyslogd -N1` command checks the configuration syntax. Fix any reported errors before restarting the service.

## Dashboard

A Streamlit dashboard runs on the collector and provides a centralized view of collected honeypot activity.

![Honeynet Dashboard Overview](../docs/honeynet-dashboard-overview.png)

- The dashboard listens on `127.0.0.1:8501`.
- It is accessed through an SSH tunnel.
- Port `8501` must not be exposed publicly.

Example tunnel command (replace the placeholders with your own values):

```bash
ssh -i <path-to-private-key> -L 8501:127.0.0.1:8501 <user>@<collector-or-approved-access-host>
```

Then open `http://127.0.0.1:8501` in a browser on your local machine.

See [DASHBOARD.md](DASHBOARD.md) for startup instructions, SSH tunnel access, features, troubleshooting, and additional screenshots.

## Security

- Never expose the private collector directly to the internet.
- The collector stays in the private subnet with no public IP address.
- Restrict security group rules to authorized sources only.
- The dashboard binds to `127.0.0.1` and is reached only through an SSH tunnel. Do not expose port `8501` publicly.
- Never commit AWS credentials, private SSH keys, or raw honeypot logs to the repository.

## Verification Status

| Item | Status |
|---|---|
| Cowrie log forwarding to `/var/log/honeypot/cowrie.json` | Tested successfully |
| OpenCanary log forwarding to `/var/log/honeypot/opencanary.json` | **Not independently verified** |

OpenCanary forwarding should not be considered working until it has been independently verified. Suggested checks once testing is done:

- Confirm that rsyslog is listening on TCP port `514`.
- Generate a test event from the OpenCanary host.
- Confirm that the event appears in `/var/log/honeypot/opencanary.json`.

Update this section with the result and date once the check is completed.
# AWS Honeynet Project

A cloud-based honeynet built on AWS to observe and analyze attacker activity through intentionally vulnerable services. The project uses Cowrie and OpenCanary honeypots to capture activity, forwards logs to a centralized collector, and displays events through a Streamlit dashboard.

## Team

- **Networking (VPC, subnets, security groups):** Bachir
- **Honeypots (Cowrie, OpenCanary, bait files):** Allison
- **Logging and analysis:** Seth

## Architecture

The honeynet is deployed within an AWS VPC with separate network zones for exposed honeypots and private log collection.

- **VPC:** `Honeynet-VPC` (`10.0.0.0/16`)
- **DMZ subnet:** `Honeynet-DMZ-Honeypots` (`10.0.0.0/24`) – Hosts intentionally vulnerable honeypot services.
- **Private subnet:** `Honeynet-Private-Logging` (`10.0.1.0/24`) – Hosts the centralized log collector.
- **Log forwarding:** Cowrie and OpenCanary forward events to the collector over TCP port `514`.
- **Isolation:** Security groups and routing rules separate the exposed honeypots from the private logging environment.

![AWS Honeynet Architecture](docs/aws-honeynet-architecture.svg)

## Repository Structure

- `network/` – AWS network configuration and documentation
- `honeypot/` – Honeypot installation scripts and configuration
- `collector/` – Log collection, dashboard, and documentation
- `attacks/` – Simulated attack and testing documentation
- `docs/` – Architecture diagrams and project documentation

## Log Collector Dashboard

The project includes a centralized Streamlit dashboard for monitoring activity collected from Cowrie and OpenCanary.

**Dashboard features:**
- Honeypot activity metrics
- Captured credential attempts
- Live activity feed
- SSH and service activity monitoring

The dashboard runs on the private AWS log collector and is accessed securely through an SSH tunnel.

See [Dashboard Documentation](collector/DASHBOARD.md) for setup, startup, testing, and troubleshooting instructions.

## Safety

- All bait data, including usernames, passwords, and salary records, is fictional.
- AWS credentials, private keys, and sensitive logs must never be committed to the repository.

# Honeynet Project
Unix class final project: an AWS-based honeynet that lures attackers
to intentionally vulnerable fake servers so we can study their tactics.

## Team
- Networking (VPC, subnets, security groups): Bachir
- Honeypots (Cowrie, OpenCanary, bait files): Allison
- Logging and analysis: Seth

## Architecture
- **VPC:** `Honeynet-VPC` – Our private network in AWS (`10.0.0.0/16`).
- **DMZ subnet:** `Honeynet-DMZ-Honeypots` (`10.0.0.0/24`) – A separate network zone for our intentionally vulnerable honeypot servers. The DMZ is designed to contain systems that may be exposed to attackers and limit their access to our other resources.
- **Private subnet:** `Honeynet-Private-Logging` (`10.0.1.0/24`) – Where the log collector will be deployed, separate from the exposed honeypots.
- Honeypots will forward their logs to the collector. Security groups and routing rules will restrict communication and help isolate the honeypots if compromised.

![AWS Honeynet Architecture](docs/aws-honeynet-architecture.svg)

## Repo layout
- `network/`: AWS network setup notes and scripts
- `honeypot/`: honeypot install scripts, configs, and bait files
- `collector/`: log collection and analysis scripts
- `attacks/`: simulated attacks for testing
- `docs/`: diagrams and the final report

## Safety notes
- All bait data (salaries, passwords) is fake. No real data is used anywhere.
- Never commit `.pem` keys or AWS credentials. The `.gitignore` blocks common ones, but check `git status` before committing.

## Log Collector Dashboard

## Log Collector Dashboard

The project includes a centralized Streamlit dashboard for viewing activity collected from Cowrie and OpenCanary.

Dashboard features include:
- Honeypot activity metrics.
- Captured credential attempts.
- Live activity feed.
- SSH and service activity monitoring.

The dashboard runs on the private AWS log collector and is accessed securely through an SSH tunnel.

See [Dashboard Documentation](collector/DASHBOARD.md) for setup, startup, testing, and troubleshooting instructions.

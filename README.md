# Honeynet Project
Unix class final project: an AWS-based honeynet that lures attackers
to intentionally vulnerable fake servers so we can study their tactics.

## Team
- Networking (VPC, subnets, security groups): Bachir
- Honeypots (Cowrie, OpenCanary, bait files): Allison
- Logging and analysis: Seth

## Architecture
- **VPC:** `Honeynet-VPC`, our private network in AWS
- **DMZ subnet** (`Honeynet-DMZ-Honeypots`): the honeypot servers
- **Private subnet** (`Honeynet-Private-Logging`): the log collector
- Honeypots send their logs to the collector, and are not allowed to reach anything else

## Repo layout
- `network/`: AWS network setup notes and scripts
- `honeypot/`: honeypot install scripts, configs, and bait files
- `collector/`: log collection and analysis scripts
- `attacks/`: simulated attacks for testing
- `docs/`: diagrams and the final report

## Safety notes
- All bait data (salaries, passwords) is fake. No real data is used anywhere.
- Never commit `.pem` keys or AWS credentials. The `.gitignore` blocks common ones, but check `git status` before committing.

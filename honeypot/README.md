Honeypot setup: Cowrie and OpenCanary install scripts, configs, and bait files.
# Honeypot

Cowrie, an SSH honeypot that logs attacker logins and commands.

## Files
- `install-cowrie.sh`: installs and starts Cowrie on a fresh Ubuntu 24.04 instance

## Usage
1. Launch an Ubuntu 24.04 instance (`t3.micro` or `t3.small`).
2. Copy the script to it and run `bash install-cowrie.sh`.
3. Cowrie's fake SSH listens on port 2222.
4. Logs: `/home/cowrie/cowrie/var/log/cowrie/` (`cowrie.json` is the one for parsing).

## Notes
- The instance needs outbound internet during the install.
- Save the script with LF line endings (Windows editors default to CRLF, which breaks it on Linux).

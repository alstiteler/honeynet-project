# Log collector

An Ubuntu instance in the private subnet that receives Cowrie's logs
from the honeypot and stores them in one file.

## Files

- `10-listener.conf`: turns on rsyslog's TCP listener on port 514
- `20-honeypot.conf`: files incoming Cowrie logs in `/var/log/honeypot/cowrie.json`

Both belong in `/etc/rsyslog.d/` on the collector.

## Setup

1. Launch an Ubuntu 24.04 instance (`t3.micro`) in `Honeynet-Private-Logging`
   with no public IP. Its security group allows SSH (22) and TCP 514 only from
   the DMZ range, `10.0.0.0/24`.
2. Reach it by jumping through the honeypot (`ProxyJump` in your SSH config).
3. Copy the two files into `/etc/rsyslog.d/`.
4. Create the log folder so rsyslog (which runs as `syslog`) can write to it:
   `sudo mkdir -p /var/log/honeypot && sudo chown syslog:adm /var/log/honeypot`
5. Check the config, then restart: `sudo rsyslogd -N1` and
   `sudo systemctl restart rsyslog`.

## Where the logs end up

`/var/log/honeypot/cowrie.json` has one JSON line per Cowrie event, in the
same format Cowrie writes.

## Notes

- This subnet has no internet access, so nothing can be installed. rsyslog
  comes with Ubuntu.
- The honeypot side (the forwarding rule and the AppArmor override that lets
  rsyslog read Cowrie's log) is in `honeypot/log-forwarding/`.

# Honeypot

Cowrie, an SSH honeypot that pretends to be an HR file server and logs
attacker logins and commands.

## Files

- `install-cowrie.sh`: installs Cowrie on a fresh Ubuntu 24.04 instance, applies our config, and starts it
- `cowrie-config/`: our customizations, copied into Cowrie's `etc/` folder by the script
  - `cowrie.cfg`: sets the fake hostname (`hr-fileserver`) and points Cowrie at our custom filesystem
  - `custom-fs.pickle`: the fake filesystem, with bait entries added using Cowrie's `fsctl` tool
  - `bait/root/`: contents of the bait files (`salaries.csv`, `passwords.txt`), loaded into the pickle with `fsctl`'s `embed` command

All bait data is made up. None of the names, salaries, or passwords are real.

## Usage

1. Launch an Ubuntu 24.04 instance (`t3.micro` or `t3.small`) in the DMZ subnet.
2. Copy the whole `honeypot` folder to it (the script needs `cowrie-config/` next to it):
   `scp -r -i <your-key>.pem honeypot ubuntu@<instance-ip>:~`
3. Log in and run `bash honeypot/install-cowrie.sh`.
4. Cowrie's fake SSH listens on port 2222.
5. Logs: `/home/cowrie/cowrie/var/log/cowrie/` (`cowrie.json` is the one for parsing).

## Notes

- The instance needs outbound internet during the install.
- Cowrie does not start by itself after the instance reboots. Log in, run
  `sudo su - cowrie`, then `cd cowrie`, `source cowrie-env/bin/activate`, and `cowrie start`.
- Save the script with LF line endings (Windows editors default to CRLF, which breaks it on Linux).
- The updated script (config copy plus start) has not yet been tested on a fresh instance.

## OpenCanary (fake web portal and FTP)

OpenCanary runs on the same honeypot instance as Cowrie. It fakes other services (a web login page on port 80 and an FTP server on port 21) so we can log attackers who probe more than SSH. The fake logins from `passwords.txt` are meant to be tried here.

### Files

- `opencanary/opencanary.conf`: turns on the fake web portal and FTP, names the device `hr-portal`
- `log-forwarding/31-opencanary-forward.conf`: sends the OpenCanary log to the collector
- `log-forwarding/usr.sbin.rsyslogd`: AppArmor override so rsyslog can read the Cowrie and OpenCanary logs
- `../collector/21-opencanary.conf`: collector rule that saves OpenCanary logs

### Setup (on the honeypot)

1. `sudo apt install -y python3-venv python3-dev build-essential libssl-dev libffi-dev`
2. `python3 -m venv ~/opencanary-env && source ~/opencanary-env/bin/activate && pip install opencanary`
3. `sudo mkdir -p /etc/opencanaryd && sudo cp honeypot/opencanary/opencanary.conf /etc/opencanaryd/`
4. `sudo env PATH=$PATH opencanaryd --start` (needs sudo because ports 21 and 80 are privileged)
5. Forwarding: copy `31-opencanary-forward.conf` to `/etc/rsyslog.d/`, copy `usr.sbin.rsyslogd` to `/etc/apparmor.d/local/`, then run `sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.rsyslogd` and `sudo systemctl restart rsyslog`.
6. On the collector: copy `collector/21-opencanary.conf` to `/etc/rsyslog.d/` and restart rsyslog.

### Notes

- The honeypot security group must allow ports 80 and 21 (currently My IP only).
- Log on the honeypot: `/var/tmp/opencanary.log`. Log on the collector: `/var/log/honeypot/opencanary.json`.
- These steps were run by hand and verified end to end, but this exact write-up has not been tested on a fresh instance.
- OpenCanary does not restart automatically after a reboot.

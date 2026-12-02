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

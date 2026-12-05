# Honeypot Log Collector Dashboard

## Overview

The Log Collector Dashboard is a Streamlit application running on the private AWS log collector. It provides a central view of activity recorded by Cowrie and OpenCanary.

The dashboard reads these JSON log files:

- `/var/log/honeypot/cowrie.json`
- `/var/log/honeypot/opencanary.json`

## Dashboard Features

- Summary metrics for honeypot activity.
- Captured credential attempts.
- Live activity feed showing recorded events and commands.
- Cowrie SSH activity.
- OpenCanary service activity.
- Event filtering and raw event inspection.

## Starting the Dashboard

1. Connect to the collector:
   `ssh collector`

2. Start Streamlit:

   ```bash
   cd ~/honeynet-dashboard
   PYTHONPATH=~/honeynet-dashboard/packages python3 -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501 --global.developmentMode=false
   ```

3. Keep that terminal open.

## Accessing the Dashboard

Open a second Mac Terminal window and run:

`ssh -L 8501:127.0.0.1:8501 collector`

Keep the SSH tunnel open and visit:

`http://localhost:8501`

## Testing Cowrie Activity

Connect to the honeypot using its public IP:

`ssh -p 2222 root@HONEYPOT_PUBLIC_IP`

Use a fake password for testing.

## Troubleshooting

Check whether Streamlit is running:

`ps aux | grep '[s]treamlit'`

Check the dashboard:

`curl -I http://127.0.0.1:8501`

Monitor the Cowrie log:

`sudo tail -f /var/log/honeypot/cowrie.json`

## Security Notes

- The dashboard binds to `127.0.0.1`, not a public network interface.
- Access is provided through an SSH tunnel.
- Do not expose port 8501 publicly.
- All test credentials and bait data must be fake.
- Never commit AWS credentials, private SSH keys, or raw honeypot logs.

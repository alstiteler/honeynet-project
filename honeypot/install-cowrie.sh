#!/bin/bash
# install-cowrie.sh: turns a fresh Ubuntu 24.04 instance into a Cowrie honeypot.
# Run as the default ubuntu user: bash install-cowrie.sh
set -e

# 1. System packages Cowrie needs
sudo apt update
sudo apt install -y git python3-venv python3-pip libssl-dev libffi-dev \
  build-essential libpython3-dev authbind

# 2. Dedicated unprivileged user (skipped if it already exists)
id cowrie &>/dev/null || sudo adduser --disabled-password --gecos "" cowrie

# 3. Everything below runs as the cowrie user, not root
sudo -u cowrie bash <<'EOF'
set -e
cd /home/cowrie
[ -d cowrie ] || git clone https://github.com/cowrie/cowrie
cd cowrie
[ -d cowrie-env ] || python3 -m venv cowrie-env
source cowrie-env/bin/activate
python -m pip install --upgrade pip
python -m pip install --upgrade -r requirements.txt
python -m pip install -e .
cowrie start
cowrie status
EOF

echo "Cowrie installed. Fake SSH is listening on port 2222."
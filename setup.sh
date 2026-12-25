#!/usr/bin/env bash
# Prepares Ubuntu (in WSL2 or on a real machine) for flowsentry. Run as root, inside this folder.
set -euo pipefail
cd "$(dirname "$0")"
case "$PWD" in /mnt/*) echo "Copy this folder into the Linux file system first, for example: cp -r . ~/flowsentry"; exit 1;; esac
# iperf3 would otherwise stop the installation with a question on a hidden screen.
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq clang gcc make libbpf-dev linux-libc-dev iproute2 iputils-ping ethtool curl tcpdump iperf3 python3-venv >/dev/null
python3 -m venv .venv
.venv/bin/pip install -q numpy scikit-learn==1.10.0 matplotlib pytest
sed -i 's/\r$//' *.sh
chmod +x *.sh
make
# The tests load the program into the kernel, so passing them means that this machine can run it.
.venv/bin/python -m pytest -q tests
echo "ready. Next: source .venv/bin/activate"

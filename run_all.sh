#!/usr/bin/env bash
# Repeats every measurement in the README, in about 30 minutes. Run as root. The raw recordings of
# the public dataset must be in data/cic2018 (python3 -m sentry.dataset), or data/cic.npz must exist.
set -euo pipefail
cd "$(dirname "$0")"
make -s
[ -d data/cic2018 ] && python3 -m sentry.data cic data/cic2018 data/cic.npz
./testbed.sh up
python3 -m sentry.live calm --seed 3 --out data/testbed-calm.npz
python3 -m sentry.live capture --seed 1 --out data/testbed-1.npz
python3 -m sentry.live capture --seed 2 --out data/testbed-2.npz
python3 -m sentry.live train
python3 -m sentry.offline
python3 -m sentry.shortcuts
python3 -m sentry.bench
python3 -m sentry.live defend
python3 -m sentry.live adapt
python3 -m sentry.live compare
python3 -m sentry.demo

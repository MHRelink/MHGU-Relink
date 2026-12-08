#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only

# Start two federated v3 Python hub servers on this machine and wait for Ctrl-C.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
work=$(mktemp -d)
pids=

cleanup() {
  trap - INT TERM EXIT
  [ -n "$pids" ] && kill $pids 2>/dev/null || true
  wait $pids 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup INT TERM EXIT

cd "$root"
# Demo only: '*' accepts any valid identity. In production list the peer ids.
python3 -m mhgu_hub -addr 127.0.0.1:39510 -control-addr 127.0.0.1:39514 -web 127.0.0.1:39511 \
  -identity "$work/a.identity" -federation-state "$work/a.federation" \
  -federation-name A -federation-allow '*' \
  -federate '127.0.0.1:39520,,B,127.0.0.1:39524' &
pids="$!"
sleep 0.5
python3 -m mhgu_hub -addr 127.0.0.1:39520 -control-addr 127.0.0.1:39524 -web 127.0.0.1:39521 \
  -identity "$work/b.identity" -federation-state "$work/b.federation" \
  -federation-name B -federation-allow '*' \
  -federate '127.0.0.1:39510,,A,127.0.0.1:39514' &
pids="$pids $!"

echo
echo "A: game 127.0.0.1:39510  control 127.0.0.1:39514  web http://127.0.0.1:39511"
echo "B: game 127.0.0.1:39520  control 127.0.0.1:39524  web http://127.0.0.1:39521"
echo "Ctrl-C stops both."
wait

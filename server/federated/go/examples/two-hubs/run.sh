#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only

# Start two federated Go hub servers on this machine and wait for Ctrl-C.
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
go build -o "$work/mhgu-hub-go" .

# A first, then B points at A; both use the same v1 token.
"$work/mhgu-hub-go" -addr 127.0.0.1:39510 -web 127.0.0.1:39511 \
  -identity "$work/a.identity" -federation-state "$work/a.federation" \
  -federation-token demo-token -federation-name A \
  -federate '127.0.0.1:39520,demo-token,B' &
pids="$!"
sleep 0.5
"$work/mhgu-hub-go" -addr 127.0.0.1:39520 -web 127.0.0.1:39521 \
  -identity "$work/b.identity" -federation-state "$work/b.federation" \
  -federation-token demo-token -federation-name B \
  -federate '127.0.0.1:39510,demo-token,A' &
pids="$pids $!"

echo
echo "A: game 127.0.0.1:39510  web http://127.0.0.1:39511"
echo "B: game 127.0.0.1:39520  web http://127.0.0.1:39521"
echo "Ctrl-C stops both."
wait

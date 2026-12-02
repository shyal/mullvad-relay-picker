#!/bin/sh
# The part of tests/container.sh that runs in the container.
#
# The program uses the key of the Mullvad daemon here, because the account has
# no slot for a second device. That gives two effects that do not occur on the
# host, where the program has its own key:
# - A test of the current relay stops the tunnel of the daemon for some seconds.
# - For about 27 s after the program tested a relay, the daemon cannot connect
#   to that relay (boringtun timestamps are 27 s ahead of the kernel's).
# The daemon recovers from the two by itself. `exits_through` waits for that.
set -eu
SLOW=sg-sin-wg-101
VPN=/target/release/mullvad-relay-picker
fail() { echo "FAIL: $1"; exit 1; }
selected() { mullvad relay get | grep -oE '[a-z]{2}-[a-z]{3}-wg-[0-9]+' | head -1; }
# True when the traffic of the container leaves through relay $1.
exits_through() {
  i=0
  while [ $i -lt 15 ]; do
    exit_relay=$(curl -s --max-time 5 https://am.i.mullvad.net/json | jq -r '.mullvad_exit_ip_hostname // empty' || true)
    [ "$exit_relay" = "$1" ] && return 0
    i=$((i + 1)); sleep 1
  done
  return 1
}

mullvad-daemon > /var/log/mullvad-daemon.log 2>&1 &
i=0; until mullvad status > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt 20 ] || fail "the daemon did not start"; sleep 1; done
mullvad account login "$MULLVAD_ACCOUNT" > /dev/null 2>&1 || fail "login (the account needs one free device slot)"
mullvad auto-connect set off > /dev/null
mullvad lan set allow > /dev/null
i=0; until [ -s /var/cache/mullvad-vpn/relays.json ]; do i=$((i + 1)); [ $i -lt 30 ] || fail "no relay list"; sleep 1; done
# cargo test parses a saved `mullvad relay get` for each version of Mullvad it
# was checked against (tests/fixtures/mullvad-relay-get). The image has the
# stable release of Mullvad that was current when the image was built, since
# docker build reuses the cached image unless it is given --no-cache. This is
# checked before the steps, because a new format can make the first of them
# fail, and the output printed here is what a new fixture starts from. Only
# the file's existence is checked, since its contents depend on the relay
# settings it was taken with.
version=$(mullvad --version | awk '{print $2}')
[ -n "$version" ] || fail "mullvad --version gives no version"
missing=
if [ ! -f "/src/tests/fixtures/mullvad-relay-get/$version.txt" ]; then
  missing="no relay get fixture for mullvad-cli $version: add tests/fixtures/mullvad-relay-get/$version.txt, see docs/development.md"
  echo "the output of mullvad relay get here, from mullvad-cli $version:"
  mullvad relay get || true
  echo "$missing"
  # A step that fails gives this hint again after its error, and if they all
  # pass, the end of the script fails on it.
  trap '[ $? -eq 0 ] || echo "$missing"' EXIT
fi
# A new key reaches the relays one after the other. Before that, a relay gives
# no handshake. The network of a new container also drops connects at first.
echo "wait 120 s: the new key must reach the relays"
sleep 120
jq '{private_key: .logged_in.device.wg_data.private_key,
     address: (.logged_in.device.wg_data.addresses.ipv4_address | split("/")[0]),
     name: .logged_in.device.name}' /etc/mullvad-vpn/device.json > /root/key.json
cd /src && cargo build --release 2>&1 | tail -1

echo "== 1. VPN off: scan selects a relay"
$VPN scan --relays 4
[ -n "$(selected)" ] || fail "no relay is selected"

echo "== 2. VPN on: test measures the current relay around the tunnel"
mullvad relay set location $SLOW > /dev/null
mullvad connect --wait > /dev/null
exits_through $SLOW || fail "the VPN of the container does not work"
out=$($VPN test); echo "$out"
echo "$out" | grep -q "^$SLOW " || fail "no row for the current relay"
exits_through $SLOW || fail "the VPN stopped after the test"

echo "== 3. VPN on: scan --dry-run changes nothing"
out=$($VPN scan --relays 4 --dry-run); echo "$out"
echo "$out" | grep -q "^direct" && fail "the direct line was tested with the VPN on"
echo "$out" | grep -q "^$SLOW " || fail "the current relay was not tested"
[ "$(selected)" = "$SLOW" ] || fail "--dry-run changed the relay"

echo "== 4. VPN on: scan changes Mullvad to a faster relay"
# Mullvad has Singapore only now: all countries, so there are faster relays.
$VPN scan --relays 4 all
new=$(selected)
[ "$new" != "$SLOW" ] || fail "scan did not leave the slow relay"
exits_through "$new" || fail "the traffic does not leave through $new"
echo "the traffic leaves through $new"

echo "== 5. VPN on: watch changes Mullvad from a slow relay to a faster one"
mullvad relay set location $SLOW > /dev/null
exits_through $SLOW || fail "cannot go back to the slow relay"
$VPN watch --interval 10 --countries all > /tmp/watch.log 2>&1 &
watch_pid=$!
i=0; until grep -q "uses it now" /tmp/watch.log; do i=$((i + 1)); [ $i -lt 100 ] || break; sleep 3; done
kill $watch_pid 2> /dev/null || true
cat /tmp/watch.log
grep -q "uses it now" /tmp/watch.log || fail "watch made no change in 5 minutes"
new=$(selected)
[ "$new" != "$SLOW" ] || fail "watch did not leave the slow relay"
exits_through "$new" || fail "the traffic does not leave through $new"
echo "the traffic leaves through $new"

if [ -n "$missing" ]; then
  trap - EXIT
  fail "$missing"
fi
echo "PASS"

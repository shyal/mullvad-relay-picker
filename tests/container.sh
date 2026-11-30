#!/bin/sh
# Tests the program against a real Mullvad daemon in a Linux container.
# The Mullvad app and the network of this computer are not changed.
#
# Needs Docker, and one free device slot on the Mullvad account: the Mullvad
# in the container logs in as a new device and removes that device at the end.
set -eu
cd "$(dirname "$0")/.."
ACCOUNT=${MULLVAD_ACCOUNT:-$(mullvad account get | grep -oE '[0-9]{16}' | head -1)}
docker build -q -t vpn-test container > /dev/null
docker rm -f vpn-test > /dev/null 2>&1 || true
# --cgroupns=host: the split tunnel of Mullvad for Linux needs the net_cls cgroup.
docker run -d --name vpn-test --privileged --cgroupns=host \
  -v "$PWD":/src -v vpn-target:/target -v vpn-cargo:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/target -e MULLVAD_RELAY_PICKER_KEY=/root/key.json -e MULLVAD_ACCOUNT="$ACCOUNT" \
  vpn-test sleep infinity > /dev/null
status=0
docker exec vpn-test sh /src/tests/in-container.sh || status=$?
# Remove the device of the container from the account. The logout in the
# container does not always remove it, so the host checks.
device=$(docker exec vpn-test jq -r .name /root/key.json 2> /dev/null || true)
docker exec vpn-test sh -c 'mullvad disconnect --wait > /dev/null 2>&1; mullvad account logout' > /dev/null 2>&1 || true
docker rm -f vpn-test > /dev/null
if [ -n "$device" ] && mullvad account list-devices | grep -qi "^$device\$"; then
  mullvad account revoke-device "$device" > /dev/null
fi
echo "device \"$device\" is removed from the account"
exit $status

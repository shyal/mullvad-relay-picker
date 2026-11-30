#!/bin/sh
# One time, with your password: let this user restart the Mullvad daemon with
# no password. Then tests/macos.sh can restart a daemon that hangs, with no
# person at the computer.
#
# The rule permits three commands and no other:
# - restart the Mullvad daemon
# - stop and continue the Mullvad daemon, for the `hang` part of tests/macos.sh
set -eu
user=$(id -un)
tmp=$(mktemp)
cat > "$tmp" <<RULE
$user ALL=(root) NOPASSWD: /bin/launchctl kickstart -k system/net.mullvad.daemon
$user ALL=(root) NOPASSWD: /usr/bin/pkill -STOP -x mullvad-daemon
$user ALL=(root) NOPASSWD: /usr/bin/pkill -CONT -x mullvad-daemon
RULE
visudo -cf "$tmp"
sudo install -m 440 -o root -g wheel "$tmp" /etc/sudoers.d/mullvad-daemon-restart
rm -f "$tmp"
echo "installed: /etc/sudoers.d/mullvad-daemon-restart"

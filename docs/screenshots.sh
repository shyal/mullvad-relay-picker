#!/bin/sh
# Makes the pictures of the history page and of the menu bar item for the README:
#   docs/screenshot-dashboard.png, docs/screenshot-widget.png
#
# The pictures show synthetic data (docs/demo-data.py: a user in Singapore), not
# the history of this computer. The script reads no history and changes no setting.
# It needs macOS, python3, cargo, swiftc, and Chrome, Chromium, Brave or Edge.
#
# The pictures are drawn at a fixed time (NOW, Unix time) in the time zone of
# Singapore, so two runs draw the same pictures. A picture in docs/ is replaced
# only when the new one differs from it.
set -eu
cd "$(dirname "$0")/.."
port=${PORT:-8799}
# Tuesday 1 December 2026, 12:03 in Singapore.
NOW=${NOW:-1796097780}
export TZ=Asia/Singapore

# Puts the picture $1 in docs/ as $2 if it differs from the one there.
update() {
    if cmp -s "$1" "$2"; then
        echo "unchanged: $2"
    else
        mv "$1" "$2"
        echo "changed: $2"
    fi
}

browser=
for app in "Google Chrome" "Chromium" "Brave Browser" "Microsoft Edge"; do
    if [ -x "/Applications/$app.app/Contents/MacOS/$app" ]; then
        browser="/Applications/$app.app/Contents/MacOS/$app"
        break
    fi
done
[ -n "$browser" ] || { echo "no Chrome, Chromium, Brave or Edge in /Applications" >&2; exit 1; }

# A small server gives the page and the synthetic data, as `mullvad-relay-picker ui` does.
site=$(mktemp -d)
server=
trap '[ -z "$server" ] || { kill "$server" && wait "$server"; } 2>/dev/null; rm -rf "$site"' EXIT
# The page gets the time NOW: a script before its own sets Date.now.
sed "s|^<script>\$|<script>Date.now = () => $NOW * 1000;</script>\\
<script>|" src/ui.html > "$site/index.html"
grep -q "^<script>Date.now = " "$site/index.html" || { echo "src/ui.html has no line <script>" >&2; exit 1; }
# The app, with the program in it. The program adds to the data what it works
# out from the history, as `ui` does (the hidden command `fill-data`).
sh widget/build.sh --no-install >/dev/null
bin=widget/build/MullvadRelayPicker.app/Contents/MacOS
DEMO_NOW=$NOW python3 docs/demo-data.py | "$bin/mullvad-relay-picker" fill-data > "$site/data.json"
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$site" >/dev/null 2>&1 &
server=$!
tries=0
until curl -s -o /dev/null "http://127.0.0.1:$port/data.json"; do
    tries=$((tries + 1))
    [ "$tries" -lt 50 ] || { echo "the server on port $port did not start" >&2; exit 1; }
    sleep 0.1
done

# The menu bar item: its own snapshot mode draws it with its menu open, in the
# top right corner of an invented desktop. The countries are the ones that the
# user of the demo data checked in the menu.
"$bin/MullvadRelayPicker" --data "http://127.0.0.1:$port/data.json" \
    --snapshot "$site" --countries sg,my,id --now "$NOW"
update "$site/widget.png" docs/screenshot-widget.png

# The history page: a browser with no window and a new, empty profile.
"$browser" --headless=new --user-data-dir="$site/profile" --no-first-run --hide-scrollbars \
    --force-device-scale-factor=2 --window-size=1112,2420 --virtual-time-budget=5000 \
    --screenshot="$site/dashboard.png" "http://127.0.0.1:$port/?theme=dark" >/dev/null 2>&1
update "$site/dashboard.png" docs/screenshot-dashboard.png

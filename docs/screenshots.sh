#!/bin/sh
# Makes the pictures of the history page and of the menu bar item for the README:
#   docs/screenshot-dashboard.png, docs/screenshot-widget.png
#
# The pictures show synthetic data (docs/demo-data.py: a user in Singapore), not
# the history of this computer. The script reads no history and changes no setting.
# It needs macOS, python3, swiftc, and Chrome, Chromium, Brave or Edge.
set -eu
cd "$(dirname "$0")/.."
port=${PORT:-8799}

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
cp src/ui.html "$site/index.html"
python3 docs/demo-data.py > "$site/data.json"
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
sh widget/build.sh >/dev/null
widget/build/MullvadRelayPicker.app/Contents/MacOS/MullvadRelayPicker --data "http://127.0.0.1:$port/data.json" \
    --snapshot "$site" --countries sg,my,id
mv "$site/widget.png" docs/screenshot-widget.png

# The history page: a browser with no window and a new, empty profile.
"$browser" --headless=new --user-data-dir="$site/profile" --no-first-run --hide-scrollbars \
    --force-device-scale-factor=2 --window-size=1112,2420 --virtual-time-budget=5000 \
    --screenshot="$site/dashboard.png" "http://127.0.0.1:$port/?theme=dark" >/dev/null 2>&1
mv "$site/dashboard.png" docs/screenshot-dashboard.png

ls -l docs/screenshot-*.png

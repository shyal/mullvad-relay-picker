![A world map of dots with relay nodes. Curved test lines go from one node to eight relays, and one amber line goes to the picked relay.](docs/header.png)

# mullvad-relay-picker

[![CI](https://github.com/shyal/mullvad-relay-picker/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/shyal/mullvad-relay-picker/actions/workflows/ci.yml)
![Platform: macOS and Linux](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

My Mullvad VPN was the slowest component in my fibre internet setup. Everyday
browsing felt slow, and I'd often disconnect Mullvad during Zoom calls as it could
be disruptive. So I decided to investigate, and write a little app that regularly
benchmarks nearby relays, and picks the most performant one.

The performance jump is dramatic.

<img src="docs/screenshot-widget.png" width="470" alt="The top right corner of a desktop. The menu bar item shows a graph of thin bars with one red bar, then SIN above 10 ms and 455 Mbps. Its open menu shows the current relay and its newest small test, a chart of the last 2 hours, the best relays of the pool as bars, the last relay change, and the countries of the pool: Singapore, Malaysia, Indonesia.">

_The menu bar item, showing made-up data for someone in Singapore._

## How it works

Every two minutes it opens a WireGuard tunnel to a relay and times its DNS and
how quickly it responds. When a relay looks better than the one you're on, it
runs a fuller test with downloads, to see how much the relay slows down while
it's busy, which is what makes video calls stutter. If the new relay clearly
wins, it tells Mullvad to switch.

The tunnels are its own (built with `boringtun` and `smoltcp`), so your real
connection stays on your current relay the whole time, and the background
tests use almost no data.

On macOS it lives in the menu bar. On Linux, or if you'd rather use the
terminal, it's a command-line tool with a small web page that shows the
history. Either way you need the Mullvad app installed and logged in.

## Install

### macOS

The app needs macOS 13 or later, and runs on Apple silicon and Intel.

Check the download before you unzip it. This matters more than usual: the app
is allowed to bypass the VPN (that's how it tests other relays), so a tampered
copy could bypass it too.

```
v=0.1.1
u=https://github.com/shyal/mullvad-relay-picker/releases/download/v$v
curl -fLO $u/MullvadRelayPicker-$v-macos.zip
curl -fLO $u/MullvadRelayPicker-$v-macos.zip.sha256
curl -fLO $u/MullvadRelayPicker-$v-macos.zip.sigstore.json

shasum -a 256 -c MullvadRelayPicker-$v-macos.zip.sha256
gh attestation verify MullvadRelayPicker-$v-macos.zip \
  --bundle MullvadRelayPicker-$v-macos.zip.sigstore.json \
  -R shyal/mullvad-relay-picker \
  --cert-identity https://github.com/shyal/mullvad-relay-picker/.github/workflows/release.yml@refs/tags/v$v \
  --source-ref refs/tags/v$v --deny-self-hosted-runners
```

`shasum` catches a corrupted download, and `gh attestation verify` proves that
this repo's release workflow built the zip for this exact version, so it
catches a tampered one too. Neither needs a GitHub login.

Then unzip it, move `MullvadRelayPicker.app` to Applications and open it.
Keep it in Applications, since Mullvad recognises the app by its location.
For extra safety, the optional [hardened install](docs/setup.md#the-hardened-install)
copies its test program to a folder only root can change.

If the release notes say the app isn't notarized and you downloaded it with a
browser, macOS will refuse to open it the first time. Once you've checked the
zip, clear the quarantine flag:

```
/usr/bin/xattr -dr com.apple.quarantine /Applications/MullvadRelayPicker.app
```

To build it yourself instead, you'll need Rust and the Xcode command line
tools. `sh install.sh` builds the app, copies it to Applications and opens it.

### Linux, or the command line

```
cargo install --git https://github.com/shyal/mullvad-relay-picker
mullvad-relay-picker setup
mullvad-relay-picker run
```

## Usage

The first time you open the app, it asks before adding a device to your
Mullvad account, and offers to start in watch only, where it tests relays and
shows in the menu bar which one it would switch to while leaving Mullvad
alone. That's a good way to start: leave it on for a few days, and once its
picks look right, untick "Watch only" in the menu to let it switch.

If Mullvad ever says it's connected while nothing actually gets through, the
menu bar says so within two minutes, tells you what it thinks is wrong, and
offers to disconnect or try another relay. Once you've disconnected, it
checks every 5 minutes and tells you when Mullvad works again, with a button
to reconnect. On a line where that happens often, "Flaky mode" in the menu
disconnects and reconnects for you, telling you each time, since while
Mullvad is off your traffic goes out with your own IP address.

From the terminal:

```
mullvad-relay-picker setup       # one-time setup
mullvad-relay-picker scan        # test the 10 relays with the best ping, and switch to the best one
mullvad-relay-picker watch       # keep testing, and switch whenever a better relay turns up
mullvad-relay-picker ui          # the history page, on http://127.0.0.1:8765
mullvad-relay-picker run         # watch and ui together
mullvad-relay-picker list        # the latest result for each relay
mullvad-relay-picker test        # test the relay you're on, or your direct connection if Mullvad is off
mullvad-relay-picker uninstall   # undo setup
```

Add `--dry-run` to `scan`, `watch` or `run` to see what they'd do without
switching. If you're new to it, run with `--dry-run` for a few days first and
check the relays it would have picked on the history page. They stick to the country you've picked in Mullvad. To search further, list
other countries (`scan se ch`, `watch --countries se,ch`) or use `all`.

![The history page: four summary tiles, three charts of the tests of the current relay, a table of all relays, and a list of relay changes.](docs/screenshot-dashboard.png)

## What setup changes

Setup makes two changes, and `uninstall --remove-device` undoes both:

- It adds a device to your Mullvad account, which uses one of your five
  slots. The tests need a WireGuard key of their own, and the Mullvad app
  doesn't share its key.
- It adds the program to Mullvad's split tunnelling list, so its test tunnels
  can go around the VPN. On macOS, Mullvad identifies the program by its file
  path, so anything placed at that path gets to bypass the VPN too, and
  `setup` warns you about it unless only root can change the program. The
  [hardened install](docs/setup.md#the-hardened-install) puts it there, for
  the app as well as the command-line version, and needs `sudo` only to copy
  it, since the program still runs as you. On Linux, Mullvad excludes the
  running process instead, so the path doesn't matter.

## More

- [Install](docs/install.md): verifying downloads in detail, first launch, and uninstalling
- [Usage](docs/usage.md): choosing countries, and reading the history page and menu bar
- [What setup does](docs/setup.md): what bypasses the VPN, and what to do if relays stop answering your key
- [How it works](docs/how-it-works.md): how relays are tested, scored and chosen
- [Files](docs/files.md): where the key and the results are stored, and what each field means
- [Development](docs/development.md): running the tests, and making a release
- [Architecture review](docs/architecture-review.md): how the code fits together, with diagrams, and what needs work

## License

MIT. This project isn't affiliated with Mullvad VPN AB.

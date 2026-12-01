![A world map of dots with relay nodes. Curved test lines go from one node to eight relays, and one amber line goes to the picked relay.](docs/header.png)

# mullvad-relay-picker

[![CI](https://github.com/shyal/mullvad-relay-picker/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/shyal/mullvad-relay-picker/actions/workflows/ci.yml)
![Platform: macOS and Linux](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

My Mullvad VPN was the slowest component in my fibre internet setup. Everyday
browsing felt slow, and I'd often disconnect Mullvad during Zoom calls as it could
be disruptive. So I decided to write a little app that regularly pings and
benchmarks nearby relays for transfer speeds, and picks the fastest one.

<img src="docs/screenshot-widget.png" width="470" alt="The top right corner of a desktop. The menu bar item shows a graph of thin bars with one red bar, then SIN above 10 ms and 455 Mbps. Its open menu shows the current relay and its newest small test, a chart of the last 2 hours, the best relays of the pool as bars, the last relay change, and the countries of the pool: Singapore, Malaysia, Indonesia.">

*The menu bar item, with synthetic data for a user in Singapore. See [History page and menu bar item](#history-page-and-menu-bar-item).*

The program is `mullvad-relay-picker`.

The tests run in WireGuard tunnels inside this program (`boringtun` + `smoltcp`).
Your connection does not change during a test. The only change is the relay
setting of Mullvad, when a better relay is found.

## Install

### macOS app (download)

1. Download the zip, its `.sha256` file and its `.sigstore.json` file from the
   [latest release](https://github.com/shyal/mullvad-relay-picker/releases/latest)
   in Terminal, with `v` set to the version of the release. By default
   (Open "safe" files after downloading), Safari unzips a downloaded zip and
   moves the zip to the Trash, and the check needs the zip.
   ```
   v=<version>
   u=https://github.com/shyal/mullvad-relay-picker/releases/download/v$v
   curl -fLO $u/MullvadRelayPicker-$v-macos.zip
   curl -fLO $u/MullvadRelayPicker-$v-macos.zip.sha256
   curl -fLO $u/MullvadRelayPicker-$v-macos.zip.sigstore.json
   ```
   With `gh` logged in, one line gets the three files:
   `gh release download v$v -R shyal/mullvad-relay-picker -p 'MullvadRelayPicker-*-macos.zip*'`.
   One app for Apple silicon and Intel, macOS 13 or later.
2. Check the download before you unzip it, in the folder with the three files.
   Its test program goes in the Mullvad split tunnel list, so a replaced
   download would go around the VPN too:
   ```
   shasum -a 256 -c MullvadRelayPicker-$v-macos.zip.sha256
   gh attestation verify MullvadRelayPicker-$v-macos.zip \
     --bundle MullvadRelayPicker-$v-macos.zip.sigstore.json \
     -R shyal/mullvad-relay-picker \
     --cert-identity https://github.com/shyal/mullvad-relay-picker/.github/workflows/release.yml@refs/tags/v$v \
     --source-ref refs/tags/v$v --deny-self-hosted-runners
   ```
   The first line compares the zip with the SHA-256 of the release (also in
   its notes). It comes from the same release page as the zip, so it finds a
   broken download, not a replaced one.
   The second line needs the GitHub command `gh` (no login with `--bundle`;
   without `--bundle` it gets the attestation from GitHub, after
   `gh auth login`). It checks the build provenance attestation of the zip:
   that it names the SHA-256 of this zip, and that it is signed with a
   Sigstore certificate that GitHub Actions got for a run of exactly
   `.github/workflows/release.yml` of this repository at the tag
   `v<version>` (`--cert-identity`, compared as a whole string, and
   `--source-ref`), on a GitHub-hosted runner. A replaced zip, or a bundle signed by any
   other workflow file, repository or tag, fails it.
   Releases up to v0.1.1 have none of these files.
3. Unzip it and move `MullvadRelayPicker.app` to the Applications folder. It must stay
   there: Mullvad knows the test program by its path.
4. The first line of the release notes says how the app is signed. Signed
   with a Developer ID and notarized by Apple: open it, macOS checks it.
   Signed ad hoc and not notarized (v0.1.1, and any release whose notes
   say so): if the zip came from a browser, macOS blocks the first start. Run this once, then
   open the app:
   ```
   /usr/bin/xattr -dr com.apple.quarantine /Applications/MullvadRelayPicker.app
   ```
   This turns off the check of macOS for this app, so do it only after the
   checks of step 2. After a download with `curl` or `gh` this step is not
   needed (it does nothing): they do not mark the zip as downloaded.

The Mullvad VPN app must be installed and logged in. At the first start, and
at any later start with no key that it can read (see
[What setup does](#what-setup-does)), MullvadRelayPicker asks before it adds
one device to your Mullvad account. "Add the Device" is a yes for that one
setup: if it fails, the menu shows the error, and the tests stay stopped until
"Try again" in the menu (which asks again) or the next start of the app.
Then it tests relays in the background, as `watch` below, and shows them in
the menu bar. Quit stops the tests.
The menu has "Start at login" and "Show the log" (`~/Library/Logs/MullvadRelayPicker.log`).
"Countries" in the menu sets where a relay change can go: by default only the
country set in Mullvad. Check other countries to add them, or select "All countries".
Of a pool of more than 50 relays, `watch` pings and tests only the part near
you: see [How watch selects relays](#how-watch-selects-relays).

### macOS app (from source)

```
sh install.sh
```

It builds the app, puts it in `/Applications` and opens it. It needs Rust
(`cargo`) and the Xcode command line tools (`swiftc`). An app built on your own
computer needs no `xattr` step. `sh widget/build.sh` only builds, into
`widget/build/MullvadRelayPicker.app`.

### Linux, or the command line only

```
cargo install --git https://github.com/shyal/mullvad-relay-picker
mullvad-relay-picker setup
mullvad-relay-picker run       # watch and the history page, in one process
```

## Use

```
cargo build --release
target/release/mullvad-relay-picker setup     # one time
target/release/mullvad-relay-picker scan      # test the 10 relays with the fastest ping, select the best
target/release/mullvad-relay-picker watch     # continue to test relays and change to a better one
target/release/mullvad-relay-picker list      # the newest full test of each relay
target/release/mullvad-relay-picker test      # test the current relay, or the direct line if Mullvad is off
```

`scan` and `watch` have `--dry-run`: they test and report, and Mullvad is not changed.

`scan` and `watch` select only relays in the country set in Mullvad, with the
provider and ownership set in Mullvad. If Mullvad is set to a city or a relay,
that is its country; if Mullvad is set to any location, all countries. Of a
pool of more than 50 relays, only the part near you is pinged and tested: see
[How watch selects relays](#how-watch-selects-relays). If Mullvad
has a relay that an earlier version of this program set, the setting from before
is not known: the pool is the country of that relay, also after a change of
relay. To select from other
countries, give them: `scan se ch`, `watch --countries se,ch`,
`run --countries se,ch`, or `all` for all countries. Next to a separate `watch`,
give `ui` the same `--countries`: they set the pool in `/data.json`, and the
menu bar app shows the best relays of that pool. The page does not use them.
The locations that you give `scan` stay the pool after it: a later `scan` or
`watch` with no locations selects from them too, until you change the location
in Mullvad.

## What setup does

- It adds one device (a WireGuard key) to your Mullvad account. The Mullvad
  app does not share its own key. The key is in `~/.config/mullvad-relay-picker/key.json`.
  An account has five device slots. `setup --new-key` replaces the device:
  it adds the new device, then removes the old one. On a full account it
  removes the old one first; if the new one then fails, the old key file
  moves to `key.json.removed`, so the next setup makes a new key. During the
  add, the new private key is in `key.json.new`. If the reply of the add is
  lost, the file stays, and the next `setup`, with or without `--new-key` (the
  macOS app runs a `setup` at each start), looks for the device of that key on
  the account. If it is there, it becomes the device of this program and the
  old device is removed; if not, the file is deleted. So a retry adds no
  second device. A plain `setup` with a key makes no other change to the
  devices.
- It adds this program to the Mullvad split tunnel list. With Mullvad
  connected, the test tunnels must go around the tunnel of the current relay.
  Mullvad knows the program by its path: any program at that path goes around
  the VPN, whatever it is. If you can write to the program, or to any folder
  on its path, or own one of them, any process of yours can put a different
  program there. That
  is the case with `target/release/` and `~/.cargo/bin/`, and with the app in
  `/Applications` too, when the app is signed ad hoc and not notarized: an
  admin user can write to `/Applications`. macOS protects an app there from
  other apps only if it is signed with a Developer ID and notarized (see
  [Release](#release)); `setup` checks only the permissions, so it warns for
  such an app too. On the command line, `setup` warns each time
  you can write to (or own) the program or a folder above it. The app shows
  the output of `setup` only after an error, so it says this once, in its
  first question, before it adds the device. To lower the risk for the
  command line program, install it in a folder that root owns, with no
  folder above it that you can write to, and run `setup` from there:

  ```
  ls -ld / /usr /usr/local /usr/local/libexec  # each owned by root, and not writable by you
  sudo mkdir -p /usr/local/libexec/mullvad-relay-picker
  sudo install -m 755 target/release/mullvad-relay-picker /usr/local/libexec/mullvad-relay-picker/
  /usr/local/libexec/mullvad-relay-picker/mullvad-relay-picker setup
  ```

  Check the folders on your Mac first: Homebrew on Intel makes some folders
  in `/usr/local` yours. If `/usr/local/libexec` exists and is yours, or
  `setup` still warns, choose another folder. A
  link to the program from a folder that you can write to is fine: Mullvad
  gets the real path. Then run `uninstall` with the old copy. `setup` also
  removes the paths of copies of this program that no longer exist from the
  list.
- The calls to the Mullvad API that make the device carry your account
  number, so they go through Mullvad when the VPN is on: directly before
  the program is in the split tunnel list, and after that through a test
  tunnel of the program to the connected relay, with the old key. A program
  in the list with no key stops and says how to remove it from the list.
  With the VPN off (and lockdown mode off), the calls leave from the address
  of the computer, as all its traffic does. While Mullvad connects,
  disconnects, blocks after an error or is off in lockdown mode, setup makes
  no call and says what to do (`scan` and `test` too).

### Uninstall

```
mullvad-relay-picker uninstall                  # leave the split tunnel list
mullvad-relay-picker uninstall --remove-device  # also remove the device from the account
```

On macOS, `uninstall` first removes this program from the Mullvad split
tunnel list, with the paths of copies that no longer exist, and names the
other copies that stay in the list: they still go around the VPN. With
`--remove-device` it then removes the device of mullvad-relay-picker, which
all its copies on this computer share (the key is in
`~/.config/mullvad-relay-picker/key.json`), from your Mullvad account, and
deletes its key files. The program is out of the list by then, so with the
VPN on the calls go through Mullvad with no tunnel of its own: this works
also when the device is already gone from the account. If Mullvad still
sends the running program around the VPN, the calls go through a test
tunnel with its key, as in `setup`. If the removal fails, run `uninstall
--remove-device` again. If a key file is there but holds no key that it can
read, it removes no device and keeps the file: remove the device in the
Mullvad app, delete the file, and run it again. Without `--remove-device`, the device stays: remove
it in the Mullvad app, or run `uninstall --remove-device` later. Delete the
program yourself after this: on macOS a later `setup` adds it back to the
list. On Linux `setup` adds no path to the list, so `uninstall` only removes
the device (with `--remove-device`). In the macOS app, "Uninstall…" in the
menu does the same, after a question with a check box for the device; then
move the app to the Trash. If it fails, the tests stay stopped until "Try
again" in the menu or the next start of the app (with "Start at login" on,
the next login), whose setup adds the app back to the list.

### What goes around the VPN

The program is in the split tunnel list, so these leave from the address of
the computer, not through Mullvad:

- The WireGuard handshakes and packets of the test tunnels, to each relay
  that is tested. What runs inside a test tunnel (DNS lookups, connects to
  1.1.1.1, 8.8.8.8 and 9.9.9.9, and the download of the full test) leaves the
  internet at that relay, as with Mullvad.
- The ping: TCP connects to each relay that is pinged, on ports 443 and 5001
  (two connects), and both again for a relay that answered neither (four). A
  pool of up to 50 relays is pinged whole. A larger pool (Mullvad set to any
  location, `all`, or many countries) is pinged in two rounds: the scout ping,
  one relay in each city of the pool (about 80 for all countries), then a ping
  of the relays of the cities nearest to the fastest scout (50 or a few more),
  the relays with a test in the last 7 days, and the current relay (see
  [How watch selects relays](#how-watch-selects-relays)). If less than half of
  the scouts, or of the relays, answer a round, `scan` runs that round up to
  two times more, 10 s apart, and `watch` tests nothing and pings again after
  10 minutes. With fewer than 4 scouts, or fewer than 4 relays, one answer is
  enough. When the pinged relays are no more than `scan` tests (`--relays`,
  10), they all get the full test, so there `scan` pings again only if no
  relay answered. `watch` pings when the pool changes and once an hour, and every
  10 minutes while the network is not stable.
- With Mullvad connected, a request to `https://1.1.1.1/cdn-cgi/trace`, to
  check where the packets of the program exit: at each `scan` and `test`, in
  `setup` before the calls to the Mullvad API, and in `watch` at the start,
  when the connection of Mullvad changes and after each error.

The relay list comes from the cache of the Mullvad app on disk, with no request.

While the VPN is on, no call to the Mullvad API leaves from the address of the
computer: the API never sees the account number come from it, and an observer
on the line sees no connection to the API. The test handshakes are different:
each one carries the public key of the device of this program, which belongs
to your account, from the address of the computer to the relay that is
tested. The key is encrypted on the line, but Mullvad's relays see it.

## How a relay is tested

1. **Ping**: a TCP connect to each relay gives the round trip. No key is used.
   A large pool is pinged in part: see [How watch selects relays](#how-watch-selects-relays).
   If less than half of the relays (or of the scouts) answer, the ping runs
   again: in `scan` after 10 s, in `watch` after 10 minutes. With fewer than
   4 of them, one answer is enough. When the pinged relays are no more than
   `scan` tests (`--relays`), `scan` pings again only if no relay answers:
   see [What goes around the VPN](#what-goes-around-the-vpn).
2. **Full test**, in a tunnel to the relay:
   - `handshake`: round trip of the WireGuard handshake
   - `dns`: median lookup time at the resolver of the relay
   - `idle`: median round trip to 1.1.1.1, 8.8.8.8 and 9.9.9.9
   - `loaded`: idle plus the 90th percentile increase while 4 downloads run
   - `down`: download speed. The 4 downloads run for 6 s. The first 1 s is not
     timed, so that they are at full speed when the timing starts: the speed is
     from the bytes of the timed 5 s after it. A run below a quarter of the
     usual speed of the relay (the median of its newest 5 full tests with a
     result of the last 7 days, with 3 at least; of the two in the middle, the
     faster) is slow: the downloads run again, and the faster run is kept,
     with its `loaded` (so the Score is from that run too). A
     run can come out too slow (the line busy with something else, a server
     that sends little), not too fast. A relay with fewer than 3 such tests
     has no usual speed, so it keeps its single run.
3. **Score** = `dns` + `loaded`, in ms. Lower is better. A relay with less than
   half of the median download speed is not selected.

The small test of `watch` is `dns` + `idle`. It uses almost no data.

## How watch selects relays

Each interval (120 s) has one small test, thus one handshake. The relays are
those of the pool: the country set in Mullvad, or the countries of
`--countries` (see [Use](#use)). Only the relays of the pool get a ping.

A pool of up to 50 relays is pinged whole. A larger pool, for example with
Mullvad set to any location or with `all`, is pinged in two steps, in `scan`
too. First the scout ping: one relay in each city of the pool, a relay with a
recent test if the city has one. All countries have about 80 cities, so about
80 scouts. The city of the fastest scout is the center. Then the ping of the
relays of the cities of the pool nearest to that city, whole cities until
there are 50 or more (the last city can add up to about 20 more), the relays
with a test in the last 7 days, and the current relay: about 50 to 150
relays, and only these are tested. The center follows you: on a trip from
Europe to New York, the next ping puts the center in New York. `watch` does
this when the pool changes and once an hour (every 10 minutes while the
network is not stable), not after a relay change. If less than half of the
scouts answer (with fewer than 4 scouts, none), the network is not stable (see
below): with few answers, the fastest scout can be far from you.

The tests
alternate between the current relay and one other relay. The other relay is
selected at random: a relay with no test yet (fast ping preferred), or a relay
with a test (low result preferred). The set of tested relays grows slowly.

A relay that is better than the current relay in the small test gets the full
test, together with the current relay. Mullvad changes to it only if its score
is below 0.8 of the current score, because each change breaks open connections.

If the current relay is not in the pool, for example after you remove its
country from the menu, `watch` changes to the first relay of the pool that
passes the full test. This includes a relay that Mullvad picked for a country, a
city or any location. A relay that you select yourself in Mullvad (the location
setting is that one relay) stays: while it is outside the pool, `watch` tests nothing.

If the network looks unstable (less than half of the pinged relays, or of the
scouts, answer the ping; with fewer than 4 of them, none answers), `watch`
tests nothing and pings again after 10 minutes.

## History page and menu bar item

```
target/release/mullvad-relay-picker ui        # the history page at http://127.0.0.1:8765
target/release/mullvad-relay-picker run       # watch and ui in one process
sh widget/build.sh                            # macOS: the app, widget/build/MullvadRelayPicker.app
```

The page shows the tests of each relay, the relay changes, and the relays that
`watch` refused. Only this computer, or an SSH tunnel to it, can open it.
It answers only at `http://127.0.0.1:<port>` or `http://localhost:<port>`, so
the local end of an SSH tunnel must use the same port:
`ssh -L 8765:127.0.0.1:8765 <host>`. Other websites get no reply, except a link
that opens the page. The data needs a header:
`curl -H 'X-Relay-Picker: 1' http://127.0.0.1:8765/data.json`.

![The history page: four summary tiles, three charts of the tests of the current relay, a table of all relays, and a list of relay changes.](docs/screenshot-dashboard.png)

The app runs `mullvad-relay-picker run` itself, from inside its bundle, and
reads the data of the page. A build with `--data <address>` starts no job and
only reads that address. In
the bar it shows a small graph of the last 2 hours of the current relay, the
city code, the newest small test, and the download speed of the newest full
tests: the median of the newest 3 with a result, of the 7 days before the
newest of them (of two, the faster). If the newest of them is faster than the
median, the bar shows the newest. A test can come out too slow, not too fast,
so one slow test alone does not lower the speed, and one fast test raises it
at once. A red bar is a test with no handshake. The speed, or "failed" in red
after a full test that failed, is dim when the newest full test is more than
6 hours old. The menu names the newest full test, and after a failed one the
test before it. When the speed in the bar is higher than the speed of the
newest full test, the menu says so under it: "In the bar: 106 Mbps, the median
of the newest 3 full tests with a result".
The picture at the top of this page shows it with its menu open.

The pictures show synthetic data for a user in Singapore, not a real history.
The desktop around the menu bar item is a drawing.
`sh docs/screenshots.sh` makes them again from `docs/demo-data.py`, at a fixed
time in the time zone of Singapore, and replaces a picture only when the new
one differs. It needs
macOS, python3, and Chrome, Chromium, Brave or Edge.

## Handshake limit

Mullvad stops answering a key that sends handshakes to hundreds of relays in
some minutes. The device stays on the account, but no relay answers it. For
that reason step 1 uses no key, a scan makes 10 tunnels, and `watch` makes one
tunnel for each interval. If no relay answers the handshake (`watch`, `scan`
and `test` say so), the key is likely blocked, or its device was removed from
the account. Make a new key:

- With the VPN on, the calls to the Mullvad API go through a tunnel with the
  old key (see [What setup does](#what-setup-does)), and a dead key gives no
  tunnel. Remove the program from the split tunnel list first, then run
  `setup --new-key` (it adds the program back). On macOS:
  `mullvad split-tunnel app remove <path of mullvad-relay-picker>` (the error
  of setup gives the exact command); on Linux, run setup from a shell that
  Mullvad does not exclude.
- Or disconnect Mullvad (with lockdown mode off) and run `setup --new-key`.
  The calls to the Mullvad API then leave from the address of the computer.

A new key needs about 2 minutes to reach all relays. Before that, some relays
give no handshake.

## Tests

```
cargo test                  # unit tests
tests/macos.sh PART [LIMIT]     # the program against the Mullvad app of this Mac, VPN on
tests/container.sh          # the program against a real Mullvad, in a Linux container
```

`tests/macos.sh` has short parts, each with a time limit (default 90 s):

| PART | What it does | Time |
|---|---|---|
| `test` | `mullvad-relay-picker test` measures the current relay around the tunnel | 17 s* |
| `scan` | from a slow relay, `mullvad-relay-picker scan all` changes Mullvad to a faster relay | 35 s* |
| `watch` | from a slow relay, `mullvad-relay-picker watch --countries all` changes Mullvad to a faster relay | 38 s* |
| `outage` | a real outage: Wi-Fi off. The restore step sets it to on | 30 s |
| `hang` | a real hang: the daemon is stopped. The restore step restarts it | 38 s |
| `hung` | the restore step with a daemon that ignores commands (simulated) | 28 s |
| `drill` | the restore step with 8 failed checks (simulated), Wi-Fi off and on | 53 s |

\* A slow run downloads again (see `down` in
[How a relay is tested](#how-a-relay-is-tested)): about 6 s more for each
relay with a slow run. `test` tests one relay, `scan` and `watch` two.

The test does not assume that Mullvad works:

- A watchdog process, separate from the test, stops the test at the limit, or
  earlier if the test process dies.
- At the end, in each case, Mullvad goes back to its first state: connected
  or not, its relay, and lockdown mode. Then the internet is checked: a
  request to an IP address and a DNS lookup. The check repeats until it
  passes.
- Each failed check disconnects Mullvad. If lockdown mode is on, it is set to
  off. Each eighth failed check, Wi-Fi goes off and on.
- Once the internet works, lockdown mode goes back to on if it was on at the
  start (or if this test or an earlier one set it to off). If it cannot be
  set to on, or there is no internet with it on (the tunnel of Mullvad does
  not work), the test fails with a notification. Lockdown mode then stays as
  it is: on, or off with the command to set it to on.
- Lockdown mode on and Mullvad disconnected at the start: there is no
  internet by design. The test stops at once and changes nothing.
- A run does not start while the watchdog of an earlier run still runs (it
  can still restore). The message gives its PID and how to stop it.
- A daemon that gives no answer in 5 s is restarted. That is a root
  operation. `tests/allow-daemon-restart.sh` (one time, in a terminal, with
  your password) installs a sudo rule for three commands and no other:
  restart, stop and continue of the Mullvad daemon. Stop and continue are
  for the `hang` part only.
- Limit: without that rule, the script cannot repair a daemon that hangs.
  It shows a notification with the command `~/bin/fix-vpn` and continues to
  check. No command of a normal user can restart the daemon.
- Limit: the restore step has no bound on its repeats. The test before it
  always ends at its time limit.
- The log is `tests/macos.log`.

`tests/container.sh` installs Mullvad in a container, logs it in, and runs
`scan`, `test` and `watch` there with the VPN of the container off and on. It
checks that Mullvad changes to the faster relay and that the traffic of the
container leaves through that relay. The Mullvad app and the network of the
host are not changed.

It needs Docker and one free device slot on the Mullvad account. An account
has five slots, so remove the device of this program first if the account is
full. Its key is then dead: after the test, make a new key as in
[Handshake limit](#handshake-limit) (out of the split tunnel list, or with
Mullvad disconnected, then `setup --new-key`).

The program runs on macOS and on Linux. The split tunnel of Mullvad is
different on the two: macOS excludes a program by its path (`setup` adds it),
Linux excludes a process (the program adds itself at each start). The
container tests the Linux form.

## Files

- `~/.config/mullvad-relay-picker/key.json`: the key of this program
- `~/.config/mullvad-relay-picker/key.json.new`: the private key of a new
  device while setup adds it; after an add with no reply or a server error
  (5xx), it stays until the next setup; after an add that Mullvad refused
  (4xx), it is deleted at once
- `~/.config/mullvad-relay-picker/key.json.removed`: an old key whose device
  was removed before an add that failed; the key is dead, so the file can be deleted
- `~/.local/share/mullvad-relay-picker/samples.jsonl`: all full tests. A
  test of this version or later has `load` with what its downloads got, to
  explain a low speed (see `down` in [How a relay is tested](#how-a-relay-is-tested)). A test
  through a relay has no `load` when neither file gave a result: for each
  file, the lookup of its name failed; the server refused one download (a
  status other than 200), even if other downloads got a 200; one download had
  an HTTPS error, at any time; no download got the whole head
  of a reply of 200 by the end of the test (no connect, no TLS handshake, or
  no whole head); or the program was paused during the test. `skipped`, below,
  has the reason of each file. A test of the direct
  line has no `load` when no download got a reply (a status of 400 or more
  counts as no reply). `load` has these fields:
  - `hosts`: the servers that sent the file. One through a relay, one or both
    for the direct line.
  - `stream_bytes`: the bytes of the file that each download got in the timed
    part: about 5 s, but on the direct line it can be up to about 2 s longer,
    as the time is checked only between probes. The speed divides the bytes
    by the real time. The head of the reply is not counted.
  - `ended`: the downloads whose file ended before the end of the test, the
    first 1 s included. The whole file arrived, or the server closed the
    connection. A download that timed out is not counted. Through a relay a
    download gets the file only once, so a download that ended means the
    speed may be too low.
  - `other_mbps`: only after a slow run that ran again and got a result. The
    speed of the run that was not kept.

  Through a relay, the second file is used when the first gives no result.
  A test through a relay then has `skipped`: each file that gave no result,
  as `"host: reason"`. The reasons are:
  - `"lookup failed"`: the resolver of the relay gave no address for the
    server.
  - a status other than 200, for example `"speed.cloudflare.com: status
    429"` (the server limits how much one address downloads): the server
    refused one download, even if the others got a 200. The test of that
    file stops at once.
  - `"TLS error"`: an HTTPS error in one download, at any time. The test of
    that file stops at once too, as for a status other than 200. Only these
    two stop it: a download that gets no reply (no connect, or a server that
    sends nothing), or that the server cuts part way, does not; it shows as a
    small number in `stream_bytes`, and the file has a result if another
    download got a 200.
  - `"no reply"`: no download got the whole head of a reply of 200 by the end
    of the test: no connect, no TLS handshake, or no whole head.
  - `"no warm-up"` or `"no probe result"`: the test ended before the end of
    the first 1 s, or before a round trip of the busy line ended. The test
    runs its whole 6 s unless a status other than 200 or a TLS error stops
    it at once, so these happen only when the program was paused during the
    test.
  - `"not a valid host name"`: this cannot happen with the two files of this
    version.
  - `"TLS setup failed"`: this should not happen (only if the system gives no
    random bytes).

  Only the first run of each file is in `skipped`, not the second run of a
  slow run.
- The relay list is the one that the Mullvad app stores on disk.

## Release

Set the version in `Cargo.toml`, commit, then push a tag of the same version:

```
git tag v0.1.1 && git push origin v0.1.1
```

The `Release` workflow builds the app for Apple silicon and Intel and puts the
zip in a GitHub release of that tag, with a `.sha256` file of the zip and its
SHA-256 in the notes. It also makes a build provenance attestation of the zip
(`actions/attest`), which GitHub keeps and the release has as the
`.sigstore.json` file; the notes have the `gh attestation verify` line for the
tag (see [macOS app (download)](#macos-app-download)).

It has two jobs, each on a new VM. `build` compiles the Rust program with
cargo, with no secrets and only read access to the repository, and passes the
two programs (Apple silicon and Intel) to `release` as an artifact of the run.
`release` gets the secrets of the environment `release` (below): it runs no
cargo, only `widget/build.sh --universal --prebuilt`, which compiles the Swift
app of this repository, signs the app (and notarizes it, with the secrets) and
zips it; the job then attests and releases the zip. So
what the build scripts and proc-macros of the dependencies run while
compiling is never on the VM that has the Developer ID and the notary key.

Without the secrets below, the app is signed ad hoc and not notarized. With
them, the workflow signs the app and its program with a Developer ID (the
hardened runtime and a secure timestamp), sends it to Apple for
notarization, staples the ticket to the app, and checks it with Gatekeeper
(`spctl`) before the release; a rejection fails the release with Apple's log.
macOS then opens the app with no `xattr` step, and protects it in
/Applications from changes by other programs. This needs a membership of the
Apple Developer Program. Once you have it:

1. In Xcode or on developer.apple.com, make a "Developer ID Application"
   certificate, and export it with its private key from Keychain Access as a
   `.p12` file with a password.
2. In App Store Connect, Users and Access, Integrations, make a team API key
   with the "Developer" role. The first time, the Account Holder must click
   "Request Access" there to turn on the App Store Connect API. Download the
   `.p8` file (only once), and note its key ID and the issuer ID.
3. Make the environment `release` of the repository, which only tags `v*`
   can deploy to: on GitHub, Settings, Environments, New environment, name
   `release` (or open it, if a release run already made it); under
   "Deployment branches and tags", choose "Selected branches and tags" and
   add a rule of type Tag with the pattern `v*`. Or:
   ```
   echo '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}' \
     | gh api -X PUT repos/{owner}/{repo}/environments/release --input -
   gh api repos/{owner}/{repo}/environments/release/deployment-branch-policies -f name='v*' -f type=tag
   ```
   Do this before the secrets: a run of the workflow makes the environment
   if it does not exist, with no rule, so any branch could then use it. Do
   not store the secrets in the repository: those reach every run of every
   workflow, on any branch.

   The rule limits the tag, not the commit: anyone with write access can
   push a tag `v*` on a commit with a changed workflow, and its run gets the
   secrets. If others can write to the repository, also restrict who makes
   or moves such tags (Settings, Rules, Rulesets, New tag ruleset:
   Enforcement status "Active", target `v*`, "Restrict creations", "Restrict
   updates" and "Restrict deletions", with the Repository admin role in the
   bypass list; a force-push of an existing tag `v*` also starts a release
   run), or add yourself as a required reviewer of the environment, so each
   release run waits for your approval. A bypass list holds roles, teams and
   apps, not single users; on a personal repository, only the owner has the
   admin role.
4. Store them as secrets of the environment `release`:
   ```
   base64 -i DeveloperID.p12 | gh secret set MACOS_CERTIFICATE_P12 --env release
   gh secret set MACOS_CERTIFICATE_PASSWORD --env release   # the password of the .p12
   gh secret set APPLE_API_KEY_P8 --env release < AuthKey_XXXXXXXXXX.p8
   gh secret set APPLE_API_KEY_ID --env release             # the key ID
   gh secret set APPLE_API_ISSUER_ID --env release          # the issuer ID
   ```
   Then delete the local `.p12` and `.p8`, or keep them somewhere safe.

`sh widget/build.sh --notarize` does the same on your own Mac: see its header.

## License

MIT. See [LICENSE](LICENSE). This program is not a product of Mullvad VPN AB.

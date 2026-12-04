# Usage

## Commands

```
cargo build --release
target/release/mullvad-relay-picker setup     # one-time setup
target/release/mullvad-relay-picker scan      # test the 10 relays with the best ping, and switch to the best one
target/release/mullvad-relay-picker watch     # keep testing, and switch whenever a better relay turns up
target/release/mullvad-relay-picker list      # the latest full test of each relay
target/release/mullvad-relay-picker test      # test the relay you're on, or your direct connection if Mullvad is off
```

Add `--dry-run` to `scan`, `watch` or `run` to see what they'd do without
switching. Each change they would have made goes in the history as
`would_change`, and the history page lists it as "Would change".

## Choosing countries

By default `scan` and `watch` only look at relays in the country you've
picked in Mullvad, and respect the provider and ownership filters you've set
there. If you've picked a city or a single relay, that means its country. If
you've picked "any location", that means every country. With more than 50
relays to choose from, only the ones near you get pinged and tested (see
[How watch picks relays](how-it-works.md#how-watch-picks-relays)).

One quirk: if Mullvad is set to a relay that an older version of this
program picked, there's no way to know what you'd chosen before that. So it
sticks to that relay's country, even after switching.

To search other countries, list them:

```
mullvad-relay-picker scan se ch
mullvad-relay-picker watch --countries se,ch
mullvad-relay-picker run --countries se,ch
```

or use `all` for every country. Countries you give `scan` are remembered, so
a later `scan` or `watch` without any uses them too, until you change the
location in Mullvad.

If you run `watch` and `ui` separately, give `ui` the same `--countries`.
The countries end up in `/data.json`, where the menu bar app reads them to
show the best relays in those countries. The history page itself ignores
them.

## The history page and menu bar

```
target/release/mullvad-relay-picker ui        # the history page, on http://127.0.0.1:8765
target/release/mullvad-relay-picker run       # watch and ui together
sh widget/build.sh                            # macOS: builds the app and installs it in /Applications
```

### The history page

![The history page: four summary tiles, three charts of the tests of the current relay, a table of all relays, and a list of relay changes.](screenshot-dashboard.png)

It shows every relay's test results, each switch, and the relays `watch`
decided against.

Only your own computer can open it, or someone with an SSH tunnel to it. It
only answers on `http://127.0.0.1:<port>` or `http://localhost:<port>`, so an
SSH tunnel needs to use the same port on both ends:
`ssh -L 8765:127.0.0.1:8765 <host>`. Other websites can link to the page, but
get no answer if they try to load anything from it. To fetch the raw data,
send a header:

```
curl -H 'X-Relay-Picker: 1' http://127.0.0.1:8765/data.json
```

That gives the whole history, where the small tests older than 30 days are
one line per relay and day (see [Files](files.md#events)). Add `?since=` and a
Unix time, quoting the URL so the shell leaves the `?` alone:

```
curl -H 'X-Relay-Picker: 1' 'http://127.0.0.1:8765/data.json?since=1767225600'
```

Then you get only the events from that time on, plus a few however old they
are: the newest relay change, the newest change that `--dry-run` held back,
and the connected relay's newest small test until it goes into a [day line](files.md#events)
after 30 days, since the menu bar app always shows those. The full tests all
come whatever `since` is, and a `since` that isn't a Unix time gets `400`.
The page asks for the time range you pick, and the menu bar app for the last
2 hours.

Along with the history, the program sends what it works out from it, so the
page and the app only have to draw it: each full test's `score` and whether
it `failed`, the best relays of the pool for the menu (`ranking`), the page's
table of relays for the time range (`relays`), and the speed in the menu bar
with where it comes from (`bar_speed`), and the relay that "Try another
relay" switches to (`another`).

`outside` has what the program sees of Mullvad from outside the VPN: how many
of its small tests in the last 15 minutes got a handshake, and when the newest
one did. Add `outside=1` to the query and it also asks `api.mullvad.net` and
`1.1.1.1` directly, and says which of the cases in
[When nothing gets through](#when-nothing-gets-through) it points to
(`diagnosis`). Those two requests take up to 5 seconds, so they only run when
asked for, and at most once every 50 seconds, however often you ask.

### The menu bar app

<img src="screenshot-widget.png" width="470" alt="The top right corner of a desktop. The menu bar item shows a graph of thin bars with one red bar, then SIN above 10 ms and 455 Mbps. Its open menu shows the current relay and its newest small test, a chart of the last 2 hours, the best relays of the pool as bars, the last relay change, and the countries of the pool: Singapore, Malaysia, Indonesia.">

The app runs `mullvad-relay-picker run` from inside its own bundle, and reads
the same data as the history page. If you build it with `--data <address>`,
it starts nothing itself and just reads from that address.

In the menu bar it shows:

- a small graph of your current relay over the last 2 hours. A red bar is a
  test where the handshake failed.
- the city code
- the latest small test
- the download speed

The download speed is the median of the last 3 full tests that got a result,
all from within 7 days of the newest one (with two tests, the faster one).
If the newest test is faster than that median, it shows the newest instead.
A test can come out too slow but never too fast, so a single slow test
doesn't drag the number down, while a single fast one raises it straight
away.

The speed is dimmed when the newest full test is more than 6 hours old. If
the newest full test failed, it shows "failed" in red instead.

In watch only (the "Watch only" item in the menu, which starts the tests with
`--dry-run`), "watch only" follows the city code, and once a test finds a
better relay that becomes "would switch to" in orange with that relay, for
example "would switch to SIN 3" for sg-sin-wg-003. The menu says when it
found it. Mullvad's relay doesn't change until you untick "Watch only".

The menu names the newest full test, and after a failed one, the test before
it too. When the menu bar shows a higher speed than the newest full test
got, the menu explains why, for example: "In the bar: 106 Mbps, the median
of the newest 3 full tests with a result".

### When nothing gets through

Mullvad can say it's connected while nothing gets through its tunnel, and
because the test program is on the split tunnelling list, its own traffic
goes around the VPN and can't notice. The app's traffic does go through it,
so while Mullvad is connected, the app sends a `HEAD` request to
`speed.cloudflare.com` once a minute, giving up after 5 seconds, and after a
miss it tries again 30 seconds later. Two misses in a row put "nothing gets
through" in red in the menu bar, and macOS shows one notification (not one a
minute). When a request gets an answer again, the warning goes away quietly.

From the first miss, the app also asks the program what it sees from outside
the VPN (`outside=1` in [the data](#the-history-page)), and the menu puts that
into words:

- **Relays answer, and so does Mullvad's API**: the trouble is in this
  tunnel. Try another relay, turn on WireGuard obfuscation in Mullvad's
  settings, or disconnect.
- **No relay answers the program's handshakes**: its key may be blocked (see
  [When no relay answers your key](setup.md#when-no-relay-answers-your-key)).
- **`api.mullvad.net` doesn't answer, even directly**: the problem is on
  Mullvad's side or somewhere on the way to it, not your key.
- **Nothing answers at all**, not the relays, the API or `1.1.1.1`: your
  internet connection is down.

Some networks drop `1.1.1.1` while everything else works, so it only counts
as no internet when the relays and Mullvad's API are silent too.

The warning comes with "Disconnect Mullvad" (`mullvad disconnect`) and "Try
another relay", which switches Mullvad to the best relay in the ranking
other than the current one, even in watch only, since you asked for it. The
history lists that switch as made by `menu`.

"Diagnostics…" in the menu runs both checks again and shows them with their
times, along with the relay Mullvad is on and the newest errors in the
Mullvad daemon's log (`/var/log/mullvad-vpn/daemon.log`, which anyone can
read on macOS). "Copy All" copies the lot, ready to paste into a bug report.
To see the same thing in the terminal, run the app with `--diagnostics`:

```
/Applications/MullvadRelayPicker.app/Contents/MacOS/MullvadRelayPicker --diagnostics
```

To try the warning without breaking anything, start the app with
`--probe` and an address that never answers, for example
`--probe https://10.255.255.1/`.

### When Mullvad works again

Once you've disconnected, nothing would tell you when the VPN works again,
so whenever Mullvad is off the menu offers "Tell me when Mullvad works
again", which "Disconnect Mullvad" turns on by itself. While it's on, the app
asks the program every 5 minutes whether a tunnel through Mullvad would carry
traffic. The program opens a tunnel of its own to the relay Mullvad would
connect to (the relay set in Mullvad, or if Mullvad is set to a location, the
relay the program set last), sends the same `HEAD` request to
`speed.cloudflare.com` through it that the app sends through the VPN, and
asks `api.mullvad.net` directly. A handshake on its own isn't enough, since
on 4 December 2026 the relays answered handshakes while nothing got through,
and one tunnel every 5 minutes keeps the program's key well below the rate
that gets it blocked.

While it waits, the menu says how it's going, for example "Mullvad off:
checking every 5 min, last check 14:05, nothing gets through yet", with the
reason under it. When two checks in a row pass, macOS shows one notification,
"Mullvad works again", whose Reconnect button runs `mullvad connect`, the
menu bar says "works again" in green, and the menu offers Reconnect too.
After you reconnect, the check of
[When nothing gets through](#when-nothing-gets-through) takes over, and if
nothing gets through after all, its warning comes back as usual. That matters
because the program's tunnel uses its own key, not that of the Mullvad app's
device, so a pass shows that the relay and the way to it work, but not that
the app's device does.

The waiting stops when Mullvad connects, however that happens, when you
untick it, or after 24 hours. Each check goes in the history as a `recheck`
event (see [Events](files.md#events)) and in the log, and "Diagnostics…" lists
those of the last two hours. To run one by hand, ask the program's page for
`recheck.json` with the same header as the data; a second request within 4
minutes gets the same check back rather than another tunnel:

```
curl -H 'X-Relay-Picker: 1' http://127.0.0.1:8765/recheck.json
```

### Flaky mode

On a line where Mullvad works most of the time but now and then stops passing
traffic for a while, you end up doing by hand what the two sections above
describe, disconnecting when nothing gets through and reconnecting once it
works again. "Flaky mode" in the menu does that for you.

Disconnecting is a security event, though, because while Mullvad is off your
traffic goes out with your own IP address, where your ISP and the sites you
use can see it, and connections that were already open carry on outside the
VPN. So flaky mode stays off until you turn it on and confirm a warning that
says so, and it sends a notification every time it disconnects or
reconnects, whatever else the app has already told you. It acts even in watch
only, since it's a choice of its own and has nothing to do with switching
relays. If Mullvad's "Block traffic when the VPN is disconnected" (lockdown
mode) is on, disconnecting would only cut you off, so flaky mode does nothing,
and the menu says why.

Once a minute the app passes the program the result of its check through the
VPN, and the program decides and runs the `mullvad` command itself:

- It disconnects when two checks in a row get nothing through and the checks
  from outside the VPN show that the internet works directly, which is when
  the reason in the menu is the tunnel, the key or Mullvad's API. When nothing
  answers outside the VPN either, or it can't tell yet, disconnecting wouldn't
  help, so it leaves Mullvad on.
- While it has Mullvad off, it runs the check of
  [When Mullvad works again](#when-mullvad-works-again) every 5 minutes, and
  reconnects once two in a row have passed.
- It never reconnects sooner than 5 minutes after the disconnect. If it has to
  disconnect again within 10 minutes of a reconnect, the wait doubles each
  time, to 10, 20 and 40 minutes and then an hour at most, so that a line that
  keeps failing doesn't flap every few minutes, and a reconnect that lasts 10
  minutes brings it back to 5.

While flaky mode has Mullvad off, the menu bar says "VPN off (flaky)" in red,
and the menu says when and why it disconnected, how the last check went and
when it may reconnect, with "Reconnect now" and "Turn off flaky mode". Turning
flaky mode off while it has Mullvad off reconnects at once. If you connect
Mullvad yourself in the meantime, flaky mode counts that as a reconnect, and
if you disconnect it yourself, flaky mode leaves it off, as "Tell me when
Mullvad works again" is there for that.

Each disconnect and reconnect goes in the history as a `flaky` event with its
reason (see [Events](files.md#events)), which the history page lists with the
relay changes, and in the log and "Diagnostics…" too. What flaky mode is
waiting for is kept in `~/.local/share/mullvad-relay-picker/flaky.json`, so if
the app restarts while flaky mode has Mullvad off, it still reconnects it
later.

The pictures use made-up data for someone in Singapore, and the desktop
around the menu bar is drawn. To regenerate them, see
[Pictures](development.md#pictures).

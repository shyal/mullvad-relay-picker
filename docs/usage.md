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
with where it comes from (`bar_speed`).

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

The pictures use made-up data for someone in Singapore, and the desktop
around the menu bar is drawn. To regenerate them, see
[Pictures](development.md#pictures).

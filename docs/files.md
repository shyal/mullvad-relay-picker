# Files

## The key

- `~/.config/mullvad-relay-picker/key.json` holds the program's key.
- `~/.config/mullvad-relay-picker/key.json.new` holds a new device's private
  key while `setup` adds it. If Mullvad's reply is lost or it returns a
  server error (5xx), the file stays until the next `setup`. If Mullvad
  rejects the device (4xx), it's deleted straight away.
- `~/.config/mullvad-relay-picker/key.json.removed` is an old key whose
  device was removed before adding the new one failed. The key no longer
  works, so you can delete the file.

## Test results

Every full test is saved in
`~/.local/share/mullvad-relay-picker/samples.jsonl`. The fields are explained
in [How a relay is tested](how-it-works.md#how-a-relay-is-tested), apart from
these two, which help explain a low download speed.

### `load`

What the downloads actually got. Tests from older versions don't have it.

- `hosts`: the servers that sent the file. One for a test through a relay,
  one or both for your direct connection.
- `stream_bytes`: how many bytes each download got in the timed part of the
  test. That's about 5 seconds, though on the direct connection it can run
  up to about 2 seconds over, since the time is only checked between probes.
  The speed is these bytes divided by the actual time. Response headers
  aren't counted.
- `ended`: how many downloads reached the end of the file before the test
  finished (including the first, untimed second), either because the whole
  file arrived or because the server closed the connection. Downloads that
  timed out don't count. Through a relay, each download fetches the file only
  once, so any download that ended may have made the speed look lower than
  it is.
- `other_mbps`: only there when a slow run was repeated and the repeat
  got a result. It's the speed of the run that wasn't kept.

A test through a relay has no `load` when neither file gave a result. For
each file, that's because the DNS lookup failed, the server refused a
download (any status other than 200, even if other downloads got a 200),
a download hit an HTTPS error, no download got a complete 200 response
before the test ended (it couldn't connect, the TLS handshake failed, or the
headers never fully arrived), or the program was paused during the test. A
test of your direct connection has no `load` when no download got a response
(anything from 400 up counts as no response).

### `skipped`

Through a relay, the test downloads a second file if the first gives no
result. When that happens, the test has `skipped`, listing each file that
gave no result as `"host: reason"`. Only the first run of each file is
listed, not the repeat of a slow run. The reasons are:

- `"lookup failed"`: the relay's resolver didn't return an address for the
  server.
- a status other than 200, such as `"speed.cloudflare.com: status 429"`
  (that server limits how much one IP address can download): the server
  refused one of the downloads, even if the others got a 200. Testing that
  file stops immediately.
- `"TLS error"`: one of the downloads hit an HTTPS error. Testing that file
  stops immediately too. These two are the only things that stop it early. A
  download that gets no response (it can't connect, or the server sends
  nothing), or that the server cuts off partway, just shows up as a small
  number in `stream_bytes`, and the file still has a result if another
  download got a 200.
- `"no reply"`: no download got a complete 200 response before the test
  ended. It couldn't connect, the TLS handshake failed, or the headers never
  fully arrived.
- `"no warm-up"` or `"no probe result"`: the test ended before the first
  second was up, or before a round trip finished while the downloads ran.
  The test always runs its full 6 seconds unless a bad status or a TLS error
  stops it, so these only happen if the program was paused during the test.
- `"not a valid host name"`: can't happen with the two files this version
  uses.
- `"TLS setup failed"`: shouldn't happen. It would mean the system couldn't
  provide random bytes.

## Events

Everything else goes in `~/.local/share/mullvad-relay-picker/events.jsonl`,
one line per event, each with its Unix time `at`, the `relay` and a `kind`:

- `light`: a small test of `watch`, with its result in `ms`.
- `no_answer`: a small test where the relay gave no handshake.
- `refused`: a relay that won the small test but not the full test, with its
  `score`, the `current` relay and that relay's `current_score`.
- `change`: Mullvad was switched to this relay, `from` the one before, `by`
  `scan` or `watch`.
- `would_change`: with `--dry-run`, `scan` or `watch` would have switched
  Mullvad to this relay but didn't, with the same `from` and `by`.
- `day`: the small tests of one relay on one day, described below.
- `recheck`: a check of "Tell me when Mullvad works again" through a tunnel
  to this relay (see [When Mullvad works again](usage.md#when-mullvad-works-again)).
  `works` is true when the request through the tunnel got an answer and
  `api.mullvad.net` answered directly, and otherwise `tunnel` or `api` (or
  both) says why not, the other being `null`.
- `flaky`: flaky mode in the menu bar app disconnected Mullvad from this
  relay, or reconnected it (see [Flaky mode](usage.md#flaky-mode)), with the
  `action`, `disconnect` or `reconnect`, and the `reason` in words.
  `automatic` is false when you asked for it in the menu, with "Reconnect
  now" or by turning flaky mode off, and after a disconnect, `wait` is how
  many seconds it waits at least before reconnecting. A reconnect's `relay`
  is the one its last check went through, or `-` if there wasn't one.

Next to these files, `flaky.json` keeps what flaky mode needs between two
starts of the program: whether it has Mullvad off, since when, how long it
waits and how its checks went, and its last reconnect, which a quick
disconnect after it makes the next wait twice as long. It's rewritten
whole, through a temporary file, at each change, and if it's missing or
can't be read, flaky mode starts afresh, as if it had never disconnected
Mullvad.

`watch` adds a small test every two minutes, which comes to about 60 KB a
day, so once a small test is more than 30 days old it's rolled into a `day`
line along with the relay's other small tests from that day, and after the
first month the file grows by only a few KB a day, one line for each relay
tested and each refused relay. The days are UTC days, and a day is only
rolled up once all of it is at least 30 days old, so its tests always end up
in a single line. That line's `at` is the start of the day (midnight
UTC), `tests` is how many small tests the relay had that day, `no_answer` is
how many of those got no handshake, and `ms` is the median of the rest, the
lower of the middle two when there's an even number of them, since a small
test can come out too slow but never too fast. When none of the tests got a
handshake the line has no `ms`. For example:

```
{"at":1793404800,"relay":"se-sto-wg-001","kind":"day","ms":14.2,"tests":312,"no_answer":2}
```

Full tests, refused relays and changes (done or not) are never rolled up, since there are
far fewer of them than small tests. On the history page, a `day` line is a
single point on the small-test chart, at midday, and the table weights its
median by the number of tests with a handshake it stands for. Older versions of the
program, the page and the menu bar app don't know the `day` kind and just
skip those lines.

`watch`, and `run`, which the menu bar app keeps running, roll up the file
when they start and then once a day. The new file is written next to the old
one and then renamed over it, so a stop halfway through leaves the old file
as it was. While it does this it holds a lock on `events.lock`, in the same
folder, which every append to `events.jsonl` also takes, so an event that a
`scan`, or another `watch`, adds at that moment waits a moment and then
lands in the new file instead of being lost with the old one. Rolling up a
file that's already rolled up changes nothing.

To avoid reading the whole history over and over, `watch` reads both files
when it starts, just after its first roll-up, and reads `events.jsonl` again
right after a later roll-up that changed it, and the rest of the time it only
reads the lines added since. When a file has been replaced, as after a
roll-up, or shortened, the program notices on its next read and reads the
whole file again. It does the same when the end the file had at the last read
has changed, but it only notices that once the file grows, since a file of
the same length isn't read at all; the program never changes these files that
way, as it only appends to them and renames new ones over them.
The history page and `/data.json` still read both files on each request.

## The relay list

The program reads the relay list the Mullvad app keeps on disk. Mullvad
updates that file from time to time, and `watch`, and `run`, which the menu bar
app keeps running for weeks, check its modification time and size before each
test and read it again when either has changed, so new relays join the pool,
removed ones leave it, and a relay with a new key or address counts as untested
again instead of being judged by a test that used the old one. A country you've
given with `--countries` that loses its last relay drops out of the pool, with a
line in the log, while the other countries stay, and it comes back once Mullvad
lists a relay there again. If every one of them loses its relays, which can
happen in the middle of a run, the pool falls back to the location set in
Mullvad, which is every country when Mullvad is set to any location, until one
of yours has a relay again. The countries an earlier `scan` remembered drop out
and come back the same way, though without a line in the log, but since they
are the location set in Mullvad, there's nothing to fall back to when all of
them lose their relays, so `watch` has no pool and says so in the log, and
until one of them has a relay again it tests only the relay Mullvad is on, if
that relay is still in the list. `ui` reads the file the same way each time it's
asked for `/data.json`, so the cities on the history page, and the countries
and pool in the menu bar app, follow along. If the file can't
be read at that moment, for example because Mullvad is halfway through writing
it, the old list stays in use, the log says so once, and the file is only read
again after its modification time or size changes.

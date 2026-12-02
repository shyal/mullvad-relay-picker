# How it works

## How a relay is tested

There are three stages, from cheap to thorough.

### 1. Ping

A plain TCP connection to each relay gives a rough round-trip time. It
doesn't use your key, so it doesn't count towards Mullvad's handshake limit
(see [When no relay answers your key](setup.md#when-no-relay-answers-your-key)).
With a lot of relays to choose from, only some get pinged: see
[How watch picks relays](#how-watch-picks-relays).

If fewer than half of the relays answer, the ping is repeated: after 10
seconds in `scan`, after 10 minutes in `watch` (with fewer than 4 relays, one
answer is enough). The one exception: when `scan` would test every relay it
pinged anyway (it tests 10 by default, set with `--relays`), it only pings
again if none answered.

### 2. Small test

`watch` runs this every two minutes, through a WireGuard tunnel to the relay.
It's the full test below without the downloads, so it's `dns` + `idle`, and
uses almost no data.

### 3. Full test

Also through a WireGuard tunnel to the relay. It measures:

- `handshake`: how long the WireGuard handshake takes
- `dns`: the median time for a DNS lookup on the relay's own resolver
- `idle`: the median round trip to 1.1.1.1, 8.8.8.8 and 9.9.9.9
- `loaded`: the same round trip while 4 downloads are running. It's `idle`
  plus how much the round trip goes up (the 90th percentile). This is the
  number that tells you whether a video call will stutter while something
  else downloads.
- `down`: the download speed of those 4 downloads

The downloads run for 6 seconds. The first second isn't counted, so they're
at full speed by the time the clock starts, and the speed comes from the
remaining 5 seconds.

A download can come out too slow (your line is busy with something else, or
the server is sending slowly), but never too fast. So when a run is below a
quarter of the relay's usual speed, the downloads run again and the faster
run is kept, along with its `loaded`. The usual speed is the median of the
relay's last 5 full tests from the past 7 days that got a result (if there
are two middle values, the faster one). A relay needs at least 3 of those
tests to have a usual speed. Until then, it keeps its single run.

### The score

The score is `dns` + `loaded`, in milliseconds, and lower is better. In other
words, it's how long name lookups take plus how responsive the relay stays
under a full download. A relay that downloads at less than half the median
speed is never picked, however good its score.

## How watch picks relays

`watch` works through the relays in the countries you've allowed: the one
you've picked in Mullvad, or the ones you've given with `--countries` (see
[Usage](usage.md#choosing-countries)). Only those relays are pinged.

### Large sets of relays

Up to 50 relays are all pinged. With more than that, for example when
Mullvad is set to "any location" or you use `all`, the ping happens in two
rounds, in `scan` as well:

1. **Scouts.** One relay from each city is pinged, preferring one that's been
   tested recently. All countries together have about 80 cities, so that's
   about 80 pings. The city of the fastest scout becomes the centre.
2. **Neighbours.** Then it pings every relay in the cities nearest the
   centre, adding whole cities until there are at least 50 relays (the last
   city can add about 20 more). It also adds any relay tested in the last 7
   days, and your current relay. That's usually 50 to 150 relays, and only
   those get tested.

The centre follows you around. If you fly from Europe to New York, the next
ping puts the centre in New York. `watch` redoes this whenever the allowed
countries change or Mullvad's relay list adds a relay to the pool, removes one
from it or gives one a new key or address, and once an hour (every 10 minutes
while the network seems unstable), but not after switching relays.

If fewer than half of the scouts answer (or none, with fewer than 4 of
them), the network counts as unstable, since with only a few answers the
fastest scout could be far away from you.

### Which relay gets tested next

The small tests alternate between your current relay and one other. That
other relay is chosen at random, either one that hasn't been tested yet
(favouring a fast ping) or one that has (favouring a good result). So the set
of tested relays grows slowly over time.

When a relay beats your current one in the small test, both get the full
test. Mullvad only switches if the new relay's score is below 0.8 of the
current one's, because every switch drops your open connections, so it has
to be worth it.

### When your current relay isn't in the allowed countries

This happens if you untick its country in the menu, for example. `watch`
then switches to the first allowed relay that passes the full test. That
includes a relay Mullvad picked for you when you chose a country, a city or
"any location".

A relay you've picked yourself in Mullvad (so the location setting is that
one relay) is left alone, and `watch` doesn't test anything while it's
outside the allowed countries. The same goes when Mullvad deactivates or
removes a relay you picked, even for a while: `watch` won't move you to
another one, which could be in another country, until you change the setting,
whereas a relay that Mullvad or this program (`watch` or `scan`) picked is
replaced by the best one a scan finds. A scan measures from outside the
tunnel, so it waits while Mullvad is reconnecting or stuck in an error, and
`watch` says so once in its log and tries again at each step. When Mullvad
picked the relay because you chose a country, a city or "any location",
Mullvad can connect to another relay there, so nothing is tested until
Mullvad is either connected, in which case its new relay is tested as usual,
or off, in which case a scan picks one. When this program picked it, though,
that relay is the location setting itself, and Mullvad can't connect to a
relay that isn't in its list, so connecting only takes Mullvad back to the
error. Instead, disconnect Mullvad and leave it off until `watch` has picked
a new relay at its next step (up to `--interval` later, plus the time the
scan takes), then connect it again: the log says when the scan has set the
relay, and that Mullvad is off if it still is once the scan is done. Off with
lockdown mode on blocks the scan too, until you turn lockdown mode off (or,
when Mullvad picked the relay, connect Mullvad), and the log says which. With
`--dry-run`, though, `watch` never sets a relay, so turning Mullvad off only
shows what a scan would pick, and the log asks you to select another relay in
Mullvad instead.

### When the network seems unstable

If fewer than half of the pinged relays or scouts answer (or none, with
fewer than 4 of them), `watch` doesn't test anything and pings again in 10
minutes.

#!/usr/bin/env python3
"""Synthetic history for the pictures in the README. Prints the JSON of /data.json
without what the program works out from the history (failed tests, scores, the
ranking, the relay table, the speed in the bar): docs/screenshots.sh adds those
with `mullvad-relay-picker fill-data`, so the rules stay in the program only.

The data is invented: no test ran. It shows a user in Singapore for 24 hours.
Mullvad is set to Singapore, and the user checked Malaysia and Indonesia in the
menu, so the pool is the relays of those three countries. A scan selects
sg-sin-wg-002. In the evening that relay becomes slow, and the watch job changes
to sg-sin-wg-001. The times are relative to now, or to DEMO_NOW (Unix time) if
it is set, and the random numbers have a fixed seed, so two runs with the same
DEMO_NOW give the same data.
"""
import json
import os
import random
import time

rng = random.Random(7)
now = int(os.environ.get("DEMO_NOW") or time.time())
HOUR = 3600

# hostname: (city, idle round trip in ms from Singapore, download in Mbps)
RELAYS = {
    "sg-sin-wg-001": ("Singapore", 3.1, 470),
    "sg-sin-wg-002": ("Singapore", 3.4, 455),
    "sg-sin-wg-003": ("Singapore", 4.2, 310),
    "my-kul-wg-001": ("Kuala Lumpur", 9.5, 380),
    "my-kul-wg-002": ("Kuala Lumpur", 10.4, 350),
    "id-jpu-wg-001": ("Jakarta", 14.8, 300),
    "id-jpu-wg-002": ("Jakarta", 15.6, 70),
}
# The countries with a relay, for the Countries menu. Mullvad has more.
COUNTRIES = {"au": "Australia", "de": "Germany", "hk": "Hong Kong", "id": "Indonesia", "jp": "Japan",
             "my": "Malaysia", "nl": "Netherlands", "se": "Sweden", "sg": "Singapore", "th": "Thailand",
             "gb": "UK", "us": "USA"}
# The extra round trip under load, in ms. sg-sin-wg-003 is a busy relay.
LOAD = {"sg-sin-wg-003": 24.0, "id-jpu-wg-002": 40.0}

START = now - 24 * HOUR
SCAN = START + 20 * 60            # the scan selects sg-sin-wg-002
SLOW = now - 10 * HOUR            # sg-sin-wg-002 becomes slow
CHANGE = now - int(9.4 * HOUR)    # the watch job changes to sg-sin-wg-001
FIRST, OLD, NEW = "my-kul-wg-001", "sg-sin-wg-002", "sg-sin-wg-001"

samples, events = [], []


def current(at):
    return FIRST if at < SCAN else OLD if at < CHANGE else NEW


def slow(relay, at):
    """How slow sg-sin-wg-002 is at this time: 0 = normal, 1 = worst."""
    if relay != OLD or at < SLOW:
        return 0.0
    return min(1.0, (at - SLOW) / (0.5 * HOUR))


def full(relay, at, failed=False):
    """One full test. Returns its score."""
    _, idle, mbps = RELAYS[relay]
    bad = slow(relay, at)
    idle = idle * rng.uniform(0.95, 1.12)
    dns = idle + rng.uniform(1.5, 3.5)
    loaded = idle + LOAD.get(relay, 5.0) * rng.uniform(0.7, 1.4) + bad * rng.uniform(110, 170)
    down = mbps * rng.uniform(0.9, 1.08) * (1 - 0.7 * bad)
    if failed:
        dns, loaded, down = 4000.0, 2000.0, 0.0
    samples.append({"at": at, "relay": relay, "handshake_ms": round(idle * rng.uniform(0.9, 1.1), 3),
                    "dns_ms": round(dns, 3), "idle_ms": round(idle, 3), "loaded_ms": round(loaded, 3), "down_mbps": round(down, 3)})
    return dns + loaded


def small(relay, at, calm=False):
    """One small test of the watch job: DNS plus idle round trip."""
    _, idle, _ = RELAYS[relay]
    bad = slow(relay, at)
    if not calm and (rng.random() < 0.004 + 0.12 * bad or abs(at - (now - 52 * 60)) < 60):
        events.append({"at": at, "relay": relay, "kind": "no_answer"})
        return
    ms = 2 * idle + rng.uniform(1.5, 4.0) + bad * rng.uniform(15, 45)
    if not calm and rng.random() < 0.06:
        ms += rng.uniform(8, 45)
    events.append({"at": at, "relay": relay, "kind": "light", "ms": round(ms, 3)})


# The scan: the pool has no more relays than --relays (10), so each one gets a full test.
for i, relay in enumerate(RELAYS):
    full(relay, SCAN - 60 + i * 5)
events.append({"at": SCAN, "relay": OLD, "kind": "change", "from": FIRST, "by": "scan"})

# The watch job: one small test each 120 s, the current relay and one other relay in turn.
others = list(RELAYS)
ticks = list(range(now - 40, START, -120))[::-1]
for n, at in enumerate(ticks):
    at += rng.randint(-3, 3)
    here = current(at)
    if (len(ticks) - 1 - n) % 2 == 0:
        small(here, at, calm=now - at < 12 * 60)
    else:
        # Near relays get more tests than far relays.
        pick = rng.choices(others, weights=[1 / (2 + RELAYS[r][1]) for r in others])[0]
        small(pick if pick != here else "my-kul-wg-002", at)

# Full tests: the current relay with one other relay that had a good small test.
REFUSED = [(21.0, "sg-sin-wg-003"), (17.5, "my-kul-wg-001"), (14.2, "sg-sin-wg-001"), (12.1, "my-kul-wg-002"),
           (7.6, "sg-sin-wg-003"), (5.9, "sg-sin-wg-002"), (4.4, "my-kul-wg-001"), (3.0, "id-jpu-wg-001"),
           (1.7, "sg-sin-wg-002"), (0.6, "sg-sin-wg-003")]
for hours, relay in REFUSED:
    at = now - int(hours * HOUR)
    mine = full(current(at), at)
    theirs = full(relay, at + 8)
    events.append({"at": at + 16, "relay": relay, "kind": "refused", "score": round(theirs, 3),
                   "current": current(at), "current_score": round(mine, 3)})
# The relay change: sg-sin-wg-002 is slow, sg-sin-wg-001 is below 0.8 of its score.
full(OLD, CHANGE - 16)
full(NEW, CHANGE - 8)
events.append({"at": CHANGE, "relay": NEW, "kind": "change", "from": OLD, "by": "watch"})
# A full test of the current relay, about one each 50 minutes.
for at in range(SCAN + 25 * 60, now - 20 * 60, 50 * 60):
    full(current(at), at + rng.randint(-240, 240))
# One failed full test, and two more tests of the slow relay.
full(NEW, now - int(2.3 * HOUR), failed=True)
for hours in (9.9, 9.7):
    full(OLD, now - int(hours * HOUR))

samples.sort(key=lambda row: row["at"])
events.sort(key=lambda row: row["at"])
print(json.dumps({"connected": NEW, "selected": NEW, "cities": {r: RELAYS[r][0] for r in RELAYS},
                  "countries": [{"code": c, "name": n} for c, n in sorted(COUNTRIES.items(), key=lambda kv: kv[1])],
                  "pool": {"name": "sg, my, id", "relays": list(RELAYS)},
                  "mullvad_location": "sg", "mullvad_location_lost": False,
                  "samples": samples, "events": events}))

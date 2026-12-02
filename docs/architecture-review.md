# Architecture review

This is a review of mullvad-relay-picker as it stood on 2 December 2026, at
commit `02c92e9` (v0.1.1). That's about 5,000 lines of Rust, a 1,350-line
Swift menu bar app and a 420-line history page. I read all of the Rust, and
the parts of the Swift app that run the test job and read its data, then ran
the unit tests (all 139 pass) and clippy (clean).

In short, the logic is careful, and well tested wherever it's pure, and the
security thinking is better than in most projects this size. The main
problems are about where things live rather than what they do: `main.rs`
holds most of the program, the code that decides when to switch relays can
only be tested against a real Mullvad account, and the history grows forever
and gets sent whole to the menu bar every minute.

## The pieces

There are two programs. The Rust program does all the work, and the Swift
app is a thin shell around it, which starts `mullvad-relay-picker run`,
reads its history page's data every minute and draws the menu. The Rust
program never talks to the Mullvad daemon directly: it runs the `mullvad`
command and reads the relay list that the Mullvad app keeps on disk.

```mermaid
flowchart LR
    user(["You"])
    subgraph mac["Your computer"]
        app["Menu bar app<br/>(Swift)"]
        browser["Browser<br/>history page"]
        subgraph picker["mullvad-relay-picker run"]
            watch["watch thread<br/>tests and switches"]
            ui["ui thread<br/>127.0.0.1:8765"]
        end
        cli["mullvad command"]
        daemon["Mullvad daemon"]
        cache[("relays.json<br/>Mullvad's relay list")]
        hist[("samples.jsonl<br/>events.jsonl")]
        keyfile[("key.json")]
    end
    relays["Mullvad relays<br/>(WireGuard, UDP 51820)"]
    api["api.mullvad.net"]
    dl["speed.cloudflare.com<br/>mensura.cdn-apple.com"]

    user --> app
    app -- "starts, stops" --> picker
    app -- "GET /data.json every 60 s" --> ui
    browser -- "GET / and /data.json" --> ui
    watch -- "status, relay get, relay set" --> cli --> daemon
    ui -- "status, relay get" --> cli
    watch -- "reads once at start" --> cache
    watch -- "appends" --> hist
    ui -- "reads all of it" --> hist
    watch -- "own tunnels, around the VPN" --> relays
    relays --> dl
    picker -. "setup and uninstall only" .-> api
    picker -. "reads" .-> keyfile
```

The clever part is the tunnels. Each test opens its own WireGuard tunnel
inside the process, with `boringtun` for WireGuard and `smoltcp` for TCP and
UDP, so your real connection stays on its relay while a background test
measures another one. Split tunnelling is what lets those packets go around
the VPN in the first place.

## The Rust modules

| Module | Lines (without tests) | Tests | What it does |
|---|---:|---:|---|
| `main.rs` | 1,366 | 25 | The command line, `setup` and `uninstall`, the pool, `scan`, the `watch` loop, and the result tables |
| `key.rs` | 815 | 40 | The program's WireGuard key, and the Mullvad API calls that add and remove its device |
| `tunnel.rs` | 819 | 22 | One WireGuard tunnel: handshake, DNS, round trips, HTTPS and the download test |
| `mullvad.rs` | 422 | 14 | The `mullvad` command, and the file that remembers which relay this program set |
| `measure.rs` | 421 | 10 | `Sample`, the score, the constants of a test, DNS packets, and the test of your direct connection |
| `ui.rs` | 310 | 14 | The local web server and `data.json` |
| `relays.rs` | 204 | 10 | Mullvad's relay list, matching locations, scouts and nearest cities |
| `store.rs` | 162 | 4 | The two history files |
| `ping.rs` | 59 | 0 | TCP-connect ping to many relays at once |

The dependency graph between them mostly points the right way, from the
commands down to the adapters, but it has a cycle and one arrow that points
back up to the top.

```mermaid
flowchart TD
    main["main.rs<br/>CLI, setup, scan, watch"]
    ui["ui.rs"]
    key["key.rs"]
    tunnel["tunnel.rs"]
    mullvad["mullvad.rs"]
    store["store.rs"]
    relays["relays.rs"]
    measure["measure.rs"]
    ping["ping.rs"]

    main --> ui & key & tunnel & mullvad & store & relays & measure & ping
    key --> tunnel & relays
    key <--> mullvad
    tunnel --> measure & relays
    mullvad --> store
    store --> measure
    ping --> measure
    ui --> mullvad & store & relays
    ui -- "crate::pool_from" --> main

    linkStyle 10 stroke:#d33,stroke-width:2px
    linkStyle 19 stroke:#d33,stroke-width:2px
```

The two red arrows are the ones to fix. `key` and `mullvad` call each other
(`mullvad::unsettled` borrows `key::run_again` for its advice text), and
`ui` reaches up into `main` for `pool_from`, which means the pool rules live
in the binary's root module instead of a module of their own.

## The main types

```mermaid
classDiagram
    class Relays {
        +locations: HashMap~String, Location~
        +relays: Vec~Relay~
        +dns: Ipv4Addr
        +get(hostname) Relay
        +matching(filters) Vec~Relay~
        +near(pool, center, count, keep) Vec~Relay~
        +scouts(pool, prefer) Vec~Relay~
    }
    class Relay {
        +hostname
        +location
        +public_key
        +ipv4_addr_in
        +provider
        +owned
    }
    class Tunnel {
        -link: Link
        -queue: Queue
        -interface: smoltcp Interface
        -sockets: SocketSet
        +handshake_ms
        +open(key, relay, dns) Tunnel
        +light() f64
        +sample(relay, tls, usual) Sample
        +https(tls, host, request) bytes
    }
    class Link {
        -udp: UdpSocket
        -wireguard: boringtun Tunn
        +open(key, relay)
        +encrypt(packet)
        +decrypt(datagram, sink)
    }
    class Queue {
        from_relay
        to_relay
    }
    class Sample {
        +relay
        +at
        +handshake_ms
        +dns_ms
        +idle_ms
        +loaded_ms
        +down_mbps
        +load: Option~Load~
        +skipped
        +score() f64
        +failed() bool
    }
    class Load {
        +hosts
        +stream_bytes
        +ended
        +other_mbps
    }
    class Watch {
        relays
        key
        pool
        pinged
        ping_order
        results
        refused
        test_current
        left_alone
        silent
        +step()
    }
    class Key {
        +private_key
        +address
        +name
    }
    class Api {
        <<trait>>
        +call(token, method, path, body)
    }
    class Route {
        <<enum>>
        Direct
        Tunnel(Tunnel)
    }
    class Constraints {
        +location: Location
        +providers
        +owned
    }
    class Event {
        <<enum>>
        Light
        NoAnswer
        Refused
        Change
    }

    Relays "1" *-- "many" Relay
    Tunnel *-- Link
    Tunnel *-- Queue
    Tunnel ..> Sample : makes
    Sample *-- Load
    Watch --> Relays
    Watch --> Key
    Watch ..> Tunnel : opens one per test
    Route ..|> Api
    Route --> Tunnel
    Watch ..> Constraints : reads each step
    Watch ..> Event : writes
```

`Queue` is a nice touch: it's the `smoltcp` device, so `smoltcp` thinks it's
talking to a network card when it's really pushing IP packets into a queue
that `Link` encrypts and sends to the relay over UDP. `Api` is the one trait
in the program, and it's there so the key tests can give their own replies
instead of calling Mullvad.

## How it runs

### The app starting the job

```mermaid
sequenceDiagram
    participant U as You
    participant A as Menu bar app (Job)
    participant P as mullvad-relay-picker
    participant M as mullvad command

    A->>P: setup --no-new-key
    P->>M: split-tunnel get, add if missing
    alt no key yet
        P-->>A: exit 3 (ASK_FIRST)
        A->>U: "Add one device to your Mullvad account?"
        U-->>A: Add the Device
        A->>P: setup
        P-->>A: exit 0
    else key is there
        P-->>A: exit 0
    end
    A->>P: run --with-parent [--countries ...]
    Note over P: the watch and ui threads start, and a third<br/>thread exits the process if the app goes away
    loop every 60 s, and whenever you open the menu
        A->>P: GET /data.json (X-Relay-Picker: 1)
        P->>M: status -j, relay get, relay get
        P-->>A: the whole history as JSON
    end
    Note over A,P: if the job stops, the app shows the last line<br/>of the log and tries again after 60 s
```

### One step of `watch`

This runs every two minutes, and it's where the program decides whether to
switch.

```mermaid
sequenceDiagram
    participant W as Watch::step
    participant M as mullvad command
    participant G as ping
    participant T as Tunnel
    participant S as store

    W->>M: status -j (connected relay)
    opt the connected relay changed
        W->>M: check_path: split tunnel list, then exit IP via 1.1.1.1
    end
    W->>M: relay get (selected relay)
    W->>M: relay get (location, providers, ownership)
    alt pool changed, or last ping over an hour old
        W->>G: TCP connects to the pool (scouts first if over 50)
        G-->>W: relays that answered, fastest first
        Note over W: under half answered: test nothing for 10 min
    end
    W->>W: target = current relay, or every other step another one
    W->>T: open a tunnel, small test (DNS + idle round trip)
    W->>S: event light or no_answer
    alt target under 0.8 of current, and not refused this hour
        W->>T: full test of target
        W->>T: full test of current
        W->>S: append both samples
        alt score under 0.8 of current, and at least half its speed
            W->>M: relay set location target
            W->>S: event change
        else
            W->>S: event refused
        end
    end
```

Here's the same decision as states, which is easier to follow than the code,
because `step` spreads it over about 80 lines with five early returns.

```mermaid
stateDiagram-v2
    [*] --> ReadMullvad
    ReadMullvad --> Waiting: unstable ping under 10 min ago
    ReadMullvad --> Ping: pool changed or ping over 1 h old
    ReadMullvad --> CheckCurrent: ping still fresh
    Ping --> Waiting: under half answered
    Ping --> CheckCurrent: enough answered
    CheckCurrent --> Scan: no single relay selected
    CheckCurrent --> LeftAlone: outside the pool, picked by hand
    CheckCurrent --> SmallTest: in the pool
    CheckCurrent --> SmallTest: outside the pool, set by Mullvad or this program
    SmallTest --> Done: target is current, no handshake, or not better
    SmallTest --> FullTests: target looks better
    FullTests --> Switch: clearly better
    FullTests --> Refused: not better
    Waiting --> [*]
    LeftAlone --> [*]
    Scan --> [*]
    Done --> [*]
    Switch --> [*]
    Refused --> [*]
```

### Choosing which relays to ping

```mermaid
flowchart TD
    A["--countries, or the location set in Mullvad"] --> B["relays that match,<br/>with Mullvad's provider and ownership"]
    B --> C{"50 relays or fewer?"}
    C -- yes --> P["ping all of them"]
    C -- no --> D["scouts: one relay per city,<br/>preferring one tested recently"]
    D --> E{"at least half answered?"}
    E -- no --> U["network unstable:<br/>test nothing, ping again in 10 min"]
    E -- yes --> F["centre = city of the fastest scout"]
    F --> G["whole cities nearest the centre until there are 50,<br/>plus relays tested in the last 7 days, plus the current one"]
    G --> P
    P --> H{"at least half answered?"}
    H -- no --> U
    H -- yes --> I["ping order: the relays to test"]
```

### A full test inside one tunnel

```mermaid
sequenceDiagram
    participant T as Tunnel
    participant R as Relay
    participant D as Relay's resolver 10.64.0.1
    participant P as 1.1.1.1 / 8.8.8.8 / 9.9.9.9
    participant F as Download server

    T->>R: WireGuard handshake (resent every 0.5 s, gives up at 3 s)
    R-->>T: handshake reply = handshake_ms
    loop 5 names
        T->>D: DNS A query
        D-->>T: answer (median = dns_ms)
    end
    loop 12 probes
        T->>P: TCP connect to port 443 (median = idle_ms)
    end
    T->>D: look up the download host
    par 4 downloads for 6 s
        T->>F: HTTPS GET, Connection: close
        F-->>T: file bytes (the first second isn't counted)
    and probes every 150 ms
        T->>P: TCP connect (90th percentile rise + idle = loaded_ms)
    end
    alt first file gives no result (status, TLS error, no reply)
        T->>F: same again with the second file
    end
    alt speed under a quarter of the relay's usual speed
        T->>F: run again, keep the faster run
    end
```

Everything in the tunnel runs on one thread, in one loop that calls `pump`
over and over, which moves packets between the UDP socket, `boringtun` and
`smoltcp` and waits at most 1 ms for a packet. That's busy, but a test only
lasts a few seconds, so it's a fair trade for not needing an async runtime.

### Adding a device without losing it

`setup` has to survive a lost reply from Mullvad's API, since a device that
was added but never saved would use up one of your five slots without you knowing. It
handles that with a pending file, which is a small two-phase commit.

```mermaid
sequenceDiagram
    participant S as setup
    participant F as key files
    participant A as api.mullvad.net

    S->>S: Route::choose: direct only if Mullvad is off,<br/>or this program's packets go through it,<br/>else through a tunnel with the old key
    S->>A: POST /auth/v1/token (account number)
    S->>A: GET /accounts/v1/devices
    opt key.json.new is left from an earlier run
        S->>F: adopt it if its device is on the account, then delete it
    end
    S->>F: write key.json.new (mode 0600, temp file + rename)
    S->>A: POST /accounts/v1/devices (new public key)
    alt reply arrives
        A-->>S: device name and address
        S->>F: write key.json, delete key.json.new
        S->>A: DELETE the old device
    else 4xx
        S->>F: delete key.json.new (nothing was added)
    else no reply, or 5xx
        Note over S,F: key.json.new stays, and the next setup<br/>adopts it if the device turns out to exist
    end
```

### A request to the history page

```mermaid
flowchart TD
    R["request"] --> H{"Host is 127.0.0.1 or localhost<br/>on this port, exactly once?"}
    H -- no --> X["close with no reply"]
    H -- yes --> P{"path"}
    P -- "/" --> S1{"same-origin or none,<br/>or a top-level navigation?"}
    P -- "/data.json" --> S2{"same-origin or none,<br/>and X-Relay-Picker: 1?"}
    S1 -- yes --> OK["200 with CSP, nosniff,<br/>COOP and CORP headers"]
    S1 -- no --> X
    S2 -- yes --> OK
    S2 -- "no header, otherwise fine" --> B["400: send the header"]
    S2 -- "from another site" --> X
```

The server is about 150 lines of hand-written HTTP, and it's the right call
here, since it answers two paths on localhost and pulling in a web framework
would have doubled the dependency tree.

## What's good

**The tests are around the decisions.** Most functions that decide something
are pure and take what they need as arguments: `way`, `plan` and `key_step`
for the key, `ping_due`, `healthy`, `outside_pool` and `ping_set` for
`watch` (with the ping passed in as a closure, so a test can fake the
network), and every `parse_*` in `mullvad.rs` is split from the `run` that
gets its text. That's why 139 tests run in a quarter of a second without
touching the network.

**It's careful about failure in the middle.** The key is written through a
temporary file, `fsync` and a rename, the pending `.new` file covers a lost
reply, and `mullvad::select` saves the old location setting before *and*
after `relay set`, so a stop between the two loses nothing. `watch` also
refuses to test anything when fewer than half of the relays answer a ping,
which stops a bad Wi-Fi minute from making a good relay look slow.

**The security thinking is real.** Calls that carry your account number
never leave from your own IP address while the VPN is on (`Route` either
goes direct inside the VPN or through a tunnel with the old key, and errors
out in any state it doesn't know). The local page defends against DNS
rebinding and against other sites timing it. `setup` warns when you can
replace the program at its path, since anything at that path bypasses the
VPN. On the release side, the job that compiles the dependencies never sees
the signing keys, every action is pinned to a commit, and CI runs gitleaks
and cargo-audit.

**It keeps the dependencies small.** There are 12 direct dependencies and
155 crates in total, with no async runtime, and threads only where they
help (the ping fan-out, the direct downloads, and one thread per page
request).

**The code has limits on it.** `Cargo.toml` turns on clippy's complexity
lints and `clippy.toml` sets them tight (cognitive complexity 15, 80 lines,
5 arguments, 4 levels of nesting), so a function can't grow into a monster
without CI noticing.

## What needs work

These are in order of how much I'd want them fixed.

### 1. The history grows forever, and goes to the app whole every minute

`data.json` is the whole of `samples.jsonl` and `events.jsonl`, sent every
60 seconds and every time you open the menu. On this computer, after about a
day and a half, that's already 118 KB, with 1,148 events. `watch` adds one
event every two minutes, so that's about 60 KB a day, or around 20 MB after
a year, which the Rust program reads, parses and serialises, and the Swift
app downloads and parses, every minute, forever. The menu bar only shows the
last two hours of small tests plus the full tests, and the page filters by
range too, so nearly all of that is thrown away on arrival.

It needs a `since` on `data.json` (or a server-side window: the last few
days of events, and all the full tests, which are small), and some
retention, for example rolling events older than 30 days into one line per
relay per day. `store::usual_mbps` also rereads the whole of
`samples.jsonl` before every full test, which is fine today and won't be in
a year.

### 2. `main.rs` holds most of the program

At 1,366 lines without its tests, `main.rs` has the CLI, `setup` and
`uninstall` with the split tunnel checks, the pool rules, the ping rounds,
`scan`, the whole `Watch` state machine and the result tables. It's the
reason `ui.rs` has to call `crate::pool_from`. I'd split it by job:

```
src/
  main.rs       CLI parsing and dispatch only
  install.rs    setup, uninstall, the split tunnel list, the writable-path check
  pool.rs       pool_from, ping_set, healthy, keep_set
  scan.rs       scan, candidates, best
  watch.rs      Watch, step, other, full_test_and_change
  table.rs      header, row, print_table
```

That's mostly moving code, with no change to what it does, and `ui.rs` would
then depend on `pool.rs` like everything else.

### 3. The switching logic can only be tested against a real Mullvad

The pure helpers are well covered, but `Watch::step`, `full_test_and_change`
and `scan`, the code that actually decides to switch your VPN, call
`mullvad::*`, `store::*` and `Tunnel::open` directly, so there's no way to
run them in a unit test. `tests/macos.sh` and `tests/container.sh` cover
them end to end, but they need an account and a few minutes, so they don't
run in CI, and the coverage job prints a number with no floor.

`key.rs` already shows the fix with its `Api` trait. The same for `watch`
would be two small traits, something like `Vpn` (connected relay, selected
relay, constraints, select) and `Tester` (small test, full test), with the
real ones wrapping `mullvad.rs` and `Tunnel`. Then a test can say "the other
relay wins the small test but loses the full test" and check that the result
is a `refused` event, no switch, and no retest within the hour.

### 4. The same rules are written three times, in three languages

The rule for a failed test is in Rust (`Sample::failed`), in Swift
(`dns >= 3999 || loaded >= 1999`) and in the page's JavaScript, with the
same literals. The 0.5 speed floor is in Rust and Swift. There are five
medians: Rust's `quantile(…, 0.5)` takes the lower middle value and
`store::higher_median` takes the higher one, Swift's `median` takes the
lower and `barSpeed` the higher, and the page's takes the lower. The
comments say "the same rule" in each place, but nothing checks that they
stay the same.

The Rust program already reads every sample, so it could send `failed` and
`score` with each one, and the ranking ready-made, and the app and the page
would only draw what they're given.

### 5. Errors and commands are strings

`Res<T>` is `Box<dyn Error>`, and the program finds out what went wrong by
looking at the text. `key::not_done` downcasts to `Refused`, `may_stay`
checks whether the message already contains "run … again", and the Swift
app shows the last line of the output as the error. The command that's
running is passed as a `&str` through about ten functions and compared
against four string constants (`NEW_KEY`, `SETUP`, `UNINSTALL`,
`UNINSTALL_APP`) to pick the advice, and the exit code 3 is written in both
Rust and Swift.

An `enum Command` would remove the string comparisons straight away, and a
small error enum for the cases callers act on (refused by the API, no
handshake, Mullvad in an unsettled state) would make the rest less fragile.
The advice text could then live in one function that matches on both.

### 6. `mullvad.rs` is two things

Half of `mullvad.rs` is a plain adapter for the `mullvad` command, and the
other half is this program's memory of which relay it set and what your
location setting was before (`origin`, `saved`, `LOST`, `CHOSEN` and the
`mullvad-location` file). The second half is what pulls in `store` (for the
file's folder and for `last_change`), and the advice text is what pulls in
`key`. Moving the memory into its own module, and the advice text out to
wherever item 5 puts it, would leave `mullvad.rs` with no dependencies at
all and break the cycle.

### 7. The relay list is read once, and the job runs for weeks

`relays::load()` runs once at the start of `run`, and the menu bar app keeps
that process going until you quit. Mullvad updates `relays.json` from time
to time, so relays added since then are never tested, and a relay that's
gone, or whose key changed, just gives no handshake, which also counts
towards the "your key may be blocked" hint after six in a row. Reloading the
file when its modification time changes, at each pool refresh, would fix it.

### 8. Smaller things

- `Watch` has 15 fields, several of which only make sense together
  (`test_current`, `left_alone`, `refused`, `connected` as an
  `Option<Option<String>>`), so the state machine is implicit. Naming the
  states, roughly as in the diagram above, would make `step` shorter.
- `step` calls the whole of `scan` when no single relay is selected, which
  prints a table into the log and uses a hard-coded 10 relays instead of
  `ScanArgs`'s default.
- `mullvad relay get` is parsed from its human-readable output (`status -j`
  is JSON, the rest isn't). The tests pin the format, but a Mullvad update
  could change it, and `watch` would then stop switching, with a
  `no "Location:"` error in the log. A message that names the Mullvad
  version would help.
- `ping.rs` is the only module with no tests. `round_trips` is easy to test
  with a listener on 127.0.0.1 and a closed port.

## Scorecard

| Area | Grade | Why | Issues to get it to A |
|---|:-:|---|---|
| Logic and correctness | A- | Careful rules, well reasoned, and backed by tests for the pure parts | [#35](https://github.com/shyal/mullvad-relay-picker/issues/35), [#36](https://github.com/shyal/mullvad-relay-picker/issues/36), [#37](https://github.com/shyal/mullvad-relay-picker/issues/37), [#38](https://github.com/shyal/mullvad-relay-picker/issues/38) |
| Security | A | API calls never leak your IP, a hardened local page, and a split release pipeline | |
| Build, CI and releases | A | Pinned actions, lints as gates, audit, secret scanning, attestation | [#33](https://github.com/shyal/mullvad-relay-picker/issues/33) keeps it there |
| Module structure | C+ | One very large module, a cycle, and the UI reaching into the root | [#30](https://github.com/shyal/mullvad-relay-picker/issues/30), [#31](https://github.com/shyal/mullvad-relay-picker/issues/31), [#35](https://github.com/shyal/mullvad-relay-picker/issues/35), [#37](https://github.com/shyal/mullvad-relay-picker/issues/37) |
| Testability of the orchestration | C | The pure helpers yes, the switching decisions no | [#32](https://github.com/shyal/mullvad-relay-picker/issues/32), [#33](https://github.com/shyal/mullvad-relay-picker/issues/33) |
| Storage and data flow | C | Unbounded files, full rereads, and the whole history sent every minute | [#28](https://github.com/shyal/mullvad-relay-picker/issues/28), [#29](https://github.com/shyal/mullvad-relay-picker/issues/29) |
| Consistency across Rust, Swift and JS | C | The same rules copied by hand into three places | [#34](https://github.com/shyal/mullvad-relay-picker/issues/34) |

The plan for getting every row to an A, and the order to do it in, is in
[#39](https://github.com/shyal/mullvad-relay-picker/issues/39).

So the program does a hard thing well, and the problems are the kind you
can fix by moving code around and adding two traits and a `since`
parameter. I'd start with the history size, since it's the only one that
gets worse on its own just by leaving the app running.

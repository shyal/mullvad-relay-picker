# Architecture review

This is a review of mullvad-relay-picker as it stood on 4 December 2026, at
commit `be4e4a1` (v0.1.1). That's about 7,600 lines of Rust without the
tests, a 2,535-line Swift menu bar app and a 450-line history page. I read
all of the Rust, and the parts of the Swift app that run the test job, read
its data, check the VPN, wait for it to work again and run flaky mode, then
ran the unit tests (all 218 pass) and clippy (clean).

In short, the logic is careful, and well tested wherever it's pure, and the
security thinking is better than in most projects this size. Since the first
version of this review, two days earlier, the history has stopped growing
without bound, errors and commands have types of their own, the relay list
follows Mullvad's updates, each step of `watch` names its state and makes
its decision in a pure function that tests can call, the menu bar app and
the history page draw what the Rust program works out for them instead of
working it out again, and `watch` and `scan` now reach Mullvad, the tunnels
and the history through three traits, so that whole steps, switch and scan
included, run in `cargo test` against fakes, and the menu bar app checks
that something gets through the VPN, and says why when nothing does, from
what the `outside` module sees around it. The app can also wait, with
Mullvad off, until a tunnel through Mullvad carries traffic again, and tell
you so, from a check that the `recheck` module runs in a tunnel of the
program's own, with a lock that keeps it and the tests of `watch` from
opening two tunnels with one key at one relay, and since the last refresh it
has a flaky mode, which disconnects Mullvad while nothing gets through and
the internet works directly, and reconnects it once that check passes
again, with all of its rules in a new `flaky` module, as a pure `decide`
with tests of its own. What's left is mostly about where things live rather
than what they do: `main.rs` holds most of the program, five modules now
reach back up into it, `recheck` and `flaky` among them, and `flaky` and
`ui` call each other. The two bugs I found in the earlier versions of this
review (items 10 and 11) are both still there, though they're now easy to
pin with a test, as are the two smaller problems with the menu (items 12
and 13), the second of which `flaky.json` makes a little bigger again, and
so are the menu's `use`, which sets a relay without going through the
traits (item 14), the direct checks that the plan for them in #45 doesn't
allow (item 15), the check for "works again", which goes around the traits
too and can check a relay that Mullvad wouldn't connect to (item 16), and
the app's counting of misses and passes in Swift (item 17), though flaky
mode counts its own in Rust. This time I found two new things: flaky mode
reconnects only on that same check, so in watch only, with Mullvad set to a
location, it can disconnect Mullvad and never reconnect it by itself (item
18), and `flaky::step`, the function that runs `mullvad disconnect`, goes
around the traits with no test (item 19).

## The pieces

There are two programs. The Rust program does all the work, and the Swift
app is a thin shell around it, which starts `mullvad-relay-picker run`,
reads its history page's data every minute and draws the menu. The one
thing the app finds out for itself is whether anything gets through the
VPN, since the program's own traffic goes around it, and while Mullvad is
off it asks the program whether a tunnel would carry traffic again. With
flaky mode on, it passes what it found to the program once a minute, and the
program decides whether to disconnect or reconnect Mullvad. The Rust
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
        flakyfile[("flaky.json")]
        dlog[("daemon.log")]
    end
    relays["Mullvad relays<br/>(WireGuard, UDP 51820)"]
    api["api.mullvad.net"]
    dl["speed.cloudflare.com<br/>mensura.cdn-apple.com"]

    user --> app
    app -- "starts, stops, restarts" --> picker
    app -- "GET /data.json?since=2 h ago, every 60 s<br/>(and outside=1 after a missed check)" --> ui
    app -- "GET /recheck.json, every 5 min while Mullvad is off and you wait" --> ui
    app -- "GET /flaky.json with the misses in a row, every 60 s while flaky mode is on" --> ui
    app -- "HEAD through the VPN, every 60 s while connected" --> dl
    app -- "disconnect, connect" --> cli
    app -. "newest errors, for Diagnostics" .-> dlog
    browser -- "GET / and /data.json" --> ui
    watch -- "status, relay get, relay set" --> cli --> daemon
    ui -- "status, relay get, lockdown-mode get,<br/>and disconnect, connect for flaky mode" --> cli
    ui -- "reads and writes" --> flakyfile
    watch -- "reads again when Mullvad changes it" --> cache
    watch -- "appends, rolls up after 30 days" --> hist
    ui -- "reads all of it, appends recheck and flaky events" --> hist
    watch -- "own tunnels, around the VPN" --> relays
    ui -- "one tunnel for each recheck" --> relays
    relays --> dl
    picker -. "setup and uninstall, a HEAD with outside=1, and one with each recheck" .-> api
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
| `main.rs` | 2,162 | 52 | The command line, `setup` and `uninstall`, the pool, `scan`, the `watch` loop with its states, its pure `decide` and its rules for what goes in the log, the menu's `use`, and the result tables (the tests include the fakes of `world`'s traits) |
| `tunnel.rs` | 832 | 22 | One WireGuard tunnel: handshake, DNS, round trips, HTTPS and the download test, and the `alone` lock that keeps two of them in this process from being open at once |
| `key.rs` | 792 | 41 | The program's WireGuard key, and the Mullvad API calls that add and remove its device |
| `ui.rs` | 649 | 25 | The local web server, `data.json` with what the app and the page show already worked out (`fill`), `another` relay for the menu included, `recheck.json` and `flaky.json` |
| `flaky.rs` | 604 | 13 | Flaky mode: the pure `decide`, which disconnects after two misses in a row when `outside::diagnose` says the internet works directly, and reconnects after two passes of `recheck` once the wait is over, the wait that doubles when a reconnect doesn't hold, the query and reply of `flaky.json`, and `step`, which runs `mullvad disconnect` or `connect` and keeps the state in `flaky.json` |
| `mullvad.rs` | 537 | 16 | The `mullvad` command, with `connect`, `disconnect` and `lockdown-mode get` for flaky mode, the error for output it can't read, and the file that remembers which relay this program set |
| `store.rs` | 520 | 11 | The two history files, the roll-up of old small tests, and the cached reads |
| `measure.rs` | 457 | 13 | `Sample`, the score, the medians, the constants of a test, DNS packets, and the test of your direct connection |
| `relays.rs` | 325 | 11 | Mullvad's relay list, read again when Mullvad changes it, matching locations, scouts and nearest cities |
| `outside.rs` | 217 | 3 | What the program sees around the VPN, for the app's warning: the recent handshakes of the small tests, direct checks of `api.mullvad.net` and 1.1.1.1, and the pure `diagnose` |
| `world.rs` | 169 | 0 | The traits `Vpn`, `Tester` and `History` that `watch` and `scan` reach the outside through, and the real versions, which wrap `mullvad`, the ping, `Tunnel` and `store` |
| `recheck.rs` | 145 | 4 | The check behind "Tell me when Mullvad works again": a request through a tunnel of the program's own to the relay Mullvad would connect to, and `api.mullvad.net` asked directly, at most once in 4 minutes |
| `error.rs` | 155 | 4 | `Command`, and the errors that callers tell apart |
| `ping.rs` | 73 | 3 | TCP-connect ping to many relays at once |

The dependency graph between them mostly points the right way, from the
commands down to the adapters, but it has two cycles and five arrows that
point back up to the top.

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
    error["error.rs"]
    world["world.rs<br/>Vpn, Tester, History"]
    outside["outside.rs"]
    recheck["recheck.rs"]
    flaky["flaky.rs"]

    main --> ui & key & tunnel & mullvad & store & relays & measure & ping & error & world & outside & recheck & flaky
    key --> tunnel & relays & mullvad & error
    tunnel --> measure & relays & error
    tunnel -- "Key, key::decode" --> key
    mullvad --> store & error
    store --> measure
    ping --> measure
    ui --> mullvad & store & relays & measure & outside & recheck & flaky
    outside --> store
    recheck --> key & tunnel & relays & mullvad & outside & store
    flaky --> outside & recheck & relays & store & mullvad
    world --> key & tunnel & mullvad & store & relays & measure
    ui -- "crate::pool_from, split_locations, MIN_DOWN_RATIO" --> main
    relays -- "crate::log" --> main
    world -- "crate::check_path, by_ping, log" --> main
    recheck -- "crate::log" --> main
    flaky -- "crate::log" --> main
    flaky -- "ui::lines" --> ui

    linkStyle 20 stroke:#d33,stroke-width:2px
    linkStyle 50 stroke:#d33,stroke-width:2px
    linkStyle 51 stroke:#d33,stroke-width:2px
    linkStyle 52 stroke:#d33,stroke-width:2px
    linkStyle 53 stroke:#d33,stroke-width:2px
    linkStyle 54 stroke:#d33,stroke-width:2px
    linkStyle 55 stroke:#d33,stroke-width:2px
```

The seven red arrows are the ones to fix. `key` and `tunnel` call each other,
since `tunnel` needs the `Key` type and `key::decode` to open a tunnel while
`key` needs a `Tunnel` to reach the API without your IP address (I missed this
cycle in the first version of this review, which drew only the one arrow).
`ui` reaches up into `main` for `pool_from` and `split_locations`, which means
the pool rules live in the binary's root module instead of a module of their
own, and since [#57](https://github.com/shyal/mullvad-relay-picker/pull/57)
for `MIN_DOWN_RATIO` as well, which its ranking shares with `best`. `relays`
does it too, for `crate::log`, and since
[#59](https://github.com/shyal/mullvad-relay-picker/pull/59) so does
`world`, whose real `Vpn`, `Tester` and `History` wrap `check_path`,
`by_ping` and `log`, three functions that are still in `main.rs`. The
cycle between `key` and `mullvad` that the first version showed is gone
since
[#53](https://github.com/shyal/mullvad-relay-picker/pull/53). The new
`outside` module, from
[#63](https://github.com/shyal/mullvad-relay-picker/pull/63), depends on
`store` alone, and nothing reaches back up from it. The `recheck` module of
[#68](https://github.com/shyal/mullvad-relay-picker/pull/68) doesn't go
through `world`'s traits but calls `key`, `tunnel`, `mullvad`, `outside` and
`store` itself (item 16), and it's the fourth module to reach up into the
root, for `crate::log`. The `flaky` module of
[#70](https://github.com/shyal/mullvad-relay-picker/pull/70) does the same
with `mullvad`, `recheck`, `outside` and `store` (item 19), and it's the
fifth to call `crate::log`. It also reads the events with `crate::ui::lines`
while `ui` calls `flaky::step` to answer `flaky.json`, so the two depend on
each other, which makes a second cycle (item 9).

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
    class Live {
        -path
        -state: Mutex~State~
        +load() Live
        +current() Arc~Relays~
    }
    class Watch {
        live
        relays: Arc~Relays~
        seen
        world: World
        dry_run
        countries
        missing
        pool
        pinged
        ping_order
        pinged_at
        results
        refused
        state: State
        path: PathCheck
        silent
        no_pool
        +step()
        -read() Look
        -act(relays, decision)
        -test(relays, current, other, outside)
        -scan(relays, selected, connected)
    }
    class State {
        <<enum>>
        Testing(current_next)
        Replacing
        LeftAlone(hostname, reason)
        ScanWaiting(line)
        Unstable(since, before)
    }
    class Look {
        relays: Arc~Relays~
        mullvad: mullvad State
        setting
        saved
        stable
    }
    class Decision {
        action: Action
        next: State
    }
    class Action {
        <<enum>>
        Nothing
        Log(line)
        Scan(selected, connected)
        Test(current, other, outside)
    }
    class World {
        +vpn: dyn Vpn
        +tester: dyn Tester
        +history: dyn History
    }
    class Vpn {
        <<trait>>
        +state()
        +selected_relay() Option~String~
        +saved()
        +constraints() Constraints
        +select(hostname, chosen)
        +keep(hostname, chosen)
        +check_path()
    }
    class Tester {
        <<trait>>
        +ping(relays) Vec~Relay~
        +light(relay, dns) Option~f64~
        +full(relay, dns, usual) Sample
        +direct() Sample
    }
    class History {
        <<trait>>
        +append(sample)
        +event(relay, event)
        +usual_mbps(relay)
        +tested_since(since)
        +log(line)
    }
    class Tunnels {
        +key: Key
        +tls
    }
    class Key {
        +private_key
        +address
        +name
    }
    class Api {
        <<trait>>
        +call(token, method, path, body) Result~String, Error~
    }
    class Error {
        <<enum>>
        Refused
        NoHandshake
        Unsettled
        NoKey
        Advised
        Other
    }
    class Command {
        <<enum>>
        Setup
        NewKey
        Uninstall
        UninstallApp
        Scan
        Test
        +run_again() String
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
        WouldChange
        Day
        Recheck
        Flaky
    }
    class Handshakes {
        +since
        +answered
        +no_answer
        +newest_answer
    }
    class Check {
        +at
        +error: Option~String~
        +answered() bool
    }
    class Diagnosis {
        <<enum>>
        NoInternet
        MullvadApi
        Key
        Tunnel
    }
    class Recheck {
        +at
        +relay: Option~String~
        +tunnel: Option~String~
        +api: Option~String~
        +works() bool
        +json() Value
    }
    class FlakyState {
        +off: Option~Off~
        +reconnected: Option~Reconnected~
        +last
    }
    class Off {
        +since
        +wait
        +relay
        +passes
        +asked
        +check: Option~Recheck~
    }
    class Input {
        +on
        +reconnect
        +misses
        +checked
        +mullvad
        +lockdown: Option~bool~
    }
    class FlakyDecision {
        +state: FlakyState
        +act
        +held: Option~Held~
    }
    class Held {
        <<enum>>
        Lockdown
        LockdownUnknown
        NoInternet
        Unknown
    }

    Relays "1" *-- "many" Relay
    Live o-- Relays : reads again when it changes
    Tunnel *-- Link
    Tunnel *-- Queue
    Tunnel ..> Sample : makes
    Sample *-- Load
    Watch --> Live
    Watch --> Relays
    Watch *-- World
    Watch *-- State
    Watch ..> Look : reads each step
    Look ..> Decision : decide(state, look, ...)
    Decision *-- Action
    Decision --> State : next
    World --> Vpn
    World --> Tester
    World --> History
    Tunnels ..|> Tester
    Tunnels --> Key
    Tunnels ..> Tunnel : opens one per test
    Route ..|> Api
    Route --> Tunnel
    Api ..> Error : fails with
    Error --> Command : Unsettled names it
    Vpn ..> Constraints : gives
    History ..> Event : writes
    Event ..> Handshakes : light and no_answer counted
    Handshakes ..> Diagnosis : diagnose(handshakes, api, internet)
    Check ..> Diagnosis
    Recheck ..> Tunnel : opens one, holding alone
    Recheck ..> Check : takes the API's
    Recheck ..> Event : written as
    Input ..> FlakyDecision : decide(state, input, now, diagnose, check)
    FlakyDecision --> FlakyState : next
    FlakyDecision --> Held
    FlakyState *-- Off
    Off --> Recheck : the newest that counted
    FlakyDecision ..> Diagnosis : asks for one after two misses
    FlakyDecision ..> Event : a flaky event once it acts
```

`Queue` is a nice touch: it's the `smoltcp` device, so `smoltcp` thinks it's
talking to a network card when it's really pushing IP packets into a queue
that `Link` encrypts and sends to the relay over UDP. Four traits stand in
for the outside world: `Api`, so the key tests can give their own replies
instead of calling Mullvad, and since
[#59](https://github.com/shyal/mullvad-relay-picker/pull/59) `Vpn`, `Tester`
and `History`, which `Watch` holds together as a `World`, so the tests of
`watch` and `scan` can swap in a Mullvad, test results and a history of
their own. (`store` has one more trait, `Fold`, but it only says what a
cached reader keeps of a file.) `decide` is a free function rather than a
method of `Watch`, so it sees nothing but the state, the `Look` and three
flags, which is what lets the tests call it with a made-up Mullvad.
`outside::diagnose` is built the same way: it takes the `Handshakes` that
`handshakes` counts in the events and the two direct `Check`s, so its tests
need no network either. `Recheck`, from
[#68](https://github.com/shyal/mullvad-relay-picker/pull/68), is the
result of one check of the menu's waiting, which passes only when both the
request through the tunnel and the API answered (`works`), and its tests
cover that rule, the choice of relay and the 4 minutes for which a check is
reused, but not `recheck` itself, which runs them (item 16). Flaky mode, from
[#70](https://github.com/shyal/mullvad-relay-picker/pull/70), is built like
`watch`: its `State` (`FlakyState` above) is what `flaky.json` keeps, `Off`
while it has Mullvad off, with the passes counted so far and the wait, and
`decide` takes that state and an `Input` of what the app sent and what
Mullvad says, and gives a `Decision` (`FlakyDecision` above) of the action,
the state if it works and the state if it fails, and why it held back. The
checks outside the VPN and the recheck come in as closures that it calls
only when it needs them, so its tests can pass a closure that panics to
show that a step made no check.

## How it runs

### The app starting the job

```mermaid
sequenceDiagram
    participant U as You
    participant A as Menu bar app (Job)
    participant P as mullvad-relay-picker
    participant M as mullvad command

    A->>P: setup --no-new-key
    alt no key yet
        P-->>A: exit 3 (ASK_FIRST), with no change
        A->>U: "Add one device to your Mullvad account?"<br/>with a "Start in watch only" box, ticked,<br/>and a word about the notification
        U-->>A: Add the Device
        A->>U: macOS asks whether the app may send notifications
        A->>P: setup
        P->>M: split-tunnel get, add if missing
        P-->>A: exit 0
    else key is there
        P->>M: split-tunnel get, add if missing
        P-->>A: exit 0
    end
    A->>P: run --with-parent [--dry-run] [--countries ...]
    Note over P: the watch and ui threads start, and a third<br/>thread exits the process if the app goes away
    loop every 60 s, and whenever you open the menu
        A->>P: GET /data.json?since=(2 h ago) with X-Relay-Picker: 1
        P->>M: status -j, relay get, relay get
        Note over P: ui::fill adds failed and score to each full test,<br/>the ranking of the pool and the speed in the bar
        P-->>A: all the full tests, the ranking, the bar speed,<br/>and the events of the last 2 h
    end
    Note over A,P: "Watch only" in the menu restarts the job with or without --dry-run.<br/>If the job stops, the app shows the last line of the log and tries again after 60 s
```

### The check through the VPN

Since [#63](https://github.com/shyal/mullvad-relay-picker/pull/63) the app
also checks, once a minute while Mullvad is connected, that a request through
the VPN gets an answer, and asks the program what it sees around the VPN to
say why when it doesn't.

```mermaid
sequenceDiagram
    participant A as Menu bar app (TunnelCheck)
    participant C as speed.cloudflare.com
    participant P as mullvad-relay-picker (ui thread)
    participant O as api.mullvad.net, 1.1.1.1

    loop every 60 s while Mullvad is connected
        A->>C: HEAD through the VPN, 5 s timeout
        opt flaky mode on
            A->>P: GET /flaky.json with the misses in a row (see flaky mode below)
        end
        alt answer
            Note over A: misses = 0, a warning clears with no notification
        else no answer
            A->>P: GET /data.json?since=...&outside=1
            P->>O: HEAD each, directly, around the VPN<br/>(at most once in 50 s, 5 s with the DNS lookup)
            Note over P: outside::handshakes counts the light and no_answer<br/>events of the last 15 min, and diagnose gives<br/>tunnel, key, mullvad_api or no_internet
            P-->>A: outside, with the diagnosis, and another relay
            opt first miss
                A->>C: HEAD again after 30 s
            end
            opt second miss in a row
                Note over A: "nothing gets through" in red in the bar, one notification,<br/>and Disconnect Mullvad / Try another relay in the menu
            end
        end
    end
    Note over A: "Disconnect Mullvad" runs mullvad disconnect and starts the waiting below,<br/>and "Try another relay" runs mullvad-relay-picker use with that relay, a change by "menu"
```

### Waiting for Mullvad to work again

Since [#68](https://github.com/shyal/mullvad-relay-picker/pull/68), once
Mullvad is off, the app can wait for a tunnel through it to carry traffic
again. The program does the check, since only it can open a tunnel of its
own, and the app counts the passes.

```mermaid
sequenceDiagram
    participant A as Menu bar app (WorksAgain)
    participant P as mullvad-relay-picker (ui thread)
    participant M as mullvad command
    participant R as Relay, in a tunnel of the program's own
    participant O as api.mullvad.net, 1.1.1.1

    Note over A: "Disconnect Mullvad" from the warning, or "Tell me when<br/>Mullvad works again" in the menu, starts the waiting<br/>(the menu hides it while flaky mode has Mullvad off)
    loop every 5 min while Mullvad is off, for up to 24 h
        A->>P: GET /recheck.json with X-Relay-Picker: 1 (150 s timeout)
        alt a check under 4 min old
            P-->>A: that check again
        else
            P->>M: relay get
            Note over P: the relay set in Mullvad, or else the one<br/>this program set last (store::last_change)
            par
                P->>O: HEAD each, directly (outside::checks)
            and
                Note over P: tunnel::alone waits for any test of watch
                P->>R: handshake, then HEAD speed.cloudflare.com through it
            end
            Note over P: a recheck event in events.jsonl, and a line in the log
            P-->>A: at, relay, works, and why the tunnel or the API didn't answer
        end
        opt the second pass in a row
            Note over A: "works again" in green in the bar, one notification<br/>with a Reconnect button, and Reconnect in the menu
        end
    end
    Note over A: Reconnect runs mullvad connect. The waiting stops when Mullvad<br/>connects by any route, when you untick it, or after 24 h
```

### Flaky mode

Since [#70](https://github.com/shyal/mullvad-relay-picker/pull/70), flaky
mode does both of those by itself, once you've turned it on in the menu and
confirmed its warning. The app still does the checking through the VPN and
sends the program its count of misses, and the program decides, runs the
`mullvad` command and keeps what it knows in `flaky.json`, so that a restart
while flaky mode has Mullvad off still reconnects it.

```mermaid
sequenceDiagram
    participant A as Menu bar app (Flaky)
    participant P as mullvad-relay-picker (ui thread, flaky::step)
    participant M as mullvad command
    participant O as api.mullvad.net, 1.1.1.1, and a relay<br/>in a tunnel of the program's own

    loop every 60 s while flaky mode is on, after the check through the VPN
        A->>P: GET /flaky.json?on=1&misses=n&checked=t with X-Relay-Picker: 1
        P->>M: status -j, lockdown-mode get
        Note over P: decide(state from flaky.json, input, now), a pure function
        alt connected, 2 misses in a row, the newest under 3 min old and after the last reconnect
            alt lockdown on, or it can't be read
                Note over P: held: nothing done, and logged once
            else
                P->>O: the direct checks of outside, and diagnose<br/>with the handshakes in events.jsonl
                alt tunnel, key or mullvad_api
                    P->>M: disconnect
                    Note over P: wait 5 min, or twice the last wait if this comes<br/>within 10 min of a reconnect, up to 1 h,<br/>and a flaky event in events.jsonl
                else no_internet, or too little to tell
                    Note over P: held: nothing done, and logged once
                end
            end
        else off by flaky mode
            P->>O: a recheck, at most every 5 min, as above
            Note over P: a pass from after the disconnect adds one, a miss starts again
            opt 2 passes in a row, and the wait is over
                P->>M: connect, and a flaky event
            end
        end
        P-->>A: off, held, last, lockdown and the rules
        Note over A: "VPN off (flaky)" in red while it's off, and one notification<br/>for each disconnect or reconnect that flaky mode made by itself
    end
    Note over A,M: "Reconnect now" and turning flaky mode off send reconnect=1 or on=0, which reconnect at once.<br/>Mullvad connected some other way counts as a reconnect, and Mullvad off by your own hand is left alone
```

### One step of `watch`

This runs every two minutes, and it's where the program decides whether to
switch.

```mermaid
sequenceDiagram
    participant W as Watch::step
    participant L as relays::Live
    participant M as Vpn (mullvad command)
    participant G as Tester (ping)
    participant T as Tester (tunnels)
    participant S as History (store)

    Note over W,S: before the first step of each UTC day, store::roll_up<br/>turns small tests over 30 days old into one line a day
    Note over W: read
    W->>L: the relay list, read again if Mullvad changed the file
    W->>M: status -j (connected, off, or neither)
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
    Note over W: decide(state, look, pool, no_pool, dry_run),<br/>a pure function, gives an Action and the next State
    Note over W: act
    opt Action::Scan (Mullvad's relay is not an active relay of the list)
        W->>G: find_best: ping the pool
        W->>T: full tests of up to 10 relays, and of your direct connection if Mullvad is off
        W->>S: append the samples
        W->>M: relay set location best (not with --dry-run)
        W->>S: event change (would_change with --dry-run), and the step ends
    end
    W->>W: target = current relay, or every other step another one<br/>(always another one while Replacing)
    W->>T: open a tunnel, holding tunnel::alone, small test (DNS + idle round trip)
    W->>S: event light or no_answer
    alt target under 0.8 of current (any that answers while Replacing),<br/>and not refused since the last ping
        W->>T: full test of target
        W->>T: full test of current (not while Replacing)
        W->>S: append the samples
        alt score under 0.8 of current, and at least half its speed
            W->>M: relay set location target (not with --dry-run)
            W->>S: event change (would_change with --dry-run)
        else
            W->>S: event refused
        end
    end
```

Since [#54](https://github.com/shyal/mullvad-relay-picker/pull/54) the
states are in the code, as `enum State`, and `step` reads as read, decide,
act. Each step decides afresh from what it reads, so the state mostly
remembers what the log has already said, which relay to test next, and how
long to wait after a bad ping. This is where each branch of `decide` leads,
with the next state in bold:

```mermaid
flowchart TD
    R["read: the list, Mullvad, the pool, a ping if due"] --> St{"stable?<br/>(no ping under half answered<br/>in the last 10 min)"}
    St -- no --> Un["<b>Unstable</b>, keeping the state before:<br/>nothing, until a ping works"]
    St -- yes --> Li{"Mullvad's relay is<br/>an active relay of the list?"}
    Li -- yes --> Po{"in the pool?"}
    Po -- "yes, or no pool" --> Te["<b>Testing</b>: small test of the current relay,<br/>then of another one, in turn"]
    Po -- "no, picked by hand" --> LA1["<b>LeftAlone</b> (OutsidePool): logged once"]
    Po -- "no, set by Mullvad or this program" --> Rp["<b>Replacing</b>: small test of another relay,<br/>the first whose full test works replaces it"]
    Po -- "no, and a dry run showed the change" --> Same["nothing, same state"]
    Rp -- "dry run, once a full test works" --> LA2["<b>LeftAlone</b> (ChangeShown)"]
    Li -- "no, picked by hand" --> LA3["<b>LeftAlone</b> (Unlisted): logged once"]
    Li -- "no, and a dry run showed a scan for it" --> Same
    Li -- "no, and no pool" --> Te0["<b>Testing</b>: nothing to test"]
    Li -- "no, Mullvad neither connected nor off" --> SW["<b>ScanWaiting</b>: logged once"]
    Li -- "no, Mullvad connected or off" --> Sc["scan, then <b>Testing</b>"]
    Sc -- "dry run, with a relay selected" --> LA4["<b>LeftAlone</b> (ScanShown)"]
    Sc -- "dry run, with no relay selected" --> Again["<b>Testing</b>, and the next step scans again (item 10)"]

    linkStyle 15 stroke:#d33,stroke-width:2px
```

### Choosing which relays to ping

```mermaid
flowchart TD
    A["the --countries that have an active relay now,<br/>or the location set in Mullvad, or given to an earlier scan"] --> B["relays that match,<br/>with Mullvad's provider and ownership"]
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
    P -- "/data.json, /recheck.json, /flaky.json" --> S2{"same-origin or none,<br/>and X-Relay-Picker: 1?"}
    S1 -- yes --> OK["200 with CSP, nosniff,<br/>COOP and CORP headers"]
    S1 -- no --> X
    S2 -- "yes, /recheck.json" --> RC["recheck: a new check,<br/>or the last one if under 4 min old"] --> OK
    S2 -- "yes, /flaky.json" --> FQ{"on=0 or 1, and misses, checked,<br/>reconnect at most once each?"}
    FQ -- yes --> FS["flaky::step, which can run<br/>mullvad disconnect or connect"] --> OK
    FQ -- no --> B3["400: what flaky.json takes"]
    S2 -- "yes, /data.json" --> Q{"no since, or since<br/>is a Unix time?"}
    Q -- yes --> O{"outside=1?"}
    O -- no --> OK
    O -- yes --> C["the direct checks of outside,<br/>or the last ones if under 50 s old"] --> OK
    Q -- no --> B2["400: since is a Unix time"]
    S2 -- "no header, otherwise fine" --> B["400: send the header"]
    S2 -- "from another site" --> X
```

The server is about 180 lines of hand-written HTTP, and it's the right call
here, since it answers four paths on localhost and pulling in a web framework
would have doubled the dependency tree.

## What's good

**The tests are around the decisions.** Most functions that decide something
are pure and take what they need as arguments: `way`, `plan` and `key_step`
for the key, `ping_due`, `healthy`, `outside_pool` and `ping_set` for
`watch` (with the ping passed in as a closure, so a test can fake the
network), and every `parse_*` in `mullvad.rs` is split from the `run` that
gets its text, with a saved `mullvad relay get` for each Mullvad version
read through the same functions. The rules added since the first version of
this review were written the same way: `unlisted`, `scan_wait_line`,
`missing_news` and `changed_relays` for `watch`, `roll` for the history, and
`round_trips_on` for the ping, the decision of each step of `watch` in
`decide` and `full_test_due`, and now what the menu and the page show, in
`ranking`, `table` and `bar_speed`, which `ui::fill` runs on the history and
which the tests call with lines of their own, why nothing gets through
the VPN, in `outside::handshakes` and `diagnose`, and which relay the
menu's waiting checks and whether its check passed, in `relay_to_check` and
`Recheck::works`, and when flaky mode disconnects and reconnects, in
`flaky::decide`, `wait` and `count`, with `parse_lockdown` for the setting
that holds it back. What isn't pure is now behind
`world`'s traits, so ten tests run whole steps of `watch` and `scan` against
a fake Mullvad and made-up test results, and check what they select, what
events they write and what they log. That's why 218 tests run in under half
a second without touching the network.

**It's careful about failure in the middle.** The key is written through a
temporary file, `fsync` and a rename, the pending `.new` file covers a lost
reply, and `mullvad::select` saves the old location setting before *and*
after `relay set`, so a stop between the two loses nothing. The roll-up of
the history writes its new file the same way, and holds a lock from its read
to its rename so that an event appended in between isn't lost. `watch` also
refuses to test anything when fewer than half of the relays answer a ping,
which stops a bad Wi-Fi minute from making a good relay look slow. And since
[#68](https://github.com/shyal/mullvad-relay-picker/pull/68) put a second
thread in `run` that opens tunnels, each test of `watch` and each check of
`recheck` holds `tunnel::alone`, because two tunnels with one key at one
relay would take each other's replies, and the test would then count the
lost replies against the relay. Flaky mode writes `flaky.json` through a
temporary file and a rename as well, keeps the state of a disconnect only
once `mullvad disconnect` has worked, and takes a lockdown setting it can't
read for on, so that a new wording of `mullvad lockdown-mode get` never has
it disconnect a Mac that blocks traffic outside the VPN.

**The security thinking is real.** Calls that carry your account number
never leave from your own IP address while the VPN is on (`Route` either
goes direct inside the VPN or through a tunnel with the old key, and errors
out in any state it doesn't know). The local page defends against DNS
rebinding and against other sites timing it. `setup` warns when you can
replace the program at its path, since anything at that path bypasses the
VPN. The direct checks that the app's warning asks for are a bare
`HEAD /`, with nothing about your account in them, and `recheck.json`,
which opens a tunnel with your key, needs the same `X-Relay-Picker` header
as `data.json`, so another site can't make the program open tunnels, and
neither can it make the program disconnect Mullvad, since `flaky.json` needs
the header too. Flaky mode itself, which does take you off the VPN, is off
until you've confirmed a warning that says so, stands aside while Mullvad's
lockdown mode is on, and sends a notification each time it acts. On the
release side, the job that compiles the dependencies never sees
the signing keys, every action is pinned to a commit, and CI runs gitleaks
and cargo-audit, with a weekly run of every job so that a new advisory
shows up even when `Cargo.lock` hasn't changed.

**It keeps the dependencies small.** There are 12 direct dependencies and
about 120 crates in a macOS build, with no async runtime, and threads only where they
help (the ping fan-out, the direct downloads, the two direct checks of
`outside`, which a check of `recheck` runs beside its tunnel, and one thread
per page request).

**The code has limits on it.** `Cargo.toml` turns on clippy's complexity
lints and `clippy.toml` sets them tight (cognitive complexity 15, 80 lines,
5 arguments, 4 levels of nesting), so a function can't grow into a monster
without CI noticing.

## What needs work

Items 1 to 8 are in order of how much I'd want them fixed, as they were in
the first version of this review, and the new ones come after them, since
issues refer to the items by number.

### 1. The history grows forever, and goes to the app whole every minute

Most of this is fixed.
[#48](https://github.com/shyal/mullvad-relay-picker/pull/48) added a
`since` to `data.json`, so the menu bar app asks for the last two hours and
gets about a third of what it used to, and
[#50](https://github.com/shyal/mullvad-relay-picker/pull/50) rolls small
tests older than 30 days into one line per relay per day, and gives `store`
a cached reader (`Follow`), so `usual_mbps` and the other lookups read only
the lines added since their last call.

[#57](https://github.com/shyal/mullvad-relay-picker/pull/57) then moved the
ranking into Rust, so the menu no longer needs the full tests to rank the
relays, but every full test still goes to the app every minute, whatever
`since` says, and they grow by about 30 a day, or roughly 1.8 MB a year. All
the app still reads of them is the newest full test of the current relay,
and the newest one with a result before it when that one failed, so the
rest could stay behind, as the old events already do. `ui::data` also still
reads both files whole and parses every line into a `serde_json::Value` on
each request, and `fill` now parses each full test a second time, into a
`Sample`, to work out the ranking, the table and the bar speed, before
`recent` throws most of the events away. Since
[#63](https://github.com/shyal/mullvad-relay-picker/pull/63),
`outside::handshakes` goes through every event as well, for the 15 minutes
it counts and the newest answer however old. With 30 days of small tests kept as
they are, that's about 1.7 MB of events parsed every minute once the app has
run for a month, which costs a Mac little, but it's work that the cached
reader in `store` already knows how to avoid. Flaky mode's `diagnosis`, from
[#70](https://github.com/shyal/mullvad-relay-picker/pull/70), reads all of
`events.jsonl` once more, through `ui::lines`, though only after two misses
in a row. #34 is closed, so no open issue covers what's left.

### 2. `main.rs` holds most of the program

At 2,163 lines without its tests, up from 1,366 in the first version of this
review, mostly from [#49](https://github.com/shyal/mullvad-relay-picker/pull/49)
and then another 250 from the named states and `decide` of
[#54](https://github.com/shyal/mullvad-relay-picker/pull/54) (the tests
at the bottom of the file, with the fakes of
[#59](https://github.com/shyal/mullvad-relay-picker/pull/59), are another
1,400 lines), and 30 more for the menu's `use` command of
[#63](https://github.com/shyal/mullvad-relay-picker/pull/63),
`main.rs` has the CLI, `setup` and `uninstall` with the split tunnel checks,
the pool rules, the ping rounds, `scan`, the whole `Watch` state machine
with its rules for what goes in the log, `use`, and the result tables. It's the
reason `ui.rs` has to call `crate::pool_from` and `crate::split_locations`,
and read `crate::MIN_DOWN_RATIO`, and `world.rs` has to call
`crate::check_path`, `crate::by_ping` and `crate::log`.
I'd split it by job:

```
src/
  main.rs       CLI parsing and dispatch only
  install.rs    setup, uninstall, the split tunnel list, check_path, the writable-path check
  pool.rs       pool_from, split_locations, by_ping, ping_set, healthy, keep_set
  scan.rs       scan, find_best, use_relay, use_from_menu, candidates, best, MIN_DOWN_RATIO
  watch.rs      Watch, State, Look, decide, read, act, full_test_and_change, log, and the log rules
  table.rs      header, row, print_table
```

That's mostly moving code, with no change to what it does, and `ui.rs` and
`world.rs` would then depend on `pool.rs`, `scan.rs` and the rest like
everything else. #54 and #59 make the `watch.rs` part easier, since
`State`, `Look`, `Action` and `decide` already form a unit with their own
tests, and the tests that run whole steps only need a `World` of fakes.
[#71](https://github.com/shyal/mullvad-relay-picker/pull/71), open as I
write this, makes that split for #30.

### 3. The switching logic can only be tested against a real Mullvad

Fixed by [#54](https://github.com/shyal/mullvad-relay-picker/pull/54), which
made the choice of each step a pure `decide`, and
[#59](https://github.com/shyal/mullvad-relay-picker/pull/59), which puts
Mullvad, the ping and tunnels, and the history behind the `Vpn`, `Tester`
and `History` traits of `world.rs` and runs every case that
[#32](https://github.com/shyal/mullvad-relay-picker/issues/32) listed as a
whole step against fakes. The only thing left from this item is the coverage
job, which still prints a number with no floor
([#33](https://github.com/shyal/mullvad-relay-picker/issues/33)), and the
full test's verdict (a score under 0.8 of the current relay's, and at least
half its speed), which is still inline in `full_test_and_change`, though the
fakes now test it.

### 4. The same rules are written three times, in three languages

Fixed by [#57](https://github.com/shyal/mullvad-relay-picker/pull/57).
`ui::fill` works out `failed` and `score` for each full test, the ranking
of the pool, the page's table of all relays and the speed in the bar, and
sends them with `keep_days` in `data.json`, and the medians all live in
`measure.rs` now, so the only rule left in Swift or JavaScript is the page's
middle of three, which smooths the drawing of the trend and nothing else.

### 5. Errors and commands are strings

Fixed by [#53](https://github.com/shyal/mullvad-relay-picker/pull/53).
`error.rs` now has an `enum Command`, with the advice in
`Command::run_again`, and an `enum Error` for the cases callers tell apart
(`Refused`, `Unsettled`, `Advised`), so `may_stay` matches on a variant
instead of reading the text, and `widget/build.sh` fails when `ASK_FIRST`
and the app's `askFirst` differ.

### 6. `mullvad.rs` is two things

Half of this is done. Since [#53](https://github.com/shyal/mullvad-relay-picker/pull/53)
the advice text is in `error.rs`, so `mullvad.rs` no longer calls `key`
and the cycle between them is gone, but `mullvad.rs` is still both a plain adapter for the `mullvad` command and this
program's memory of which relay it set and what your location setting was
before (`origin`, `saved`, `LOST`, `CHOSEN` and the `mullvad-location`
file), and that memory is what pulls in `store`, for the file's folder and
for `last_change`. Moving it into a module of its own would leave
`mullvad.rs` depending on `error` alone.

### 7. The relay list is read once, and the job runs for weeks

Fixed by [#49](https://github.com/shyal/mullvad-relay-picker/pull/49).
`relays::Live` reads `relays.json` again when its modification time or
length changes, `watch` and the history page share it, and `watch` forgets
the results of a relay whose key or address changed, so that it counts as
untested again.

### 8. Smaller things

- Fixed by [#54](https://github.com/shyal/mullvad-relay-picker/pull/54):
  `Watch` keeps one `state: State` in place of `test_current`,
  `left_alone`, `waiting` and `unstable_at`, and a `PathCheck` in place of
  `connected: Option<Option<String>>`, so it's down to 18 fields and the
  state machine has names.
- Fixed by [#54](https://github.com/shyal/mullvad-relay-picker/pull/54):
  `watch` no longer calls the whole of `scan`, but `find_best`, which sends
  its progress and table to a callback that `watch` drops, and both use the
  `FULL_TESTS` constant, which is also `scan --relays`'s default.
- Fixed by [#47](https://github.com/shyal/mullvad-relay-picker/pull/47): a
  `mullvad relay get` that can't be read now gives an error that names the
  installed Mullvad version, `watch` logs it once, and
  `tests/fixtures/mullvad-relay-get/` keeps the output of each version
  checked.
- Fixed by [#52](https://github.com/shyal/mullvad-relay-picker/pull/52):
  `ping.rs` has three tests, against a listener and a closed port on
  127.0.0.1 and an address that never answers.

### 9. A second cycle, and another arrow back up to `main`

`key` and `tunnel` depend on each other. `tunnel` imports the `Key` type and
`key::decode` to open a tunnel, and `key` imports `Tunnel` so that `Route`
can reach the API through a tunnel with the old key. It was there in the
first version of this review too, and I missed it. Since
[#49](https://github.com/shyal/mullvad-relay-picker/pull/49), `relays` also
calls `crate::log`, because `Live::current` writes a line when it reads the
list again, so two modules (`ui` and `relays`) now reach up into the
binary's root, and since [#57](https://github.com/shyal/mullvad-relay-picker/pull/57)
`ui` reaches for `MIN_DOWN_RATIO` there as well.
[#59](https://github.com/shyal/mullvad-relay-picker/pull/59) added a third,
`world`, whose real `Vpn`, `Tester` and `History` call `crate::check_path`,
`crate::by_ping` and `crate::log`, and
[#68](https://github.com/shyal/mullvad-relay-picker/pull/68) a fourth,
`recheck`, which writes its line to the log with `crate::log` too, and
[#70](https://github.com/shyal/mullvad-relay-picker/pull/70) a fifth,
`flaky`, which logs each disconnect and reconnect, and each time it holds
back. `flaky` also made a second cycle: `ui` calls `flaky::step` to answer
`flaky.json`, and `flaky::diagnosis` reads the events with
`crate::ui::lines`, a function that only reads a history file into JSON
values.

`Key` and `decode` are about WireGuard keys and the key file, not about the
API, so a small module of their own, which `key` and `tunnel` both use,
would break the first cycle, and `lines` belongs in `store`, which `ui` and
`flaky` both use already, which breaks the second. Those are the only two,
so the two changes together give the "no cycle in the module graph" that
[#31](https://github.com/shyal/mullvad-relay-picker/issues/31) asks for.
`log` could move to a small module of its own that `watch`, `relays`,
`recheck` and `flaky` all use, or `Live::current` could
say whether the list changed and leave the line to its caller, which would
also send that line through `History::log`, where the tests can see it,
instead of straight to the standard output. `check_path` and `by_ping` go
with the split of item 2.

### 10. In watch only, `watch` scans at every step while no relay is selected

With `--dry-run`, which the menu bar app now ticks for every new user
([#55](https://github.com/shyal/mullvad-relay-picker/pull/55)), take a step
where Mullvad is off and set to a country, a city or any location, so that
no single relay is selected. `decide` goes to `decide_unlisted`, `unlisted`
returns `Scan`, and `Watch::scan` runs: a ping, a test of your direct
connection, up to 10 full tests and a `would_change` event. A dry run never
sets a relay, so the next step finds the same state and scans again, and
`State::LeftAlone` can't stop it, because `Watch::scan` only moves to it
when there's a relay to remember, and there isn't one. The test
`a_relay_missing_from_the_list_gets_a_scan_unless_the_user_selected_it`
pins this (`unlisted(true, None, None, None, None)` is `Scan`).

[#54](https://github.com/shyal/mullvad-relay-picker/pull/54) closed #37,
which the scorecard listed for this item, without changing it, and no open
issue covers it now. It did make the fix easy to test, though, since a dry
run's `Action::Scan` with no relay selected could lead to a state of its own
in `decide`, and a test can then check that the next step gives
`Action::Nothing`, and since
[#59](https://github.com/shyal/mullvad-relay-picker/pull/59) a test can also
run a few whole steps with Mullvad off and no relay selected, and check that
the fake `Tester` saw one scan's full tests and no more.

That's about 10 handshakes and a minute or more of downloads every two
minutes for as long as Mullvad stays off, from a loop that's meant to do one
handshake per interval to keep the key well below the rate at which Mullvad
blocks it, and it adds up to 11 samples to `samples.jsonl` at each step. The
check at the top of `watch` ("with --dry-run, select a relay first") only
runs when the job starts, so it doesn't help once the job is running, and at
the start it has the opposite problem: a new user who keeps "Start in watch
only" ticked while Mullvad is off and set to a country gets a job that exits
with that error, and the app starts it again every minute. A dry-run step
with no relay should scan once and then wait until the setting or the state
changes, as `Reason::ScanShown` already does for a relay, and the job could
then start without the check. Flaky mode, from
[#70](https://github.com/shyal/mullvad-relay-picker/pull/70), can now bring
this about by itself: in watch only, after you've set Mullvad to a location
while the job runs, a disconnect by flaky mode is all it takes, and every
step of `watch` then scans until Mullvad is connected again, which item 18
shows may not happen by itself.

### 11. A scan that fails runs again at the next step

`Watch::act` sets the state to `decision.next` before it acts, and for
`Action::Scan` that's `State::new()`. When the scan fails, which `find_best`
does when no relay of the pool gives a measurement, `step` returns the
error, `watch` logs it, and nothing remembers that the scan failed, so the
next step makes the same decision and runs the whole scan again. Pings use
no key, so they still answer, and the failure shows up only after every
candidate has tried its handshake: up to 10 relays, each resending for 3
seconds, every two minutes, with the same error in the log each time. This
happens with or without `--dry-run`, whenever Mullvad's relay isn't an
active relay of the list and Mullvad is connected or off, for example when
it's off and set to a country.

The likeliest reason for no relay to give a handshake is a key that Mullvad
has blocked, or one it no longer knows, and that's the case where
ten more handshakes every two minutes make things worse, which the error
itself says, since it ends with `KEY_HINT`. A
failed scan should wait, as an unstable ping does with `UNSTABLE_WAIT`, for
example with a `State::ScanFailed { since }` that `decide` keeps until a
while has passed or what it reads has changed. A `Tester` whose relays give
no handshake, as the fakes of
[#59](https://github.com/shyal/mullvad-relay-picker/pull/59) do by default,
is all a test of that needs.

### 12. The menu ranks the relays by their whole history

`ui::ranking` takes the median score and speed of every full test a relay
has ever had, however old, while everything else that judges a relay looks
at recent tests: `store::usual_mbps` takes its newest tests of the last 7
days, `bar_speed` the 7 days before the newest test, and `watch` compares
two full tests made one after the other. Full tests are never rolled up, so after
a few months a relay's place in the menu says more about how it did then
than how it does now, and a relay whose key or address changed, which
`watch` counts as untested again (item 7), keeps its old median. The menu's
list of best relays is what you look at to judge the relay `watch` picked,
so when the two disagree the menu makes a good switch look wrong. Since
[#63](https://github.com/shyal/mullvad-relay-picker/pull/63) it's also
where "Try another relay" comes from (`another` in `data.json`, the best of
the ranking other than the current relay), so when nothing gets through the
menu can offer a relay that was good months ago and switch Mullvad to it. It was
the same in Swift before #57, but it's one Rust function with tests now, so
a window (the 7 days of `usual_mbps`, or each relay's newest few tests) is a
small change, and it would mean `data` no longer needs the whole of
`samples.jsonl` for the ranking (item 1).

### 13. Nothing checks that the app reads what the program sends

Since [#57](https://github.com/shyal/mullvad-relay-picker/pull/57) the menu
bar app draws `ranking`, `bar_speed`, `failed` and `score` as they come in
`data.json`, and `History.init` reads each of them with `as?`, skipping a
row, or leaving the value out, when a field is missing or has another type.
The field names are now the contract between the two programs, and they're
written in `ui::fill` and in `History.init` with nothing checking that they
agree, so a field renamed in Rust would leave the menu without its best
relays, or the bar without its speed, while every test still passes.
[#63](https://github.com/shyal/mullvad-relay-picker/pull/63) made the
contract bigger, with `another` and the whole of `outside`, which
`Outside.init` reads with the same `as?` and defaults, so a renamed
`diagnosis` would leave the warning with its catch-all text and nothing
would fail.
[#68](https://github.com/shyal/mullvad-relay-picker/pull/68) added
`recheck.json` and the `works`, `tunnel` and `api` of its events, and
`Recheck.init` drops a check whose `at` or `works` it can't read, so a
rename there would leave the menu waiting for 24 hours with no notification,
saying the first check comes within a minute, while every check passes.
[#70](https://github.com/shyal/mullvad-relay-picker/pull/70) added
`flaky.json`, which `FlakyState.init` drops whole when `rules` is missing,
so a rename there would take "VPN off (flaky)" out of the bar, and the
notifications of flaky mode with it, while flaky mode had Mullvad off.
`widget/build.sh` already checks that `ASK_FIRST` and `askFirst` agree, and
`docs/screenshots.sh` already serves the output of `fill-data` on the demo
data to the app, so a check that runs the app's `--dump` on that data and
fails when the ranking or the bar speed comes back empty would cover it,
and with an `outside` in the demo data it would cover the warning too.

### 14. The menu's `use` sets a relay around the traits

"Try another relay" runs the hidden `use` command of
[#63](https://github.com/shyal/mullvad-relay-picker/pull/63), and its
`use_from_menu` in `main.rs` reads the selected relay with
`mullvad::selected_relay`, sets the new one with `mullvad::select` and
writes the `change` event with `store::event`, all called directly. That's
what `use_relay(world, hostname, &[], "menu", false)` already does through
`Vpn` and `History` (its `keep` does nothing when there are no locations),
so the same rule is now written twice, and the copy that you reach from the
menu is the one with no test, since it can't be given a fake Mullvad. It's
small today, but a change to how this program records its own switches,
such as what `select` saves or what a `change` event carries, would have to
be made in both, and nothing would notice if it were made in only one.
`use_from_menu` could check the relay list and then call `use_relay` with
a real `World`, which leaves it a few lines of its own and lets a test with
the fakes cover the menu's switch too.

### 15. The checks of `outside` go around the VPN from a fourth place

`outside::check` sends its `HEAD` to `api.mullvad.net` and to
`https://1.1.1.1/cdn-cgi/trace` with `ureq`, from the program and so around
the VPN, and it runs while Mullvad is connected, since that's when the app
asks for it. docs/setup.md lists both now, but
[#45](https://github.com/shyal/mullvad-relay-picker/issues/45), the plan
for making that list true, allows only relays and `1.1.1.1:443` while the
VPN is on, and names `tunnel.rs`, `ping.rs` and `mullvad.rs` as the places
that open such connections. Done as written, it would turn the API check
into an error, and with it the `mullvad_api` and `key` answers of
`diagnose`, which both depend on whether the API answers. #45 should add
`api.mullvad.net` on port 443 to its list and `outside.rs` to its places,
and the one checked function it asks for would then cover all four. The
check of `recheck` calls the same `outside::checks`, but only while Mullvad
is off, which #45 leaves alone, so it doesn't change this. Flaky mode's
`diagnosis` calls `outside::checks` while Mullvad is connected, so it adds
no fifth place, but flaky mode now acts on the answer: with the API check
refused as #45 is written, `diagnose` would say `mullvad_api` where it
should say `tunnel` or `key`, so flaky mode would still disconnect, but give
you the wrong reason. Each
check also runs on a thread of its own, which is left to end by itself
after the 5 seconds because `ureq`'s timeout doesn't cover the DNS lookup,
so a resolver that hangs leaves a thread behind each time. `CHECK_AGAIN`
keeps that to one pair every 50 seconds, which is harmless, but it's one
more reason to want these connections in one place.

### 16. The check for "works again" goes around the traits, and can check the wrong relay

`recheck::recheck`, from
[#68](https://github.com/shyal/mullvad-relay-picker/pull/68), reads the
selected relay with `mullvad::selected_relay` and the last change with
`store::last_change`, loads the key, opens the `Tunnel`, calls
`outside::checks`, and writes its event with `store::event` and its line
with `crate::log`, all directly, much as `use_from_menu` does (item 14). Its
pure parts have tests, but the function that puts them together has none,
so nothing checks that a reused check writes no second event, or what a
check with no relay to test says, and a test can't give it a fake Mullvad or
a tunnel that gets no reply. `Tester` already opens tunnels, and `Vpn` and
`History` already give the selected relay and write events, so `recheck`
could take a `World`, with one more method on `Tester` for a request through
a tunnel, and then be tested with the fakes of
[#59](https://github.com/shyal/mullvad-relay-picker/pull/59). Since
[#70](https://github.com/shyal/mullvad-relay-picker/pull/70), flaky mode
calls `recheck` too, and reconnects only on its passes.

The choice of relay has a gap too. When Mullvad is set to a country, a city
or any location, `relay_to_check` falls back to the relay this program set
last, however long ago and wherever it is, so after you've set Mullvad to
another country by hand, the check tests a relay that Mullvad won't connect
to, and a pass there says little about the one you'll get. When this
program has never set a relay, as in watch only, where only "Try another
relay" writes a `change`, and Mullvad is set to a location, there's nothing
to check, so every check fails with "Mullvad is set to a location, not a
relay", and the menu says "nothing gets through yet" for 24 hours, which
reads as Mullvad still being down. Taking the relay from what Mullvad is set
to, with `Relays::matching` on its constraints, and the last change or the
best of the ranking when it's one of them, would check a relay Mullvad
could really pick, and a check with no relay should say so in the menu
rather than count as a miss. With flaky mode, the same gap can keep Mullvad
off until you notice (item 18).

### 17. The app counts the misses and passes of both warnings in Swift, with no tests

The warning that nothing gets through and the waiting for Mullvad to work
again both come down to counts that the app keeps. `TunnelCheck` counts the
misses in a row, checks again after 30 seconds on the first and warns on the
second, and `WorksAgain` counts the passes in a row, ignores a check from
before the waiting began or one it has already counted, notifies once on the
second pass, gives up after 24 hours, and stops when Mullvad connects, but
only on a read that began after the waiting did. These are the only
decisions the app makes for itself, and each has a few edge cases, such as
a check from before the waiting, but the app has no tests and CI only builds it, so a
mistake in `record`, or in when `load` stops the waiting, would only show up
on a real Mac with a VPN that fails.

Flaky mode, from [#70](https://github.com/shyal/mullvad-relay-picker/pull/70),
was done the way this item asked: what it acts on is decided in
`flaky::decide` against `MISSES` and `PASSES`, the passes of the rechecks
are counted in `flaky::count`, with tests, and the app reads the numbers
from the `rules` of `flaky.json` instead of keeping its own. What's left is
the app's own warnings. `TunnelCheck` still counts the misses in Swift, and
flaky mode takes that count as the app sends it, and `WorksAgain` still
counts the passes in Swift, by the same rule as `flaky::count` (a check from
before the start, or one already counted, doesn't count, and a miss starts
again), so that rule is now written twice, in two languages. Moving the
app's counting into the program, beside `flaky::count`, would give both
warnings tests and leave the app drawing what the program tells it.

### 18. Flaky mode can disconnect Mullvad and never reconnect it

`flaky::off` reconnects only after two passes of `recheck::recheck` in a
row, and `recheck` picks its relay with `relay_to_check`, which takes the
relay Mullvad is set to, or else the one this program set last (item 16).
In watch only, nothing but "Try another relay" writes a `change`, so if this
program has never set a relay and you set Mullvad to a country, a city or
any location while the job runs, there's no relay to check: every check fails with "Mullvad is set to a
location, not a relay", the count of passes stays at 0, and after flaky mode
has disconnected Mullvad it never reconnects it. Your traffic then goes out
from your own IP address until you notice and click "Reconnect now" or turn
flaky mode off, while the menu says it reconnects once two checks in a row
get through, with the last check's error after it, which is easy to read as
a line that's still down, and `watch` scans at every step in the meantime
(item 10). `Off` already keeps `relay`, the relay Mullvad was connected to
when flaky mode disconnected it, which is the best guess at where
`mullvad connect` will go, but nothing passes it to `recheck`. Checking that
relay when the setting isn't one would fix it, and a check that has no relay
to test should hold flaky mode back with a reason the menu shows, as
`Held` does for a disconnect, rather than count as a miss. A test of
`decide` can pin the second part, but the first, the choice of relay, is in
`recheck`, which has no test (item 16).

### 19. Flaky mode's `step` runs `mullvad disconnect` around the traits, with no test

`flaky::decide` is pure and well tested, but `flaky::step`, which puts a
step together, calls `mullvad::state`, `mullvad::lockdown`,
`mullvad::disconnect` and `connect`, `recheck::recheck`, `outside::checks`
and `store::event` directly, as `use_from_menu` (item 14) and `recheck`
(item 16) do, so nothing tests the code that turns `decide`'s answer into
`mullvad` commands: that Mullvad off with lockdown on counts as off, that a
`mullvad disconnect` that fails leaves the state as it was, that the reason
for holding back is logged once and not every minute, or what happens when
`flaky.json` can't be read. That last case can keep Mullvad off, since
`load` takes a file it can't
parse for a new state, so a `flaky.json` written by another version of the
program while flaky mode had Mullvad off would be read as Mullvad off by
your own hand, which flaky mode leaves alone. This is the function whose
mistakes cost the most, since it's the one that takes you off the VPN.
`disconnect`, `connect` and `lockdown` could be three more methods of `Vpn`,
the flaky event could go through `History`, and the recheck and the checks
outside could be passed in as `decide` already takes them, so that a `World`
of fakes runs whole steps the way the tests of `watch` do.

## Scorecard

| Area | Grade | Why | Issues to get it to A |
|---|:-:|---|---|
| Logic and correctness | B+ | Careful rules, well reasoned, and backed by tests for the pure parts, with the decision of each step now a named state and a pure function, the warning's reason worked out by a pure `diagnose`, flaky mode's rules in a pure `decide` of their own, and the two threads that open tunnels kept apart by `tunnel::alone`, but watch only can scan every two minutes (item 10), a scan that fails runs again at every step (item 11), with Mullvad set to a location the check for "works again" tests the last relay this program set, or none (item 16), and in watch only that can leave flaky mode unable to reconnect Mullvad at all (item 18) | None open: items 10, 11, 16 and 18 need an issue |
| Security | A- | API calls never leak your IP, the direct checks carry nothing about your account, a hardened local page, where `recheck.json`, which opens a tunnel, and `flaky.json`, which can disconnect Mullvad, need the page's header as well, flaky mode only after a warning you confirm and never in lockdown mode, and a split release pipeline, but flaky mode can leave you off the VPN until you notice (item 18), and the direct connections are opened in four places and #45 doesn't allow one of them yet (item 15) | [#43](https://github.com/shyal/mullvad-relay-picker/issues/43), [#44](https://github.com/shyal/mullvad-relay-picker/issues/44) and [#45](https://github.com/shyal/mullvad-relay-picker/issues/45) go further, once #45 lists `api.mullvad.net`; item 18 needs an issue |
| Build, CI and releases | A | Pinned actions, lints that fail the build, audit (also weekly), secret scanning, attestation, jobs that run only when their files change, and since [#64](https://github.com/shyal/mullvad-relay-picker/pull/64) a local build that replaces the app in `/Applications`, so an old one can't run again | [#33](https://github.com/shyal/mullvad-relay-picker/issues/33) keeps it there |
| Module structure | C | The `key` ↔ `mullvad` cycle is gone, the `watch` code falls into clear parts, `world` cleanly separates it from Mullvad, the tunnels and the history, and `outside` depends on `store` alone, but `main.rs` is at 2,163 lines, `key` ↔ `tunnel` is still a cycle and the new `flaky` makes a second with `ui`, and five modules reach into the root, `ui` and `world` for three things each, and `relays`, `recheck` and `flaky` for `log` | [#30](https://github.com/shyal/mullvad-relay-picker/issues/30), [#31](https://github.com/shyal/mullvad-relay-picker/issues/31) |
| Testability of the orchestration | B+ | What each step of `watch` and of flaky mode does is decided in a pure, tested function, and since [#59](https://github.com/shyal/mullvad-relay-picker/pull/59) the tests, the switch and the scan that carry out `watch`'s decisions run against a fake Mullvad, tester and history, but the menu's switch (item 14), the check for "works again" (item 16) and `flaky::step`, which disconnects Mullvad (item 19), go around them with no test, the counting behind both of the app's own warnings is in Swift, which has no tests at all (item 17), and the coverage job still has no floor | [#33](https://github.com/shyal/mullvad-relay-picker/issues/33); items 14, 16, 17 and 19 need an issue |
| Storage and data flow | B | A `since` on `data.json`, a roll-up after 30 days, cached reads, and the ranking worked out in Rust, but every full test still goes to the app every minute though it reads only the newest one or two, each request parses both files whole, once more for the handshakes of `outside` (and again for flaky mode after two misses), and the ranking, which "Try another relay" picks from, has no window (item 12) | None open: items 1 and 12 need an issue |
| Consistency across Rust, Swift and JS | B+ | Each rule of the relays is written once, in Rust, the app and the page only draw what `data.json` gives them, and the app takes flaky mode's numbers from `flaky.json`, but the rule for counting the passes of the rechecks is now written twice, in `flaky::count` and in the app's `WorksAgain`, the app still counts its own misses (item 17), and nothing checks that the app reads the fields the program sends, which #63, #68 and #70 made bigger with `another`, `outside`, `recheck.json` and `flaky.json` (item 13) | None open: items 13 and 17 need an issue |

The plan for getting every row to an A, and the order to do it in, is in
[#39](https://github.com/shyal/mullvad-relay-picker/issues/39).

So the program does a hard thing well, and the problems that are left are
the kind you can fix by moving code around, now that the traits are in. I'd
start with item 18, since it can leave you off the VPN with nothing that
reconnects you, and then items 10 and 11, since they're the others that
cost you something while the app runs and both are now a small change to
`decide` with a test to go with it, and then split `main.rs`, since the rest
of the module work goes more easily once that's done. Items 14, 16 and 19
fit into that split, since all three come down to giving a `World` to code
that doesn't take one yet, item 17 now has `flaky::count` to move the app's
counting next to, and item 15 needs a change to the text of #45 first.

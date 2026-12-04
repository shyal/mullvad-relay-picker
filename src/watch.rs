//! `watch`: the test loop, with one small test at each interval, and a change
//! of relay when a relay is better in the full test too. `decide` makes the
//! choice of each step from what it read, and `Watch` does it, through the
//! traits of `world`. Also the rules for what goes in the log, and `log`.

use crate::key::{self, KEY_HINT};
use crate::measure;
use crate::pool::{
    healthy, keep_set, missing_line, ping_set, ping_set_name, pool, split_locations, too_few, MIN_CHECKED_POOL,
    NEAR_RELAYS,
};
use crate::relays::{self, Relay, Relays};
use crate::scan::{find_best, use_relay, ScanArgs, FULL_TESTS, MIN_DOWN_RATIO};
use crate::world::{self, World};
use crate::{mullvad, store, Res};
use rand_core::{OsRng, RngCore};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// `watch` changes the relay only if the score of the new relay is below this
/// part of the score of the current relay. Each change breaks open connections.
const SWITCH_RATIO: f64 = 0.8;
/// `watch`: the part of its tests on other relays that go to a relay with no test yet.
const EXPLORE: f64 = 0.5;
/// `watch` selects a relay at random from a list with the best first. Each
/// position is this many times as probable as the position before it.
const RANK_DECAY: f64 = 0.5;
/// `watch` pings the relays again (see `ping_set`), and can test a refused relay
/// again, after this time.
const REFRESH: Duration = Duration::from_secs(3600);
/// After a ping that too few relays (or scouts) answered (see `healthy`),
/// `watch` tests nothing and pings again only after this time: each ping is TCP
/// connects to each relay that it pings, from the address of the computer.
const UNSTABLE_WAIT: Duration = Duration::from_secs(600);

/// A random number in [0, 1).
fn random() -> f64 {
    (OsRng.next_u64() >> 11) as f64 / (1u64 << 53) as f64
}

/// A random item of a list with the best first. See `RANK_DECAY`.
fn pick_near_front<T: Copy>(best_first: &[T]) -> Option<T> {
    best_first
        .iter()
        .find(|_| random() > RANK_DECAY)
        .or(best_first.first())
        .copied()
}

/// The result of a small test of a relay with no handshake: the two timeouts, in ms.
fn no_answer_ms() -> f64 {
    measure::ms(measure::DNS_TIMEOUT + measure::PROBE_TIMEOUT)
}

/// The test loop. Each interval has one small test with one handshake, so the
/// key stays far below the handshake rate that makes Mullvad block it.
///
/// The tests alternate between the current relay and one other relay. The
/// other relay is selected at random: a relay with no test yet (fast ping
/// preferred) or a relay with a test (low result preferred). Thus the set of
/// tested relays grows slowly. A relay that is better than the current relay
/// in the small test gets the full test, together with the current relay.
/// Mullvad changes to it only if it is better there also.
/// The pool itself is read at each test, because the user can change the settings
/// of Mullvad at any time, and so is the relay list, if Mullvad changed it (see
/// `relays::Live`), which also decides which of `countries` have a relay: see
/// `split_locations`.
pub fn watch(live: &relays::Live, interval: Duration, countries: Vec<String>, dry_run: bool) -> Res<()> {
    if dry_run && mullvad::connected_relay()?.or(mullvad::selected_relay()?).is_none() {
        return Err("with --dry-run, select a relay first: mullvad relay set location <relay>".into());
    }
    // The roll-up comes first, so the start reads events.jsonl at most twice:
    // for the roll-up and then once here, and the first step does not roll up again.
    let mut rolled_up = None;
    roll_up(&mut rolled_up);
    store::load();
    let mut results: HashMap<String, f64> = store::latest()
        .into_iter()
        .map(|(host, s)| (host, s.dns_ms + s.idle_ms))
        .collect();
    results.remove("direct");
    let relays = live.current();
    let tester = world::Tunnels::new(key::load()?);
    let mut watch = Watch {
        live,
        world: World {
            vpn: &world::Mullvad,
            tester: &tester,
            history: &world::Store,
        },
        seen: seen(&relays),
        relays,
        dry_run,
        countries,
        missing: None,
        pool: Vec::new(),
        pinged: Vec::new(),
        ping_order: Vec::new(),
        pinged_at: None,
        results,
        refused: HashMap::new(),
        state: State::new(),
        path: PathCheck::Due,
        silent: 0,
        no_pool: None,
    };
    loop {
        if roll_up(&mut rolled_up) {
            // The file is a new one now: read it here rather than at a later step.
            store::load();
        }
        // An error, for example no internet, does not stop the loop.
        if let Err(e) = watch.step() {
            log(format!("error: {e}"));
            watch.path = PathCheck::Due;
        }
        std::thread::sleep(interval);
    }
}

/// Roll up the old small tests of the history (see `store::roll_up`) when
/// `watch` starts, and then at the first step of each new UTC day, which `done`
/// keeps. True if the roll-up changed the file, which the caller then reads
/// again (see `store::load`). The day comes from the clock, not from the time `watch` has
/// run, since a computer asleep for the night stops the second but not the first.
fn roll_up(done: &mut Option<u64>) -> bool {
    if !due(done, store::now()) {
        return false;
    }
    match store::roll_up() {
        Ok(0) => false,
        Ok(count) => {
            log(format!(
                "{count} small tests older than {} days are now one line for each relay and day",
                store::KEEP_DAYS
            ));
            true
        }
        Err(e) => {
            log(format!("cannot roll up the old small tests: {e}"));
            false
        }
    }
}

/// Whether `roll_up` has to roll up at the Unix time `now`: only if `done`, the
/// UTC day of the last roll-up, is not that of `now`, and then `done` becomes it.
fn due(done: &mut Option<u64>, now: u64) -> bool {
    let today = now / 86400;
    if *done == Some(today) {
        return false;
    }
    *done = Some(today);
    true
}

/// The line about the countries with no relay, `missing`, that goes in the log,
/// if any: only one that differs from the last one logged, which `last` keeps,
/// so that a country whose relays Mullvad deactivated and then removed is
/// logged again with the new reason. `last` also keeps the countries that line
/// named, so that once none is missing, the line names those that have a relay
/// again, and only if one was missing before, so that a start with all of them
/// there is quiet.
fn missing_news(
    last: &mut Option<(String, Vec<String>)>,
    relays: &Relays,
    missing: &[String],
    kept: &[String],
) -> Option<String> {
    if missing.is_empty() {
        return last.take().map(|(_, back)| match back.as_slice() {
            [one] => format!("{one} has a relay again"),
            _ => format!("each of {} has a relay again", back.join(", ")),
        });
    }
    let line = missing_line(relays, missing, kept);
    if last.as_ref().is_some_and(|(logged, _)| *logged == line) {
        return None;
    }
    *last = Some((line.clone(), missing.to_vec()));
    Some(line)
}

pub fn log(text: String) {
    println!("{} {text}", chrono::Local::now().format("%H:%M:%S"));
}

/// What `watch` does with a current relay that is not in the pool.
#[derive(Debug, PartialEq)]
enum Outside {
    /// The relay is in the pool, or there is no pool: the normal tests.
    No,
    /// The user selected the relay by hand in Mullvad: it stays, untested.
    LeftAlone,
    /// Mullvad picked the relay for a country, a city or any location, or this
    /// program set it: the next relay of the pool that works replaces it, better or not.
    Replace,
}

/// A relay is outside the pool, for example, after the user removed its country.
/// `setting`: the relay set in Mullvad, `None` if the setting is a country, a
/// city or any location. Then Mullvad picked the relay, not the user. `saved`:
/// see `mullvad::saved`.
fn outside_pool(pool: &[String], current: &str, setting: Option<&str>, saved: Option<&(String, String)>) -> Outside {
    if pool.is_empty() || pool.iter().any(|h| h == current) {
        return Outside::No;
    }
    match setting {
        Some(hostname) if !mullvad::set_by_this_program(saved, hostname) => Outside::LeftAlone,
        _ => Outside::Replace,
    }
}

/// The state of the `watch` loop between two tests. It keeps the relays of the
/// pool by hostname and looks each one up in `relays`, the list of this step,
/// so that a relay Mullvad has removed is no longer tested, and one it has given
/// a new key is tested with that key.
struct Watch<'a> {
    live: &'a relays::Live,
    /// The relay list of this step, from `live`.
    relays: Arc<Relays>,
    /// The key and address of each relay of this list and the earlier ones,
    /// so that a relay that leaves the list and comes back with a new key
    /// counts as changed too: see `follow_list`.
    seen: Seen,
    /// Mullvad, the tests and the history: see `world`.
    world: World<'a>,
    dry_run: bool,
    /// The countries of `--countries`, as given: each pool leaves out those
    /// with no relay at that time (see `split_locations`). Empty: the location
    /// set in Mullvad.
    countries: Vec<String>,
    /// The last line about countries of `countries` with no relay that went in
    /// the log, as `missing_line` gave it, with the countries it named, or
    /// `None` while each of them has a relay. See `missing_news`.
    missing: Option<(String, Vec<String>)>,
    /// The relays that `watch` can change to. See `pool`.
    pool: Vec<String>,
    /// The relays of the pool that the last ping that worked covered, and that
    /// `watch` tests: see `ping_set`.
    pinged: Vec<String>,
    /// The relays of `pinged` that answered the last ping, fastest first.
    ping_order: Vec<String>,
    pinged_at: Option<Instant>,
    /// The newest small-test result of each tested relay.
    results: HashMap<String, f64>,
    /// Relays that got the full test and were not better.
    refused: HashMap<String, Instant>,
    /// What `watch` is doing about Mullvad's relay, as the last step decided.
    state: State,
    /// When `step` checks the path of the test tunnels (see `check_path`).
    path: PathCheck,
    /// The small tests with no handshake since the last one with a handshake. See `SILENT_HINT`.
    silent: usize,
    /// The last line about a missing pool written to the log, as `no_pool_line`
    /// gives it with `mullvad::error_key`, so that the same line isn't logged
    /// again at every step, for example when the output of `mullvad relay get`
    /// can't be read after a Mullvad update. It is cleared once the pool can be
    /// read again, which lets `step` also read it as whether this step has a
    /// pool: `Some` means that the pool couldn't be read, so there is no scan.
    no_pool: Option<String>,
}

/// What `watch` is doing about Mullvad's relay, kept from one step to the
/// next. `decide` gives the next one; the full test and the scan of `act` can
/// change it again with their result.
#[derive(Clone, Debug, PartialEq)]
enum State {
    /// The normal tests, of a relay of the pool, or with no pool, of the
    /// current relay: one step tests the current relay and the next one
    /// another relay of the pool. `current_next`: the next test is of the
    /// current relay. Also the state at the start, and while Mullvad's relay
    /// can't be tested, with no pool for example.
    Testing { current_next: bool },
    /// The current relay is outside the pool, and Mullvad or this program
    /// picked it (see `Outside::Replace`): each step tests another relay of
    /// the pool, and the first one that passes the full test replaces it.
    Replacing,
    /// `hostname`, Mullvad's relay, stays as it is for `reason`, and the log
    /// has said so. A new reason for the same relay goes in the log again (see
    /// `leave_alone`), and once Mullvad has another relay, this state no
    /// longer counts.
    LeftAlone { hostname: String, reason: Reason },
    /// A scan waits until Mullvad is connected or off, and the log has `line`,
    /// as `scan_wait_line` gives it, so that it's logged once.
    ScanWaiting { line: String },
    /// A ping at `since` showed a network that is not stable: no ping and no
    /// test until `UNSTABLE_WAIT` after it (see `ping_due`). `before`: the
    /// state to go back to after a ping that works, so that what the log said
    /// before isn't said again.
    Unstable { since: Instant, before: Box<State> },
}

impl State {
    /// The state at the start.
    fn new() -> State {
        State::Testing { current_next: true }
    }

    /// This state, or while the network is not stable, the one before.
    fn settled(&self) -> &State {
        match self {
            State::Unstable { before, .. } => before.settled(),
            state => state,
        }
    }

    /// The time of the last ping that showed a network that is not stable,
    /// while that is the state.
    fn unstable_since(&self) -> Option<Instant> {
        match self {
            State::Unstable { since, .. } => Some(*since),
            _ => None,
        }
    }

    /// The relay left alone and the reason (see `Watch::left_alone`).
    fn left_alone(&self) -> Option<(&str, Reason)> {
        match self.settled() {
            State::LeftAlone { hostname, reason } => Some((hostname, *reason)),
            _ => None,
        }
    }

    /// The normal tests, which go on from this state if they are the state
    /// already, and otherwise start with the current relay.
    fn testing(&self) -> State {
        match self.settled() {
            State::Testing { current_next } => State::Testing {
                current_next: *current_next,
            },
            _ => State::new(),
        }
    }
}

/// When `step` checks the path of the test tunnels (see `check_path`): at the
/// first step, after a step that failed, and when Mullvad connects to another relay.
#[derive(Debug, PartialEq)]
enum PathCheck {
    /// At the next step.
    Due,
    /// Done while Mullvad was connected to this relay, or with `None`, not connected.
    Done(Option<String>),
}

/// After this many small tests in a row with no handshake, `watch` says that
/// the key can be blocked: see `KEY_HINT`.
const SILENT_HINT: usize = 6;

/// When `watch` pings, see `ping_due`.
#[derive(Debug, PartialEq)]
enum Due {
    /// Ping now.
    Now,
    /// The last ping is new enough.
    Later,
    /// A ping showed a network that is not stable a short time ago: no ping and no test.
    Wait,
}

/// When `watch` pings. `since_ping`: the time since the last ping that worked,
/// `None` if there is none, or if the pool changed after it. `since_unstable`: the
/// time since the last ping that showed a network that is not stable. See
/// `REFRESH` and `UNSTABLE_WAIT`.
fn ping_due(since_ping: Option<Duration>, since_unstable: Option<Duration>) -> Due {
    if since_unstable.is_some_and(|d| d < UNSTABLE_WAIT) {
        Due::Wait
    } else if since_ping.is_some_and(|d| d <= REFRESH) {
        Due::Later
    } else {
        Due::Now
    }
}

/// Whether a line about a missing pool goes in the log: only if it differs from
/// the last one logged, which `last` keeps. `error`: the line of this step (see
/// `no_pool_line`), or `None` once the pool can be read, which clears `last` so
/// that the next line is logged again.
fn is_new_error(last: &mut Option<String>, error: Option<String>) -> bool {
    let new = error.is_some() && *last != error;
    *last = error;
    new
}

/// The line in the log when `watch` has no pool, with what `step` does then and
/// the `error` last: if Mullvad has a relay that `tested` says is in the list of
/// relays, it tests that relay alone, and otherwise it tests nothing.
fn no_pool_line(error: &str, tested: bool) -> String {
    let then = if tested {
        "only the current relay is tested"
    } else {
        "no relay is tested until Mullvad has one that is known here"
    };
    format!("no pool, so {then}: {error}")
}

/// Why `watch` leaves Mullvad's relay alone: see `State::LeftAlone`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Reason {
    /// The user selected the relay by hand and it is outside the pool (see `Outside::LeftAlone`).
    OutsidePool,
    /// The user selected the relay by hand and it is not an active relay of
    /// the list (see `Unlisted::LeftAlone`).
    Unlisted,
    /// With --dry-run, a full test showed the change from this relay, which is outside the pool.
    ChangeShown,
    /// With --dry-run, a scan showed the change from this relay, which is not
    /// an active relay of the list.
    ScanShown,
}

/// Whether `left_alone` (see `State::left_alone`) has `hostname` for this `reason`.
fn is_left_alone(left_alone: Option<(&str, Reason)>, hostname: &str, reason: Reason) -> bool {
    left_alone == Some((hostname, reason))
}

/// What `step` does when Mullvad's relay is not an active relay of the list.
#[derive(Debug, PartialEq)]
enum Unlisted {
    /// A scan, which changes Mullvad to the best relay it finds, or with
    /// --dry-run shows that change.
    Scan,
    /// The user selected the relay by hand in Mullvad, and Mullvad has since
    /// deactivated or removed it: it stays, as one outside the pool does (see
    /// `Outside::LeftAlone`), since a scan could take the user to another
    /// country without their consent.
    LeftAlone,
    /// With --dry-run, a scan has shown the change already, and Mullvad still
    /// has the relay, so another scan would only show the same change again.
    Shown,
}

/// What `step` does when Mullvad's relay, `selected`, is not an active relay of
/// the list, with `None` when no relay is selected. `setting`, `saved`: see
/// `outside_pool`, and `left_alone`: see `State::left_alone`.
fn unlisted(
    dry_run: bool,
    selected: Option<&str>,
    setting: Option<&str>,
    saved: Option<&(String, String)>,
    left_alone: Option<(&str, Reason)>,
) -> Unlisted {
    match selected {
        Some(hostname) if setting == selected && !mullvad::set_by_this_program(saved, hostname) => Unlisted::LeftAlone,
        Some(hostname) if dry_run && is_left_alone(left_alone, hostname, Reason::ScanShown) => Unlisted::Shown,
        _ => Unlisted::Scan,
    }
}

/// The line in the log when `step` wants a scan for `selected` (see `unlisted`)
/// while Mullvad is in `state`, or `None` when the scan can run. A scan measures
/// the relays from outside the tunnel, so it needs Mullvad connected or off, and
/// while Mullvad reconnects or fails to find a relay, the step waits for the
/// next one instead of failing with advice to run `scan` again. With `None`,
/// Mullvad is set to a location such as a country, so it can connect to another
/// relay there, and once it does, `step` tests that relay instead of scanning.
/// `Some` while Mullvad isn't connected is the relay set in Mullvad itself, one
/// that this program set and that has since left the list, and since Mullvad
/// can't connect to a relay that isn't in its list, the line asks for Mullvad to
/// be turned off and left off until the next step has picked a relay, because
/// connecting before that only takes Mullvad back to the error. Off with
/// lockdown mode on looks like off to the user but blocks the scan as well, and
/// it lasts until the user changes something, so the line says what to change;
/// every other state gives the same line, so that it's logged once while Mullvad
/// moves between them. With `dry_run`, a scan only shows a relay and never sets
/// one, so for `Some` turning Mullvad off would only show what a scan picks, and
/// the line asks instead for another relay to be selected in Mullvad, while for
/// `None` it says that a scan shows a relay rather than picking one.
fn scan_wait_line(dry_run: bool, selected: Option<&str>, state: &mullvad::State) -> Option<String> {
    let mullvad::State::Unsettled {
        text: state,
        locked_down,
    } = state
    else {
        return None;
    };
    let locked_down = *locked_down;
    let not_connected = if locked_down {
        format!("Mullvad is {state}")
    } else {
        "Mullvad is not connected".into()
    };
    Some(match selected {
        Some(hostname) if dry_run => {
            let off = if locked_down {
                "turn lockdown mode off"
            } else {
                "disconnect it"
            };
            format!(
                "{hostname} is not an active relay in Mullvad's list and {not_connected}: Mullvad can't \
                 connect to a relay that isn't in its list, and with --dry-run watch doesn't change \
                 Mullvad, so select another relay in Mullvad, or {off} to see what a scan would pick"
            )
        }
        Some(hostname) => {
            let off = if locked_down {
                "off with lockdown mode off: turn lockdown mode off and leave Mullvad off"
            } else {
                "off: disconnect it and leave it off"
            };
            format!(
                "{hostname} is not an active relay in Mullvad's list and {not_connected}: Mullvad can't \
                 connect to a relay that isn't in its list, so a scan waits until Mullvad is {off} until \
                 watch has picked a relay at its next step, then connect it again"
            )
        }
        None => {
            let off = if locked_down {
                "off with lockdown mode off"
            } else {
                "off"
            };
            let scan = if dry_run { "shows" } else { "picks" };
            format!(
                "no relay is selected and {not_connected}: nothing is tested until Mullvad is connected \
                 (then its relay is tested) or {off} (then a scan {scan} one)"
            )
        }
    })
}

/// The relays of `relays` with these hostnames, in their order.
fn by_hostname<'a>(relays: &'a Relays, hostnames: &[String]) -> Vec<&'a Relay> {
    hostnames.iter().filter_map(|h| relays.get(h)).collect()
}

fn hostnames(relays: &[&Relay]) -> Vec<String> {
    relays.iter().map(|r| r.hostname.clone()).collect()
}

/// The last key and address of each relay that a list of `watch` has had, by
/// hostname, kept after the relay leaves the list.
type Seen = HashMap<String, (String, std::net::Ipv4Addr)>;

fn seen(relays: &Relays) -> Seen {
    let mut seen = Seen::new();
    changed_relays(&mut seen, relays);
    seen
}

/// The hostnames of the relays of `new` whose key or address differs from the
/// one in `seen`, which then takes the keys and addresses of `new`: Mullvad
/// rotated the key or moved the relay, maybe while it was out of the list for a
/// while. A relay that `seen` doesn't have yet is new, not changed.
fn changed_relays(seen: &mut Seen, new: &Relays) -> Vec<String> {
    new.relays
        .iter()
        .filter(|r| {
            let now = (r.public_key.clone(), r.ipv4_addr_in);
            seen.insert(r.hostname.clone(), now.clone())
                .is_some_and(|before| before != now)
        })
        .map(|r| r.hostname.clone())
        .collect()
}

/// What `step` reads at the start, for `decide`.
struct Look {
    /// Mullvad's relay list.
    relays: Arc<Relays>,
    /// The state of Mullvad: connected to which relay, off, or neither.
    mullvad: mullvad::State,
    /// The relay set in Mullvad, `None` if the setting is a country, a city or
    /// any location.
    setting: Option<String>,
    /// See `mullvad::saved`.
    saved: Option<(String, String)>,
    /// False if the last ping showed a network that is not stable, less than
    /// `UNSTABLE_WAIT` ago: a test now can make a good relay look bad.
    stable: bool,
}

impl Look {
    /// The relay that Mullvad is connected to.
    fn connected(&self) -> Option<&str> {
        match &self.mullvad {
            mullvad::State::Connected(hostname) => Some(hostname),
            _ => None,
        }
    }

    /// Mullvad's relay: the one it is connected to, or the one set in it.
    fn selected(&self) -> Option<&str> {
        self.connected().or(self.setting.as_deref())
    }
}

/// What a step of `watch` does, as `decide` gives it.
#[derive(Debug, PartialEq)]
enum Action {
    /// Nothing.
    Nothing,
    /// Only a line in the log.
    Log(String),
    /// A scan, which changes Mullvad to the best relay it finds, or with
    /// --dry-run shows that change. `selected`: Mullvad's relay, which is not
    /// an active relay of the list. `connected`: the relay Mullvad is connected
    /// to, `None` if it is off.
    Scan {
        selected: Option<String>,
        connected: Option<String>,
    },
    /// The small test of `current`, Mullvad's relay, or with `other`, of
    /// another relay of the pool, and if that one looks better, the full tests,
    /// which can change the relay. `outside`: `current` is outside the pool,
    /// and the first relay of the pool that works replaces it (see
    /// `full_test_and_change`).
    Test {
        current: String,
        other: bool,
        outside: bool,
    },
}

/// What `decide` gives: what the step does, and the next state.
#[derive(Debug, PartialEq)]
struct Decision {
    action: Action,
    next: State,
}

/// The decision of a step of `watch`, from the `state` of the last step and
/// what this step read (`look`). `pool`: see `Watch::pool`, `no_pool`: whether
/// the pool couldn't be read (see `Watch::no_pool`), `dry_run`: --dry-run.
fn decide(state: &State, look: &Look, pool: &[String], no_pool: bool, dry_run: bool) -> Decision {
    if !look.stable {
        return stay(state, Action::Nothing);
    }
    let setting = look.setting.as_deref();
    let saved = look.saved.as_ref();
    let Some(current) = look.selected().filter(|h| look.relays.get(h).is_some()) else {
        return decide_unlisted(state, look, no_pool, dry_run);
    };
    let test = |other: bool, outside: bool, next: State| Decision {
        action: Action::Test {
            current: current.to_owned(),
            other,
            outside,
        },
        next,
    };
    match outside_pool(pool, current, setting, saved) {
        Outside::No => {
            let current_next = matches!(state.testing(), State::Testing { current_next: true });
            test(
                !current_next,
                false,
                State::Testing {
                    current_next: !current_next,
                },
            )
        }
        Outside::LeftAlone => leave(
            state,
            current,
            Reason::OutsidePool,
            format!(
                "{current} is not in the pool, and it was selected by hand in Mullvad: no change while Mullvad has it"
            ),
        ),
        // With --dry-run, the change was in the log already.
        Outside::Replace if dry_run && is_left_alone(state.left_alone(), current, Reason::ChangeShown) => {
            stay(state, Action::Nothing)
        }
        Outside::Replace => test(true, true, State::Replacing),
    }
}

/// `decide` when Mullvad's relay is not an active relay of the list: Mullvad is
/// set to a city or a country, or to a relay that it has since deactivated or
/// removed, so the step is a scan, unless the user selected that relay by hand
/// (see `unlisted`). While Mullvad is neither connected nor off, the scan waits
/// for a later step (see `scan_wait_line`).
fn decide_unlisted(state: &State, look: &Look, no_pool: bool, dry_run: bool) -> Decision {
    let selected = look.selected();
    let setting = look.setting.as_deref();
    match (unlisted(dry_run, selected, setting, look.saved.as_ref(), state.left_alone()), selected) {
        (Unlisted::LeftAlone, Some(hostname)) => leave(
            state,
            hostname,
            Reason::Unlisted,
            format!(
                "{hostname} is not an active relay in Mullvad's list, and it was selected by hand: no change while Mullvad has it"
            ),
        ),
        (Unlisted::Shown, _) => stay(state, Action::Nothing),
        // Without a pool there is nothing to scan, and a scan would only stop
        // with the error that the log already has.
        _ if no_pool => Decision {
            action: Action::Nothing,
            next: state.testing(),
        },
        _ => match scan_wait_line(dry_run, selected, &look.mullvad) {
            Some(line) => {
                let logged = matches!(state.settled(), State::ScanWaiting { line: l } if *l == line);
                Decision {
                    action: if logged { Action::Nothing } else { Action::Log(line.clone()) },
                    next: State::ScanWaiting { line },
                }
            }
            None => Decision {
                action: Action::Scan {
                    selected: selected.map(str::to_owned),
                    connected: look.connected().map(str::to_owned),
                },
                next: State::new(),
            },
        },
    }
}

/// The decision to do `action` and keep `state`.
fn stay(state: &State, action: Action) -> Decision {
    Decision {
        action,
        next: state.clone(),
    }
}

/// The decision to leave `hostname` alone for `reason`, with `line` in the log
/// unless `state` says that the log has it already.
fn leave(state: &State, hostname: &str, reason: Reason, line: String) -> Decision {
    Decision {
        action: if is_left_alone(state.left_alone(), hostname, reason) {
            Action::Nothing
        } else {
            Action::Log(line)
        },
        next: State::LeftAlone {
            hostname: hostname.to_owned(),
            reason,
        },
    }
}

/// Whether a small test that gave `measured` (`None`: no handshake) leads to
/// the full tests: only for a relay `other` than the current one, that
/// answered, that is not `refused`, and that looks better than the current
/// relay, whose result is `current`, or with `outside`, any such relay.
fn full_test_due(other: bool, measured: Option<f64>, current: f64, outside: bool, refused: bool) -> bool {
    measured.is_some_and(|result| other && !refused && (outside || result < SWITCH_RATIO * current))
}

impl Watch<'_> {
    /// A line in the log: see `History::log`.
    fn log(&self, line: String) {
        self.world.history.log(line);
    }

    /// One step: read Mullvad and the pool, decide, and do it, which is at
    /// most one small test, and a change of relay if the test finds a better one.
    fn step(&mut self) -> Res<()> {
        let look = self.read()?;
        let decision = decide(&self.state, &look, &self.pool, self.no_pool.is_some(), self.dry_run);
        self.act(&look.relays, decision)
    }

    /// What `decide` needs, with the checks and the ping that come before it:
    /// the path of the test tunnels when Mullvad connects to another relay
    /// (see `PathCheck`), and the pool, pinged when due (see `pool_or_none`).
    fn read(&mut self) -> Res<Look> {
        let relays = self.follow_list();
        let mullvad = self.world.vpn.state()?;
        let connected = match &mullvad {
            mullvad::State::Connected(hostname) => Some(hostname.clone()),
            _ => None,
        };
        let checked = PathCheck::Done(connected);
        if self.path != checked {
            self.world.vpn.check_path()?;
            self.path = checked;
        }
        let mut look = Look {
            relays,
            mullvad,
            setting: self.world.vpn.selected_relay()?,
            saved: self.world.vpn.saved(),
            stable: true,
        };
        look.stable = self.pool_or_none(look.selected());
        Ok(look)
    }

    /// Do what `decide` gave: the state becomes `decision.next`, and the scan
    /// and the full test can change it again.
    fn act(&mut self, relays: &Relays, decision: Decision) -> Res<()> {
        self.state = decision.next;
        match decision.action {
            Action::Nothing => Ok(()),
            Action::Log(line) => {
                self.log(line);
                Ok(())
            }
            Action::Scan { selected, connected } => self.scan(relays, selected, connected.as_deref()),
            Action::Test {
                current,
                other,
                outside,
            } => {
                // `decide` tests only a relay of the list.
                let Some(current) = relays.get(&current) else {
                    return Ok(());
                };
                self.test(relays, current, other, outside)
            }
        }
    }

    /// The small test of `current`, or with `other`, of another relay of the
    /// pool (see `other`), and if that one looks better, the full tests. See
    /// `Action::Test`.
    fn test(&mut self, relays: &Relays, current: &Relay, other: bool, outside: bool) -> Res<()> {
        if outside {
            self.log(format!(
                "{} is not in the pool: change to a relay of the pool",
                current.hostname
            ));
        }
        let target = if other {
            self.other(current).and_then(|h| relays.get(&h)).unwrap_or(current)
        } else {
            current
        };
        let measured = self.small_test(target, current);
        let current_result = self.results.get(&current.hostname).copied().unwrap_or(no_answer_ms());
        if !full_test_due(
            target.hostname != current.hostname,
            measured,
            current_result,
            outside,
            self.refused.contains_key(&target.hostname),
        ) {
            return Ok(());
        }
        self.full_test_and_change(target, current, outside)
    }

    /// A scan, when Mullvad's relay, `selected`, is not an active relay of
    /// `relays` (see `Action::Scan`). With --dry-run Mullvad keeps the relay,
    /// so once a scan has shown the change, the relay is left alone, and there
    /// is no other scan while Mullvad has it. `connected`: the relay that
    /// Mullvad is connected to.
    fn scan(&mut self, relays: &Relays, selected: Option<String>, connected: Option<&str>) -> Res<()> {
        self.log(match &selected {
            Some(hostname) => format!("{hostname} is not an active relay in Mullvad's list: scan"),
            None => "no relay is selected: scan".into(),
        });
        let args = ScanArgs {
            locations: split_locations(relays, &self.countries).0,
            relays: FULL_TESTS,
            dry_run: self.dry_run,
        };
        let best = find_best(self.world, relays, &args, connected, &|_| {})?;
        let place = format!("{} ({})", best.relay, relays.city(&best.relay));
        let changed = use_relay(self.world, &best.relay, &[], "watch", self.dry_run)?;
        if self.dry_run {
            self.log(format!("scan: {place} is the best. Mullvad is not changed (--dry-run)"));
            if let Some(hostname) = selected {
                self.log(format!("no more scans while Mullvad has {hostname}"));
                self.state = State::LeftAlone {
                    hostname,
                    reason: Reason::ScanShown,
                };
            }
            return Ok(());
        }
        let now = if changed { "now" } else { "already" };
        self.log(format!("scan: {place} is the best. Mullvad uses it {now}"));
        // With Mullvad off, nothing goes through the new relay until the user
        // connects Mullvad again. The state is read again because the scan
        // takes a while, and the user may have connected Mullvad in the
        // meantime; an error here only skips the line.
        if matches!(self.world.vpn.state(), Ok(mullvad::State::Disconnected)) {
            self.log(format!("Mullvad is off: connect it again to use {}", best.relay));
        }
        Ok(())
    }

    /// Mullvad's relay list, read again if Mullvad has changed it, so that the
    /// pool gains the relays it added and loses the ones it removed. A relay
    /// with a new key or address loses its results here, so that it counts as
    /// untested again, also when it was out of the list for a while: a test with
    /// the old key gave no handshake, and would otherwise keep it at the back for
    /// the rest of the run.
    fn follow_list(&mut self) -> Arc<Relays> {
        let relays = self.live.current();
        if Arc::ptr_eq(&relays, &self.relays) {
            return relays;
        }
        let changed = changed_relays(&mut self.seen, &relays);
        // A relay of the pool that gave no answer to the last ping at its old
        // address is not in `ping_order`, and as the pool keeps the same
        // hostnames, only a ping now brings it back before `REFRESH`.
        if changed.iter().any(|h| self.pool.contains(h)) {
            self.pinged_at = None;
        }
        for hostname in changed {
            self.results.remove(&hostname);
            self.refused.remove(&hostname);
        }
        self.relays = Arc::clone(&relays);
        relays
    }

    /// `refresh_pool`, or with no pool, an empty one. Returns false if the
    /// network is not stable.
    fn pool_or_none(&mut self, current: Option<&str>) -> bool {
        let refreshed = self.refresh_pool(current);
        // The same check as the `let Some(current)` in `step`: with no pool and
        // no such relay, `step` tests nothing.
        let tested = current.is_some_and(|h| self.relays.get(h).is_some());
        let key = refreshed
            .as_ref()
            .err()
            .map(|e| no_pool_line(&mullvad::error_key(e.as_ref()), tested));
        let new = is_new_error(&mut self.no_pool, key);
        let e = match refreshed {
            Ok(stable) => return stable,
            Err(e) => e,
        };
        if new {
            self.log(no_pool_line(&e.to_string(), tested));
        }
        // For example Mullvad is set to a custom list. The old pool can be one
        // the user no longer wants, so it goes.
        self.pool.clear();
        self.pinged.clear();
        self.ping_order.clear();
        self.pinged_at = None;
        true
    }

    /// Read the pool again: the user can change the settings of Mullvad at any
    /// time. Ping its relays (see `ping_set`) if the pool changed or the last
    /// ping is older than `REFRESH`. A change of relay alone does not change the
    /// pool. Returns false if that ping, or one less than `UNSTABLE_WAIT` ago,
    /// showed a network that is not stable. `current`: the relay that Mullvad has.
    fn refresh_pool(&mut self, current: Option<&str>) -> Res<bool> {
        let (countries, missing) = split_locations(&self.relays, &self.countries);
        if let Some(line) = missing_news(&mut self.missing, &self.relays, &missing, &countries) {
            self.log(line);
        }
        let (pool, name) = pool(self.world.vpn, &self.relays, &countries)?;
        let pool = hostnames(&pool);
        // This also follows a new relay list: a relay that Mullvad added or
        // removed changes the pool.
        if pool != self.pool {
            self.log(format!("pool: {} relays in {name}", pool.len()));
            self.pool = pool;
            self.pinged_at = None;
            // If the ping below fails, the old relays are kept: only those
            // that are in the new pool.
            let pool = &self.pool;
            let inside = |h: &String| pool.contains(h);
            self.pinged.retain(inside);
            self.ping_order.retain(inside);
        }
        let since = |at: Option<Instant>| at.map(|at| at.elapsed());
        match ping_due(since(self.pinged_at), since(self.state.unstable_since())) {
            Due::Now => Ok(self.ping(current, &name)),
            Due::Later => Ok(true),
            Due::Wait => Ok(false),
        }
    }

    /// Ping the relays of `ping_set`. Returns false if the network is not stable:
    /// then the old relays and their order stay, and `watch` tests nothing until
    /// the next ping, after `UNSTABLE_WAIT`. `name`: the name of the pool.
    fn ping(&mut self, current: Option<&str>, name: &str) -> bool {
        // Only a large pool has relays to keep: see `ping_set`.
        let keep = if self.pool.len() > NEAR_RELAYS {
            keep_set(self.world.history, current)
        } else {
            HashSet::new()
        };
        let keep = |h: &str| keep.contains(h);
        let relays = Arc::clone(&self.relays);
        let pool = by_hostname(&relays, &self.pool);
        let tester = self.world.tester;
        let Some((set, center)) = ping_set(&relays, pool.clone(), &keep, &|r| tester.ping(r)) else {
            // The same scouts as in `ping_set`: with few of them, the rule is one answer.
            let scouts = Relays::scouts(&pool, &keep).len();
            return self.unstable(&too_few(scouts < MIN_CHECKED_POOL, "scouts"));
        };
        let order = tester.ping(&set);
        self.log(format!(
            "ping: {} of {} relays answered, in {}",
            order.len(),
            set.len(),
            ping_set_name(&relays, center, name)
        ));
        if !healthy(order.len(), set.len()) {
            return self.unstable(&too_few(set.len() < MIN_CHECKED_POOL, "relays"));
        }
        if let State::Unstable { before, .. } = &self.state {
            self.state = (**before).clone();
        }
        self.pinged = hostnames(&set);
        self.ping_order = hostnames(&order);
        self.pinged_at = Some(Instant::now());
        self.refused.clear();
        true
    }

    /// After a ping that showed a network that is not stable. Returns false.
    fn unstable(&mut self, what: &str) -> bool {
        self.log(format!(
            "{what}: no test, ping again in {} min",
            UNSTABLE_WAIT.as_secs() / 60
        ));
        self.state = State::Unstable {
            since: Instant::now(),
            before: Box::new(self.state.settled().clone()),
        };
        false
    }

    /// The small test of `target`. The result goes to the history, to the
    /// table of results and to the log. Returns the result in ms, `None` if there is no handshake.
    fn small_test(&mut self, target: &Relay, current: &Relay) -> Option<f64> {
        let measured = self.world.tester.light(target, self.relays.dns);
        self.world.history.event(
            &target.hostname,
            measured.map_or(store::Event::NoAnswer, |ms| store::Event::Light { ms }),
        );
        let result = measured.unwrap_or(no_answer_ms());
        self.results.insert(target.hostname.clone(), result);
        self.silent = if measured.is_some() { 0 } else { self.silent + 1 };
        if self.silent == SILENT_HINT {
            self.log(format!("{SILENT_HINT} tests in a row with no handshake: {KEY_HINT}"));
        }
        let role = if target.hostname == current.hostname {
            "current"
        } else {
            "other"
        };
        let tested = self.pinged.iter().filter(|h| self.results.contains_key(*h)).count();
        self.log(format!(
            "{:<16} {:<14} {result:>5.0} ms  {role}, {tested} of {} pinged relays tested",
            target.hostname,
            self.relays.city(&target.hostname),
            self.pinged.len()
        ));
        measured
    }

    /// The full test of `target` and of the current relay decides. Mullvad
    /// changes to `target` only if it is better there also, or, with `outside`
    /// (the current relay is not in the pool), if the full test of `target` works:
    /// then the current relay gets no full test.
    fn full_test_and_change(&mut self, target: &Relay, current: &Relay, outside: bool) -> Res<()> {
        let (dns, history) = (self.relays.dns, self.world.history);
        let full = |relay: &Relay| {
            let usual = history.usual_mbps(&relay.hostname);
            let sample = self.world.tester.full(relay, dns, usual).ok()?;
            let _ = history.append(&sample);
            Some(sample)
        };
        let new = full(target);
        let better = match (new, if outside { None } else { full(current) }) {
            (Some(_), _) if outside => true,
            (Some(new), Some(old)) => {
                self.log(format!(
                    "full test: {} score {:.0}, {} score {:.0}",
                    new.relay,
                    new.score(),
                    old.relay,
                    old.score()
                ));
                let better =
                    new.score() < SWITCH_RATIO * old.score() && new.down_mbps >= MIN_DOWN_RATIO * old.down_mbps;
                if !better {
                    let refused = store::Event::Refused {
                        score: new.score(),
                        current: old.relay.clone(),
                        current_score: old.score(),
                    };
                    history.event(&new.relay, refused);
                }
                better
            }
            // The current relay gives no handshake.
            (Some(_), None) => true,
            _ => false,
        };
        if !better {
            self.refused.insert(target.hostname.clone(), Instant::now());
            self.log(format!("{} is not better: no change", target.hostname));
        } else if self.dry_run {
            self.refused.insert(target.hostname.clone(), Instant::now());
            history.event(
                &target.hostname,
                store::Event::WouldChange {
                    from: Some(current.hostname.clone()),
                    by: "watch".into(),
                },
            );
            self.log(format!(
                "{} is better. Mullvad is not changed (--dry-run)",
                target.hostname
            ));
            if outside {
                // Each later step would show the same change with one more full test.
                self.log(format!("no more tests while Mullvad has {}", current.hostname));
                self.state = State::LeftAlone {
                    hostname: current.hostname.clone(),
                    reason: Reason::ChangeShown,
                };
            }
        } else {
            self.world.vpn.select(&target.hostname, &[])?;
            history.event(
                &target.hostname,
                store::Event::Change {
                    from: Some(current.hostname.clone()),
                    by: "watch".into(),
                },
            );
            self.state = State::new();
            self.log(format!("{} is better. Mullvad uses it now", target.hostname));
        }
        Ok(())
    }

    /// A pinged relay other than the current one: the best tested relay if it
    /// looks better than the current relay. If not, a relay selected at random: one
    /// with no test yet (fast ping preferred) or one with a test (low result preferred).
    fn other(&self, current: &Relay) -> Option<String> {
        let untested: Vec<&String> = self
            .ping_order
            .iter()
            .filter(|h| !self.results.contains_key(*h))
            .collect();
        let mut tested: Vec<&String> = self
            .pinged
            .iter()
            .filter(|h| **h != current.hostname && self.results.contains_key(*h))
            .collect();
        tested.sort_by(|a, b| self.results[*a].total_cmp(&self.results[*b]));
        // A tested relay that looks better than the current relay goes first,
        // so a slow current relay is replaced in a short time.
        let limit = SWITCH_RATIO * self.results.get(&current.hostname).copied().unwrap_or(0.0);
        let better = |h: &&String| self.results[*h] < limit && !self.refused.contains_key(*h);
        if let Some(hostname) = tested.first().copied().filter(better) {
            return Some(hostname.clone());
        }
        let explore = tested.is_empty() || random() < EXPLORE;
        pick_near_front(if explore && !untested.is_empty() {
            &untested
        } else {
            &tested
        })
        .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measure::Sample;
    use crate::pool::pool_from;
    use crate::pool::tests::constraints;
    use crate::world::{History, Tester, Vpn};
    use std::cell::{Cell, RefCell};

    /// A full test with this score (all of it in the loaded round trip) and this download speed.
    fn sample(relay: &str, score: f64, mbps: f64) -> Sample {
        Sample::new(relay, 5.0, 0.0, score, (score, mbps))
    }

    #[test]
    fn the_roll_up_is_due_at_the_start_and_then_once_a_day() {
        let day = 86400;
        let mut done = None;
        // The start, late in a day.
        assert!(due(&mut done, 20 * day + day - 1));
        assert_eq!(done, Some(20));
        // Later steps that day.
        assert!(!due(&mut done, 20 * day + day - 1));
        assert!(!due(&mut done, 20 * day));
        // The first step of the next day, at midnight.
        assert!(due(&mut done, 21 * day));
        assert_eq!(done, Some(21));
        assert!(!due(&mut done, 21 * day + 5));
        // After a night asleep, a day or more later.
        assert!(due(&mut done, 24 * day + 7));
    }

    #[test]
    fn the_same_pool_error_is_logged_once() {
        let mut last = None;
        let a = || Some("a".to_owned());
        assert!(is_new_error(&mut last, a()));
        assert!(!is_new_error(&mut last, a()));
        // The pool can be read again: the next error is new.
        assert!(!is_new_error(&mut last, None));
        assert_eq!(last, None);
        assert!(is_new_error(&mut last, a()));
        assert!(is_new_error(&mut last, Some("b".into())));
        assert!(!is_new_error(&mut last, Some("b".into())));
    }

    #[test]
    fn a_pool_error_is_logged_again_when_what_is_tested_changes() {
        let mut last = None;
        assert!(is_new_error(&mut last, Some(no_pool_line("a", true))));
        assert!(!is_new_error(&mut last, Some(no_pool_line("a", true))));
        // The VPN disconnects, and Mullvad is set to a custom list: no relay is tested now.
        assert!(is_new_error(&mut last, Some(no_pool_line("a", false))));
        assert_eq!(
            no_pool_line("a", false),
            "no pool, so no relay is tested until Mullvad has one that is known here: a"
        );
        assert_eq!(
            no_pool_line("a", true),
            "no pool, so only the current relay is tested: a"
        );
    }

    #[test]
    fn a_relay_missing_from_the_list_gets_a_scan_unless_the_user_selected_it() {
        let dead = Some("se-got-wg-001");
        let set = ("se-got-wg-001".to_owned(), "country se".to_owned());
        let set = Some(&set);
        let left = |hostname, reason| Some((hostname, reason));
        let shown = left("se-got-wg-001", Reason::ScanShown);
        for dry_run in [false, true] {
            // Mullvad is set to a country and picked the dead relay, or this
            // program set it: a scan.
            assert_eq!(unlisted(dry_run, dead, None, None, None), Unlisted::Scan);
            assert_eq!(unlisted(dry_run, dead, dead, set, None), Unlisted::Scan);
            // The user selected it by hand: it stays, so as not to leave
            // their country, also after this program set another relay.
            assert_eq!(unlisted(dry_run, dead, dead, None, None), Unlisted::LeftAlone);
            for reason in [Reason::Unlisted, Reason::OutsidePool] {
                let left_alone = left("se-got-wg-001", reason);
                assert_eq!(unlisted(dry_run, dead, dead, None, left_alone), Unlisted::LeftAlone);
            }
            let other = ("se-sto-wg-001".to_owned(), "country se".to_owned());
            assert_eq!(unlisted(dry_run, dead, dead, Some(&other), None), Unlisted::LeftAlone);
            // The tunnel is up on the dead relay, while the setting is now another relay.
            assert_eq!(
                unlisted(dry_run, dead, Some("de-fra-wg-001"), None, None),
                Unlisted::Scan
            );
            // With no relay selected, there is no relay to remember.
            assert_eq!(unlisted(dry_run, None, None, None, None), Unlisted::Scan);
        }
        // Mullvad changes to the relay that the scan found.
        assert_eq!(unlisted(false, dead, None, None, shown), Unlisted::Scan);
        // With --dry-run Mullvad keeps the dead relay: one scan, until Mullvad has another.
        assert_eq!(unlisted(true, dead, None, None, shown), Unlisted::Shown);
        assert_eq!(unlisted(true, dead, dead, set, shown), Unlisted::Shown);
        let other = left("de-fra-wg-001", Reason::ScanShown);
        assert_eq!(unlisted(true, dead, None, None, other), Unlisted::Scan);
        // The change shown was from a relay outside the pool, which has since
        // left the list: the scan is new.
        let change = left("se-got-wg-001", Reason::ChangeShown);
        assert_eq!(unlisted(true, dead, None, None, change), Unlisted::Scan);
    }

    /// Mullvad between states, with lockdown mode off.
    fn unsettled(text: &str) -> mullvad::State {
        mullvad::State::Unsettled {
            text: text.into(),
            locked_down: false,
        }
    }

    #[test]
    fn a_scan_waits_while_mullvad_is_neither_connected_nor_off() {
        use mullvad::State;
        let dead = Some("se-got-wg-001");
        // Connected or off: the scan runs.
        assert_eq!(
            scan_wait_line(false, dead, &State::Connected("se-sto-wg-001".into())),
            None
        );
        assert_eq!(scan_wait_line(false, dead, &State::Disconnected), None);
        assert_eq!(scan_wait_line(false, None, &State::Disconnected), None);
        // Mullvad reconnects, or fails to find the relay: one line, whatever the
        // state. Mullvad can't connect to a relay set in it that left its list,
        // so the line asks for Mullvad to be off.
        let line = scan_wait_line(false, dead, &unsettled("connecting"));
        assert_eq!(
            line.as_deref(),
            Some(
                "se-got-wg-001 is not an active relay in Mullvad's list and Mullvad is not connected: \
                 Mullvad can't connect to a relay that isn't in its list, so a scan waits until \
                 Mullvad is off: disconnect it and leave it off until watch has picked a relay at its \
                 next step, then connect it again"
            )
        );
        let error = unsettled("in an error state that blocks traffic");
        assert_eq!(scan_wait_line(false, dead, &error), line);
        // Set to a location, Mullvad can connect to another relay there, which
        // is then tested instead.
        assert_eq!(
            scan_wait_line(false, None, &error).as_deref(),
            Some(
                "no relay is selected and Mullvad is not connected: nothing is tested until Mullvad is \
                 connected (then its relay is tested) or off (then a scan picks one)"
            )
        );
        // Off with lockdown mode on looks off, so the line says what to change.
        let locked = State::Unsettled {
            text: "disconnected with lockdown mode on".into(),
            locked_down: true,
        };
        assert_eq!(
            scan_wait_line(false, dead, &locked).as_deref(),
            Some(
                "se-got-wg-001 is not an active relay in Mullvad's list and Mullvad is disconnected \
                 with lockdown mode on: Mullvad can't connect to a relay that isn't in its list, so a \
                 scan waits until Mullvad is off with lockdown mode off: turn lockdown mode off and leave \
                 Mullvad off until watch has picked a relay at its next step, then connect it again"
            )
        );
        assert_eq!(
            scan_wait_line(false, None, &locked).as_deref(),
            Some(
                "no relay is selected and Mullvad is disconnected with lockdown mode on: nothing is \
                 tested until Mullvad is connected (then its relay is tested) or off with lockdown mode \
                 off (then a scan picks one)"
            )
        );
        // With --dry-run, watch never sets a relay, so turning Mullvad off for
        // a relay that left the list only shows what a scan would pick, and the
        // line asks for another relay instead, the same line in every state.
        assert_eq!(scan_wait_line(true, dead, &State::Disconnected), None);
        let line = scan_wait_line(true, dead, &unsettled("connecting"));
        assert_eq!(
            line.as_deref(),
            Some(
                "se-got-wg-001 is not an active relay in Mullvad's list and Mullvad is not connected: \
                 Mullvad can't connect to a relay that isn't in its list, and with --dry-run watch \
                 doesn't change Mullvad, so select another relay in Mullvad, or disconnect it to see \
                 what a scan would pick"
            )
        );
        assert_eq!(scan_wait_line(true, dead, &error), line);
        assert_eq!(
            scan_wait_line(true, dead, &locked).as_deref(),
            Some(
                "se-got-wg-001 is not an active relay in Mullvad's list and Mullvad is disconnected \
                 with lockdown mode on: Mullvad can't connect to a relay that isn't in its list, and \
                 with --dry-run watch doesn't change Mullvad, so select another relay in Mullvad, or \
                 turn lockdown mode off to see what a scan would pick"
            )
        );
        assert_eq!(
            scan_wait_line(true, None, &error).as_deref(),
            Some(
                "no relay is selected and Mullvad is not connected: nothing is tested until Mullvad is \
                 connected (then its relay is tested) or off (then a scan shows one)"
            )
        );
    }

    /// What a step reads: Mullvad in `mullvad`, set to `setting`, on the
    /// relay list of the tests, with a stable network and nothing saved.
    fn look(mullvad: mullvad::State, setting: Option<&str>) -> Look {
        Look {
            relays: Arc::new(relays::example()),
            mullvad,
            setting: setting.map(str::to_owned),
            saved: None,
            stable: true,
        }
    }

    fn connected(hostname: &str) -> mullvad::State {
        mullvad::State::Connected(hostname.into())
    }

    fn test_of(current: &str, other: bool, outside: bool) -> Action {
        Action::Test {
            current: current.into(),
            other,
            outside,
        }
    }

    fn left_alone(hostname: &str, reason: Reason) -> State {
        State::LeftAlone {
            hostname: hostname.into(),
            reason,
        }
    }

    #[test]
    fn a_relay_of_the_pool_and_another_one_are_tested_in_turn() {
        let got = "se-got-wg-001";
        let pool = [got.to_owned(), "se-sto-wg-001".to_owned()];
        let look = look(connected(got), None);
        let first = decide(&State::new(), &look, &pool, false, false);
        assert_eq!(first.action, test_of(got, false, false));
        assert_eq!(first.next, State::Testing { current_next: false });
        let second = decide(&first.next, &look, &pool, false, false);
        assert_eq!(second.action, test_of(got, true, false));
        assert_eq!(second.next, State::new());
        // With no pool, the current relay is tested as well.
        assert_eq!(
            decide(&State::new(), &look, &[], true, false).action,
            test_of(got, false, false)
        );
        // A relay that was left alone comes back into the pool: its test comes first.
        let before = left_alone(got, Reason::OutsidePool);
        assert_eq!(
            decide(&before, &look, &pool, false, false).action,
            test_of(got, false, false)
        );
    }

    #[test]
    fn nothing_is_tested_while_the_network_is_not_stable() {
        let got = "se-got-wg-001";
        let mut look = look(connected(got), None);
        look.stable = false;
        let state = State::Testing { current_next: false };
        let decision = decide(&state, &look, &[got.to_owned()], false, false);
        assert_eq!(decision, stay(&state, Action::Nothing));
    }

    #[test]
    fn a_relay_outside_the_pool_is_replaced_unless_the_user_selected_it() {
        let got = "se-got-wg-001";
        let de = ["de-fra-wg-001".to_owned()];
        // Mullvad picked it for "country se": each step tests a relay of the pool.
        let picked = look(connected(got), None);
        let replace = decide(&State::new(), &picked, &de, false, false);
        assert_eq!(replace.action, test_of(got, true, true));
        assert_eq!(replace.next, State::Replacing);
        assert_eq!(decide(&replace.next, &picked, &de, false, false), replace);
        // With --dry-run, once the full test has shown the change, nothing.
        let shown = left_alone(got, Reason::ChangeShown);
        assert_eq!(decide(&shown, &picked, &de, false, true), stay(&shown, Action::Nothing));
        assert_eq!(decide(&shown, &picked, &de, false, false), replace);
        // The user selected it by hand: one line in the log, then nothing.
        let by_hand = look(connected(got), Some(got));
        let first = decide(&State::new(), &by_hand, &de, false, false);
        assert!(matches!(&first.action, Action::Log(line) if line.starts_with(got)));
        assert_eq!(first.next, left_alone(got, Reason::OutsidePool));
        assert_eq!(
            decide(&first.next, &by_hand, &de, false, false),
            stay(&first.next, Action::Nothing)
        );
        // Also after a time with a network that is not stable.
        let unstable = State::Unstable {
            since: Instant::now(),
            before: Box::new(first.next.clone()),
        };
        assert_eq!(decide(&unstable, &by_hand, &de, false, false).action, Action::Nothing);
    }

    #[test]
    fn with_no_single_relay_selected_a_scan_waits_until_mullvad_is_connected_or_off() {
        let se = ["se-got-wg-001".to_owned()];
        let off = look(mullvad::State::Disconnected, None);
        let scan = Action::Scan {
            selected: None,
            connected: None,
        };
        assert_eq!(decide(&State::new(), &off, &se, false, false).action, scan);
        // No pool: no scan either.
        assert_eq!(decide(&State::new(), &off, &se, true, false).action, Action::Nothing);
        // Mullvad connects: one line in the log while it waits.
        let connecting = look(unsettled("connecting"), None);
        let first = decide(&State::new(), &connecting, &se, false, false);
        let line = scan_wait_line(false, None, &connecting.mullvad).unwrap();
        assert_eq!(first.action, Action::Log(line.clone()));
        assert_eq!(first.next, State::ScanWaiting { line });
        assert_eq!(
            decide(&first.next, &connecting, &se, false, false).action,
            Action::Nothing
        );
        // Once it has connected to a relay of the list, that relay is tested.
        let got = look(connected("se-got-wg-001"), None);
        assert_eq!(
            decide(&first.next, &got, &se, false, false).action,
            test_of("se-got-wg-001", false, false)
        );
    }

    #[test]
    fn a_relay_missing_from_the_list_that_the_user_selected_is_left_alone() {
        let dead = "se-xxx-wg-009";
        let se = ["se-got-wg-001".to_owned()];
        let by_hand = look(mullvad::State::Disconnected, Some(dead));
        let first = decide(&State::new(), &by_hand, &se, false, false);
        assert!(matches!(&first.action, Action::Log(line) if line.starts_with(dead)));
        assert_eq!(first.next, left_alone(dead, Reason::Unlisted));
        assert_eq!(decide(&first.next, &by_hand, &se, false, false).action, Action::Nothing);
        // Mullvad picked it, then removed it: a scan, and with --dry-run only one.
        let picked = look(connected(dead), None);
        let scan = Action::Scan {
            selected: Some(dead.into()),
            connected: Some(dead.into()),
        };
        assert_eq!(decide(&State::new(), &picked, &se, false, true).action, scan);
        let shown = left_alone(dead, Reason::ScanShown);
        assert_eq!(decide(&shown, &picked, &se, false, true).action, Action::Nothing);
        assert_eq!(decide(&shown, &picked, &se, false, false).action, scan);
    }

    #[test]
    fn a_relay_gets_the_full_test_only_if_it_looks_better() {
        // Better than 0.8 of the current relay.
        assert!(full_test_due(true, Some(70.0), 100.0, false, false));
        assert!(!full_test_due(true, Some(80.0), 100.0, false, false));
        // Not the current relay, one with no handshake, or one refused since the last ping.
        assert!(!full_test_due(false, Some(10.0), 100.0, false, false));
        assert!(!full_test_due(true, None, 100.0, false, false));
        assert!(!full_test_due(true, Some(10.0), 100.0, false, true));
        // To replace a relay outside the pool, any relay that answers.
        assert!(full_test_due(true, Some(200.0), 100.0, true, false));
        assert!(!full_test_due(true, None, 100.0, true, false));
    }

    #[test]
    fn a_ping_that_works_ends_the_wait_and_goes_back_to_the_state_before() {
        let state = left_alone("se-got-wg-001", Reason::OutsidePool);
        let unstable = State::Unstable {
            since: Instant::now(),
            before: Box::new(state.clone()),
        };
        assert_eq!(unstable.settled(), &state);
        assert!(unstable.unstable_since().is_some() && state.unstable_since().is_none());
        assert_eq!(unstable.left_alone(), Some(("se-got-wg-001", Reason::OutsidePool)));
        assert_eq!(unstable.testing(), State::new());
    }

    /// The Mullvad of the tests, set to the country se. `select` changes the
    /// setting, and the relay it's connected to, as Mullvad does, and `selects`
    /// has each relay it was set to.
    struct FakeVpn {
        state: RefCell<mullvad::State>,
        setting: RefCell<Option<String>>,
        saved: RefCell<Option<(String, String)>>,
        selects: RefCell<Vec<String>>,
    }

    impl Vpn for FakeVpn {
        fn state(&self) -> Res<mullvad::State> {
            Ok(self.state.borrow().clone())
        }

        fn selected_relay(&self) -> Res<Option<String>> {
            Ok(self.setting.borrow().clone())
        }

        fn saved(&self) -> Option<(String, String)> {
            self.saved.borrow().clone()
        }

        fn constraints(&self) -> Res<mullvad::Constraints> {
            Ok(mullvad::Constraints {
                location: mullvad::Location::Country("se".into()),
                providers: None,
                owned: None,
            })
        }

        fn select(&self, hostname: &str, _chosen: &[String]) -> Res<()> {
            self.selects.borrow_mut().push(hostname.into());
            let mut state = self.state.borrow_mut();
            if matches!(*state, mullvad::State::Connected(_)) {
                *state = connected(hostname);
            }
            *self.setting.borrow_mut() = Some(hostname.into());
            *self.saved.borrow_mut() = Some((hostname.into(), "country se".into()));
            Ok(())
        }

        fn keep(&self, _hostname: &str, _chosen: &[String]) -> Res<()> {
            Ok(())
        }

        fn check_path(&self) -> Res<()> {
            Ok(())
        }
    }

    /// The measurements of the tests: the result of the small test of each
    /// relay in `light`, and the score and speed of its full test in `full`. A
    /// relay that isn't there gives no handshake. With `silent`, no relay
    /// answers the ping. `tests` has each test, as "light se-got-wg-001" or
    /// "full se-got-wg-001", and `pings` counts the pings.
    #[derive(Default)]
    struct FakeTester {
        light: HashMap<String, f64>,
        full: HashMap<String, (f64, f64)>,
        silent: Cell<bool>,
        pings: Cell<usize>,
        tests: RefCell<Vec<String>>,
    }

    impl Tester for FakeTester {
        fn ping<'a>(&self, relays: &[&'a Relay]) -> Vec<&'a Relay> {
            self.pings.set(self.pings.get() + 1);
            if self.silent.get() {
                Vec::new()
            } else {
                relays.to_vec()
            }
        }

        fn light(&self, relay: &Relay, _dns: std::net::Ipv4Addr) -> Option<f64> {
            self.tests.borrow_mut().push(format!("light {}", relay.hostname));
            self.light.get(&relay.hostname).copied()
        }

        fn full(&self, relay: &Relay, _dns: std::net::Ipv4Addr, _usual: Option<f64>) -> Res<Sample> {
            self.tests.borrow_mut().push(format!("full {}", relay.hostname));
            let (score, mbps) = self.full.get(&relay.hostname).ok_or("no handshake")?;
            Ok(sample(&relay.hostname, *score, *mbps))
        }

        fn direct(&self) -> Sample {
            sample("direct", 200.0, 100.0)
        }
    }

    /// The history of the tests: the relay of each full test in `samples`,
    /// each event, and each line of the log.
    #[derive(Default)]
    struct FakeHistory {
        samples: RefCell<Vec<String>>,
        events: RefCell<Vec<(String, store::Event)>>,
        logs: RefCell<Vec<String>>,
    }

    impl History for FakeHistory {
        fn append(&self, sample: &Sample) -> Res<()> {
            self.samples.borrow_mut().push(sample.relay.clone());
            Ok(())
        }

        fn event(&self, relay: &str, event: store::Event) {
            self.events.borrow_mut().push((relay.into(), event));
        }

        fn usual_mbps(&self, _relay: &str) -> Option<f64> {
            None
        }

        fn tested_since(&self, _since: u64) -> HashSet<String> {
            HashSet::new()
        }

        fn log(&self, line: String) {
            self.logs.borrow_mut().push(line);
        }
    }

    /// The world of a test: see `world`.
    struct Fakes {
        vpn: FakeVpn,
        tester: FakeTester,
        history: FakeHistory,
    }

    impl Fakes {
        /// Mullvad in `state`, set to `setting` (`None`: the country se),
        /// with nothing saved, and relays that give no handshake.
        fn new(state: mullvad::State, setting: Option<&str>) -> Fakes {
            Fakes {
                vpn: FakeVpn {
                    state: RefCell::new(state),
                    setting: RefCell::new(setting.map(str::to_owned)),
                    saved: RefCell::new(None),
                    selects: RefCell::new(Vec::new()),
                },
                tester: FakeTester::default(),
                history: FakeHistory::default(),
            }
        }

        /// Mullvad connected to se-got-wg-001, which it picked in the country
        /// se, and se-sto-wg-001 looks better in the small test, with the
        /// full tests of `full` (relay, score, speed). See `FakeTester`.
        fn sto_looks_better(full: &[(&str, f64, f64)]) -> Fakes {
            Fakes::on(GOT, &[(GOT, 100.0), (STO, 50.0)], full)
        }

        /// Mullvad connected to `current`, which it picked in the country se,
        /// and the small and full tests of the relays of `light` and `full`:
        /// see `FakeTester`.
        fn on(current: &str, light: &[(&str, f64)], full: &[(&str, f64, f64)]) -> Fakes {
            let mut fakes = Fakes::new(connected(current), None);
            fakes.tester.light = light.iter().map(|(h, ms)| (h.to_string(), *ms)).collect();
            fakes.tester.full = full
                .iter()
                .map(|(h, score, mbps)| (h.to_string(), (*score, *mbps)))
                .collect();
            fakes
        }

        fn world(&self) -> World<'_> {
            World {
                vpn: &self.vpn,
                tester: &self.tester,
                history: &self.history,
            }
        }

        fn tests(&self) -> Vec<String> {
            self.tester.tests.borrow().clone()
        }

        fn selects(&self) -> Vec<String> {
            self.vpn.selects.borrow().clone()
        }

        /// The events other than the small tests, as "<kind> <relay>", for
        /// example "refused se-sto-wg-001".
        fn events(&self) -> Vec<String> {
            let kind = |event: &store::Event| match event {
                store::Event::Light { .. } | store::Event::NoAnswer => None,
                store::Event::Refused { .. } => Some("refused"),
                store::Event::Change { .. } => Some("change"),
                store::Event::WouldChange { .. } => Some("would_change"),
                store::Event::Day { .. } => Some("day"),
                store::Event::Recheck { .. } => Some("recheck"),
                store::Event::Flaky { .. } => Some("flaky"),
            };
            let events = self.history.events.borrow();
            events
                .iter()
                .filter_map(|(relay, event)| Some(format!("{} {relay}", kind(event)?)))
                .collect()
        }

        /// The lines of the log that have `text`.
        fn logged(&self, text: &str) -> usize {
            self.history.logs.borrow().iter().filter(|l| l.contains(text)).count()
        }
    }

    const GOT: &str = "se-got-wg-001";
    const STO: &str = "se-sto-wg-001";
    const FRA: &str = "de-fra-wg-001";

    /// `count` steps of `watch`, none of which fails.
    fn steps(watch: &mut Watch, count: usize) {
        for _ in 0..count {
            watch.step().unwrap();
        }
    }

    /// The small tests of `current` and of the other relay of the pool se, in
    /// that order, and with `full`, the full tests of the other relay and of
    /// `current` after them.
    fn round(current: &str, other: &str, full: bool) -> Vec<String> {
        let mut tests = vec![format!("light {current}"), format!("light {other}")];
        if full {
            tests.extend([format!("full {other}"), format!("full {current}")]);
        }
        tests
    }

    #[test]
    fn a_relay_that_wins_the_small_test_and_loses_the_full_test_waits_for_the_next_ping() {
        let fakes = Fakes::sto_looks_better(&[(GOT, 100.0, 100.0), (STO, 120.0, 100.0)]);
        let live = relays::example_live();
        let mut watch = test_watch(&live, &fakes);
        steps(&mut watch, 2);
        assert_eq!(fakes.tests(), round(GOT, STO, true));
        assert_eq!(fakes.events(), ["refused se-sto-wg-001"]);
        assert!(fakes.selects().is_empty());
        assert_eq!(fakes.logged("se-sto-wg-001 is not better: no change"), 1);
        // It still looks better in the small test, but gets no full test.
        steps(&mut watch, 2);
        assert_eq!(fakes.tests()[4..], round(GOT, STO, false));
        // Once the pool is pinged again, it does.
        watch.pinged_at = None;
        steps(&mut watch, 2);
        assert_eq!(fakes.tester.pings.get(), 2);
        assert_eq!(fakes.tests()[6..], round(GOT, STO, true));
        assert!(fakes.selects().is_empty());
    }

    #[test]
    fn a_relay_that_wins_both_tests_takes_the_place_of_the_current_one() {
        let fakes = Fakes::sto_looks_better(&[(GOT, 100.0, 100.0), (STO, 50.0, 100.0)]);
        let live = relays::example_live();
        let mut watch = test_watch(&live, &fakes);
        steps(&mut watch, 2);
        assert_eq!(fakes.tests(), round(GOT, STO, true));
        assert_eq!(fakes.selects(), [STO]);
        assert_eq!(fakes.events(), ["change se-sto-wg-001"]);
        let change = store::Event::Change {
            from: Some(GOT.into()),
            by: "watch".into(),
        };
        assert_eq!(fakes.history.events.borrow().last(), Some(&(STO.into(), change)));
        // The next step tests the new relay.
        assert_eq!(watch.state, State::new());
        steps(&mut watch, 1);
        assert_eq!(fakes.tests().last().unwrap(), "light se-sto-wg-001");
    }

    #[test]
    fn a_better_score_with_less_than_half_the_speed_is_no_change() {
        let fakes = Fakes::sto_looks_better(&[(GOT, 100.0, 100.0), (STO, 50.0, 40.0)]);
        let live = relays::example_live();
        let mut watch = test_watch(&live, &fakes);
        steps(&mut watch, 2);
        assert_eq!(fakes.tests(), round(GOT, STO, true));
        assert_eq!(fakes.events(), ["refused se-sto-wg-001"]);
        assert!(fakes.selects().is_empty());
    }

    #[test]
    fn a_current_relay_with_no_handshake_in_the_full_test_is_replaced() {
        let fakes = Fakes::sto_looks_better(&[(STO, 90.0, 100.0)]);
        let live = relays::example_live();
        let mut watch = test_watch(&live, &fakes);
        steps(&mut watch, 2);
        assert_eq!(fakes.tests(), round(GOT, STO, true));
        assert_eq!(fakes.selects(), [STO]);
        assert_eq!(fakes.events(), ["change se-sto-wg-001"]);
    }

    #[test]
    fn a_relay_outside_the_pool_that_mullvad_picked_gives_way_to_one_that_passes_the_full_test() {
        // Mullvad is set to the country se but connected to a relay in Germany.
        let fakes = Fakes::on(
            FRA,
            &[(GOT, 100.0), (STO, 300.0)],
            &[(GOT, 200.0, 100.0), (STO, 300.0, 100.0)],
        );
        let live = relays::example_live();
        let mut watch = test_watch(&live, &fakes);
        steps(&mut watch, 1);
        // Either relay of the pool: the first one that works, better or not,
        // and the current relay gets no full test.
        let target = fakes.selects().pop().expect("a change");
        assert!(target == GOT || target == STO);
        assert_eq!(fakes.tests(), [format!("light {target}"), format!("full {target}")]);
        assert_eq!(fakes.events(), [format!("change {target}")]);
        assert_eq!(fakes.logged("de-fra-wg-001 is not in the pool"), 1);
    }

    #[test]
    fn a_relay_outside_the_pool_selected_by_hand_is_left_alone_and_logged_once() {
        let fakes = Fakes::new(connected(FRA), Some(FRA));
        let live = relays::example_live();
        let mut watch = test_watch(&live, &fakes);
        steps(&mut watch, 3);
        assert!(fakes.tests().is_empty() && fakes.selects().is_empty());
        assert_eq!(fakes.logged("selected by hand in Mullvad: no change"), 1);
    }

    #[test]
    fn with_dry_run_a_better_relay_changes_nothing_and_gets_no_second_full_test() {
        let fakes = Fakes::sto_looks_better(&[(GOT, 100.0, 100.0), (STO, 50.0, 100.0)]);
        let live = relays::example_live();
        let mut watch = test_watch(&live, &fakes);
        watch.dry_run = true;
        steps(&mut watch, 4);
        assert_eq!(fakes.tests(), [round(GOT, STO, true), round(GOT, STO, false)].concat());
        assert_eq!(fakes.events(), ["would_change se-sto-wg-001"]);
        assert!(fakes.selects().is_empty());
        assert_eq!(fakes.logged("Mullvad is not changed (--dry-run)"), 1);
    }

    #[test]
    fn after_a_ping_that_shows_an_unstable_network_nothing_is_tested_or_pinged_for_a_while() {
        let fakes = Fakes::sto_looks_better(&[]);
        fakes.tester.silent.set(true);
        let live = relays::example_live();
        let mut watch = test_watch(&live, &fakes);
        steps(&mut watch, 1);
        assert!(watch.state.unstable_since().is_some());
        assert_eq!(
            fakes.logged("none of the relays answered the ping: no test, ping again in 10 min"),
            1
        );
        // The network is fine again, but the wait isn't over (see `ping_due`).
        fakes.tester.silent.set(false);
        steps(&mut watch, 3);
        assert_eq!(fakes.tester.pings.get(), 1);
        assert!(fakes.tests().is_empty());
    }

    #[test]
    fn with_no_relay_selected_and_mullvad_off_a_scan_selects_the_best_relay() {
        let mut fakes = Fakes::new(mullvad::State::Disconnected, None);
        fakes.tester.full = Fakes::sto_looks_better(&[(GOT, 100.0, 100.0), (STO, 50.0, 100.0)])
            .tester
            .full;
        let live = relays::example_live();
        let mut watch = test_watch(&live, &fakes);
        steps(&mut watch, 1);
        // With Mullvad off, the scan also measures the direct line.
        assert_eq!(*fakes.history.samples.borrow(), ["direct", GOT, STO]);
        assert_eq!(fakes.selects(), [STO]);
        assert_eq!(fakes.events(), ["change se-sto-wg-001"]);
        assert_eq!(fakes.logged("Mullvad is off: connect it again to use se-sto-wg-001"), 1);
    }

    #[test]
    fn with_dry_run_a_scan_for_a_relay_that_left_the_list_shows_the_change_once() {
        // This program set a relay that Mullvad has since removed from its list.
        let gone = "se-mma-wg-009";
        let mut fakes = Fakes::new(mullvad::State::Disconnected, Some(gone));
        *fakes.vpn.saved.borrow_mut() = Some((gone.into(), "country se".into()));
        fakes.tester.full = Fakes::sto_looks_better(&[(GOT, 100.0, 100.0), (STO, 50.0, 100.0)])
            .tester
            .full;
        let live = relays::example_live();
        let mut watch = test_watch(&live, &fakes);
        watch.dry_run = true;
        steps(&mut watch, 3);
        assert_eq!(fakes.tests(), ["full se-got-wg-001", "full se-sto-wg-001"]);
        assert!(fakes.selects().is_empty());
        assert_eq!(fakes.events(), ["would_change se-sto-wg-001"]);
        assert_eq!(watch.state, left_alone(gone, Reason::ScanShown));
    }

    /// A `Watch` of the tests, on the list of `live` and in the world of
    /// `fakes`, with no results.
    fn test_watch<'a>(live: &'a relays::Live, fakes: &'a Fakes) -> Watch<'a> {
        let relays = live.current();
        Watch {
            live,
            world: fakes.world(),
            seen: seen(&relays),
            relays,
            dry_run: false,
            countries: Vec::new(),
            missing: None,
            pool: Vec::new(),
            pinged: Vec::new(),
            ping_order: Vec::new(),
            pinged_at: None,
            results: HashMap::new(),
            refused: HashMap::new(),
            state: State::new(),
            path: PathCheck::Due,
            silent: 0,
            no_pool: None,
        }
    }

    /// Asserts that `watch` holds a list other than `old`, where `hostname`
    /// has `key`.
    fn assert_new_list(watch: &Watch, old: &Arc<Relays>, hostname: &str, key: &str) {
        assert!(!Arc::ptr_eq(old, &watch.relays));
        assert_eq!(watch.relays.get(hostname).unwrap().public_key, key);
    }

    #[test]
    fn a_new_list_forgets_the_results_of_a_relay_with_a_new_key_or_address() {
        let (got, sto, fra) = ("se-got-wg-001", "se-sto-wg-001", "de-fra-wg-001");
        let live = relays::example_live();
        let fakes = Fakes::new(mullvad::State::Disconnected, None);
        let mut watch = test_watch(&live, &fakes);
        watch.pool = vec![got.into(), sto.into()];
        let pinged_at = Some(Instant::now());
        watch.pinged_at = pinged_at;
        for hostname in [got, sto, fra] {
            watch.results.insert(hostname.into(), 50.0);
            watch.refused.insert(hostname.into(), Instant::now());
        }
        let tested = |watch: &Watch| {
            let mut results: Vec<String> = watch.results.keys().cloned().collect();
            let mut refused: Vec<String> = watch.refused.keys().cloned().collect();
            results.sort();
            refused.sort();
            assert_eq!(results, refused);
            results
        };
        // The same list: nothing changes.
        let before = Arc::clone(&watch.relays);
        watch.follow_list();
        assert!(Arc::ptr_eq(&before, &watch.relays));
        assert_eq!(tested(&watch), [fra, got, sto]);
        assert_eq!(watch.pinged_at, pinged_at);

        // A relay outside the pool gets a new key: its results go, the ping stays.
        let rekeyed = |changes: &[(usize, &str)]| {
            let mut relays = relays::example();
            for (i, key) in changes {
                relays.relays[*i].public_key = key.to_string();
            }
            relays
        };
        assert_eq!(relays::example().relays[2].hostname, fra);
        live.replace(rekeyed(&[(2, "B")]));
        watch.follow_list();
        assert_new_list(&watch, &before, fra, "B");
        assert_eq!(tested(&watch), [got, sto]);
        assert_eq!(watch.pinged_at, pinged_at);

        // A relay of the pool gets a new key: the pool is pinged again.
        assert_eq!(relays::example().relays[0].hostname, got);
        let before = Arc::clone(&watch.relays);
        live.replace(rekeyed(&[(2, "B"), (0, "C")]));
        watch.follow_list();
        assert_new_list(&watch, &before, got, "C");
        assert_eq!(tested(&watch), [sto]);
        assert_eq!(watch.pinged_at, None);

        // A new list with the same keys and addresses only takes the place of the old one.
        watch.pinged_at = pinged_at;
        let before = Arc::clone(&watch.relays);
        live.replace(rekeyed(&[(2, "B"), (0, "C")]));
        watch.follow_list();
        assert!(!Arc::ptr_eq(&before, &watch.relays));
        assert!(Arc::ptr_eq(&live.current(), &watch.relays));
        assert_eq!(tested(&watch), [sto]);
        assert_eq!(watch.pinged_at, pinged_at);
    }

    #[test]
    fn a_relay_that_leaves_the_list_and_comes_back_with_a_new_key_is_untested() {
        let sto = "se-sto-wg-001";
        assert_eq!(relays::example().relays[1].hostname, sto);
        let live = relays::example_live();
        let fakes = Fakes::new(mullvad::State::Disconnected, None);
        let mut watch = test_watch(&live, &fakes);
        watch.pool = vec![sto.into()];
        let pinged_at = Some(Instant::now());
        watch.pinged_at = pinged_at;
        watch.results.insert(sto.into(), 50.0);
        watch.refused.insert(sto.into(), Instant::now());
        // Mullvad deactivates it: it keeps its results while it is out of the list.
        let mut without = relays::example();
        without.relays.remove(1);
        live.replace(without);
        watch.follow_list();
        assert!(watch.results.contains_key(sto) && watch.refused.contains_key(sto));
        assert_eq!(watch.pinged_at, pinged_at);
        // And lists it again with a new key: its results go, and the pool is pinged again.
        let mut rekeyed = relays::example();
        rekeyed.relays[1].public_key = "D".into();
        live.replace(rekeyed);
        watch.follow_list();
        assert!(watch.results.is_empty() && watch.refused.is_empty());
        assert_eq!(watch.pinged_at, None);
    }

    #[test]
    fn relay_outside_the_pool_stays_only_if_the_user_selected_it() {
        let relays = relays::example();
        let de = hostnames(&relays.matching(&["de".into()]).unwrap());
        // Mullvad is set to "country se" and picked se-got-wg-001; this program
        // made no change. The user then made the pool Germany: a relay of the pool replaces it.
        assert_eq!(outside_pool(&de, "se-got-wg-001", None, None), Outside::Replace);
        // This program set it, and the setting from before was "country se".
        let set = ("se-got-wg-001".to_owned(), "country se".to_owned());
        assert_eq!(
            outside_pool(&de, "se-got-wg-001", Some("se-got-wg-001"), Some(&set)),
            Outside::Replace
        );
        // The user selected it by hand in Mullvad: it stays.
        assert_eq!(
            outside_pool(&de, "se-got-wg-001", Some("se-got-wg-001"), None),
            Outside::LeftAlone
        );
        let other = ("se-sto-wg-001".to_owned(), "country se".to_owned());
        assert_eq!(
            outside_pool(&de, "se-got-wg-001", Some("se-got-wg-001"), Some(&other)),
            Outside::LeftAlone
        );
        // In the pool, or no pool: the normal tests.
        assert_eq!(
            outside_pool(&de, "de-fra-wg-001", Some("de-fra-wg-001"), None),
            Outside::No
        );
        assert_eq!(
            outside_pool(&[], "se-got-wg-001", Some("se-got-wg-001"), None),
            Outside::No
        );
    }

    #[test]
    fn ping_every_hour_and_wait_after_an_unstable_network() {
        let min = |m: u64| Some(Duration::from_secs(m * 60));
        assert_eq!(ping_due(None, None), Due::Now);
        assert_eq!(ping_due(min(59), None), Due::Later);
        assert_eq!(ping_due(min(61), None), Due::Now);
        // A ping that showed an unstable network 5 minutes ago: no ping, no test.
        assert_eq!(ping_due(None, min(5)), Due::Wait);
        assert_eq!(ping_due(min(70), min(5)), Due::Wait);
        // After UNSTABLE_WAIT, the next ping.
        assert_eq!(ping_due(None, min(10)), Due::Now);
        assert_eq!(ping_due(min(30), min(11)), Due::Later);
    }

    #[test]
    fn a_country_that_loses_its_relays_leaves_the_pool_and_comes_back() {
        let countries = vec!["se".to_owned(), "de".to_owned()];
        let se = constraints(Some("se"), None, None);
        let pool = |relays: &Relays| {
            let (kept, missing) = split_locations(relays, &countries);
            let (pool, name) = pool_from(relays, &kept, &se).unwrap();
            (hostnames(&pool), name, missing)
        };
        let se_only = ["se".to_owned()];
        let mut logged = None;
        let before = relays::example();
        assert_eq!(pool(&before).0.len(), 3);
        // A start with each country there says nothing.
        assert_eq!(missing_news(&mut logged, &before, &[], &countries), None);
        // Mullvad removes the last relay of Germany: Sweden stays the pool.
        let mut after = relays::example();
        after.relays.retain(|r| r.country() != "de");
        let (relays, name, missing) = pool(&after);
        assert_eq!(relays, ["se-got-wg-001", "se-sto-wg-001"]);
        assert_eq!(
            (name.as_str(), missing.as_slice()),
            ("se", ["de".to_owned()].as_slice())
        );
        assert_eq!(
            missing_news(&mut logged, &after, &missing, &se_only).as_deref(),
            Some("no active relay in de for now, so the pool is se")
        );
        assert_eq!(missing_news(&mut logged, &after, &missing, &se_only), None);
        // Mullvad's file drops the places of the relays it removed, so a
        // country that is gone reads the same as one that never was, and the
        // log says so again although the same country is missing.
        after.locations.retain(|l, _| !l.starts_with("de-"));
        assert_eq!(
            missing_news(&mut logged, &after, &missing, &se_only).as_deref(),
            Some("nothing in Mullvad's relay list matches de, so the pool is se")
        );
        assert_eq!(missing_news(&mut logged, &after, &missing, &se_only), None);
        // And adds one again: Germany is back, and the log names only Germany,
        // since Sweden had its relays all along.
        let (relays, name, missing) = pool(&before);
        assert_eq!(relays.len(), 3);
        assert_eq!((name.as_str(), missing.len()), ("se, de", 0));
        assert_eq!(
            missing_news(&mut logged, &before, &missing, &countries).as_deref(),
            Some("de has a relay again")
        );
        assert_eq!(missing_news(&mut logged, &before, &missing, &countries), None);
        // When both lost their relays, the log names both once they are back.
        let mut empty = relays::example();
        empty.relays.clear();
        assert_eq!(
            missing_news(&mut logged, &empty, &countries, &[]).as_deref(),
            Some("no active relay in se, de for now, so the pool is the location set in Mullvad")
        );
        assert_eq!(
            missing_news(&mut logged, &before, &[], &countries).as_deref(),
            Some("each of se, de has a relay again")
        );
    }

    #[test]
    fn a_relay_with_a_new_key_or_address_is_changed() {
        let old = relays::example();
        let mut new = relays::example();
        new.relays[0].public_key = "B".into();
        new.relays[2].ipv4_addr_in = std::net::Ipv4Addr::new(192, 0, 2, 9);
        // A relay that leaves the list is not changed: it leaves the pool.
        let gone = new.relays.remove(1);
        let mut seen = seen(&old);
        assert_eq!(changed_relays(&mut seen, &new), ["se-got-wg-001", "de-fra-wg-001"]);
        assert!(changed_relays(&mut seen, &new).is_empty());
        // It comes back with the key it had: still not changed.
        new.relays.push(gone.clone());
        assert!(changed_relays(&mut seen, &new).is_empty());
        // It leaves again and comes back with a new key: changed.
        new.relays.pop();
        assert!(changed_relays(&mut seen, &new).is_empty());
        new.relays.push(Relay {
            public_key: "D".into(),
            ..gone
        });
        assert_eq!(changed_relays(&mut seen, &new), [old.relays[1].hostname.as_str()]);
        // A relay that `seen` doesn't have is new, not changed.
        let mut empty = Seen::new();
        assert!(changed_relays(&mut empty, &old).is_empty());
    }

    #[test]
    fn pick_near_front_gives_an_item_of_the_list() {
        assert_eq!(pick_near_front::<u8>(&[]), None);
        assert_eq!(pick_near_front(&[7]), Some(7));
        let list = [1, 2, 3, 4, 5];
        let mut first = 0;
        for _ in 0..400 {
            let picked = pick_near_front(&list).unwrap();
            assert!(list.contains(&picked));
            first += usize::from(picked == 1);
        }
        // The first item is the most probable one: about half of the picks, with RANK_DECAY 0.5.
        assert!(first > 100, "the first item was picked {first} times of 400");
    }
}

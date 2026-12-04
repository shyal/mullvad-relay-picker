//! Flaky mode of the menu bar app, for a line where Mullvad works most of the
//! time but sometimes stops passing traffic for a while: it disconnects
//! Mullvad while nothing gets through, and reconnects it once a tunnel carries
//! traffic again.
//!
//! Disconnecting is a security event, since while Mullvad is off your traffic
//! leaves from your own IP address. So flaky mode is off until the user turns
//! it on in the menu and confirms a warning, it does nothing while Mullvad's
//! lockdown mode ("Block traffic when the VPN is disconnected") is on, and each
//! disconnect and reconnect goes in the history (`store::Event::Flaky`) and the
//! log, and the app sends a notification for it.
//!
//! Only the app can check through the VPN, as this program is on the split
//! tunnelling list (see `outside`), so the app passes the result of its checks
//! with each request for `/flaky.json` (see `ui` and `Query`), once a minute
//! while flaky mode is on. This module decides (`decide`) and runs
//! `mullvad disconnect` or `mullvad connect` itself:
//!
//! - It disconnects once `MISSES` of the app's checks in a row got no answer,
//!   if the checks outside the VPN show that the internet works directly
//!   (`outside::diagnose` names the tunnel, the key or Mullvad's API, not no
//!   internet, and not too little to tell).
//! - While it has Mullvad off, it runs the check of `recheck` every
//!   `CHECK_EVERY`, and reconnects once `PASSES` in a row have passed, but not
//!   before the wait of that disconnect is over.
//! - The wait is `FIRST_WAIT`, doubled each time a disconnect comes within
//!   `HOLD` of the reconnect before it, up to `LONGEST_WAIT`, so that a line
//!   that keeps failing doesn't flap every few minutes.
//!
//! What it knows is kept in `flaky.json` next to the history, so that a
//! restart of the program while flaky mode has Mullvad off still reconnects it.

use crate::outside::{self, Diagnosis};
use crate::recheck::{self, Recheck};
use crate::relays::Relays;
use crate::store::{self, FlakyAction};
use crate::{mullvad, Res};
use serde_json::{json, Value};
use std::sync::{Mutex, PoisonError};

/// It disconnects after this many of the app's checks through the VPN in a
/// row got no answer, the same number as the app's warning.
pub const MISSES: u32 = 2;

/// It reconnects after this many checks of `recheck` in a row passed.
pub const PASSES: u32 = 2;

/// While it has Mullvad off, a check of `recheck` at most this often.
pub const CHECK_EVERY: u64 = 5 * 60;

/// The app asks once a minute, give or take a few seconds, so a check is due
/// this much before `CHECK_EVERY` is over, or it would come a minute late.
const CHECK_SLACK: u64 = 10;

/// The wait after a first disconnect, before it may reconnect.
pub const FIRST_WAIT: u64 = 5 * 60;

/// The longest wait.
pub const LONGEST_WAIT: u64 = 60 * 60;

/// A disconnect this soon after a reconnect means the reconnect didn't hold,
/// and the next wait is twice as long.
pub const HOLD: u64 = 10 * 60;

/// The app's newest check through the VPN counts for this long. It checks
/// once a minute, so an older one means the app stopped asking.
const FRESH: u64 = 3 * 60;

/// The file next to the history.
const FILE: &str = "flaky.json";

/// What flaky mode knows, kept in `FILE`.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default, PartialEq)]
pub struct State {
    /// Set while flaky mode has Mullvad off.
    #[serde(default)]
    pub off: Option<Off>,
    /// The last reconnect, while no disconnect came after it.
    #[serde(default)]
    pub reconnected: Option<Reconnected>,
    /// The newest disconnect or reconnect, for the notification of the app.
    #[serde(default)]
    pub last: Option<Action>,
}

/// Flaky mode has Mullvad off.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct Off {
    /// When it disconnected, in Unix time.
    pub since: u64,
    /// The seconds after `since` before it may reconnect.
    pub wait: u64,
    /// The relay Mullvad was connected to.
    pub relay: Option<String>,
    /// The checks of `recheck` in a row that passed.
    pub passes: u32,
    /// When it last asked `recheck` for a check.
    pub asked: Option<u64>,
    /// The newest check that counted.
    pub check: Option<Recheck>,
}

/// A reconnect, and the wait of the disconnect before it.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct Reconnected {
    pub at: u64,
    pub wait: u64,
}

/// A disconnect or a reconnect.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct Action {
    pub at: u64,
    pub action: FlakyAction,
    /// Flaky mode did it by itself, not on a click in the menu.
    pub automatic: bool,
    pub relay: Option<String>,
    pub reason: String,
    /// After a disconnect, the seconds before it may reconnect.
    pub wait: Option<u64>,
}

/// Mullvad as it is now.
#[derive(Clone, Debug, PartialEq)]
pub enum Mullvad {
    Connected(String),
    /// Off, with lockdown mode on or not.
    Off,
    /// Connecting, disconnecting, an error, or not known.
    Other,
}

/// What a step knows before it decides.
#[derive(Clone, Debug)]
pub struct Input {
    /// Flaky mode is on in the app.
    pub on: bool,
    /// "Reconnect now" in the menu.
    pub reconnect: bool,
    /// The app's checks through the VPN in a row that got no answer.
    pub misses: u32,
    /// When the app made the newest of them, in Unix time.
    pub checked: Option<u64>,
    pub mullvad: Mullvad,
    /// Mullvad's lockdown mode, `None` if it can't be read.
    pub lockdown: Option<bool>,
}

/// Why flaky mode leaves Mullvad connected although nothing gets through.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Held {
    /// Lockdown mode is on: disconnecting would only cut the computer off.
    Lockdown,
    /// Lockdown mode can't be read, so it might be on.
    LockdownUnknown,
    /// Nothing answers outside the VPN either.
    NoInternet,
    /// The checks outside the VPN can't tell yet.
    Unknown,
}

impl Held {
    pub fn name(self) -> &'static str {
        match self {
            Held::Lockdown => "lockdown",
            Held::LockdownUnknown => "lockdown_unknown",
            Held::NoInternet => "no_internet",
            Held::Unknown => "unknown",
        }
    }
}

/// What a step does.
#[derive(Debug, PartialEq)]
pub struct Decision {
    /// The state with no action, or after an action that failed.
    pub state: State,
    /// The action to take, and the state once it's done.
    pub act: Option<(Action, State)>,
    /// Why nothing is done although nothing gets through.
    pub held: Option<Held>,
}

impl Decision {
    fn keep(state: State) -> Decision {
        Decision {
            state,
            act: None,
            held: None,
        }
    }

    fn held(state: State, held: Held) -> Decision {
        Decision {
            state,
            act: None,
            held: Some(held),
        }
    }

    /// Take `action`: the state is `next` if it fails, and `after`, with the
    /// action as `last`, once it's done.
    fn act(next: State, action: Action, mut after: State) -> Decision {
        after.last = Some(action.clone());
        Decision {
            state: next,
            act: Some((action, after)),
            held: None,
        }
    }
}

/// One step of flaky mode at `now`. `diagnose` runs the checks outside the
/// VPN, and `check` the check of `recheck`; each runs only when it's needed.
pub fn decide(
    state: &State,
    input: &Input,
    now: u64,
    diagnose: impl FnOnce() -> Option<Diagnosis>,
    check: impl FnOnce() -> Recheck,
) -> Decision {
    if !input.on || input.reconnect {
        return by_hand(state, input, now);
    }
    match &input.mullvad {
        Mullvad::Connected(relay) => connected(state, input, relay, now, diagnose),
        Mullvad::Off => off(state, now, check),
        Mullvad::Other => Decision::keep(state.clone()),
    }
}

/// Flaky mode turned off, or "Reconnect now": Mullvad goes back on if flaky
/// mode has it off. Turned off, it forgets the reconnect before, so a wait
/// starts again from `FIRST_WAIT` when it's turned on again.
fn by_hand(state: &State, input: &Input, now: u64) -> Decision {
    let mut next = state.clone();
    if !input.on {
        next.reconnected = None;
    }
    let Some(off) = next.off.take() else {
        // "Reconnect now" with Mullvad not off by flaky mode does nothing.
        return Decision::keep(if input.on { state.clone() } else { next });
    };
    if input.on {
        next.reconnected = Some(Reconnected {
            at: now,
            wait: off.wait,
        });
    }
    if input.mullvad != Mullvad::Off {
        // Connected or connecting already, by some other way.
        return Decision::keep(next);
    }
    let reason = if input.on {
        "you clicked \"Reconnect now\" in the menu"
    } else {
        "you turned flaky mode off"
    };
    let action = Action {
        at: now,
        action: FlakyAction::Reconnect,
        automatic: false,
        relay: off.check.and_then(|c| c.relay),
        reason: reason.to_owned(),
        wait: None,
    };
    Decision::act(next.clone(), action, next)
}

/// Mullvad is connected: disconnect if nothing gets through and the internet
/// works directly.
fn connected(
    state: &State,
    input: &Input,
    relay: &str,
    now: u64,
    diagnose: impl FnOnce() -> Option<Diagnosis>,
) -> Decision {
    let mut next = state.clone();
    if let Some(off) = next.off.take() {
        // Connected by some other way, such as Mullvad's own app: as a
        // reconnect, so that a disconnect soon after still doubles the wait.
        next.reconnected = Some(Reconnected {
            at: now,
            wait: off.wait,
        });
    }
    let after = next.reconnected.map_or(0, |r| r.at);
    let fresh = input.checked.is_some_and(|c| c + FRESH >= now && c > after);
    if input.misses < MISSES || !fresh {
        return Decision::keep(next);
    }
    match input.lockdown {
        Some(true) => return Decision::held(next, Held::Lockdown),
        None => return Decision::held(next, Held::LockdownUnknown),
        Some(false) => {}
    }
    let diagnosis = match diagnose() {
        Some(Diagnosis::NoInternet) => return Decision::held(next, Held::NoInternet),
        None => return Decision::held(next, Held::Unknown),
        Some(d) => d,
    };
    let wait = wait(next.reconnected, now);
    let action = Action {
        at: now,
        action: FlakyAction::Disconnect,
        automatic: true,
        relay: Some(relay.to_owned()),
        reason: disconnect_reason(input.misses, diagnosis),
        wait: Some(wait),
    };
    let mut after = next.clone();
    after.reconnected = None;
    after.off = Some(Off {
        since: now,
        wait,
        relay: Some(relay.to_owned()),
        passes: 0,
        asked: None,
        check: None,
    });
    Decision::act(next, action, after)
}

/// The wait of a disconnect at `now`: twice the wait before, if it comes
/// within `HOLD` of the reconnect, and otherwise `FIRST_WAIT`.
fn wait(reconnected: Option<Reconnected>, now: u64) -> u64 {
    match reconnected {
        Some(r) if now < r.at + HOLD => (r.wait * 2).clamp(FIRST_WAIT, LONGEST_WAIT),
        _ => FIRST_WAIT,
    }
}

/// Why it disconnected, in words, for the history and the menu.
fn disconnect_reason(misses: u32, diagnosis: Diagnosis) -> String {
    let outside = match diagnosis {
        Diagnosis::Tunnel => "relays still answer from outside the VPN and Mullvad's API answers directly",
        Diagnosis::Key => {
            "no relay answers the test program's handshakes either, but Mullvad's API answers directly, so the \
             internet works"
        }
        Diagnosis::MullvadApi => {
            "Mullvad's API doesn't answer directly either, but the internet does, so the trouble is on Mullvad's \
             side or on the way to it"
        }
        Diagnosis::NoInternet => "nothing answers outside the VPN either",
    };
    format!("{misses} checks in a row got nothing through the VPN, and {outside}")
}

/// Flaky mode has Mullvad off, or not: check whether a tunnel carries traffic
/// again, and reconnect once enough checks in a row passed and the wait is over.
fn off(state: &State, now: u64, check: impl FnOnce() -> Recheck) -> Decision {
    let Some(mut off) = state.off.clone() else {
        // Off by the user, not by flaky mode: "Tell me when Mullvad works
        // again" in the menu is for that.
        return Decision::keep(state.clone());
    };
    if off.asked.is_none_or(|asked| now + CHECK_SLACK >= asked + CHECK_EVERY) {
        off.asked = Some(now);
        count(&mut off, check());
    }
    let mut next = state.clone();
    next.off = Some(off.clone());
    if off.passes < PASSES || now < off.since + off.wait {
        return Decision::keep(next);
    }
    let relay = off.check.as_ref().and_then(|c| c.relay.clone());
    let action = Action {
        at: now,
        action: FlakyAction::Reconnect,
        automatic: true,
        reason: format!(
            "{} checks in a row got a request through a tunnel to {}, and Mullvad's API answered",
            off.passes,
            relay.as_deref().unwrap_or("the relay")
        ),
        relay,
        wait: None,
    };
    let mut after = next.clone();
    after.off = None;
    after.reconnected = Some(Reconnected {
        at: now,
        wait: off.wait,
    });
    Decision::act(next, action, after)
}

/// Count `check` if it's new and from after the disconnect: `recheck` can
/// answer with a check from before. A miss starts the count again.
fn count(off: &mut Off, check: Recheck) {
    let new = check.at >= off.since && off.check.as_ref().is_none_or(|old| check.at > old.at);
    if new {
        off.passes = if check.works() { off.passes + 1 } else { 0 };
        off.check = Some(check);
    }
}

/// The query of `/flaky.json`.
#[derive(Clone, Debug, PartialEq)]
pub struct Query {
    /// `on=1` or `on=0`: flaky mode in the app.
    pub on: bool,
    /// `reconnect=1`: "Reconnect now" in the menu.
    pub reconnect: bool,
    /// `misses=<n>`: the app's checks through the VPN in a row with no answer.
    pub misses: u32,
    /// `checked=<Unix time>`: when the app made the newest of them.
    pub checked: Option<u64>,
}

/// The reply to a `/flaky.json` with a query that `Query::parse` refuses.
pub const BAD_QUERY: &str = "flaky.json takes on=1 or on=0, and can take misses=<checks in a row with no answer>, \
checked=<Unix time of the newest check> and reconnect=1\n";

impl Query {
    /// `on` must be there, and each name at most once, with a whole number.
    pub fn parse(query: &str) -> Result<Query, ()> {
        let mut on = None;
        let mut reconnect = None;
        let mut misses = None;
        let mut checked = None;
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (name, value) = pair.split_once('=').ok_or(())?;
            let slot = match name {
                "on" => &mut on,
                "reconnect" => &mut reconnect,
                "misses" => &mut misses,
                "checked" => &mut checked,
                _ => return Err(()),
            };
            if slot.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            *slot = Some(value.parse::<u64>().map_err(|_| ())?);
        }
        let flag = |v: Option<u64>| match v {
            None | Some(0) => Ok(false),
            Some(1) => Ok(true),
            Some(_) => Err(()),
        };
        Ok(Query {
            on: flag(Some(on.ok_or(())?))?,
            reconnect: flag(reconnect)?,
            misses: u32::try_from(misses.unwrap_or(0)).map_err(|_| ())?,
            checked,
        })
    }
}

/// One step at a time, with the `Held` of the last one, so that the log says
/// so once rather than every minute.
static STEP: Mutex<Option<Held>> = Mutex::new(None);

/// One step of flaky mode, for the app's request: read `FILE` and Mullvad,
/// decide, run the `mullvad` command, keep the new state, and answer with it
/// (see `json`).
pub fn step(relays: &Relays, query: &Query) -> Value {
    let mut last_held = STEP.lock().unwrap_or_else(PoisonError::into_inner);
    let now = store::now();
    let state = load();
    let mut error = None;
    let mullvad = match mullvad::state() {
        Ok(mullvad::State::Connected(relay)) => Mullvad::Connected(relay),
        Ok(mullvad::State::Disconnected | mullvad::State::Unsettled { locked_down: true, .. }) => Mullvad::Off,
        Ok(mullvad::State::Unsettled { .. }) => Mullvad::Other,
        Err(e) => {
            error = Some(e.to_string());
            Mullvad::Other
        }
    };
    let lockdown = mullvad::lockdown().ok();
    let input = Input {
        on: query.on,
        reconnect: query.reconnect,
        misses: query.misses,
        checked: query.checked,
        mullvad,
        lockdown,
    };
    let decision = decide(&state, &input, now, || diagnosis(now), || recheck::recheck(relays));
    let mut next = decision.state;
    if let Some((action, after)) = decision.act {
        match run(&action) {
            Ok(()) => next = after,
            Err(e) => {
                crate::watch::log(format!("flaky mode: {e}"));
                error = Some(e.to_string());
            }
        }
    }
    if decision.held != *last_held {
        if let Some(held) = decision.held {
            crate::watch::log(format!(
                "flaky mode: nothing gets through, but Mullvad stays connected ({})",
                held.name()
            ));
        }
        *last_held = decision.held;
    }
    if next != state {
        if let Err(e) = save(&next) {
            crate::watch::log(format!("flaky mode: cannot save {FILE}: {e}"));
        }
    }
    json(&next, query.on, lockdown, decision.held, error.as_deref())
}

/// What the checks outside the VPN make of it now: see `outside::diagnose`.
fn diagnosis(now: u64) -> Option<Diagnosis> {
    let handshakes = outside::handshakes(&crate::ui::lines("events.jsonl"), now);
    let (api, internet) = outside::checks();
    outside::diagnose(&handshakes, Some(&api), Some(&internet))
}

/// Run the `mullvad` command of `action`, and once it's done, put it in the
/// history and the log.
fn run(action: &Action) -> Res<()> {
    match action.action {
        FlakyAction::Disconnect => mullvad::disconnect()?,
        FlakyAction::Reconnect => mullvad::connect()?,
    }
    let relay = action.relay.as_deref().unwrap_or("-");
    store::event(
        relay,
        store::Event::Flaky {
            action: action.action,
            automatic: action.automatic,
            reason: action.reason.clone(),
            wait: action.wait,
        },
    );
    crate::watch::log(match (action.action, action.wait) {
        (FlakyAction::Disconnect, Some(wait)) => format!(
            "flaky mode: disconnected Mullvad from {relay}: {}; it reconnects once a tunnel carries traffic again, \
             not before {} min",
            action.reason,
            wait / 60
        ),
        (FlakyAction::Disconnect, None) => format!("flaky mode: disconnected Mullvad from {relay}: {}", action.reason),
        (FlakyAction::Reconnect, _) => format!("flaky mode: reconnected Mullvad: {}", action.reason),
    });
    Ok(())
}

fn path() -> Res<std::path::PathBuf> {
    Ok(store::dir()?.join(FILE))
}

/// The state in `FILE`, or a new one if there's none or it can't be read.
fn load() -> State {
    path()
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Through a temporary file and a rename, as `mullvad::write_origin` does.
fn save(state: &State) -> Res<()> {
    std::fs::create_dir_all(store::dir()?)?;
    let path = path()?;
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    std::fs::write(&temporary, serde_json::to_string(state)?)?;
    std::fs::rename(&temporary, &path)?;
    Ok(())
}

/// The reply of `/flaky.json`: `on` as the app sent it, Mullvad's lockdown
/// mode (`null`: not known), why it leaves Mullvad connected although nothing
/// gets through (`held`), the state while it has Mullvad off (`off`), the
/// newest disconnect or reconnect (`last`), the rules, so the app doesn't keep
/// its own copy of the numbers, and the error of this step, if any.
pub fn json(state: &State, on: bool, lockdown: Option<bool>, held: Option<Held>, error: Option<&str>) -> Value {
    json!({
        "on": on,
        "lockdown": lockdown,
        "held": held.map(Held::name),
        "off": state.off.as_ref().map(|o| json!({
            "since": o.since,
            "wait": o.wait,
            "reconnect_after": o.since + o.wait,
            "relay": o.relay,
            "passes": o.passes,
            "check": o.check.as_ref().map(Recheck::json),
        })),
        "last": state.last.as_ref().map(|a| json!({
            "at": a.at,
            "action": a.action,
            "automatic": a.automatic,
            "relay": a.relay,
            "reason": a.reason,
            "wait": a.wait,
        })),
        "rules": {
            "misses": MISSES,
            "passes": PASSES,
            "check_every": CHECK_EVERY,
        },
        "error": error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY: &str = "se-got-wg-001";
    const T: u64 = 1_000_000;

    fn input(misses: u32, checked: Option<u64>, mullvad: Mullvad) -> Input {
        Input {
            on: true,
            reconnect: false,
            misses,
            checked,
            mullvad,
            lockdown: Some(false),
        }
    }

    fn connected(misses: u32, checked: u64) -> Input {
        input(misses, Some(checked), Mullvad::Connected(RELAY.to_owned()))
    }

    fn pass(at: u64, works: bool) -> Recheck {
        Recheck {
            at,
            relay: Some(RELAY.to_owned()),
            tunnel: (!works).then(|| "no handshake".to_owned()),
            api: None,
        }
    }

    fn never_diagnose() -> Option<Diagnosis> {
        panic!("no check outside the VPN is needed")
    }

    fn never_check() -> Recheck {
        panic!("no check of a tunnel is needed")
    }

    /// A decision whose action passed.
    fn done(d: Decision) -> State {
        d.act.expect("an action").1
    }

    fn off_since(since: u64, wait: u64) -> State {
        State {
            off: Some(Off {
                since,
                wait,
                relay: Some(RELAY.to_owned()),
                passes: 0,
                asked: None,
                check: None,
            }),
            ..State::default()
        }
    }

    #[test]
    fn it_disconnects_after_two_misses_when_the_internet_works_directly() {
        let state = State::default();
        for diagnosis in [Diagnosis::Tunnel, Diagnosis::Key, Diagnosis::MullvadApi] {
            let d = decide(&state, &connected(2, T - 30), T, || Some(diagnosis), never_check);
            let (action, after) = d.act.expect("a disconnect");
            assert_eq!(action.action, FlakyAction::Disconnect);
            assert!(action.automatic);
            assert_eq!(action.wait, Some(FIRST_WAIT));
            assert_eq!(action.relay.as_deref(), Some(RELAY));
            assert_eq!(after.off.as_ref().map(|o| (o.since, o.wait)), Some((T, FIRST_WAIT)));
            assert_eq!(after.last, Some(action));
            // If `mullvad disconnect` fails, nothing changes.
            assert_eq!(d.state, state);
        }
    }

    #[test]
    fn it_stays_connected_without_two_fresh_misses() {
        let state = State::default();
        // One miss, or none: nothing is checked outside the VPN.
        assert_eq!(
            decide(&state, &connected(1, T), T, never_diagnose, never_check),
            Decision::keep(state.clone())
        );
        assert_eq!(
            decide(&state, &connected(0, T), T, never_diagnose, never_check),
            Decision::keep(state.clone())
        );
        // The newest check is too old: the app stopped checking.
        let stale = connected(5, T - FRESH - 1);
        assert_eq!(
            decide(&state, &stale, T, never_diagnose, never_check),
            Decision::keep(state.clone())
        );
        let none = input(5, None, Mullvad::Connected(RELAY.into()));
        assert_eq!(
            decide(&state, &none, T, never_diagnose, never_check),
            Decision::keep(state.clone())
        );
        // The misses came before the last reconnect.
        let reconnected = State {
            reconnected: Some(Reconnected {
                at: T - 10,
                wait: FIRST_WAIT,
            }),
            ..State::default()
        };
        let before = connected(2, T - 20);
        assert_eq!(
            decide(&reconnected, &before, T, never_diagnose, never_check),
            Decision::keep(reconnected.clone())
        );
    }

    #[test]
    fn it_stays_connected_with_no_internet_lockdown_or_too_little_to_tell() {
        let state = State::default();
        let d = decide(&state, &connected(2, T), T, || Some(Diagnosis::NoInternet), never_check);
        assert_eq!(d, Decision::held(state.clone(), Held::NoInternet));
        let d = decide(&state, &connected(2, T), T, || None, never_check);
        assert_eq!(d, Decision::held(state.clone(), Held::Unknown));
        // Lockdown mode wins, and nothing is checked outside the VPN.
        let mut locked = connected(2, T);
        locked.lockdown = Some(true);
        let d = decide(&state, &locked, T, never_diagnose, never_check);
        assert_eq!(d, Decision::held(state.clone(), Held::Lockdown));
        locked.lockdown = None;
        let d = decide(&state, &locked, T, never_diagnose, never_check);
        assert_eq!(d, Decision::held(state.clone(), Held::LockdownUnknown));
        // So does flaky mode off, and a Mullvad that is neither connected nor off.
        let mut off = connected(2, T);
        off.on = false;
        assert!(decide(&state, &off, T, never_diagnose, never_check).act.is_none());
        let other = input(2, Some(T), Mullvad::Other);
        assert!(decide(&state, &other, T, never_diagnose, never_check).act.is_none());
    }

    #[test]
    fn a_reconnect_that_does_not_hold_doubles_the_wait_up_to_an_hour() {
        let disconnect = |reconnected: Reconnected, now: u64| {
            let state = State {
                reconnected: Some(reconnected),
                ..State::default()
            };
            let d = decide(&state, &connected(2, now), now, || Some(Diagnosis::Tunnel), never_check);
            done(d).off.expect("off").wait
        };
        let at = |wait| Reconnected { at: T, wait };
        assert_eq!(disconnect(at(FIRST_WAIT), T + HOLD - 1), 10 * 60);
        assert_eq!(disconnect(at(10 * 60), T + 60), 20 * 60);
        assert_eq!(disconnect(at(40 * 60), T + 60), LONGEST_WAIT);
        assert_eq!(disconnect(at(LONGEST_WAIT), T + 60), LONGEST_WAIT);
        // A reconnect that held for `HOLD` starts again from the first wait.
        assert_eq!(disconnect(at(LONGEST_WAIT), T + HOLD), FIRST_WAIT);
    }

    #[test]
    fn it_reconnects_after_two_passes_once_the_wait_is_over() {
        let off = Input {
            mullvad: Mullvad::Off,
            ..connected(0, T)
        };
        // The first check, at once: it passes.
        let s = decide(&off_since(T, FIRST_WAIT), &off, T, never_diagnose, || {
            pass(T + 20, true)
        })
        .state;
        assert_eq!(s.off.as_ref().map(|o| o.passes), Some(1));
        // A minute later, no check is due.
        let s = decide(&s, &off, T + 60, never_diagnose, never_check).state;
        // A little before five minutes, the second pass, but the wait isn't over.
        let d = decide(&s, &off, T + CHECK_EVERY - 5, never_diagnose, || {
            pass(T + CHECK_EVERY + 15, true)
        });
        assert!(d.act.is_none());
        assert_eq!(d.state.off.as_ref().map(|o| o.passes), Some(2));
        // A minute later it is, with no new check.
        let now = T + CHECK_EVERY + 55;
        let d = decide(&d.state, &off, now, never_diagnose, never_check);
        let (action, after) = d.act.expect("a reconnect");
        assert_eq!(action.action, FlakyAction::Reconnect);
        assert!(action.automatic);
        assert_eq!(after.off, None);
        assert_eq!(
            after.reconnected,
            Some(Reconnected {
                at: now,
                wait: FIRST_WAIT
            })
        );
        // If `mullvad connect` fails, the passes stay, and the next step tries again.
        assert_eq!(d.state.off.as_ref().map(|o| o.passes), Some(2));
    }

    #[test]
    fn it_waits_out_a_long_wait_and_a_miss_starts_the_count_again() {
        let off = Input {
            mullvad: Mullvad::Off,
            ..connected(0, T)
        };
        let mut s = off_since(T, 20 * 60);
        for (i, works) in [true, false, true, true].into_iter().enumerate() {
            let now = T + i as u64 * CHECK_EVERY;
            let d = decide(&s, &off, now, never_diagnose, || pass(now + 10, works));
            assert!(d.act.is_none(), "no reconnect before 20 minutes");
            s = d.state;
        }
        assert_eq!(s.off.as_ref().map(|o| o.passes), Some(2));
        let now = T + 20 * 60;
        let d = decide(&s, &off, now, never_diagnose, || pass(now + 10, true));
        assert!(d.act.is_some());
    }

    #[test]
    fn a_check_from_before_the_disconnect_or_seen_already_does_not_count() {
        let mut off = off_since(T, FIRST_WAIT).off.unwrap();
        count(&mut off, pass(T - 1, true));
        assert_eq!((off.passes, off.check.is_none()), (0, true));
        count(&mut off, pass(T + 5, true));
        count(&mut off, pass(T + 5, true));
        assert_eq!(off.passes, 1);
    }

    #[test]
    fn mullvad_off_by_the_user_is_left_alone() {
        let off = Input {
            mullvad: Mullvad::Off,
            ..connected(0, T)
        };
        let state = State::default();
        assert_eq!(
            decide(&state, &off, T, never_diagnose, never_check),
            Decision::keep(state.clone())
        );
    }

    #[test]
    fn turning_it_off_or_reconnect_now_reconnects_at_once() {
        let state = off_since(T, 20 * 60);
        let mut turned_off = Input {
            mullvad: Mullvad::Off,
            ..connected(0, T)
        };
        turned_off.on = false;
        let (action, after) = decide(&state, &turned_off, T + 60, never_diagnose, never_check)
            .act
            .expect("a reconnect");
        assert_eq!((action.action, action.automatic), (FlakyAction::Reconnect, false));
        assert_eq!((after.off, after.reconnected), (None, None));

        let mut now = turned_off.clone();
        now.on = true;
        now.reconnect = true;
        let (action, after) = decide(&state, &now, T + 60, never_diagnose, never_check)
            .act
            .expect("a reconnect");
        assert!(!action.automatic);
        // As after an automatic reconnect, a failure soon after doubles the wait.
        assert_eq!(
            after.reconnected,
            Some(Reconnected {
                at: T + 60,
                wait: 20 * 60
            })
        );
    }

    #[test]
    fn connected_some_other_way_ends_the_off_state() {
        let state = off_since(T, FIRST_WAIT);
        let d = decide(&state, &connected(0, T + 100), T + 120, never_diagnose, never_check);
        assert_eq!(d.state.off, None);
        assert_eq!(
            d.state.reconnected,
            Some(Reconnected {
                at: T + 120,
                wait: FIRST_WAIT
            })
        );
        assert!(d.act.is_none());
    }

    #[test]
    fn the_query_takes_on_and_three_numbers() {
        assert_eq!(
            Query::parse("on=1&misses=2&checked=1767225600"),
            Ok(Query {
                on: true,
                reconnect: false,
                misses: 2,
                checked: Some(1_767_225_600)
            })
        );
        assert_eq!(
            Query::parse("on=0"),
            Ok(Query {
                on: false,
                reconnect: false,
                misses: 0,
                checked: None
            })
        );
        assert_eq!(Query::parse("on=1&reconnect=1").map(|q| q.reconnect), Ok(true));
        for bad in [
            "",
            "misses=2",
            "on=2",
            "on=1&on=1",
            "on=yes",
            "on=1&misses=-1",
            "on=1&x=1",
            "on=1&misses=",
        ] {
            assert_eq!(Query::parse(bad), Err(()), "{bad}");
        }
    }

    #[test]
    fn the_state_survives_the_file() {
        let state = done(decide(
            &State::default(),
            &connected(2, T),
            T,
            || Some(Diagnosis::Tunnel),
            never_check,
        ));
        let text = serde_json::to_string(&state).unwrap();
        assert_eq!(serde_json::from_str::<State>(&text).unwrap(), state);
        // A file from before, or an empty one, is a new state.
        assert_eq!(serde_json::from_str::<State>("{}").unwrap(), State::default());
    }

    #[test]
    fn the_reply_has_what_the_menu_shows() {
        let state = done(decide(
            &State::default(),
            &connected(2, T),
            T,
            || Some(Diagnosis::Tunnel),
            never_check,
        ));
        let reply = json(&state, true, Some(false), None, None);
        assert_eq!(reply["off"]["reconnect_after"], T + FIRST_WAIT);
        assert_eq!(reply["last"]["action"], "disconnect");
        assert_eq!(reply["last"]["automatic"], true);
        assert_eq!(reply["rules"]["passes"], PASSES);
        let held = json(&State::default(), true, Some(true), Some(Held::Lockdown), None);
        assert_eq!(
            (held["off"].clone(), held["held"].clone()),
            (Value::Null, json!("lockdown"))
        );
    }
}

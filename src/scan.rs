//! `scan`: ping the relays of the pool, give the fastest ones the full test,
//! each in its own tunnel, and select the best. Also `test`, the full test of
//! the current relay, and `use`, the change of relay that the menu bar app asks for.

use crate::error::Command;
use crate::install::check_path;
use crate::key::{self, KEY_HINT};
use crate::measure::{self, higher_median, Sample};
use crate::pool::{healthy, keep_set, ping_set, ping_set_name, pool, too_few, MIN_CHECKED_POOL, NEAR_RELAYS};
use crate::relays::{Relay, Relays};
use crate::table::{header, print_table, row};
use crate::tunnel::{self, Tunnel};
use crate::world::{self, Tester, World};
use crate::{mullvad, store, Res};
use std::time::Duration;

/// A relay below this part of the download speed it is compared with is not
/// selected, nor in the best relays of the menu bar app (see `ui::ranking`).
pub const MIN_DOWN_RATIO: f64 = 0.5;

/// The relays with the fastest ping that get the full test of a scan: the
/// default of `scan --relays`, and the scans of `watch`.
pub const FULL_TESTS: usize = 10;

#[derive(clap::Args)]
pub struct ScanArgs {
    /// Countries, cities or relays, for example: sg hkg jp-tyo-wg-001, or all.
    /// Default: the country set in Mullvad
    pub locations: Vec<String>,
    /// Number of relays with the fastest ping that get the full test
    #[arg(long, default_value_t = FULL_TESTS)]
    pub relays: usize,
    /// Measure and show the result, but do not change the relay of Mullvad
    #[arg(long)]
    pub dry_run: bool,
}

/// `scan` waits this long before it pings again, after a ping that too few
/// answered (see `ping_round`).
const PING_AGAIN: Duration = Duration::from_secs(10);

/// One round of pings of `scan`: the scouts, or the relays. `try_ping` gives
/// `None` while too few answer (none, or less than half: see `healthy`); then
/// the round runs again, see `ping_again`. Both rounds follow this rule.
/// `few`: what went wrong, for the line before each new try, for example "No
/// relay answered". `error`: the error after the last try. `show`: see `find_best`.
fn ping_round<T>(mut try_ping: impl FnMut() -> Option<T>, few: &str, error: &str, show: &dyn Fn(String)) -> Res<T> {
    try_ping()
        .or_else(|| ping_again(&mut try_ping, PING_AGAIN, few, show))
        .ok_or_else(|| error.into())
}

/// `scan`, after a ping that too few relays answered: ping again (`try_ping`),
/// up to two times, each after `wait`. `try_ping` gives `None` while too few
/// answer; so does this after the last try. `few`: see `ping_round`.
fn ping_again<T>(
    mut try_ping: impl FnMut() -> Option<T>,
    wait: Duration,
    few: &str,
    show: &dyn Fn(String),
) -> Option<T> {
    for _ in 0..2 {
        show(format!("{few}. Ping again in {} s ...", wait.as_secs()));
        std::thread::sleep(wait);
        if let Some(result) = try_ping() {
            return Some(result);
        }
    }
    None
}

/// The messages of `scan` after a ping that too few answered (see
/// `too_few`): the line before each new try, and the error after the last.
fn few_and_error(one_is_enough: bool, what: &str) -> (&'static str, String) {
    if one_is_enough {
        (
            "No relay answered",
            format!("{}: there is no internet", too_few(true, what)),
        )
    } else {
        (
            "Less than half answered",
            format!("{}; the network is not stable", too_few(false, what)),
        )
    }
}

/// Step 1: ping the relays of the pool. See `pool`.
/// Step 2: the relays with the fastest ping get the full test, each in its own tunnel.
/// Step 3: Mullvad gets the relay with the best score.
/// The locations of `args` stay the pool after this scan: see `mullvad::select`.
pub fn scan(relays: &Relays, args: &ScanArgs) -> Res<()> {
    let current = mullvad::connected_or_off(Command::Scan)?;
    check_path()?;
    let tester = world::Tunnels::new(key::load()?);
    let world = World {
        vpn: &world::Mullvad,
        tester: &tester,
        history: &world::Store,
    };
    let best = find_best(world, relays, args, current.as_deref(), &|line| println!("{line}"))?;
    let place = format!("{} ({})", best.relay, relays.city(&best.relay));
    let changed = use_relay(world, &best.relay, &args.locations, "scan", args.dry_run)?;
    if args.dry_run {
        println!("\nFastest: {place}. Mullvad is not changed.");
    } else if changed {
        println!("\nFastest: {place}. Mullvad uses it now.");
    } else {
        println!("\nFastest: {place}. Mullvad uses it already.");
    }
    Ok(())
}

/// Steps 1 and 2 of a scan: the full test of the relays of the pool of the
/// locations of `args` with the fastest ping, as many as `args.relays`, and of
/// `current`, the relay that Mullvad is connected to, or with `None`, of the
/// direct line. Each test goes in the history. Returns the best test: see
/// `best`. `show` gets each line of the progress and the table of the results:
/// `scan` prints them, and `watch` drops them, as they would fill its log.
pub fn find_best(
    world: World,
    relays: &Relays,
    args: &ScanArgs,
    current: Option<&str>,
    show: &dyn Fn(String),
) -> Res<Sample> {
    let pool = scan_set(world, relays, &args.locations, current, show)?;
    let mut candidates = candidates(world.tester, &pool, args.relays, show)?;
    // The current relay is always tested, to compare, if it is in the pool:
    // Mullvad gets a relay of the pool only, so a test outside it is of no use.
    if let Some(relay) = current.and_then(|h| relays.get(h)) {
        if pool.iter().any(|r| r.hostname == relay.hostname) && !candidates.iter().any(|r| r.hostname == relay.hostname)
        {
            candidates.push(relay);
        }
    }

    let mut samples: Vec<Sample> = Vec::new();
    show(format!("\n{}", header(false)));
    let record = |sample: &Sample| {
        if let Err(e) = world.history.append(sample) {
            show(format!("cannot save the sample: {e}"));
        }
        show(row(relays, sample, false));
    };
    if current.is_none() {
        record(&world.tester.direct());
    }
    for relay in candidates {
        let usual = world.history.usual_mbps(&relay.hostname);
        match world.tester.full(relay, relays.dns, usual) {
            Ok(sample) => {
                record(&sample);
                samples.push(sample);
            }
            Err(e) => show(format!("{:<16} {e}", relay.hostname)),
        }
    }
    best(&samples)
        .cloned()
        .ok_or_else(|| format!("no relay of the pool gave a measurement; {KEY_HINT}").into())
}

/// Step 3 of a scan: Mullvad gets `hostname`, unless it has it already, and the
/// change goes in the history, made `by` this command. With `dry_run`, Mullvad
/// keeps its relay, and the history gets the change it would have been. Returns
/// whether Mullvad changed, or would have. `chosen`: see `mullvad::select`.
pub fn use_relay(world: World, hostname: &str, chosen: &[String], by: &str, dry_run: bool) -> Res<bool> {
    let from = world.vpn.selected_relay()?;
    if from.as_deref() == Some(hostname) {
        if !dry_run {
            world.vpn.keep(hostname, chosen)?;
        }
        return Ok(false);
    }
    let by = by.to_owned();
    if dry_run {
        world.history.event(hostname, store::Event::WouldChange { from, by });
    } else {
        world.vpn.select(hostname, chosen)?;
        world.history.event(hostname, store::Event::Change { from, by });
    }
    Ok(true)
}

/// The hidden `use` command, for the menu bar app's "Try another relay": a
/// change to `hostname` by "menu", unless Mullvad has it already. Unlike
/// `--dry-run`, it always changes Mullvad, since the user asked for it.
pub fn use_from_menu(relays: &Relays, hostname: &str) -> Res<()> {
    if relays.get(hostname).is_none() {
        return Err(format!("{hostname} is not in Mullvad's relay list").into());
    }
    let from = mullvad::selected_relay()?;
    if from.as_deref() != Some(hostname) {
        mullvad::select(hostname, &[])?;
        store::event(
            hostname,
            store::Event::Change {
                from,
                by: "menu".into(),
            },
        );
    }
    println!("Mullvad is set to {hostname}");
    Ok(())
}

/// The relays of `pool` that get the full test of `scan`, the fastest ping
/// first. A pool of up to `count` relays: all of them, as the ping only gives
/// the order, and a relay that drops the ping is tested also. A larger pool:
/// the `count` fastest, after a ping that at least half of them answered (with
/// few answers, the nearest relays are possibly not in the list). See
/// `ping_round`.
fn candidates<'a>(tester: &dyn Tester, pool: &[&'a Relay], count: usize, show: &dyn Fn(String)) -> Res<Vec<&'a Relay>> {
    let all = pool.len() <= count;
    let enough = |answered: usize| {
        if all {
            answered > 0
        } else {
            healthy(answered, pool.len())
        }
    };
    // The rule is one answer: for all of them, and in a small pool (see `healthy`).
    let (few, error) = few_and_error(all || pool.len() < MIN_CHECKED_POOL, "relays");
    let ping = || {
        let reached = tester.ping(pool);
        show(format!("{} relays answered.", reached.len()));
        Some(reached).filter(|r| enough(r.len()))
    };
    let mut reached = ping_round(ping, few, &error, show)?;
    if !all {
        reached.truncate(count);
        return Ok(reached);
    }
    let silent: Vec<&Relay> = pool
        .iter()
        .filter(|r| !reached.iter().any(|a| a.hostname == r.hostname))
        .copied()
        .collect();
    reached.extend(silent);
    Ok(reached)
}

/// The relays of the pool of `locations` (see `pool`) that `scan` pings and
/// selects from: see `ping_set`. The scout ping follows the rule of
/// `ping_round`, as the ping of the relays. The relay that Mullvad is connected
/// to (`current`) or set to stays in them.
fn scan_set<'a>(
    world: World,
    relays: &'a Relays,
    locations: &[String],
    current: Option<&str>,
    show: &dyn Fn(String),
) -> Res<Vec<&'a Relay>> {
    let (pool, name) = pool(world.vpn, relays, locations)?;
    if pool.len() <= NEAR_RELAYS {
        // All of them: the relays to keep, and the setting of Mullvad, are not needed.
        show(format!("Ping {} relays in {name} ...", pool.len()));
        return Ok(pool);
    }
    let current = match current {
        Some(hostname) => Some(hostname.to_owned()),
        None => world.vpn.selected_relay()?,
    };
    let keep = keep_set(world.history, current.as_deref());
    let keep = |h: &str| keep.contains(h);
    show(format!("Ping one relay in each city of {name} ..."));
    let ping = |scouts: &[&'a Relay]| -> Vec<&'a Relay> {
        let answered = world.tester.ping(scouts);
        show(format!("{} of {} scouts answered.", answered.len(), scouts.len()));
        answered
    };
    // The same scouts as in `ping_set`: with few of them, the rule is one answer.
    let scouts = Relays::scouts(&pool, &keep).len();
    let (few, error) = few_and_error(scouts < MIN_CHECKED_POOL, "scouts");
    let (set, center) = ping_round(|| ping_set(relays, pool.clone(), &keep, &ping), few, &error, show)?;
    show(format!(
        "Ping {} relays in {} ...",
        set.len(),
        ping_set_name(relays, center, &name)
    ));
    Ok(set)
}

/// The lowest score among the relays with a usable download speed.
/// See `MIN_DOWN_RATIO`.
fn best(samples: &[Sample]) -> Option<&Sample> {
    if samples.is_empty() {
        return None;
    }
    let speeds: Vec<f64> = samples.iter().map(|s| s.down_mbps).collect();
    let floor = MIN_DOWN_RATIO * higher_median(&speeds);
    samples
        .iter()
        .filter(|s| s.down_mbps >= floor)
        .min_by(|a, b| a.score().total_cmp(&b.score()))
}

/// `test`: the full test of the relay that Mullvad uses now, or of the direct
/// line if Mullvad is off. The result goes in the history.
pub fn test(relays: &Relays) -> Res<()> {
    let sample = match mullvad::connected_or_off(Command::Test)? {
        Some(hostname) => {
            check_path()?;
            let relay = relays
                .get(&hostname)
                .ok_or("the current relay is not in the relay list")?;
            Tunnel::open(&key::load()?, relay, relays.dns)
                .map_err(|e| format!("{e} from {hostname}; {KEY_HINT}"))?
                .sample(&hostname, &tunnel::tls_config(), store::usual_mbps(&hostname))
        }
        None => measure::direct(),
    };
    store::append(&sample)?;
    print_table(relays, &[&sample], false);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::tests::far_apart;

    /// A full test with this score (all of it in the loaded round trip) and this download speed.
    fn sample(relay: &str, score: f64, mbps: f64) -> Sample {
        Sample::new(relay, 5.0, 0.0, score, (score, mbps))
    }

    #[test]
    fn best_is_none_without_samples() {
        assert!(best(&[]).is_none());
    }

    #[test]
    fn best_is_the_lowest_score() {
        let samples = [
            sample("a", 120.0, 90.0),
            sample("b", 36.0, 85.0),
            sample("c", 60.0, 95.0),
        ];
        assert_eq!(best(&samples).unwrap().relay, "b");
    }

    #[test]
    fn best_leaves_out_a_relay_with_a_low_download_speed() {
        // "slow" has the lowest score, but almost no speed: the median speed is 90 Mbps.
        let samples = [
            sample("slow", 10.0, 1.0),
            sample("a", 60.0, 90.0),
            sample("b", 40.0, 95.0),
        ];
        assert_eq!(best(&samples).unwrap().relay, "b");
        // A relay at exactly the limit, half of the median, stays in.
        let samples = [
            sample("half", 10.0, 45.0),
            sample("a", 60.0, 90.0),
            sample("b", 40.0, 95.0),
        ];
        assert_eq!(best(&samples).unwrap().relay, "half");
    }

    #[test]
    fn best_of_one_relay_is_that_relay() {
        // A scan of one relay: its own speed is the median, so the limit does not remove it.
        assert_eq!(best(&[sample("only", 700.0, 0.5)]).unwrap().relay, "only");
    }

    /// A ping in which one relay answers the first time, and all relays after
    /// that. `pings` counts the pings.
    fn one_then_all<'a>(pings: &'a std::cell::Cell<usize>) -> impl Fn(&[&'a Relay]) -> Vec<&'a Relay> + 'a {
        move |pool: &[&'a Relay]| {
            pings.set(pings.get() + 1);
            let answered = if pings.get() == 1 { 1 } else { pool.len() };
            pool[..answered].to_vec()
        }
    }

    #[test]
    fn scan_pings_again_two_times_while_less_than_half_answer() {
        let tries = &std::cell::Cell::new(0);
        let stable_at = |n: usize| {
            move || {
                tries.set(tries.get() + 1);
                (tries.get() == n).then_some(n)
            }
        };
        assert_eq!(ping_again(stable_at(2), Duration::ZERO, "Few", &|_| {}), Some(2));
        tries.set(0);
        assert_eq!(ping_again(stable_at(3), Duration::ZERO, "Few", &|_| {}), None);
        assert_eq!(tries.get(), 2);

        // The scout ping: one scout answers, then all of them.
        let relays = far_apart();
        let pool = relays.matching(&[]).unwrap();
        let pings = std::cell::Cell::new(0);
        let flaky = one_then_all(&pings);
        let scout = || ping_set(&relays, pool.clone(), &|_| false, &flaky);
        assert!(scout().is_none());
        assert!(ping_again(scout, Duration::ZERO, "Few", &|_| {}).is_some());
        assert_eq!(pings.get(), 2);
    }

    #[test]
    fn the_message_follows_the_rule_of_the_ping() {
        // One answer was the rule: none answered.
        let (few, error) = few_and_error(true, "scouts");
        assert_eq!(few, "No relay answered");
        assert_eq!(error, "none of the scouts answered the ping: there is no internet");
        let (few, error) = few_and_error(false, "relays");
        assert_eq!(few, "Less than half answered");
        assert_eq!(
            error,
            "less than half of the relays answered the ping; the network is not stable"
        );
        assert_eq!(too_few(true, "relays"), "none of the relays answered the ping");
    }
}

mod key;
mod measure;
mod mullvad;
mod ping;
mod relays;
mod store;
mod tunnel;
mod ui;

use clap::{Parser, Subcommand};
use measure::{quantile, Sample};
use rand_core::{OsRng, RngCore};
use relays::{Relay, Relays};
use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tunnel::Tunnel;

pub type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// A relay below this part of the download speed it is compared with is not selected.
const MIN_DOWN_RATIO: f64 = 0.5;
/// `watch` changes the relay only if the score of the new relay is below this
/// part of the score of the current relay. Each change breaks open connections.
const SWITCH_RATIO: f64 = 0.8;
/// `watch`: the part of its tests on other relays that go to a relay with no test yet.
const EXPLORE: f64 = 0.5;
/// `watch` selects a relay at random from a list with the best first. Each
/// position is this many times as probable as the position before it.
const RANK_DECAY: f64 = 0.5;
/// `watch` pings all relays again, and can test a refused relay again, after this time.
const REFRESH: Duration = Duration::from_secs(3600);

#[derive(Parser)]
#[command(about = "Find the fastest Mullvad relay and select it")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Countries, cities or relays, for example: sg hkg jp-tyo-wg-001. Default: all relays
    locations: Vec<String>,
    /// Number of relays with the fastest ping that get the full test
    #[arg(long, default_value_t = 10)]
    relays: usize,
    /// Measure and show the result, but do not change the relay of Mullvad
    #[arg(long)]
    dry_run: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// One time: add a WireGuard key to your Mullvad account and let this program go around the VPN
    Setup {
        /// Replace the key of this program with a new one
        #[arg(long)]
        new_key: bool,
    },
    /// Test the relays with the fastest ping in separate tunnels and select the best
    Scan(ScanArgs),
    /// Test the relay that Mullvad uses now, or the direct line if Mullvad is off
    Test,
    /// Show the newest full test of each relay, best first
    List,
    /// Show the history of the relays as a web page, for this computer only
    Ui {
        /// The port on 127.0.0.1
        #[arg(long, default_value_t = 8765)]
        port: u16,
    },
    /// Continue to test relays, one small test at each interval, and change to a better relay
    Watch {
        /// Seconds between tests. Each test is one WireGuard handshake
        #[arg(long, default_value_t = 120)]
        interval: u64,
        /// Show each decision, but do not change the relay of Mullvad
        #[arg(long)]
        dry_run: bool,
    },
    /// `watch` and `ui` in one process. The menu bar app starts this
    Run(RunArgs),
}

#[derive(clap::Args)]
struct RunArgs {
    /// Seconds between tests. Each test is one WireGuard handshake
    #[arg(long, default_value_t = 120)]
    interval: u64,
    /// The port of the history page on 127.0.0.1
    #[arg(long, default_value_t = 8765)]
    port: u16,
    /// Show each decision, but do not change the relay of Mullvad
    #[arg(long)]
    dry_run: bool,
    /// Stop when the process that started this one ends
    #[arg(long)]
    with_parent: bool,
}

fn main() {
    if let Err(e) = run(Cli::parse().command) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run(command: Cmd) -> Res<()> {
    let relays = relays::load()?;
    match command {
        Cmd::Setup { new_key } => {
            if new_key || key::load().is_err() {
                let key = key::create()?;
                println!(
                    "New device \"{}\" on your Mullvad account, tunnel address {}.",
                    key.name, key.address
                );
                println!(
                    "A new key needs about 2 minutes to reach all relays. Before that, some relays give no handshake."
                );
            }
            let exe = exe()?;
            if cfg!(target_os = "macos") && !mullvad::is_excluded(&exe)? {
                mullvad::exclude(&exe)?;
                println!("Added {exe} to the Mullvad split tunnel list.");
            }
            println!("Setup is complete.");
        }
        Cmd::Scan(args) => {
            scan(&relays, &args)?;
        }
        Cmd::Test => {
            let sample = match mullvad::connected_relay()? {
                Some(hostname) => {
                    check_path()?;
                    let relay = relays
                        .get(&hostname)
                        .ok_or("the current relay is not in the relay list")?;
                    Tunnel::open(&key::load()?, relay, relays.dns)?.sample(&hostname, &tunnel::tls_config())
                }
                None => measure::direct(),
            };
            store::append(&sample)?;
            print_table(&relays, &[&sample], false);
        }
        Cmd::List => {
            let latest = store::latest();
            let mut rows: Vec<&Sample> = latest.values().collect();
            rows.sort_by(|a, b| a.score().total_cmp(&b.score()));
            print_table(&relays, &rows, true);
        }
        Cmd::Ui { port } => ui::serve(ui::listen(port)?, &relays),
        Cmd::Watch { interval, dry_run } => watch(&relays, Duration::from_secs(interval), dry_run)?,
        Cmd::Run(args) => run_both(&relays, &args)?,
    }
    Ok(())
}

/// The test loop and the history page in one process.
fn run_both(relays: &Relays, args: &RunArgs) -> Res<()> {
    if args.with_parent {
        stop_with_parent();
    }
    // The port is taken first: if a different process has it, this is an error at the start.
    let listener = ui::listen(args.port)?;
    std::thread::scope(|scope| {
        scope.spawn(|| ui::serve(listener, relays));
        // The loop returns only with an error from its start, for example no key.
        // The page has no end, so the process stops here.
        if let Err(e) = watch(relays, Duration::from_secs(args.interval), args.dry_run) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    });
    Ok(())
}

/// Stop this process when its parent ends. A child of the menu bar app gets a
/// new parent if the app ends without a stop of its child, for example in a crash.
fn stop_with_parent() {
    use std::os::unix::process::parent_id;
    let parent = parent_id();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(2));
        if parent_id() != parent {
            std::process::exit(0);
        }
    });
}

fn exe() -> Res<String> {
    Ok(std::env::current_exe()?.canonicalize()?.to_string_lossy().into_owned())
}

/// With Mullvad connected, the test tunnels must go around it. If not, each
/// test tunnel is inside the tunnel of the current relay and the result is wrong.
fn check_path() -> Res<()> {
    if mullvad::connected_relay()?.is_none() {
        return Ok(());
    }
    if cfg!(target_os = "linux") {
        mullvad::exclude_process(std::process::id())?;
    } else if !mullvad::is_excluded(&exe()?)? {
        return Err(
            "Mullvad is connected and this program is not in its split tunnel list; run: mullvad-relay-picker setup"
                .into(),
        );
    }
    if mullvad::exits_through_mullvad()? {
        return Err("this program is in the Mullvad split tunnel list, but its packets go through the tunnel".into());
    }
    Ok(())
}

/// The relays that answer a ping, fastest first. The ping uses no key.
fn by_ping<'a>(pool: &[&'a Relay]) -> Vec<&'a Relay> {
    let round_trips = ping::round_trips(&pool.iter().map(|r| r.ipv4_addr_in).collect::<Vec<_>>());
    let mut reached: Vec<(&Relay, f64)> = pool
        .iter()
        .filter_map(|r| Some((*r, *round_trips.get(&r.ipv4_addr_in)?)))
        .collect();
    reached.sort_by(|a, b| a.1.total_cmp(&b.1));
    reached.into_iter().map(|(relay, _)| relay).collect()
}

/// Step 1: ping all relays.
/// Step 2: the relays with the fastest ping get the full test, each in its own tunnel.
/// Step 3: Mullvad gets the relay with the best score.
/// Returns the hostname of that relay.
fn scan(relays: &Relays, args: &ScanArgs) -> Res<String> {
    let key = key::load()?;
    check_path()?;
    let current = mullvad::connected_relay()?;

    let pool = relays.matching(&args.locations)?;
    println!("Ping {} relays ...", pool.len());
    let mut reached = by_ping(&pool);
    println!("{} relays answered.", reached.len());
    if reached.is_empty() {
        return Err("no relay answered the ping: there is no internet".into());
    }
    // With few answers, the nearest relays are possibly not in the list.
    for _ in 0..2 {
        if reached.len() * 2 >= pool.len() {
            break;
        }
        println!("Less than half answered. Ping again in 10 s ...");
        std::thread::sleep(Duration::from_secs(10));
        reached = by_ping(&pool);
        println!("{} relays answered.", reached.len());
    }
    if reached.len() * 2 < pool.len() {
        return Err("less than half of the relays answered the ping; the network is not stable".into());
    }
    let mut candidates: Vec<&Relay> = reached.into_iter().take(args.relays).collect();
    // The current relay is always tested, to compare.
    if let Some(relay) = current.as_deref().and_then(|h| relays.get(h)) {
        if !candidates.iter().any(|r| r.hostname == relay.hostname) {
            candidates.push(relay);
        }
    }

    let tls = tunnel::tls_config();
    let mut samples: Vec<Sample> = Vec::new();
    println!("\n{}", header(false));
    let record = |sample: &Sample| {
        if let Err(e) = store::append(sample) {
            eprintln!("cannot save the sample: {e}");
        }
        println!("{}", row(relays, sample, false));
    };
    if current.is_none() {
        record(&measure::direct());
    }
    for relay in candidates {
        match Tunnel::open(&key, relay, relays.dns) {
            Ok(mut tunnel) => {
                let sample = tunnel.sample(&relay.hostname, &tls);
                record(&sample);
                samples.push(sample);
            }
            Err(e) => println!("{:<16} {e}", relay.hostname),
        }
    }

    let best = best(&samples).ok_or("no relay gave a measurement")?;

    let place = format!("{} ({})", best.relay, relays.city(&best.relay));
    if args.dry_run {
        println!("\nFastest: {place}. Mullvad is not changed.");
    } else if mullvad::selected_relay()?.as_deref() == Some(&best.relay) {
        println!("\nFastest: {place}. Mullvad uses it already.");
    } else {
        let from = mullvad::selected_relay()?;
        mullvad::select(&best.relay)?;
        store::event(
            &best.relay,
            store::Event::Change {
                from,
                by: "scan".into(),
            },
        );
        println!("\nFastest: {place}. Mullvad uses it now.");
    }
    Ok(best.relay.clone())
}

/// The lowest score among the relays with a usable download speed.
/// See `MIN_DOWN_RATIO`.
fn best(samples: &[Sample]) -> Option<&Sample> {
    if samples.is_empty() {
        return None;
    }
    let speeds: Vec<f64> = samples.iter().map(|s| s.down_mbps).collect();
    let floor = MIN_DOWN_RATIO * quantile(&speeds, 0.5);
    samples
        .iter()
        .filter(|s| s.down_mbps >= floor)
        .min_by(|a, b| a.score().total_cmp(&b.score()))
}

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

/// The small test of one relay: DNS plus idle round trip, in ms. `None` if there is no handshake.
fn light(key: &key::Key, relay: &Relay, relays: &Relays) -> Option<f64> {
    Tunnel::open(key, relay, relays.dns)
        .ok()
        .map(|mut tunnel| tunnel.light())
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
fn watch(relays: &Relays, interval: Duration, dry_run: bool) -> Res<()> {
    if dry_run && mullvad::connected_relay()?.or(mullvad::selected_relay()?).is_none() {
        return Err("with --dry-run, select a relay first: mullvad relay set location <relay>".into());
    }
    let mut results: HashMap<String, f64> = store::latest()
        .into_iter()
        .map(|(host, s)| (host, s.dns_ms + s.idle_ms))
        .collect();
    results.remove("direct");
    let mut watch = Watch {
        relays,
        key: key::load()?,
        tls: tunnel::tls_config(),
        dry_run,
        ping_order: Vec::new(),
        pinged_at: None,
        results,
        refused: HashMap::new(),
        test_current: true,
        connected: None,
    };
    loop {
        // An error, for example no internet, does not stop the loop.
        if let Err(e) = watch.step() {
            log(format!("error: {e}"));
            watch.connected = None;
        }
        std::thread::sleep(interval);
    }
}

fn log(text: String) {
    println!("{} {text}", chrono::Local::now().format("%H:%M:%S"));
}

/// The state of the `watch` loop between two tests.
struct Watch<'a> {
    relays: &'a Relays,
    key: key::Key,
    tls: std::sync::Arc<rustls::ClientConfig>,
    dry_run: bool,
    /// The relays that answered the last ping, fastest first.
    ping_order: Vec<&'a Relay>,
    pinged_at: Option<Instant>,
    /// The newest small-test result of each tested relay.
    results: HashMap<String, f64>,
    /// Relays that got the full test and were not better.
    refused: HashMap<String, Instant>,
    test_current: bool,
    /// The relay that Mullvad was connected to at the last path check.
    connected: Option<Option<String>>,
}

impl<'r> Watch<'r> {
    /// One test, and a change of relay if the test finds a better one.
    fn step(&mut self) -> Res<()> {
        let relays: &'r Relays = self.relays;
        let now_connected = mullvad::connected_relay()?;
        if self.connected.as_ref() != Some(&now_connected) {
            check_path()?;
            self.connected = Some(now_connected.clone());
        }
        self.refresh_ping_order()?;

        let selected = now_connected.or(mullvad::selected_relay()?);
        let Some(current) = selected.as_deref().and_then(|h| relays.get(h)) else {
            // Mullvad is set to a city or a country: start from a scan.
            log("no relay is selected: scan".into());
            scan(
                relays,
                &ScanArgs {
                    locations: vec![],
                    relays: 10,
                    dry_run: self.dry_run,
                },
            )?;
            return Ok(());
        };

        let target = if self.test_current {
            current
        } else {
            self.other(current).unwrap_or(current)
        };
        self.test_current = !self.test_current;

        let result = self.small_test(target, current);
        let current_result = self.results.get(&current.hostname).copied().unwrap_or(no_answer_ms());
        if target.hostname == current.hostname
            || result >= SWITCH_RATIO * current_result
            || self.refused.contains_key(&target.hostname)
        {
            return Ok(());
        }
        self.full_test_and_change(target, current)
    }

    /// Ping all relays again if the last ping is older than `REFRESH`.
    fn refresh_ping_order(&mut self) -> Res<()> {
        if self.pinged_at.is_some_and(|at| at.elapsed() <= REFRESH) {
            return Ok(());
        }
        let all: Vec<&'r Relay> = self.relays.relays.iter().collect();
        let order = by_ping(&all);
        log(format!("ping: {} relays answered", order.len()));
        if order.len() * 2 < all.len() {
            return Err("less than half of the relays answered the ping".into());
        }
        self.ping_order = order;
        self.pinged_at = Some(Instant::now());
        self.refused.clear();
        Ok(())
    }

    /// The small test of `target`. The result goes to the history, to the
    /// table of results and to the log. Returns the result in ms.
    fn small_test(&mut self, target: &Relay, current: &Relay) -> f64 {
        let measured = light(&self.key, target, self.relays);
        store::event(
            &target.hostname,
            measured.map_or(store::Event::NoAnswer, |ms| store::Event::Light { ms }),
        );
        let result = measured.unwrap_or(no_answer_ms());
        self.results.insert(target.hostname.clone(), result);
        let role = if target.hostname == current.hostname {
            "current"
        } else {
            "other"
        };
        log(format!(
            "{:<16} {:<14} {result:>5.0} ms  {role}, {} relays tested",
            target.hostname,
            self.relays.city(&target.hostname),
            self.results.len()
        ));
        result
    }

    /// The full test of `target` and of the current relay decides. Mullvad
    /// changes to `target` only if it is better there also.
    fn full_test_and_change(&mut self, target: &Relay, current: &Relay) -> Res<()> {
        let relays = self.relays;
        let full = |relay: &Relay| {
            let sample = Tunnel::open(&self.key, relay, relays.dns)
                .ok()?
                .sample(&relay.hostname, &self.tls);
            let _ = store::append(&sample);
            Some(sample)
        };
        let better = match (full(target), full(current)) {
            (Some(new), Some(old)) => {
                log(format!(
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
                    store::event(&new.relay, refused);
                }
                better
            }
            // The current relay gives no handshake.
            (Some(_), None) => true,
            _ => false,
        };
        if !better {
            self.refused.insert(target.hostname.clone(), Instant::now());
            log(format!("{} is not better: no change", target.hostname));
        } else if self.dry_run {
            self.refused.insert(target.hostname.clone(), Instant::now());
            log(format!(
                "{} is better. Mullvad is not changed (--dry-run)",
                target.hostname
            ));
        } else {
            mullvad::select(&target.hostname)?;
            store::event(
                &target.hostname,
                store::Event::Change {
                    from: Some(current.hostname.clone()),
                    by: "watch".into(),
                },
            );
            self.test_current = true;
            log(format!("{} is better. Mullvad uses it now", target.hostname));
        }
        Ok(())
    }

    /// A relay other than the current one: the best tested relay if it looks
    /// better than the current relay. If not, a relay selected at random: one with
    /// no test yet (fast ping preferred) or one with a test (low result preferred).
    fn other(&self, current: &Relay) -> Option<&'r Relay> {
        let relays: &'r Relays = self.relays;
        let untested: Vec<&'r Relay> = self
            .ping_order
            .iter()
            .copied()
            .filter(|r| !self.results.contains_key(&r.hostname))
            .collect();
        let mut tested: Vec<&'r Relay> = relays
            .relays
            .iter()
            .filter(|r| r.hostname != current.hostname && self.results.contains_key(&r.hostname))
            .collect();
        tested.sort_by(|a, b| self.results[&a.hostname].total_cmp(&self.results[&b.hostname]));
        // A tested relay that looks better than the current relay goes first,
        // so a slow current relay is replaced in a short time.
        let limit = SWITCH_RATIO * self.results.get(&current.hostname).copied().unwrap_or(0.0);
        let better = |r: &&Relay| self.results[&r.hostname] < limit && !self.refused.contains_key(&r.hostname);
        if let Some(relay) = tested.first().copied().filter(better) {
            return Some(relay);
        }
        let explore = tested.is_empty() || random() < EXPLORE;
        pick_near_front(if explore && !untested.is_empty() {
            &untested
        } else {
            &tested
        })
    }
}

fn header(age: bool) -> String {
    let mut s = format!(
        "{:<16} {:<14} {:>9} {:>6} {:>7} {:>9} {:>9} {:>8}",
        "relay", "city", "handshake", "dns", "idle", "loaded", "down Mbps", "score"
    );
    if age {
        s.push_str("  age");
    }
    s
}

/// Times are in ms. The score is dns + loaded; lower is better.
fn row(relays: &Relays, s: &Sample, age: bool) -> String {
    let mut line = format!(
        "{:<16} {:<14} {:>9.0} {:>6.0} {:>7.0} {:>9.0} {:>9.0} {:>8.0}",
        s.relay,
        relays.city(&s.relay),
        s.handshake_ms,
        s.dns_ms,
        s.idle_ms,
        s.loaded_ms,
        s.down_mbps,
        s.score()
    );
    if age {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let secs = now.saturating_sub(s.at);
        line.push_str(&match secs {
            0..=3599 => format!("  {} min", secs / 60),
            3600..=86399 => format!("  {} h", secs / 3600),
            _ => format!("  {} d", secs / 86400),
        });
    }
    line
}

fn print_table(relays: &Relays, rows: &[&Sample], age: bool) {
    println!("{}", header(age));
    for s in rows {
        println!("{}", row(relays, s, age));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

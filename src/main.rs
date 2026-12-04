mod error;
mod flaky;
mod key;
mod measure;
mod mullvad;
mod outside;
mod ping;
mod recheck;
mod relays;
mod store;
mod tunnel;
mod ui;
mod world;

use clap::{Parser, Subcommand};
use error::Command;
use measure::{higher_median, Sample};
use rand_core::{OsRng, RngCore};
use relays::{Relay, Relays};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tunnel::Tunnel;
use world::{History, Tester, Vpn, World};

pub type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// A relay below this part of the download speed it is compared with is not
/// selected, nor in the best relays of the menu bar app (see `ui::ranking`).
const MIN_DOWN_RATIO: f64 = 0.5;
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
/// A pool with more relays than this is pinged in part: see `ping_set`. All
/// relays would be hundreds of TCP connects from the address of the computer
/// at each ping. 50 relays, or a few more for whole cities, cover the cities
/// around the fastest one.
const NEAR_RELAYS: usize = 50;
/// A relay with a small or full test in this time stays in the part of a
/// large pool that is pinged: see `ping_set`.
const RECENT: Duration = Duration::from_secs(7 * 86400);
/// The relays with the fastest ping that get the full test of a scan: the
/// default of `scan --relays`, and the scans of `watch`.
const FULL_TESTS: usize = 10;

#[derive(Parser)]
#[command(about = "Find the fastest Mullvad relay and select it")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Countries, cities or relays, for example: sg hkg jp-tyo-wg-001, or all.
    /// Default: the country set in Mullvad
    locations: Vec<String>,
    /// Number of relays with the fastest ping that get the full test
    #[arg(long, default_value_t = FULL_TESTS)]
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
        /// The menu bar app runs this first: with no key, add no device but exit
        /// with `ASK_FIRST` (see `key_step`), so that the app can ask the user
        #[arg(long, hide = true, conflicts_with = "new_key")]
        no_new_key: bool,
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
        /// The --countries of the watch that runs, for the pool in data.json.
        /// The menu bar app shows the best relays of that pool; the page does not use it.
        /// Default: the country set in Mullvad
        #[arg(long, value_delimiter = ',')]
        countries: Vec<String>,
    },
    /// Continue to test relays, one small test at each interval, and change to a better relay
    Watch {
        /// Seconds between tests. Each test is one WireGuard handshake
        #[arg(long, default_value_t = 120)]
        interval: u64,
        /// The countries to select relays from, for example se,ch, or all.
        /// Default: the country set in Mullvad
        #[arg(long, value_delimiter = ',')]
        countries: Vec<String>,
        /// Show each decision, but do not change the relay of Mullvad
        #[arg(long)]
        dry_run: bool,
    },
    /// `watch` and `ui` in one process. The menu bar app starts this
    Run(RunArgs),
    /// Read a data.json with only the history and the state of Mullvad on stdin,
    /// as docs/demo-data.py prints it, and print it with what this program works
    /// out from them (see `ui::fill`). For the pictures of docs/screenshots.sh
    #[command(hide = true)]
    FillData,
    /// Set Mullvad to this relay now, and record the change as made by the
    /// menu bar app: its "Try another relay", when nothing gets through the
    /// VPN (see `outside`). The app names the relay, from `another` in data.json
    #[command(hide = true)]
    Use {
        /// The hostname of the relay, for example se-got-wg-001
        relay: String,
    },
    /// Undo setup. macOS: remove this program from the Mullvad split tunnel list, with
    /// the paths of copies that no longer exist. Delete the program yourself after this
    Uninstall {
        /// Also remove the device of mullvad-relay-picker, which all its copies on this
        /// computer share, from your Mullvad account, and delete its key
        #[arg(long)]
        remove_device: bool,
        /// The menu bar app runs this: advice for the app, not for the command line
        #[arg(long, hide = true)]
        from_app: bool,
    },
}

#[derive(clap::Args)]
struct RunArgs {
    /// Seconds between tests. Each test is one WireGuard handshake
    #[arg(long, default_value_t = 120)]
    interval: u64,
    /// The port of the history page on 127.0.0.1
    #[arg(long, default_value_t = 8765)]
    port: u16,
    /// The countries to select relays from, for example se,ch, or all.
    /// Default: the country set in Mullvad
    #[arg(long, value_delimiter = ',')]
    countries: Vec<String>,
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
    // It needs no relay list, so it works without Mullvad.
    if let Cmd::FillData = command {
        let mut data: serde_json::Value = serde_json::from_reader(std::io::stdin().lock())?;
        ui::fill(&mut data, None);
        println!("{data}");
        return Ok(());
    }
    // Each arm takes the relay list it reads from `live`: `watch`, `run` and
    // `ui` never return, and a list taken here would stay in memory after
    // their first reload.
    let live = relays::Live::load()?;
    match command {
        Cmd::Setup { new_key, no_new_key } => setup(&live.current(), new_key, no_new_key)?,
        Cmd::Scan(args) => {
            scan(&live.current(), &args)?;
        }
        Cmd::Test => {
            let relays = live.current();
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
            print_table(&relays, &[&sample], false);
        }
        Cmd::List => {
            let latest = store::latest();
            let mut rows: Vec<&Sample> = latest.values().collect();
            rows.sort_by(|a, b| a.score().total_cmp(&b.score()));
            print_table(&live.current(), &rows, true);
        }
        Cmd::Ui { port, countries } => {
            let relays = live.current();
            let (kept, missing) = split_locations(&relays, &countries);
            if !missing.is_empty() {
                log(missing_line(&relays, &missing, &kept));
            }
            drop(relays);
            ui::serve(ui::listen(port)?, &live, &countries)
        }
        Cmd::Watch {
            interval,
            countries,
            dry_run,
        } => watch(&live, Duration::from_secs(interval), countries, dry_run)?,
        Cmd::Run(args) => run_both(&live, &args)?,
        Cmd::Use { relay } => use_from_menu(&live.current(), &relay)?,
        Cmd::Uninstall {
            remove_device,
            from_app,
        } => uninstall(&live.current(), remove_device, from_app)?,
        Cmd::FillData => unreachable!("answered before the relay list is read"),
    }
    Ok(())
}

/// The exit code of `setup --no-new-key` when setup would add a device to the
/// Mullvad account (see `KeyStep::AskFirst`). The menu bar app then asks the
/// user, and after a yes runs plain `setup`. Any other error exits with 1. The
/// app has it as `askFirst`: widget/build.sh checks that the two are the same.
const ASK_FIRST: i32 = 3;

/// What `setup` does with the key, before anything else.
#[derive(Debug, PartialEq)]
enum KeyStep {
    /// Make a new key, and so a new device on the account (see `key::create`).
    Create,
    /// Keep the key, and adopt or delete a key in ".new" (see `key::recover`).
    Recover,
    /// `--no-new-key` and setup would make a key: no call to the Mullvad API
    /// and no change, only the exit code `ASK_FIRST`.
    AskFirst,
}

/// The `KeyStep` of `setup`. `has_key`: `key::load` gives a key. A new key is
/// made with `--new-key` or with no key that loads; `--no-new-key` turns that
/// into `AskFirst`.
fn key_step(new_key: bool, no_new_key: bool, has_key: bool) -> KeyStep {
    match (new_key || !has_key, no_new_key) {
        (true, true) => KeyStep::AskFirst,
        (true, false) => KeyStep::Create,
        (false, _) => KeyStep::Recover,
    }
}

/// The key and the split tunnel list: see docs/setup.md.
/// With a key and no --new-key, no new key, but a key of an earlier `setup
/// --new-key` whose reply was lost is adopted or deleted (see `key::recover`).
/// If that fails, the old key still works: setup goes on, and tries again the
/// next time. With `no_new_key` and no key, it stops first: see `KeyStep::AskFirst`.
fn setup(relays: &Relays, new_key: bool, no_new_key: bool) -> Res<()> {
    let exe = exe()?;
    let key = match key_step(new_key, no_new_key, key::load().is_ok()) {
        KeyStep::AskFirst => {
            println!(
                "No key: setup would add a device to your Mullvad account, so it made no change. Run setup to add it."
            );
            std::process::exit(ASK_FIRST);
        }
        KeyStep::Create => Some(key::create(relays, &exe, Command::setup(new_key))?),
        KeyStep::Recover => key::recover(relays, &exe).unwrap_or_else(|e| {
            eprintln!("The key of an earlier setup --new-key stays in key.json.new ({e}): the next setup tries again.");
            None
        }),
    };
    if let Some(key) = key {
        println!(
            "New device \"{}\" on your Mullvad account, tunnel address {}.",
            key.name, key.address
        );
        println!("A new key needs about 2 minutes to reach all relays. Before that, some relays give no handshake.");
    }
    if cfg!(target_os = "macos") {
        if !mullvad::is_excluded(&exe)? {
            mullvad::exclude(&exe)?;
            println!("Added {exe} to the Mullvad split tunnel list.");
        }
        remove_stale(&mullvad::excluded_paths()?)?;
        if user_writable(Path::new(&exe)) {
            println!("{}", writable_warning(&exe));
        }
    }
    println!("Setup is complete.");
    Ok(())
}

/// The file name of this program. A path in the split tunnel list with this
/// name and no file is left from a copy that was deleted or moved.
const PROGRAM: &str = "mullvad-relay-picker";

/// True if the path is a copy of this program, by its file name.
fn is_copy(path: &str) -> bool {
    Path::new(path).file_name().is_some_and(|n| n == PROGRAM)
}

/// The paths in `excluded` of copies of this program that are `gone`.
fn stale(excluded: &[String], gone: impl Fn(&str) -> bool) -> Vec<String> {
    excluded.iter().filter(|p| is_copy(p) && gone(p)).cloned().collect()
}

/// True only if the path surely does not exist. A path that this user may not
/// look at (an error) can be a copy that still runs: it is not gone.
fn surely_gone(path: &str) -> bool {
    matches!(Path::new(path).try_exists(), Ok(false))
}

/// macOS: remove the stale paths of this program (see `stale`) from the split tunnel list.
fn remove_stale(excluded: &[String]) -> Res<()> {
    for path in stale(excluded, surely_gone) {
        mullvad::include(&path)?;
        println!("Removed {path} from the Mullvad split tunnel list: that copy no longer exists.");
    }
    Ok(())
}

/// True if this user can replace the program at `exe`: write to the file, or
/// to any folder on its path up to `/`, or own one of them (the owner can give
/// itself the right to write). With a folder that the user can write to, they
/// can rename the folder below it and make the same path again. Only asks the
/// system (access(2), stat(2)): nothing opens the program to write, as macOS
/// kills a program that starts while a file handle can write to it. A sticky
/// folder that the user can write to (such as /private/tmp) counts too,
/// although only the owner of a folder in it can rename that folder: a false
/// alarm there is better than a missed one.
fn user_writable(exe: &Path) -> bool {
    // SAFETY: geteuid has no arguments and cannot fail.
    let me = unsafe { libc::geteuid() };
    exe.ancestors().any(|path| replaceable(path, me))
}

/// True if the user `uid` (this user) may write to the path, or owns it. The
/// owner of a path that it cannot look at (an error) counts as another user.
fn replaceable(path: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    can_write(path) || std::fs::metadata(path).is_ok_and(|m| m.uid() == uid)
}

/// access(2) with W_OK: true if this user may write to the path. A path that
/// cannot go to the system (a zero byte in it) counts as writable.
fn can_write(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(text) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return true;
    };
    // SAFETY: `text` is a C string that lives until the call returns.
    unsafe { libc::access(text.as_ptr(), libc::W_OK) == 0 }
}

/// The warning of `setup` for a program that this user can replace. Any
/// program at that path goes around the VPN.
fn writable_warning(exe: &str) -> String {
    let advice = if exe.contains(".app/Contents/MacOS/") {
        "macOS protects an app in /Applications from other programs only if the app is signed \
         with a Developer ID and notarized."
    } else {
        "Install it in a folder that root owns, with no folder above it that you can write to: \
         see \"The split tunnelling list\" in docs/setup.md."
    };
    format!(
        "Warning: you can write to {exe} or a folder above it, so any program of yours can put a \
         different program there, and that program goes around the VPN too. {advice}"
    )
}

/// Undo `setup`: the split tunnel list (macOS), then the device (with
/// `remove_device`). The program leaves the list first, so that the calls to
/// the Mullvad API go through the VPN with no tunnel of its own (see
/// `key::remove_device`): they work with a key that is no longer on the
/// account, or with only a key in ".new". If the device removal fails, run
/// uninstall again. `from_app`: the menu bar app runs this, so the advice is
/// for the app, and there is no last line "Uninstall is complete.": the app
/// gives its own.
fn uninstall(relays: &Relays, remove_device: bool, from_app: bool) -> Res<()> {
    let exe = exe()?;
    let others = if cfg!(target_os = "macos") {
        leave_split_tunnel_list(&exe)?
    } else {
        Vec::new()
    };
    // Before the device: its removal can fail.
    print_staying(&others, remove_device, from_app);
    if remove_device {
        println!("{}", key::remove_device(relays, &exe, Command::uninstall(from_app))?);
    } else if let Ok(key) = key::load() {
        let name = if key.name.is_empty() {
            String::new()
        } else {
            format!(" \"{}\"", key.name)
        };
        let how = if from_app {
            "remove it in the Mullvad app"
        } else {
            "remove it in the Mullvad app, or with uninstall --remove-device"
        };
        println!(
            "The device{name} of mullvad-relay-picker, which all its copies on this computer \
             share, stays on your Mullvad account: {how}."
        );
    }
    if from_app {
        return Ok(());
    }
    if cfg!(target_os = "macos") {
        println!("Uninstall is complete. Delete the program now: a later setup adds it back to the split tunnel list.");
    } else {
        println!("Uninstall is complete. Delete the program now.");
    }
    Ok(())
}

/// For `uninstall`: name the other copies of this program that stay in the
/// split tunnel list (`others`, see `staying`). With `remove_device` their key
/// goes too; without it they keep the same key. `from_app`: see `uninstall`.
fn print_staying(others: &[String], remove_device: bool, from_app: bool) {
    if others.is_empty() {
        return;
    }
    let key = if remove_device {
        ""
    } else {
        ", and they use the same key"
    };
    let how = if from_app {
        "Remove them in the split tunneling settings of the Mullvad app."
    } else {
        "Run uninstall with each of them."
    };
    println!(
        "These copies stay in the Mullvad split tunnel list, so they still go around the \
         VPN{key}: {}. {how}",
        others.join(", ")
    );
}

/// macOS, for `uninstall`: remove `exe` and the stale copies from the split
/// tunnel list. Returns the other copies, which stay in it (see `staying`).
fn leave_split_tunnel_list(exe: &str) -> Res<Vec<String>> {
    let excluded = mullvad::excluded_paths()?;
    if excluded.iter().any(|p| p == exe) {
        mullvad::include(exe)?;
        println!("Removed {exe} from the Mullvad split tunnel list.");
    } else {
        println!("{exe} was not in the Mullvad split tunnel list.");
    }
    remove_stale(&excluded)?;
    Ok(staying(&excluded, exe, surely_gone))
}

/// The paths in `excluded` of the other copies of this program (not `exe`)
/// that are not `gone`: `uninstall` leaves them in the list.
fn staying(excluded: &[String], exe: &str, gone: impl Fn(&str) -> bool) -> Vec<String> {
    excluded
        .iter()
        .filter(|p| is_copy(p) && *p != exe && !gone(p))
        .cloned()
        .collect()
}

/// The test loop and the history page in one process.
fn run_both(live: &relays::Live, args: &RunArgs) -> Res<()> {
    if args.with_parent {
        stop_with_parent();
    }
    // The port is taken first: if a different process has it, this is an error at the start.
    let listener = ui::listen(args.port)?;
    let countries = &args.countries;
    std::thread::scope(|scope| {
        scope.spawn(|| ui::serve(listener, live, countries));
        // The loop returns only with an error from its start, for example no key.
        // The page has no end, so the process stops here.
        if let Err(e) = watch(
            live,
            Duration::from_secs(args.interval),
            countries.clone(),
            args.dry_run,
        ) {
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
    let Some(hostname) = mullvad::connected_relay()? else {
        return Ok(());
    };
    if cfg!(target_os = "linux") {
        mullvad::exclude_process(std::process::id())?;
    } else if !mullvad::is_excluded(&exe()?)? {
        return Err(
            "Mullvad is connected and this program is not in its split tunnel list; run: mullvad-relay-picker setup"
                .into(),
        );
    }
    if mullvad::exits_through_mullvad(&hostname)? {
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

/// The relays that `scan` and `watch` can select, and a name for them. These are
/// the relays in `locations`, or with no locations, the relays in the country set
/// in Mullvad, or in the locations given to an earlier `scan`. The provider and ownership settings of Mullvad apply too. Thus a
/// change of relay never leaves the country of the user without their consent.
/// A large pool is pinged in part: see `ping_set`.
fn pool<'a>(vpn: &dyn Vpn, relays: &'a Relays, locations: &[String]) -> Res<(Vec<&'a Relay>, String)> {
    pool_from(relays, locations, &vpn.constraints()?)
}

/// The relays of `pool` to ping, and to select from. A pool of up to
/// `NEAR_RELAYS` relays is all of them. A larger pool, for example with Mullvad
/// set to any location, first gets the scout ping: one relay of each city (see
/// `Relays::scouts`). The city of the fastest scout is the center, and the
/// relays are those of the cities nearest to it, at least `NEAR_RELAYS` (see
/// `Relays::near`), and the relays for which `keep` is true: those with a
/// recent result (see `RECENT`), and the current relay. Thus the center follows
/// the user, also to a different continent. Returns the relays and the center
/// (`None` for a small pool), or `None` if too few of the scouts answered
/// (see `healthy`): with few answers, the fastest scout can be on a
/// different continent. `ping`: see `by_ping`.
fn ping_set<'a>(
    relays: &Relays,
    pool: Vec<&'a Relay>,
    keep: &dyn Fn(&str) -> bool,
    ping: &dyn Fn(&[&'a Relay]) -> Vec<&'a Relay>,
) -> Option<(Vec<&'a Relay>, Option<&'a Relay>)> {
    if pool.len() <= NEAR_RELAYS {
        return Some((pool, None));
    }
    let scouts = Relays::scouts(&pool, keep);
    let answered = ping(&scouts);
    if !healthy(answered.len(), scouts.len()) {
        return None;
    }
    let center = *answered.first()?;
    Some((relays.near(pool, center, NEAR_RELAYS, keep), Some(center)))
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

/// The relays to keep in the part of a large pool that is pinged: see `ping_set`.
/// `current`: the relay that Mullvad has.
fn keep_set(history: &dyn History, current: Option<&str>) -> HashSet<String> {
    let since = SystemTime::now()
        .checked_sub(RECENT)
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    let mut keep = history.tested_since(since);
    keep.extend(current.map(str::to_owned));
    keep
}

/// The text of the log for the relays of `ping_set`. `name`: the name of the pool.
fn ping_set_name(relays: &Relays, center: Option<&Relay>, name: &str) -> String {
    match center {
        None => name.to_owned(),
        Some(center) => format!(
            "{name}; of these, the relays of the cities nearest to {} (the city of the fastest \
             scout), {NEAR_RELAYS} or a few more, the relays with a test in the last {} days, and \
             the current relay",
            relays.city(&center.hostname),
            RECENT.as_secs() / 86400
        ),
    }
}

/// The advice after tests with no handshake.
const KEY_HINT: &str = "if no relay gives a handshake, the key of this program may be blocked or \
                        removed from the Mullvad account: see \"When no relay answers your key\" in docs/setup.md";

fn pool_from<'a>(
    relays: &'a Relays,
    locations: &[String],
    constraints: &mullvad::Constraints,
) -> Res<(Vec<&'a Relay>, String)> {
    use mullvad::Location;
    // The locations of the setting in Mullvad. Those given to an earlier scan
    // that have no relay now are left out, as `split_locations` does for
    // `--countries`, unless none of them has one: then `matching` names them.
    let from_mullvad: Vec<String> = match &constraints.location {
        Location::Country(country) | Location::Lost(country) => vec![country.clone()],
        Location::Chosen(chosen) => match split_locations(relays, chosen) {
            (kept, _) if kept.is_empty() => chosen.clone(),
            (kept, _) => kept,
        },
        _ => Vec::new(),
    };
    let (filters, name) = match &constraints.location {
        _ if !locations.is_empty() => (locations, locations.join(", ")),
        Location::Country(country) => (&from_mullvad[..], format!("{country}, the country set in Mullvad")),
        // An earlier version of this program set a relay, and the setting from
        // before is not known. The pool is the country of that relay: a change
        // never goes to a country where the VPN did not exit at the update.
        Location::Lost(country) => (
            &from_mullvad[..],
            format!("{country}, the country of the relay of an earlier version: the location setting from before is not known"),
        ),
        Location::Any => (
            &from_mullvad[..],
            "all countries: Mullvad is set to any location".to_owned(),
        ),
        Location::Chosen(_) => (
            &from_mullvad[..],
            format!("{}, given to scan", from_mullvad.join(", ")),
        ),
        // A custom list, or a format of `mullvad relay get` that this program
        // can't read, and since it can't tell which, the error gives both along
        // with the installed Mullvad version.
        Location::Unknown(location) => return Err(mullvad::Unreadable::Location(location.clone()).into()),
    };
    let pool: Vec<&Relay> = relays
        .matching(filters)?
        .into_iter()
        .filter(|r| constraints.providers.as_ref().is_none_or(|p| p.contains(&r.provider)))
        .filter(|r| constraints.owned.is_none_or(|owned| r.owned == owned))
        .collect();
    if pool.is_empty() {
        return Err(format!("no relay in {name} has the provider and ownership set in Mullvad").into());
    }
    Ok((pool, name))
}

/// In pools with fewer relays than this, one answer is enough for the network
/// check: there, one relay that drops the ping is already half of them.
const MIN_CHECKED_POOL: usize = 4;

/// The network check of a ping: at least half of the pool answered.
/// In a small pool, at least one relay. See `MIN_CHECKED_POOL`.
fn healthy(answered: usize, pool: usize) -> bool {
    answered > 0 && (pool < MIN_CHECKED_POOL || answered * 2 >= pool)
}

/// What failed in a ping that too few answered, in words: none answered when
/// one answer was the rule (`one_is_enough`, see `healthy`), otherwise less
/// than half. `what`: "relays" or "scouts".
fn too_few(one_is_enough: bool, what: &str) -> String {
    if one_is_enough {
        format!("none of the {what} answered the ping")
    } else {
        format!("less than half of the {what} answered the ping")
    }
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
fn scan(relays: &Relays, args: &ScanArgs) -> Res<()> {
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
fn find_best(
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
fn use_relay(world: World, hostname: &str, chosen: &[String], by: &str, dry_run: bool) -> Res<bool> {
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
fn use_from_menu(relays: &Relays, hostname: &str) -> Res<()> {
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
fn watch(live: &relays::Live, interval: Duration, countries: Vec<String>, dry_run: bool) -> Res<()> {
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

/// The locations of `locations` that have an active relay in `relays`, and the
/// others. `watch` and the history page keep `--countries` as given and split
/// them against each new relay list, so that a country whose last relay Mullvad
/// removes leaves the pool while the rest stay, and comes back once it has a
/// relay again; a country the menu bar app saved before it lost its relays is
/// kept the same way. With none left, the pool is the location set in Mullvad.
fn split_locations(relays: &Relays, locations: &[String]) -> (Vec<String>, Vec<String>) {
    locations
        .iter()
        .cloned()
        .partition(|l| relays.matching(std::slice::from_ref(l)).is_ok())
}

/// The log line for the locations of `--countries` that have no active relay,
/// `missing`, with `kept` the others. A place that Mullvad's file still lists
/// has only lost its relays for now, so the line says so, while one it doesn't
/// list reads as matching nothing, and not as a typo: the file lists only the
/// places that have a relay, active or not, so a country whose relays Mullvad
/// removed is missing from it as well.
fn missing_line(relays: &Relays, missing: &[String], kept: &[String]) -> String {
    let (empty, unknown): (Vec<&String>, Vec<&String>) = missing.iter().partition(|l| relays.knows(l));
    let mut why = Vec::new();
    if !empty.is_empty() {
        why.push(format!("no active relay in {} for now", join(&empty)));
    }
    if !unknown.is_empty() {
        why.push(format!("nothing in Mullvad's relay list matches {}", join(&unknown)));
    }
    let rest = if kept.is_empty() {
        "the location set in Mullvad".to_owned()
    } else {
        kept.join(", ")
    };
    format!("{}, so the pool is {rest}", why.join("; "))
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

fn join(locations: &[&String]) -> String {
    locations.iter().map(|l| l.as_str()).collect::<Vec<_>>().join(", ")
}

fn log(text: String) {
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

    fn constraints(country: Option<&str>, providers: Option<&[&str]>, owned: Option<bool>) -> mullvad::Constraints {
        mullvad::Constraints {
            location: country.map_or(mullvad::Location::Any, |c| mullvad::Location::Country(c.to_owned())),
            providers: providers.map(|p| p.iter().map(|s| s.to_string()).collect()),
            owned,
        }
    }

    fn pool_names(locations: &[&str], c: &mullvad::Constraints) -> Res<Vec<String>> {
        let relays = relays::example();
        let locations: Vec<String> = locations.iter().map(|s| s.to_string()).collect();
        let (pool, _) = pool_from(&relays, &locations, c)?;
        Ok(pool.iter().map(|r| r.hostname.clone()).collect())
    }

    #[test]
    fn pool_is_the_country_set_in_mullvad_by_default() {
        let se = constraints(Some("se"), None, None);
        assert_eq!(pool_names(&[], &se).unwrap(), ["se-got-wg-001", "se-sto-wg-001"]);
        // Mullvad set to any location: all relays.
        assert_eq!(pool_names(&[], &constraints(None, None, None)).unwrap().len(), 3);
    }

    #[test]
    fn pool_has_the_countries_that_the_user_gives() {
        let se = constraints(Some("se"), None, None);
        assert_eq!(pool_names(&["de"], &se).unwrap(), ["de-fra-wg-001"]);
        assert_eq!(pool_names(&["se", "de"], &se).unwrap().len(), 3);
        assert_eq!(pool_names(&["all"], &se).unwrap().len(), 3);
        assert!(pool_names(&["xx"], &se).is_err());
    }

    #[test]
    fn pool_has_the_provider_and_ownership_set_in_mullvad() {
        let b = constraints(None, Some(&["b"]), None);
        assert_eq!(pool_names(&[], &b).unwrap(), ["se-sto-wg-001", "de-fra-wg-001"]);
        let owned = constraints(Some("se"), None, Some(true));
        assert_eq!(pool_names(&[], &owned).unwrap(), ["se-sto-wg-001"]);
        let rented = constraints(None, Some(&["b"]), Some(false));
        assert_eq!(pool_names(&[], &rented).unwrap(), ["de-fra-wg-001"]);
        // No relay left: an error, not an empty pool.
        let none = constraints(Some("de"), None, Some(true));
        assert!(pool_names(&[], &none).is_err());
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
    fn unknown_mullvad_location_needs_the_countries_of_the_user() {
        let list = mullvad::Constraints {
            location: mullvad::Location::Unknown("custom list fast".into()),
            providers: None,
            owned: None,
        };
        // An `Unreadable::Location`, so that `watch` can compare it with
        // `mullvad::error_key` without running `mullvad --version` at each step.
        let e = pool_names(&[], &list).unwrap_err();
        assert!(
            matches!(e.downcast_ref::<mullvad::Unreadable>(), Some(mullvad::Unreadable::Location(l)) if l == "custom list fast"),
            "{e:?}"
        );
        assert_eq!(pool_names(&["de"], &list).unwrap(), ["de-fra-wg-001"]);
    }

    #[test]
    fn locations_given_to_scan_are_the_pool_after_it() {
        let chosen = mullvad::Constraints {
            location: mullvad::Location::Chosen(vec!["de".into()]),
            providers: None,
            owned: None,
        };
        assert_eq!(pool_names(&[], &chosen).unwrap(), ["de-fra-wg-001"]);
        // --countries counts before them.
        assert_eq!(pool_names(&["se"], &chosen).unwrap().len(), 2);
        // One with no relay now is left out, but with none left the pool is an error.
        let chosen = |l: &[&str]| mullvad::Constraints {
            location: mullvad::Location::Chosen(l.iter().map(|s| s.to_string()).collect()),
            providers: None,
            owned: None,
        };
        assert_eq!(pool_names(&[], &chosen(&["ee", "de"])).unwrap(), ["de-fra-wg-001"]);
        let relays = relays::example();
        assert_eq!(
            pool_from(&relays, &[], &chosen(&["ee", "de"])).unwrap().1,
            "de, given to scan"
        );
        assert!(pool_names(&[], &chosen(&["ee"])).is_err());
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
    fn relay_of_an_earlier_version_gives_the_pool_its_country() {
        let lost = mullvad::Constraints {
            location: mullvad::Location::Lost("se".into()),
            providers: None,
            owned: None,
        };
        assert_eq!(pool_names(&[], &lost).unwrap(), ["se-got-wg-001", "se-sto-wg-001"]);
        assert_eq!(pool_names(&["all"], &lost).unwrap().len(), 3);
    }

    /// 75 relays in four cities: 30 in Gothenburg, 15 in Stockholm, 20 in New
    /// York and 10 in Chicago.
    fn far_apart() -> Relays {
        relays::cities(&[
            ("se-got", 57.7, 11.9, 30),
            ("se-sto", 59.3, 18.0, 15),
            ("us-nyc", 40.7, -74.0, 20),
            ("us-chi", 41.9, -87.6, 10),
        ])
    }

    /// A ping in which the relays of `fast_first` (city codes) answer, in that
    /// order, and the relays of the other cities do not.
    fn fake_ping<'a>(fast_first: &'a [&'a str]) -> impl Fn(&[&'a Relay]) -> Vec<&'a Relay> + 'a {
        move |pool: &[&'a Relay]| {
            let rank = |r: &Relay| fast_first.iter().position(|c| *c == r.location);
            let mut reached: Vec<&'a Relay> = pool.iter().copied().filter(|r| rank(r).is_some()).collect();
            reached.sort_by_key(|r| rank(r));
            reached
        }
    }

    /// A ping in which all relays answer, in the order given. Each list of
    /// hostnames that it pings goes to `pinged`.
    fn recording<'a>(pinged: &'a std::cell::RefCell<Vec<Vec<String>>>) -> impl Fn(&[&'a Relay]) -> Vec<&'a Relay> + 'a {
        move |pool: &[&'a Relay]| {
            pinged
                .borrow_mut()
                .push(pool.iter().map(|r| r.hostname.clone()).collect());
            pool.to_vec()
        }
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

    fn count_in(set: &[&Relay], location: &str) -> usize {
        set.iter().filter(|r| r.location == location).count()
    }

    #[test]
    fn a_large_pool_is_pinged_near_the_fastest_scout() {
        let relays = far_apart();
        let pool = relays.matching(&[]).unwrap();
        assert!(pool.len() > NEAR_RELAYS);
        let keep = |h: &str| h == "se-sto-wg-007" || h == "se-got-wg-030";
        // The user is in New York: the scout there is the fastest.
        let ping = fake_ping(&["us-nyc", "us-chi", "se-got"]);
        let (set, center) = ping_set(&relays, pool.clone(), &keep, &ping).unwrap();
        assert_eq!(center.unwrap().location, "us-nyc");
        // New York and Chicago (30), then Gothenburg, the nearest of the rest:
        // all of it, so 60 relays. Of Stockholm, the relay to keep only.
        assert_eq!(count_in(&set, "us-nyc"), 20);
        assert_eq!(count_in(&set, "us-chi"), 10);
        assert_eq!(count_in(&set, "se-got"), 30);
        assert_eq!(count_in(&set, "se-sto"), 1);
        assert_eq!(set.len(), 61);

        // The same user in Gothenburg: the center follows the fastest scout.
        // Gothenburg and Stockholm (45), then all of New York, the nearer of the two US cities.
        let ping = fake_ping(&["se-got", "se-sto", "us-nyc"]);
        let (set, center) = ping_set(&relays, pool, &keep, &ping).unwrap();
        assert_eq!(center.unwrap().location, "se-got");
        assert_eq!((count_in(&set, "se-got"), count_in(&set, "se-sto")), (30, 15));
        assert_eq!((count_in(&set, "us-nyc"), count_in(&set, "us-chi")), (20, 0));
    }

    #[test]
    fn the_scout_ping_has_one_relay_of_each_city() {
        let relays = far_apart();
        let pool = relays.matching(&[]).unwrap();
        let pinged = std::cell::RefCell::new(Vec::new());
        let keep = |h: &str| h == "us-chi-wg-004";
        ping_set(&relays, pool, &keep, &recording(&pinged)).unwrap();
        assert_eq!(
            pinged.borrow()[0],
            ["se-got-wg-001", "se-sto-wg-001", "us-chi-wg-004", "us-nyc-wg-001"]
        );
    }

    #[test]
    fn less_than_half_of_the_scouts_is_no_set() {
        let relays = far_apart();
        let none = |_: &str| false;
        let pool = || relays.matching(&[]).unwrap();
        assert!(ping_set(&relays, pool(), &none, &fake_ping(&[])).is_none());
        // One of four scouts answers, after a drop: its city can be far from the user.
        assert!(ping_set(&relays, pool(), &none, &fake_ping(&["se-got"])).is_none());
        let (_, center) = ping_set(&relays, pool(), &none, &fake_ping(&["us-nyc", "se-got"])).unwrap();
        assert_eq!(center.unwrap().location, "us-nyc");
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
    fn a_small_pool_is_pinged_whole_with_no_scout() {
        let relays = far_apart();
        let pool = relays.matching(&["us".into()]).unwrap();
        assert_eq!(pool.len(), 30);
        let no_scout = |_: &[&Relay]| -> Vec<&Relay> { panic!("a small pool has no scout ping") };
        let (set, center) = ping_set(&relays, pool, &|_| false, &no_scout).unwrap();
        assert_eq!((set.len(), center.map(|r| r.hostname.as_str())), (30, None));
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
    fn small_pool_needs_one_answer() {
        assert!(healthy(1, 1));
        assert!(healthy(1, 3));
        // No answer at all is never healthy: the order would be empty for an hour.
        assert!(!healthy(0, 1));
        assert!(!healthy(0, 3));
        assert!(healthy(2, 4));
        assert!(!healthy(1, 4));
        assert!(!healthy(0, 10));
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

    #[test]
    fn locations_with_no_relay_are_left_out() {
        let relays = relays::example();
        let given = |l: &[&str]| split_locations(&relays, &l.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(given(&["se", "xx"]), (vec!["se".into()], vec!["xx".into()]));
        assert_eq!(given(&["xx"]).0, Vec::<String>::new());
        assert_eq!(given(&["all"]).0, ["all"]);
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
    fn a_location_that_mullvad_does_not_list_matches_nothing() {
        let relays = relays::example();
        assert_eq!(
            missing_line(&relays, &["xx".into()], &[]),
            "nothing in Mullvad's relay list matches xx, so the pool is the location set in Mullvad"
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

    #[test]
    fn setup_with_no_new_key_asks_first_where_setup_would_make_a_key() {
        // Plain setup: a key only if none loads.
        assert_eq!(key_step(false, false, false), KeyStep::Create);
        assert_eq!(key_step(false, false, true), KeyStep::Recover);
        assert_eq!(key_step(true, false, true), KeyStep::Create);
        // The app: no key that loads gives the exit code, a key the normal setup.
        assert_eq!(key_step(false, true, false), KeyStep::AskFirst);
        assert_eq!(key_step(false, true, true), KeyStep::Recover);
        assert_ne!(ASK_FIRST, 1, "1 is any other error");
    }

    #[test]
    fn stale_paths_are_copies_of_this_program_that_are_gone() {
        let excluded = [
            "/Applications/MullvadRelayPicker.app/Contents/MacOS/mullvad-relay-picker".to_owned(),
            "/old/target/release/mullvad-relay-picker".to_owned(),
            "/old/other-program".to_owned(),
        ];
        let gone = |p: &str| !p.starts_with("/Applications/");
        assert_eq!(stale(&excluded, gone), ["/old/target/release/mullvad-relay-picker"]);
        // Uninstall: the other copies that are there stay, and no other program is named.
        let (app, old) = (&excluded[0], &excluded[1]);
        assert_eq!(staying(&excluded, old, gone), [app.as_str()]);
        assert!(staying(&excluded, app, gone).is_empty(), "the old copy is gone");
        assert_eq!(staying(&excluded, app, |_| false), [old.as_str()]);
        // Only a path that surely does not exist is gone.
        assert!(surely_gone("/no/such/folder/mullvad-relay-picker"));
        assert!(!surely_gone("/bin/sh"));
    }

    #[test]
    fn a_program_that_this_user_can_replace_is_writable() {
        let dir = std::env::temp_dir().join(format!("mullvad-relay-picker-writable-{}", std::process::id()));
        let folder = dir.join("bin");
        std::fs::create_dir_all(&folder).unwrap();
        let program = folder.join(PROGRAM);
        std::fs::write(&program, "x").unwrap();
        assert!(user_writable(&program));
        // The file and its folder are read-only, but the folder above is not:
        // the user can rename the folder and make the path again.
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path, mode| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
        mode(&program, 0o555).unwrap();
        mode(&folder, 0o555).unwrap();
        assert!(user_writable(&program));
        // With no right to write, the owner can still give it to itself.
        // SAFETY: geteuid has no arguments and cannot fail.
        let me = unsafe { libc::geteuid() };
        if me != 0 {
            for path in [&program, &folder] {
                assert!(!can_write(path) && replaceable(path, me), "{}", path.display());
            }
            assert!(!replaceable(Path::new("/"), me), "root owns /");
        }
        mode(&folder, 0o755).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        // A system program in folders that root owns (not as root).
        // SAFETY: getuid has no arguments and cannot fail.
        if unsafe { libc::getuid() } != 0 {
            assert!(!user_writable(Path::new("/bin/sh")));
        }
    }

    #[test]
    fn the_warning_for_the_app_names_what_macos_protects() {
        let app = writable_warning("/Applications/MullvadRelayPicker.app/Contents/MacOS/mullvad-relay-picker");
        assert!(app.contains("Developer ID") && app.contains("notarized"), "{app}");
        let program = writable_warning("/Users/me/.cargo/bin/mullvad-relay-picker");
        assert!(program.contains("a folder that root owns"), "{program}");
    }
}

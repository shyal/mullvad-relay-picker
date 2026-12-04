//! The command line: each command calls into the module that does its job.

mod error;
mod flaky;
mod install;
mod key;
mod measure;
mod mullvad;
mod outside;
mod ping;
mod pool;
mod recheck;
mod relays;
mod scan;
mod store;
mod table;
mod tunnel;
mod ui;
mod watch;
mod world;

use clap::{Parser, Subcommand};
use scan::ScanArgs;
use std::time::Duration;

pub type Res<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(about = "Find the fastest Mullvad relay and select it")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// One time: add a WireGuard key to your Mullvad account and let this program go around the VPN
    Setup {
        /// Replace the key of this program with a new one
        #[arg(long)]
        new_key: bool,
        /// The menu bar app runs this first: with no key, add no device but exit
        /// with `ASK_FIRST` (see `install::key_step`), so that the app can ask the user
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
        Cmd::Setup { new_key, no_new_key } => install::setup(&live.current(), new_key, no_new_key)?,
        Cmd::Scan(args) => scan::scan(&live.current(), &args)?,
        Cmd::Test => scan::test(&live.current())?,
        Cmd::List => table::list(&live.current()),
        Cmd::Ui { port, countries } => {
            let relays = live.current();
            let (kept, missing) = pool::split_locations(&relays, &countries);
            if !missing.is_empty() {
                watch::log(pool::missing_line(&relays, &missing, &kept));
            }
            drop(relays);
            ui::serve(ui::listen(port)?, &live, &countries)
        }
        Cmd::Watch {
            interval,
            countries,
            dry_run,
        } => watch::watch(&live, Duration::from_secs(interval), countries, dry_run)?,
        Cmd::Run(args) => run_both(&live, &args)?,
        Cmd::Use { relay } => scan::use_from_menu(&live.current(), &relay)?,
        Cmd::Uninstall {
            remove_device,
            from_app,
        } => install::uninstall(&live.current(), remove_device, from_app)?,
        Cmd::FillData => unreachable!("answered before the relay list is read"),
    }
    Ok(())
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
        if let Err(e) = watch::watch(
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

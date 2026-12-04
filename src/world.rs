//! What `watch` and `scan` need from outside this program: Mullvad (`Vpn`), the
//! ping and the tests through a tunnel (`Tester`), and the history files and
//! the log (`History`). The real versions below call `mullvad`, `ping`,
//! `tunnel` and `store`, while the tests in `watch` give their own, so that the
//! decisions to test, to switch and to scan run with no network and no Mullvad
//! app, the same way `key::Api` lets the key tests give their own replies.

use crate::key::Key;
use crate::measure::{self, Sample};
use crate::mullvad;
use crate::relays::Relay;
use crate::store;
use crate::tunnel::{self, Tunnel};
use crate::Res;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Arc;

/// The parts of Mullvad that `watch` and `scan` read and change.
pub trait Vpn {
    /// See `mullvad::state`.
    fn state(&self) -> Res<mullvad::State>;
    /// The relay set in Mullvad, `None` if the setting is a country, a city or
    /// any location. See `mullvad::selected_relay`.
    fn selected_relay(&self) -> Res<Option<String>>;
    /// See `mullvad::saved`.
    fn saved(&self) -> Option<(String, String)>;
    /// See `mullvad::constraints`.
    fn constraints(&self) -> Res<mullvad::Constraints>;
    /// Set the relay. See `mullvad::select`.
    fn select(&self, hostname: &str, chosen: &[String]) -> Res<()>;
    /// See `mullvad::keep`.
    fn keep(&self, hostname: &str, chosen: &[String]) -> Res<()>;
    /// That the test tunnels go around Mullvad's own. See `check_path`.
    fn check_path(&self) -> Res<()>;
}

/// The measurements: the ping, which uses no key, and the small and full tests,
/// each in a tunnel of its own.
pub trait Tester {
    /// The relays of `relays` that answer a ping, fastest first.
    fn ping<'a>(&self, relays: &[&'a Relay]) -> Vec<&'a Relay>;
    /// The small test of `relay`: DNS plus idle round trip, in ms. `None` if
    /// there is no handshake. `dns`: see `Relays::dns`.
    fn light(&self, relay: &Relay, dns: Ipv4Addr) -> Option<f64>;
    /// The full test of `relay`, or the error of a tunnel that couldn't open.
    /// `usual`: see `store::usual_mbps`.
    fn full(&self, relay: &Relay, dns: Ipv4Addr, usual: Option<f64>) -> Res<Sample>;
    /// The full test of the line without the VPN. See `measure::direct`.
    fn direct(&self) -> Sample;
}

/// What `watch` and `scan` write down: the full tests and the events in the
/// history files, and the lines of the log of `watch`, and what they read back.
pub trait History {
    /// See `store::append`.
    fn append(&self, sample: &Sample) -> Res<()>;
    /// See `store::event`.
    fn event(&self, relay: &str, event: store::Event);
    /// See `store::usual_mbps`.
    fn usual_mbps(&self, relay: &str) -> Option<f64>;
    /// See `store::tested_since`.
    fn tested_since(&self, since: u64) -> HashSet<String>;
    /// One line in the log of `watch`, after the time.
    fn log(&self, line: String);
}

/// The three of them, as `watch` and `scan` take them.
#[derive(Clone, Copy)]
pub struct World<'a> {
    pub vpn: &'a dyn Vpn,
    pub tester: &'a dyn Tester,
    pub history: &'a dyn History,
}

/// The Mullvad app, through its command line.
pub struct Mullvad;

impl Vpn for Mullvad {
    fn state(&self) -> Res<mullvad::State> {
        mullvad::state()
    }

    fn selected_relay(&self) -> Res<Option<String>> {
        mullvad::selected_relay()
    }

    fn saved(&self) -> Option<(String, String)> {
        mullvad::saved()
    }

    fn constraints(&self) -> Res<mullvad::Constraints> {
        mullvad::constraints()
    }

    fn select(&self, hostname: &str, chosen: &[String]) -> Res<()> {
        mullvad::select(hostname, chosen)
    }

    fn keep(&self, hostname: &str, chosen: &[String]) -> Res<()> {
        mullvad::keep(hostname, chosen)
    }

    fn check_path(&self) -> Res<()> {
        crate::install::check_path()
    }
}

/// The real tests, with the key of this program.
pub struct Tunnels {
    pub key: Key,
    pub tls: Arc<rustls::ClientConfig>,
}

impl Tunnels {
    pub fn new(key: Key) -> Tunnels {
        Tunnels {
            key,
            tls: tunnel::tls_config(),
        }
    }
}

impl Tester for Tunnels {
    fn ping<'a>(&self, relays: &[&'a Relay]) -> Vec<&'a Relay> {
        crate::pool::by_ping(relays)
    }

    fn light(&self, relay: &Relay, dns: Ipv4Addr) -> Option<f64> {
        let _alone = tunnel::alone();
        Tunnel::open(&self.key, relay, dns)
            .ok()
            .map(|mut tunnel| tunnel.light())
    }

    fn full(&self, relay: &Relay, dns: Ipv4Addr, usual: Option<f64>) -> Res<Sample> {
        let _alone = tunnel::alone();
        Ok(Tunnel::open(&self.key, relay, dns)?.sample(&relay.hostname, &self.tls, usual))
    }

    fn direct(&self) -> Sample {
        measure::direct()
    }
}

/// The history files in `store::dir`, and the log on the standard output.
pub struct Store;

impl History for Store {
    fn append(&self, sample: &Sample) -> Res<()> {
        store::append(sample)
    }

    fn event(&self, relay: &str, event: store::Event) {
        store::event(relay, event);
    }

    fn usual_mbps(&self, relay: &str) -> Option<f64> {
        store::usual_mbps(relay)
    }

    fn tested_since(&self, since: u64) -> HashSet<String> {
        store::tested_since(since)
    }

    fn log(&self, line: String) {
        crate::watch::log(line);
    }
}

//! The check behind "Tell me when Mullvad works again" in the menu bar app,
//! which waits, with Mullvad off, for a tunnel through Mullvad to carry
//! traffic again: the app asks `/recheck.json` every 5 minutes (see `ui`).
//!
//! The check opens a tunnel of this program's own to the relay that Mullvad
//! would connect to, sends one request through it (the same `HEAD` to
//! `speed.cloudflare.com` that the app sends through the VPN), and asks
//! `api.mullvad.net` directly, as `outside` does. A handshake alone isn't
//! enough: on 4 December the relays answered handshakes while nothing got
//! through. The tunnel has this program's key, not the key of the Mullvad
//! app's device, so a pass shows that the relay and the way to it work, not
//! that the app's device does: the app's own check through the VPN (see
//! `outside`) confirms that after it reconnects.

use crate::key::{self, Key};
use crate::relays::{Relay, Relays};
use crate::tunnel::{self, Tunnel};
use crate::{mullvad, outside, store};
use serde_json::{json, Value};
use std::sync::Mutex;

/// A check runs at most once in this many seconds, and a request in between
/// gets the last result. The app asks every 5 minutes, so this only holds back
/// a second app or a script, and keeps the key to one test tunnel every few
/// minutes, well below the rate at which Mullvad blocks a key.
const CHECK_AGAIN: u64 = 4 * 60;

/// The host of the request through the tunnel, the same as the app's check
/// through the VPN (`probeURL` in the app).
const HOST: &str = "speed.cloudflare.com";

/// One check, and how it went.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Recheck {
    /// Unix time.
    pub at: u64,
    /// The relay of the tunnel, `None` if there was none to check.
    pub relay: Option<String>,
    /// `None` if the request through the tunnel got an answer, with any HTTP
    /// status, or else why not.
    pub tunnel: Option<String>,
    /// `None` if `api.mullvad.net` answered directly, or else why not.
    pub api: Option<String>,
}

impl Recheck {
    /// The tunnel carried the request and Mullvad's API answered.
    pub fn works(&self) -> bool {
        self.tunnel.is_none() && self.api.is_none()
    }

    pub fn json(&self) -> Value {
        json!({
            "at": self.at,
            "relay": self.relay,
            "works": self.works(),
            "tunnel": self.tunnel,
            "api": self.api,
        })
    }
}

/// The relay that Mullvad would connect to: the relay set in it, or, when
/// Mullvad is set to a country, a city or any location, the relay that this
/// program set last, as long as both are in Mullvad's list.
pub fn relay_to_check<'a>(relays: &'a Relays, setting: Option<&str>, last_change: Option<&str>) -> Option<&'a Relay> {
    setting.or(last_change).and_then(|hostname| relays.get(hostname))
}

/// True if `reply`, all that came back through the tunnel, is an HTTP reply,
/// whatever its status.
fn is_reply(reply: &[u8]) -> bool {
    reply.starts_with(b"HTTP/")
}

/// The request through a tunnel of this program's key to `relay`: `None` if it
/// got an answer, or else why not.
fn through(key: &Key, relay: &Relay, relays: &Relays) -> Option<String> {
    // Not while a test of `watch` has a tunnel open: two tunnels with the same
    // key at the same relay take each other's replies.
    let _alone = tunnel::alone();
    let mut tunnel = match Tunnel::open(key, relay, relays.dns) {
        Ok(tunnel) => tunnel,
        Err(e) => return Some(e.to_string()),
    };
    let request = format!("HEAD / HTTP/1.0\r\nHost: {HOST}\r\nUser-Agent: curl/8\r\nAccept: */*\r\n\r\n");
    match tunnel.https(&tunnel::tls_config(), HOST, request.as_bytes()) {
        Ok(reply) if is_reply(&reply) => None,
        Ok(_) => Some(format!("no reply from {HOST} through the tunnel")),
        Err(e) => Some(e.to_string()),
    }
}

/// The last check.
static LAST: Mutex<Option<Recheck>> = Mutex::new(None);

/// True if `last` is recent enough at `now` to be the answer.
fn fresh(last: Option<&Recheck>, now: u64) -> bool {
    last.is_some_and(|l| now.saturating_sub(l.at) < CHECK_AGAIN)
}

/// A check, or the last one if it's less than `CHECK_AGAIN` old. A second
/// request meanwhile waits for it rather than starting its own. Each new check
/// goes in the history as a `recheck` event (see `store::Event::Recheck`) and
/// in the log.
pub fn recheck(relays: &Relays) -> Recheck {
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if fresh(last.as_ref(), store::now()) {
        return last.clone().expect("a fresh check is there");
    }
    let setting = mullvad::selected_relay().ok().flatten();
    let relay = relay_to_check(relays, setting.as_deref(), store::last_change().as_deref());
    let (tunnel, (api, _)) = std::thread::scope(|scope| {
        let api = scope.spawn(outside::checks);
        let tunnel = match (relay, key::load()) {
            (None, _) => Some("Mullvad is set to a location, not a relay, and this program set none".to_owned()),
            (Some(_), Err(e)) => Some(e.to_string()),
            (Some(relay), Ok(key)) => through(&key, relay, relays),
        };
        (tunnel, api.join().expect("a check doesn't panic"))
    });
    let check = Recheck {
        at: store::now(),
        relay: relay.map(|r| r.hostname.clone()),
        tunnel,
        api: api.error,
    };
    let name = check.relay.as_deref().unwrap_or("-");
    store::event(
        name,
        store::Event::Recheck {
            works: check.works(),
            tunnel: check.tunnel.clone(),
            api: check.api.clone(),
        },
    );
    crate::watch::log(match (&check.tunnel, &check.api) {
        (None, None) => format!("works again? {name}: a request got through, and Mullvad's API answers"),
        (Some(e), _) => format!("works again? {name}: nothing gets through the tunnel ({e})"),
        (None, Some(e)) => format!("works again? {name}: the tunnel works, but Mullvad's API doesn't answer ({e})"),
    });
    *last = Some(check.clone());
    check
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relays;

    #[test]
    fn the_relay_is_mullvads_or_the_one_this_program_set_last() {
        let list = relays::example();
        let name = |setting, last| relay_to_check(&list, setting, last).map(|r| r.hostname.as_str());
        let (got, sto) = ("se-got-wg-001", "se-sto-wg-001");
        assert_eq!(name(Some(got), Some(sto)), Some(got));
        // Mullvad is set to a location: the relay this program set last.
        assert_eq!(name(None, Some(sto)), Some(sto));
        assert_eq!(name(None, None), None);
        // A relay that isn't in the list can't be checked.
        assert_eq!(name(Some("gone"), Some(sto)), None);
        assert_eq!(name(None, Some("gone")), None);
    }

    #[test]
    fn any_http_reply_counts() {
        assert!(is_reply(b"HTTP/1.1 200 OK\r\n\r\n"));
        assert!(is_reply(b"HTTP/1.1 403 Forbidden\r\n\r\n"));
        assert!(!is_reply(b""));
        assert!(!is_reply(b"garbage"));
    }

    #[test]
    fn a_check_is_reused_for_four_minutes() {
        let check = |at| Recheck {
            at,
            relay: Some("a".into()),
            tunnel: None,
            api: None,
        };
        assert!(!fresh(None, 1000));
        assert!(fresh(Some(&check(1000)), 1000));
        assert!(fresh(Some(&check(1000)), 1000 + CHECK_AGAIN - 1));
        assert!(!fresh(Some(&check(1000)), 1000 + CHECK_AGAIN));
    }

    #[test]
    fn it_works_only_if_the_tunnel_and_the_api_answer() {
        let check = |tunnel: Option<&str>, api: Option<&str>| Recheck {
            at: 1,
            relay: Some("a".into()),
            tunnel: tunnel.map(str::to_owned),
            api: api.map(str::to_owned),
        };
        assert!(check(None, None).works());
        assert!(!check(Some("no handshake"), None).works());
        assert!(!check(None, Some("timed out")).works());
        assert_eq!(
            check(Some("x"), None).json(),
            json!({"at": 1, "relay": "a", "works": false, "tunnel": "x", "api": null})
        );
    }
}

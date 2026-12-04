//! What the program can see of Mullvad from outside the VPN, for the menu bar
//! app's warning when Mullvad says it's connected but nothing gets through.
//!
//! The program is on the split tunnelling list, so its own traffic goes around
//! the VPN and can't tell whether the VPN carries anything. The menu bar app's
//! traffic goes through it, so the app makes that check itself, and asks
//! data.json for this side of the picture (`outside=1`, see `ui::data`):
//! whether relays answered the handshakes of `watch` lately, whether
//! `api.mullvad.net` answers directly, and whether the internet answers at all.
//! `diagnose` puts them together into the reason the menu gives.

use crate::store;
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::Duration;

/// The small tests of `watch` in this many seconds before now say whether the
/// relays answer handshakes. `watch` tests every two minutes, so that's about
/// seven tests, of the current relay and of others.
pub const HANDSHAKE_WINDOW: u64 = 15 * 60;

/// Each direct check gives up after this long.
const TIMEOUT: Duration = Duration::from_secs(5);

/// The direct checks run at most once in this many seconds, and a request in
/// between gets the last result. The app asks once a minute while its own
/// check fails, so this keeps it to one pair of requests a minute, however
/// often data.json is asked.
const CHECK_AGAIN: u64 = 50;

/// Mullvad's API, asked directly. It's a Mullvad address, as the relays are,
/// and the request carries nothing about the account: a `HEAD /`.
const API: &str = "https://api.mullvad.net/";

/// The internet, asked directly, by IP address so that a broken DNS doesn't
/// count as no internet. The same address as `mullvad::exits_through_mullvad`.
/// Some networks drop it while everything else works, so on its own it
/// doesn't mean there's no internet: see `diagnose`.
const INTERNET: &str = "https://1.1.1.1/cdn-cgi/trace";

/// What the small tests of `watch` showed of the relays' handshakes.
#[derive(Debug, PartialEq)]
pub struct Handshakes {
    /// The start of the window: `HANDSHAKE_WINDOW` before now.
    pub since: u64,
    /// The small tests in the window that got a handshake.
    pub answered: usize,
    /// The small tests in the window that didn't.
    pub no_answer: usize,
    /// The newest small test with a handshake, however old.
    pub newest_answer: Option<u64>,
}

/// The handshakes of the small tests in `events` (lines of events.jsonl), of
/// any relay, in the `HANDSHAKE_WINDOW` before `now`.
pub fn handshakes(events: &[Value], now: u64) -> Handshakes {
    let since = now.saturating_sub(HANDSHAKE_WINDOW);
    let mut seen = Handshakes {
        since,
        answered: 0,
        no_answer: 0,
        newest_answer: None,
    };
    for e in events {
        let Some(at) = e["at"].as_u64() else { continue };
        let answered = match e["kind"].as_str() {
            Some("light") => true,
            Some("no_answer") => false,
            _ => continue,
        };
        if answered {
            seen.newest_answer = seen.newest_answer.max(Some(at));
        }
        if at >= since {
            if answered {
                seen.answered += 1;
            } else {
                seen.no_answer += 1;
            }
        }
    }
    seen
}

/// One direct request, and how it went.
#[derive(Clone, Debug, PartialEq)]
pub struct Check {
    /// Unix time.
    pub at: u64,
    /// `None` if the server answered, with any HTTP status, or else why not.
    pub error: Option<String>,
}

impl Check {
    pub fn answered(&self) -> bool {
        self.error.is_none()
    }

    fn json(&self) -> Value {
        json!({"at": self.at, "answered": self.answered(), "error": self.error})
    }
}

/// A `HEAD` request to `url`, from this program, so around the VPN. It gives
/// up after `TIMEOUT` however far it got: ureq's own timeout doesn't cover the
/// DNS lookup, so the request runs on a thread of its own, which is left to
/// end by itself.
fn check(url: &'static str) -> Check {
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let agent = ureq::AgentBuilder::new().timeout(TIMEOUT).build();
        let _ = send.send(match agent.head(url).call() {
            Ok(_) | Err(ureq::Error::Status(..)) => None,
            Err(e) => Some(e.to_string()),
        });
    });
    let error = receive
        .recv_timeout(TIMEOUT)
        .unwrap_or_else(|_| Some(format!("timed out after {} seconds", TIMEOUT.as_secs())));
    Check {
        at: store::now(),
        error,
    }
}

/// The last direct checks of `api.mullvad.net` and of the internet.
static LAST: Mutex<Option<(Check, Check)>> = Mutex::new(None);

/// The direct checks of `api.mullvad.net` and of the internet, both at once,
/// or the last ones if they're less than `CHECK_AGAIN` old. A second request
/// meanwhile waits for these rather than starting its own.
pub fn checks() -> (Check, Check) {
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((api, internet)) = last.as_ref() {
        if store::now().saturating_sub(api.at) < CHECK_AGAIN {
            return (api.clone(), internet.clone());
        }
    }
    let both = std::thread::scope(|scope| {
        let api = scope.spawn(|| check(API));
        let internet = check(INTERNET);
        (api.join().expect("a check doesn't panic"), internet)
    });
    *last = Some(both.clone());
    both
}

/// Why nothing gets through the VPN, from what the program sees around it, if
/// the menu bar app's check through the VPN failed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Diagnosis {
    /// Nothing answers directly: not 1.1.1.1, not Mullvad's API, and no relay
    /// answered a handshake lately.
    NoInternet,
    /// `api.mullvad.net` doesn't answer, even directly, though 1.1.1.1 or a
    /// relay does: the problem is on Mullvad's side or on the way to it, not
    /// the key.
    MullvadApi,
    /// Mullvad's API answers, but the small tests had no handshake from any
    /// relay: the key of this program may be blocked (see `KEY_HINT` in main).
    Key,
    /// Relays answer handshakes and Mullvad's API answers directly, but
    /// nothing gets through the tunnel.
    Tunnel,
}

impl Diagnosis {
    pub fn name(self) -> &'static str {
        match self {
            Diagnosis::NoInternet => "no_internet",
            Diagnosis::MullvadApi => "mullvad_api",
            Diagnosis::Key => "key",
            Diagnosis::Tunnel => "tunnel",
        }
    }
}

/// The likeliest reason, the widest first: no internet explains a silent
/// Mullvad API, and a silent API (Mullvad's side, or the way to it) explains
/// relays that don't answer better than a blocked key does. `None` when
/// there's too little to tell: no direct checks yet, or no small test in the
/// window to go with them. Without small tests, a silent API and a silent
/// 1.1.1.1 could be no internet, or Mullvad's API on a network that drops
/// 1.1.1.1.
pub fn diagnose(handshakes: &Handshakes, api: Option<&Check>, internet: Option<&Check>) -> Option<Diagnosis> {
    let silent = |c: Option<&Check>| c.is_some_and(|c| !c.answered());
    let relays_silent = handshakes.answered == 0 && handshakes.no_answer > 0;
    if silent(api) {
        return if handshakes.answered > 0 || internet.is_some_and(Check::answered) {
            Some(Diagnosis::MullvadApi)
        } else {
            relays_silent.then_some(Diagnosis::NoInternet)
        };
    }
    if relays_silent {
        return Some(Diagnosis::Key);
    }
    (handshakes.answered > 0 && api.is_some_and(Check::answered)).then_some(Diagnosis::Tunnel)
}

/// `outside` in data.json: the handshakes, the direct checks if `checked`
/// (`null` otherwise), and the diagnosis.
pub fn json(handshakes: &Handshakes, checked: Option<&(Check, Check)>) -> Value {
    let (api, internet) = checked.map_or((None, None), |(a, i)| (Some(a), Some(i)));
    json!({
        "handshakes": {
            "since": handshakes.since,
            "answered": handshakes.answered,
            "no_answer": handshakes.no_answer,
            "newest_answer": handshakes.newest_answer,
        },
        "api": api.map(Check::json),
        "internet": internet.map(Check::json),
        "diagnosis": diagnose(handshakes, api, internet).map(Diagnosis::name),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(lines: &[&str]) -> Vec<Value> {
        lines.iter().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    #[test]
    fn handshakes_count_the_small_tests_of_the_window() {
        let now = 10_000;
        let seen = handshakes(
            &events(&[
                r#"{"at":1000,"relay":"a","kind":"light","ms":5}"#,
                // Before the window, which starts at 9100.
                r#"{"at":9000,"relay":"a","kind":"no_answer"}"#,
                r#"{"at":9100,"relay":"b","kind":"light","ms":6}"#,
                r#"{"at":9200,"relay":"b","kind":"no_answer"}"#,
                r#"{"at":9300,"relay":"b","kind":"change","from":"a","by":"watch"}"#,
                r#"{"at":9400,"relay":"b","kind":"day","ms":4,"tests":3,"no_answer":0}"#,
            ]),
            now,
        );
        assert_eq!(
            seen,
            Handshakes {
                since: now - HANDSHAKE_WINDOW,
                answered: 1,
                no_answer: 1,
                newest_answer: Some(9100),
            }
        );
        // Only tests before the window: none counted, but the newest answer stays.
        let old = handshakes(&events(&[r#"{"at":1000,"relay":"a","kind":"light","ms":5}"#]), now);
        assert_eq!((old.answered, old.no_answer, old.newest_answer), (0, 0, Some(1000)));
    }

    fn seen(answered: usize, no_answer: usize) -> Handshakes {
        Handshakes {
            since: 0,
            answered,
            no_answer,
            newest_answer: None,
        }
    }

    fn ok() -> Check {
        Check { at: 1, error: None }
    }

    fn down() -> Check {
        Check {
            at: 1,
            error: Some("timed out".to_owned()),
        }
    }

    #[test]
    fn diagnosis_takes_the_widest_reason_first() {
        use Diagnosis::*;
        // Relays answer, and so does the API: the tunnel, whatever 1.1.1.1 does,
        // since some networks drop it.
        assert_eq!(diagnose(&seen(3, 1), Some(&ok()), Some(&ok())), Some(Tunnel));
        assert_eq!(diagnose(&seen(3, 1), Some(&ok()), Some(&down())), Some(Tunnel));
        // No relay answers: the key, if the API and the internet answer.
        assert_eq!(diagnose(&seen(0, 4), Some(&ok()), Some(&ok())), Some(Key));
        assert_eq!(diagnose(&seen(0, 4), None, None), Some(Key));
        // The API doesn't answer directly: Mullvad's side, whatever the relays do.
        assert_eq!(diagnose(&seen(3, 0), Some(&down()), Some(&ok())), Some(MullvadApi));
        assert_eq!(diagnose(&seen(0, 4), Some(&down()), Some(&ok())), Some(MullvadApi));
        // Nothing answers at all.
        assert_eq!(diagnose(&seen(0, 4), Some(&down()), Some(&down())), Some(NoInternet));
        // The API answers directly, but no relay: the key.
        assert_eq!(diagnose(&seen(0, 4), Some(&ok()), Some(&down())), Some(Key));
        // A relay answers, so the internet works: Mullvad's API.
        assert_eq!(diagnose(&seen(1, 4), Some(&down()), Some(&down())), Some(MullvadApi));
        // Too little to tell: no direct checks yet, or no small test lately.
        assert_eq!(diagnose(&seen(3, 0), None, None), None);
        assert_eq!(diagnose(&seen(0, 0), Some(&ok()), Some(&ok())), None);
        assert_eq!(diagnose(&seen(0, 0), Some(&down()), Some(&down())), None);
        // With no small test, 1.1.1.1 still shows that the internet works.
        assert_eq!(diagnose(&seen(0, 0), Some(&down()), Some(&ok())), Some(MullvadApi));
    }

    #[test]
    fn json_has_the_checks_only_when_they_ran() {
        let without = json(&seen(2, 0), None);
        assert_eq!(without["api"], Value::Null);
        assert_eq!(without["diagnosis"], Value::Null);
        assert_eq!(without["handshakes"]["answered"], 2);
        let with = json(&seen(2, 0), Some(&(down(), ok())));
        assert_eq!(with["api"], json!({"at": 1, "answered": false, "error": "timed out"}));
        assert_eq!(with["internet"]["answered"], true);
        assert_eq!(with["diagnosis"], "mullvad_api");
    }
}

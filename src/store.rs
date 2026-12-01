//! The history, one JSON object per line, in ~/.local/share/mullvad-relay-picker/:
//! - samples.jsonl: each full test
//! - events.jsonl: each small test of `watch`, each relay with no handshake,
//!   each relay that was refused after a full test, and each relay change

use crate::measure::Sample;
use crate::Res;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn dir() -> Res<PathBuf> {
    Ok(PathBuf::from(std::env::var("HOME")?).join(".local/share/mullvad-relay-picker"))
}

fn path() -> Res<PathBuf> {
    Ok(dir()?.join("samples.jsonl"))
}

fn append_line(file: &str, line: String) -> Res<()> {
    let dir = dir()?;
    std::fs::create_dir_all(&dir)?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(file))?;
    writeln!(file, "{line}")?;
    Ok(())
}

pub fn append(sample: &Sample) -> Res<()> {
    append_line("samples.jsonl", serde_json::to_string(sample)?)
}

/// What happened to one relay, other than a full test.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    /// The small test of `watch`: DNS plus idle round trip.
    Light { ms: f64 },
    /// The relay gave no handshake.
    NoAnswer,
    /// The full test showed that the relay is not better than the current relay.
    Refused {
        score: f64,
        current: String,
        current_score: f64,
    },
    /// Mullvad changed to this relay.
    Change { from: Option<String>, by: String },
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct Record {
    /// Unix time.
    pub at: u64,
    pub relay: String,
    #[serde(flatten)]
    pub event: Event,
}

/// Add one event to the history. A write error must not stop a test, so it is only shown.
pub fn event(relay: &str, event: Event) {
    let at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let record = Record {
        at,
        relay: relay.to_owned(),
        event,
    };
    let result = serde_json::to_string(&record)
        .map_err(Into::into)
        .and_then(|l| append_line("events.jsonl", l));
    if let Err(e) = result {
        eprintln!("cannot save the event: {e}");
    }
}

/// The relay of the newest `Change` event: the relay that this program set last.
pub fn last_change() -> Option<String> {
    let text = std::fs::read_to_string(dir().ok()?.join("events.jsonl")).ok()?;
    text.lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<Record>(l).ok())
        .find(|r| matches!(r.event, Event::Change { .. }))
        .map(|r| r.relay)
}

/// The relays with a full test or a small test at or after `since` (Unix time).
pub fn tested_since(since: u64) -> HashSet<String> {
    let read = |file: &str| {
        dir()
            .and_then(|d| Ok(std::fs::read_to_string(d.join(file))?))
            .unwrap_or_default()
    };
    tested_in(&read("samples.jsonl"), &read("events.jsonl"), since)
}

/// See `tested_since`. `samples`, `events`: the text of the two files.
fn tested_in(samples: &str, events: &str, since: u64) -> HashSet<String> {
    let full = samples
        .lines()
        .filter_map(|l| serde_json::from_str::<Sample>(l).ok())
        .filter(|s| s.at >= since && s.relay != "direct")
        .map(|s| s.relay);
    let small = events
        .lines()
        .filter_map(|l| serde_json::from_str::<Record>(l).ok())
        .filter(|r| r.at >= since && matches!(r.event, Event::Light { .. }))
        .map(|r| r.relay);
    full.chain(small).collect()
}

/// The usual download speed needs at least this many full tests of the relay
/// with a result, and takes the newest `USUAL_TESTS` of them.
const USUAL_MIN: usize = 3;
const USUAL_TESTS: usize = 5;
/// Full tests older than this many seconds are not in the usual speed.
const USUAL_AGE: u64 = 7 * 24 * 3600;

/// The usual download speed of `relay`: the median (see `higher_median`) of
/// its newest full tests with a result, of the last `USUAL_AGE`. `None` with
/// fewer than `USUAL_MIN`.
pub fn usual_mbps(relay: &str) -> Option<f64> {
    let text = path().and_then(|p| Ok(std::fs::read_to_string(p)?)).unwrap_or_default();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    usual_in(&text, relay, now)
}

/// See `usual_mbps`. `samples`: the text of samples.jsonl.
fn usual_in(samples: &str, relay: &str, now: u64) -> Option<f64> {
    let mut tests: Vec<Sample> = samples
        .lines()
        .filter_map(|l| serde_json::from_str::<Sample>(l).ok())
        .filter(|s| s.relay == relay && !s.failed() && s.at + USUAL_AGE >= now)
        .collect();
    tests.sort_by_key(|s| std::cmp::Reverse(s.at));
    tests.truncate(USUAL_TESTS);
    let speeds: Vec<f64> = tests.iter().map(|s| s.down_mbps).collect();
    (speeds.len() >= USUAL_MIN).then(|| higher_median(&speeds))
}

/// The median of `speeds`, not empty. With an even count, the higher of the
/// two in the middle: a run can measure a speed that is too low (the line busy
/// with something else, a server that sends little), not one that is too
/// high. The app takes the speed in the bar the same way.
fn higher_median(speeds: &[f64]) -> f64 {
    let mut v = speeds.to_vec();
    v.sort_by(|a, b| a.total_cmp(b));
    v[v.len() / 2]
}

/// The newest sample of each relay.
pub fn latest() -> HashMap<String, Sample> {
    let text = path().and_then(|p| Ok(std::fs::read_to_string(p)?)).unwrap_or_default();
    let mut latest = HashMap::new();
    for sample in text.lines().filter_map(|l| serde_json::from_str::<Sample>(l).ok()) {
        latest.insert(sample.relay.clone(), sample);
    }
    latest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relays_tested_since_a_time() {
        let samples = concat!(
            r#"{"relay":"old","at":5,"handshake_ms":1,"dns_ms":1,"idle_ms":1,"loaded_ms":1,"down_mbps":1}"#,
            "\n",
            r#"{"relay":"full","at":10,"handshake_ms":1,"dns_ms":1,"idle_ms":1,"loaded_ms":1,"down_mbps":0}"#,
            "\n",
            r#"{"relay":"direct","at":10,"handshake_ms":0,"dns_ms":1,"idle_ms":1,"loaded_ms":1,"down_mbps":1}"#,
            "\nnot json\n"
        );
        let events = concat!(
            r#"{"at":10,"relay":"small","kind":"light","ms":12.5}"#,
            "\n",
            r#"{"at":10,"relay":"silent","kind":"no_answer"}"#,
            "\n",
            r#"{"at":4,"relay":"old_small","kind":"light","ms":1}"#,
            "\n"
        );
        let mut tested: Vec<String> = tested_in(samples, events, 10).into_iter().collect();
        tested.sort();
        // A relay with no handshake has no result, and the direct line is no relay.
        assert_eq!(tested, ["full", "small"]);
        assert_eq!(tested_in(samples, events, 0).len(), 4);
    }

    #[test]
    fn usual_speed_is_the_median_of_the_newest_tests_with_a_result() {
        let line = |relay: &str, at: u64, mbps: f64| {
            format!(
                r#"{{"relay":"{relay}","at":{at},"handshake_ms":1,"dns_ms":1,"idle_ms":1,"loaded_ms":1,"down_mbps":{mbps}}}"#
            )
        };
        let week = 7 * 24 * 3600;
        let now = 2 * week;
        let text = [
            line("r", 1, 500.0), // older than a week
            line("r", now - 50, 100.0),
            line("r", now - 40, 0.0), // failed
            line("other", now - 30, 1.0),
            line("r", now - 20, 90.0),
            "not json".into(),
        ]
        .join("\n");
        // Two tests with a result: not enough.
        assert_eq!(usual_in(&text, "r", now), None);
        let text = format!("{text}\n{}", line("r", now - 10, 2.0));
        assert_eq!(usual_in(&text, "r", now), Some(90.0));
        // The newest 5 only: the two oldest are left out.
        let more: Vec<String> = (1..=4).map(|i| line("r", now - 5 + i, 3.0)).collect();
        let text = format!("{text}\n{}", more.join("\n"));
        assert_eq!(usual_in(&text, "r", now), Some(3.0));
        assert_eq!(usual_in(&text, "none", now), None);
    }

    #[test]
    fn the_median_of_an_even_count_is_the_higher_of_the_two_in_the_middle() {
        assert_eq!(higher_median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(higher_median(&[90.0, 1.0]), 90.0);
        assert_eq!(higher_median(&[4.0, 1.0, 3.0, 2.0]), 3.0);
        assert_eq!(higher_median(&[7.0]), 7.0);
    }

    #[test]
    fn event_lines_are_flat_json() {
        let r = Record {
            at: 5,
            relay: "a-b-wg-1".into(),
            event: Event::Light { ms: 12.5 },
        };
        let line = serde_json::to_string(&r).unwrap();
        assert_eq!(line, r#"{"at":5,"relay":"a-b-wg-1","kind":"light","ms":12.5}"#);
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        let r = Record {
            at: 6,
            relay: "x".into(),
            event: Event::Change {
                from: Some("y".into()),
                by: "watch".into(),
            },
        };
        let line = serde_json::to_string(&r).unwrap();
        assert_eq!(line, r#"{"at":6,"relay":"x","kind":"change","from":"y","by":"watch"}"#);
        assert_eq!(
            serde_json::from_str::<Record>(r#"{"at":7,"relay":"z","kind":"no_answer"}"#)
                .unwrap()
                .event,
            Event::NoAnswer
        );
    }
}

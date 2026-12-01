//! The history, one JSON object per line, in ~/.local/share/mullvad-relay-picker/:
//! - samples.jsonl: each full test
//! - events.jsonl: each small test of `watch`, each relay with no handshake,
//!   each relay that was refused after a full test, and each relay change

use crate::measure::Sample;
use crate::Res;
use std::collections::HashMap;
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

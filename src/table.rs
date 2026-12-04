//! The result tables of `scan`, `test` and `list`.

use crate::measure::Sample;
use crate::relays::Relays;
use crate::store;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn header(age: bool) -> String {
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
pub fn row(relays: &Relays, s: &Sample, age: bool) -> String {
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

pub fn print_table(relays: &Relays, rows: &[&Sample], age: bool) {
    println!("{}", header(age));
    for s in rows {
        println!("{}", row(relays, s, age));
    }
}

/// `list`: the newest full test of each relay, best first.
pub fn list(relays: &Relays) {
    let latest = store::latest();
    let mut rows: Vec<&Sample> = latest.values().collect();
    rows.sort_by(|a, b| a.score().total_cmp(&b.score()));
    print_table(relays, &rows, true);
}

//! The history, one JSON object per line, in ~/.local/share/mullvad-relay-picker/:
//! - samples.jsonl: each full test
//! - events.jsonl: each small test of `watch`, each relay with no handshake,
//!   each relay that was refused after a full test, and each relay change. The
//!   small tests older than `KEEP_DAYS` become one line for each relay and day:
//!   see `roll_up`.
//!
//! `latest`, `usual_mbps`, `tested_since` and `last_change` read each file once,
//! and after that only the lines added to it since their last call: see `Follow`.

use crate::measure::Sample;
use crate::Res;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

const SAMPLES: &str = "samples.jsonl";
const EVENTS: &str = "events.jsonl";
/// The lock that keeps an append to events.jsonl out of the time between the
/// read and the rename of `roll_up`. It is a file of its own, which the rename
/// does not replace: see `lock`.
const LOCK: &str = "events.lock";

pub fn dir() -> Res<PathBuf> {
    Ok(PathBuf::from(std::env::var("HOME")?).join(".local/share/mullvad-relay-picker"))
}

/// The time now, in Unix seconds.
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn append_line(file: &str, line: &str) -> Res<()> {
    append_line_in(&dir()?, file, line)
}

/// See `append_line`: the file in `dir`.
fn append_line_in(dir: &Path, file: &str, line: &str) -> Res<()> {
    std::fs::create_dir_all(dir)?;
    // Only events.jsonl is rewritten, by `roll_up`.
    let _lock = if file == EVENTS { Some(lock(dir, false)?) } else { None };
    append_to(&dir.join(file), line)
}

/// One write for the line and its end, so that two processes that append at
/// the same time do not mix their lines.
fn append_to(path: &Path, line: &str) -> Res<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(format!("{line}\n").as_bytes())?;
    Ok(())
}

/// Take the lock of events.jsonl in `dir`: `alone` for `roll_up`, shared for an
/// append, so that appends do not wait for each other. It holds until the file
/// that is returned is dropped. Each append opens events.jsonl only once it has
/// the lock, so it writes to the file that the rename of `roll_up` put there,
/// not to the old one.
fn lock(dir: &Path, alone: bool) -> Res<File> {
    let file = OpenOptions::new().create(true).append(true).open(dir.join(LOCK))?;
    if alone {
        file.lock()?;
    } else {
        file.lock_shared()?;
    }
    Ok(file)
}

pub fn append(sample: &Sample) -> Res<()> {
    append_line(SAMPLES, &serde_json::to_string(sample)?)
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
    /// With --dry-run, `scan` or `watch` found this relay better than `from`
    /// and would have changed Mullvad to it, but left Mullvad as it was.
    WouldChange { from: Option<String>, by: String },
    /// The small tests (`Light` and `NoAnswer`) of the relay on one UTC day, in
    /// one line once they are older than `KEEP_DAYS`: see `roll_up`. The `at`
    /// of the line is the start of the day.
    Day {
        /// The median of the tests with a handshake (see `lower_median`), not
        /// there if none had one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ms: Option<f64>,
        /// The number of tests, with a handshake or not.
        tests: u32,
        /// How many of them had no handshake.
        no_answer: u32,
    },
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
    let record = Record {
        at: now(),
        relay: relay.to_owned(),
        event,
    };
    let result = serde_json::to_string(&record)
        .map_err(Into::into)
        .and_then(|l| append_line(EVENTS, &l));
    if let Err(e) = result {
        eprintln!("cannot save the event: {e}");
    }
}

/// The small tests of whole UTC days that ended at least this many days ago
/// are rolled up: see `roll_up`.
pub const KEEP_DAYS: u64 = 30;
const DAY: u64 = 24 * 3600;

/// Roll up the old small tests of events.jsonl: the `Light` and `NoAnswer`
/// events of each relay on each UTC day that ended at least `KEEP_DAYS` days
/// ago become one `Day` line. The full tests, in samples.jsonl, and the other
/// events stay as they are. Returns the number of small tests rolled up.
///
/// The new file is written next to the old one and then takes its place with a
/// rename, as the key file does, so a stop in the middle leaves the old file
/// whole, and a reader at the same time reads the old file or the new one. The
/// lock (see `lock`) keeps the appends out from the read to the rename, which
/// takes a moment, so none of them is lost in the old file. A second roll-up
/// finds nothing to do and leaves the file alone.
pub fn roll_up() -> Res<usize> {
    roll_up_in(&dir()?, now())
}

/// See `roll_up`: events.jsonl in `dir`, at the Unix time `now`.
fn roll_up_in(dir: &Path, now: u64) -> Res<usize> {
    let path = dir.join(EVENTS);
    if !path.exists() {
        return Ok(0);
    }
    let _lock = lock(dir, true)?;
    let text = std::fs::read(&path)?;
    // A last line with no end, from a stop in the middle of a write, stays as it is.
    let whole = text.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let Some((rolled, count)) = roll(&text[..whole], cutoff(now)) else {
        return Ok(0);
    };
    let temporary = dir.join(format!("{EVENTS}.{}.tmp", std::process::id()));
    let write = || -> Res<()> {
        let mut file = File::create(&temporary)?;
        file.write_all(&rolled)?;
        file.write_all(&text[whole..])?;
        file.sync_all()?;
        std::fs::rename(&temporary, &path)?;
        Ok(())
    };
    write().inspect_err(|_| {
        let _ = std::fs::remove_file(&temporary);
    })?;
    Ok(count)
}

/// The start of the oldest UTC day that is kept as it is at the Unix time `now`.
fn cutoff(now: u64) -> u64 {
    (now - now % DAY).saturating_sub(KEEP_DAYS * DAY)
}

/// The relay, time and result (`None` with no handshake) of a line that is a small test.
fn small_test(line: &[u8]) -> Option<(String, u64, Option<f64>)> {
    let record: Record = serde_json::from_slice(line).ok()?;
    match record.event {
        Event::Light { ms } => Some((record.relay, record.at, Some(ms))),
        Event::NoAnswer => Some((record.relay, record.at, None)),
        _ => None,
    }
}

/// One line of the file that `roll` writes: a line as it was, or the `Day`
/// line of a relay and day, which is in `roll`'s list at this index.
enum Slot<'a> {
    Line(&'a [u8]),
    Day(usize),
}

/// The small tests of one relay on one day, in `roll`.
struct Day {
    relay: String,
    start: u64,
    ms: Vec<f64>,
    tests: u32,
}

/// `text`, whole lines of events.jsonl, with the small tests from before
/// `cutoff` rolled up: the tests of each relay on each UTC day become one `Day`
/// line, in the place of the first of them, so each relay's small tests stay
/// in the order of time, though a `Day` line, at midnight, can come after the
/// relay's other lines from earlier that day and after other relays' later
/// lines. Each other line stays as it is, even one that cannot be read. Also
/// the number of small tests rolled up. `None` if there are none, so a second
/// roll-up changes nothing.
fn roll(text: &[u8], cutoff: u64) -> Option<(Vec<u8>, usize)> {
    let mut slots = Vec::new();
    let mut days: Vec<Day> = Vec::new();
    let mut index: HashMap<(String, u64), usize> = HashMap::new();
    let mut count = 0;
    for line in text.split_inclusive(|b| *b == b'\n') {
        let Some((relay, at, ms)) = small_test(line).filter(|(_, at, _)| *at < cutoff) else {
            slots.push(Slot::Line(line));
            continue;
        };
        let start = at - at % DAY;
        let i = *index.entry((relay.clone(), start)).or_insert_with(|| {
            slots.push(Slot::Day(days.len()));
            days.push(Day {
                relay,
                start,
                ms: Vec::new(),
                tests: 0,
            });
            days.len() - 1
        });
        days[i].tests += 1;
        days[i].ms.extend(ms);
        count += 1;
    }
    if count == 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len());
    for slot in slots {
        match slot {
            Slot::Line(line) => out.extend_from_slice(line),
            Slot::Day(i) => {
                let day = &days[i];
                let record = Record {
                    at: day.start,
                    relay: day.relay.clone(),
                    event: Event::Day {
                        ms: (!day.ms.is_empty()).then(|| lower_median(&day.ms)),
                        tests: day.tests,
                        no_answer: day.tests - day.ms.len() as u32,
                    },
                };
                out.extend_from_slice(serde_json::to_string(&record).ok()?.as_bytes());
                out.push(b'\n');
            }
        }
    }
    Some((out, count))
}

/// What a `Follow` keeps of its file: it gets each line once, in the order of the file.
trait Fold: Default {
    fn add(&mut self, line: &str);
}

/// A history file read once, and then only for the lines added to it. Each
/// `update` opens the file and reads all of it again if it isn't the file of
/// the last read (the same device and inode: the rename of `roll_up` makes a
/// new one) or if it's shorter. A file of the same length isn't read at all,
/// so a change in place to the bytes read last is only noticed once the file
/// grows, which is fine because the program only appends to these files and
/// renames new ones over them. When it has grown, only the whole lines after
/// the bytes read last are read if those bytes are still where they were, and
/// all of it again if not. A line still being written, with no end yet, waits
/// for the next `update`.
struct Follow<T> {
    /// The device and inode of the file read, `None` before a read.
    id: Option<(u64, u64)>,
    /// The bytes read, up to the end of the last whole line.
    read: u64,
    /// The last bytes read, up to `CHECK` of them.
    end: Vec<u8>,
    data: T,
}

/// See `Follow::end`.
const CHECK: usize = 64;

impl<T: Fold> Follow<T> {
    fn new() -> Self {
        Follow {
            id: None,
            read: 0,
            end: Vec::new(),
            data: T::default(),
        }
    }

    /// What is kept of the file at `path` as it is now. Nothing if it cannot be read.
    fn update(&mut self, path: &Path) -> &T {
        if self.read_new(path).is_err() {
            *self = Self::new();
        }
        &self.data
    }

    fn read_new(&mut self, path: &Path) -> std::io::Result<()> {
        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        let id = Some((meta.dev(), meta.ino()));
        if id != self.id || meta.len() < self.read {
            *self = Self::new();
            self.id = id;
        }
        if meta.len() == self.read {
            return Ok(());
        }
        let mut from = self.read - self.end.len() as u64;
        let mut bytes = read_from(&mut file, from)?;
        if !bytes.starts_with(&self.end) {
            // Changed other than by an append: all of it again.
            *self = Self::new();
            self.id = id;
            from = 0;
            bytes = read_from(&mut file, from)?;
        }
        let old = self.end.len();
        let Some(last) = bytes.iter().rposition(|b| *b == b'\n').filter(|i| *i >= old) else {
            return Ok(());
        };
        for line in String::from_utf8_lossy(&bytes[old..=last]).lines() {
            self.data.add(line);
        }
        self.read = from + last as u64 + 1;
        self.end = bytes[(last + 1).saturating_sub(CHECK)..=last].to_vec();
        Ok(())
    }
}

fn read_from(file: &mut File, from: u64) -> std::io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(from))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Keep in `times` the newest `at` of `relay`.
fn newest(times: &mut HashMap<String, u64>, relay: &str, at: u64) {
    match times.get_mut(relay) {
        Some(time) => *time = (*time).max(at),
        None => {
            times.insert(relay.to_owned(), at);
        }
    }
}

/// What `latest`, `usual_mbps` and `tested_since` need of samples.jsonl.
#[derive(Default)]
struct Full {
    /// The last full test of each relay in the file.
    latest: HashMap<String, Sample>,
    /// The newest `USUAL_TESTS` full tests of each relay with a result, newest
    /// first: the time and the download speed.
    usual: HashMap<String, Vec<(u64, f64)>>,
    /// The time of the newest full test of each relay, not the direct line.
    tested: HashMap<String, u64>,
}

impl Fold for Full {
    fn add(&mut self, line: &str) {
        let Ok(sample) = serde_json::from_str::<Sample>(line) else {
            return;
        };
        if sample.relay != "direct" {
            newest(&mut self.tested, &sample.relay, sample.at);
        }
        if !sample.failed() {
            let usual = self.usual.entry(sample.relay.clone()).or_default();
            // After the tests of the same time, as a stable sort would put it.
            let i = usual.partition_point(|(at, _)| *at >= sample.at);
            usual.insert(i, (sample.at, sample.down_mbps));
            usual.truncate(USUAL_TESTS);
        }
        self.latest.insert(sample.relay.clone(), sample);
    }
}

/// What `tested_since` and `last_change` need of events.jsonl.
#[derive(Default)]
struct Small {
    /// The time of the newest small test with a handshake of each relay. For a
    /// `Day` line, the start of its day.
    tested: HashMap<String, u64>,
    /// The relay of the last `Change` in the file.
    last_change: Option<String>,
}

impl Fold for Small {
    fn add(&mut self, line: &str) {
        let Ok(record) = serde_json::from_str::<Record>(line) else {
            return;
        };
        match record.event {
            Event::Light { .. } | Event::Day { ms: Some(_), .. } => newest(&mut self.tested, &record.relay, record.at),
            Event::Change { .. } => self.last_change = Some(record.relay),
            _ => {}
        }
    }
}

static FULL: LazyLock<Mutex<Follow<Full>>> = LazyLock::new(|| Mutex::new(Follow::new()));
static SMALL: LazyLock<Mutex<Follow<Small>>> = LazyLock::new(|| Mutex::new(Follow::new()));

/// `answer` of what `follow` keeps of `file` as it is now.
fn with<T: Fold, R>(follow: &Mutex<Follow<T>>, file: &str, answer: impl FnOnce(&T) -> R) -> R {
    let mut follow = follow.lock().unwrap_or_else(PoisonError::into_inner);
    let path = dir().map(|d| d.join(file)).unwrap_or_default();
    answer(follow.update(&path))
}

/// Bring what is kept of both files up to date now. `watch` calls this when it
/// starts and right after a roll-up that changed events.jsonl, so the whole
/// reads happen then and not at some later step.
pub fn load() {
    with(&FULL, SAMPLES, |_| ());
    with(&SMALL, EVENTS, |_| ());
}

/// The relay of the newest `Change` event: the relay that this program set last.
pub fn last_change() -> Option<String> {
    with(&SMALL, EVENTS, |small| small.last_change.clone())
}

/// The relays with a full test or a small test at or after `since` (Unix time).
pub fn tested_since(since: u64) -> HashSet<String> {
    let full = with(&FULL, SAMPLES, |full| tested_in(&full.tested, since));
    let small = with(&SMALL, EVENTS, |small| tested_in(&small.tested, since));
    full.into_iter().chain(small).collect()
}

/// The relays of `tested` (see `Full::tested`) with a time at or after `since`.
fn tested_in(tested: &HashMap<String, u64>, since: u64) -> Vec<String> {
    tested
        .iter()
        .filter(|(_, at)| **at >= since)
        .map(|(relay, _)| relay.clone())
        .collect()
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
    let now = now();
    with(&FULL, SAMPLES, |full| usual_in(full, relay, now))
}

/// See `usual_mbps`.
fn usual_in(full: &Full, relay: &str, now: u64) -> Option<f64> {
    let speeds: Vec<f64> = full
        .usual
        .get(relay)?
        .iter()
        .filter(|(at, _)| at + USUAL_AGE >= now)
        .map(|(_, mbps)| *mbps)
        .collect();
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

/// The median of `times`, not empty. With an even count, the lower of the two
/// in the middle, for the opposite reason to `higher_median`: a small test can
/// take too long (the line busy with something else), not too little. The
/// history page takes its medians the same way.
fn lower_median(times: &[f64]) -> f64 {
    let mut v = times.to_vec();
    v.sort_by(|a, b| a.total_cmp(b));
    v[(v.len() - 1) / 2]
}

/// The newest sample of each relay.
pub fn latest() -> HashMap<String, Sample> {
    with(&FULL, SAMPLES, |full| full.latest.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fold<T: Fold>(text: &str) -> T {
        let mut data = T::default();
        text.lines().for_each(|l| data.add(l));
        data
    }

    /// An empty directory for one test, as in key.rs.
    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mullvad-relay-picker-{}-store-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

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
            "\n",
            r#"{"at":3,"relay":"old_day","kind":"day","ms":4,"tests":2,"no_answer":1}"#,
            "\n",
            r#"{"at":3,"relay":"silent_day","kind":"day","tests":2,"no_answer":2}"#,
            "\n"
        );
        let full: Full = fold(samples);
        let small: Small = fold(events);
        let tested = |since| {
            let mut all: Vec<String> = tested_in(&full.tested, since)
                .into_iter()
                .chain(tested_in(&small.tested, since))
                .collect();
            all.sort();
            all
        };
        // A relay with no handshake has no result, and the direct line is no relay.
        assert_eq!(tested(10), ["full", "small"]);
        // A day with a handshake counts, from the start of the day.
        assert_eq!(tested(0), ["full", "old", "old_day", "old_small", "small"]);
    }

    #[test]
    fn the_latest_test_of_a_relay_is_its_last_line() {
        let samples = concat!(
            r#"{"relay":"r","at":20,"handshake_ms":1,"dns_ms":1,"idle_ms":1,"loaded_ms":1,"down_mbps":1}"#,
            "\n",
            r#"{"relay":"r","at":10,"handshake_ms":1,"dns_ms":1,"idle_ms":1,"loaded_ms":1,"down_mbps":2}"#,
            "\n",
            r#"{"relay":"direct","at":10,"handshake_ms":0,"dns_ms":1,"idle_ms":1,"loaded_ms":1,"down_mbps":3}"#,
            "\nnot json\n"
        );
        let full: Full = fold(samples);
        // The last in the file, even with an older time.
        assert_eq!((full.latest["r"].at, full.latest["r"].down_mbps), (10, 2.0));
        // The direct line is kept too.
        assert_eq!(full.latest["direct"].down_mbps, 3.0);
        assert_eq!(full.latest.len(), 2);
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
        assert_eq!(usual_in(&fold(&text), "r", now), None);
        let text = format!("{text}\n{}", line("r", now - 10, 2.0));
        assert_eq!(usual_in(&fold(&text), "r", now), Some(90.0));
        // The newest 5 only: the two oldest are left out.
        let more: Vec<String> = (1..=4).map(|i| line("r", now - 5 + i, 3.0)).collect();
        let text = format!("{text}\n{}", more.join("\n"));
        assert_eq!(usual_in(&fold(&text), "r", now), Some(3.0));
        assert_eq!(usual_in(&fold(&text), "none", now), None);
        // By time, not by the order of the file.
        let text = [
            line("r", now - 1, 10.0),
            line("r", now - 2, 20.0),
            line("r", now - 3, 30.0),
            line("r", now - 9, 1.0),
            line("r", now - 8, 1.0),
            line("r", now - 7, 1.0),
        ]
        .join("\n");
        assert_eq!(usual_in(&fold(&text), "r", now), Some(10.0));
    }

    #[test]
    fn the_median_of_an_even_count_is_the_higher_of_the_two_in_the_middle() {
        assert_eq!(higher_median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(higher_median(&[90.0, 1.0]), 90.0);
        assert_eq!(higher_median(&[4.0, 1.0, 3.0, 2.0]), 3.0);
        assert_eq!(higher_median(&[7.0]), 7.0);
    }

    #[test]
    fn the_median_of_small_tests_is_the_lower_of_the_two_in_the_middle() {
        assert_eq!(lower_median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(lower_median(&[90.0, 1.0]), 1.0);
        assert_eq!(lower_median(&[4.0, 1.0, 3.0, 2.0]), 2.0);
        assert_eq!(lower_median(&[7.0]), 7.0);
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
        let r = Record {
            at: 7,
            relay: "x".into(),
            event: Event::WouldChange {
                from: Some("y".into()),
                by: "watch".into(),
            },
        };
        let line = serde_json::to_string(&r).unwrap();
        assert_eq!(
            line,
            r#"{"at":7,"relay":"x","kind":"would_change","from":"y","by":"watch"}"#
        );
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        assert_eq!(
            serde_json::from_str::<Record>(r#"{"at":7,"relay":"z","kind":"no_answer"}"#)
                .unwrap()
                .event,
            Event::NoAnswer
        );
        let r = Record {
            at: 86400,
            relay: "x".into(),
            event: Event::Day {
                ms: Some(12.5),
                tests: 3,
                no_answer: 1,
            },
        };
        let line = serde_json::to_string(&r).unwrap();
        assert_eq!(
            line,
            r#"{"at":86400,"relay":"x","kind":"day","ms":12.5,"tests":3,"no_answer":1}"#
        );
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        let silent = r#"{"at":86400,"relay":"x","kind":"day","tests":2,"no_answer":2}"#;
        assert_eq!(
            serde_json::from_str::<Record>(silent).unwrap().event,
            Event::Day {
                ms: None,
                tests: 2,
                no_answer: 2
            }
        );
    }

    #[test]
    fn the_cutoff_is_the_start_of_a_utc_day() {
        assert_eq!(cutoff(KEEP_DAYS * DAY), 0);
        assert_eq!(cutoff((KEEP_DAYS + 2) * DAY + 5), 2 * DAY);
        assert_eq!(cutoff((KEEP_DAYS + 3) * DAY - 1), 2 * DAY);
        assert_eq!(cutoff(5), 0);
    }

    fn light(at: u64, relay: &str, ms: f64) -> String {
        format!(r#"{{"at":{at},"relay":"{relay}","kind":"light","ms":{ms}}}"#)
    }

    fn silent(at: u64, relay: &str) -> String {
        format!(r#"{{"at":{at},"relay":"{relay}","kind":"no_answer"}}"#)
    }

    #[test]
    fn old_small_tests_become_one_line_for_each_relay_and_day() {
        let change = r#"{"at":100,"relay":"b","kind":"change","from":"a","by":"watch"}"#;
        let refused = r#"{"at":DAYX,"relay":"c","kind":"refused","score":1,"current":"b","current_score":2}"#
            .replace("DAYX", &(DAY + 50).to_string());
        let lines = [
            light(10, "a", 5.0),
            change.to_owned(),
            light(20, "b", 9.0),
            silent(30, "a"),
            light(40, "a", 7.0),
            "not json".to_owned(),
            light(50, "a", 3.0),
            light(60, "a", 4.0),
            refused,
            silent(DAY + 10, "b"),
            // A day with no handshake at all has no ms.
            silent(DAY + 20, "c"),
            silent(DAY + 30, "c"),
            // Just before the cutoff, rolled up; at the cutoff, kept.
            light(2 * DAY - 1, "b", 2.0),
            light(2 * DAY, "b", 8.0),
            light(2 * DAY + 10, "a", 6.0),
        ];
        let text = lines.join("\n") + "\n";
        let (rolled, count) = roll(text.as_bytes(), 2 * DAY).unwrap();
        let rolled = String::from_utf8(rolled).unwrap();
        let expected = [
            r#"{"at":0,"relay":"a","kind":"day","ms":4.0,"tests":5,"no_answer":1}"#,
            &lines[1],
            r#"{"at":0,"relay":"b","kind":"day","ms":9.0,"tests":1,"no_answer":0}"#,
            "not json",
            &lines[8],
            &format!(r#"{{"at":{DAY},"relay":"b","kind":"day","ms":2.0,"tests":2,"no_answer":1}}"#),
            &format!(r#"{{"at":{DAY},"relay":"c","kind":"day","tests":2,"no_answer":2}}"#),
            &lines[13],
            &lines[14],
        ];
        assert_eq!(rolled, expected.join("\n") + "\n");
        assert_eq!(count, 10);
        // A second roll-up has nothing to do.
        assert!(roll(rolled.as_bytes(), 2 * DAY).is_none());
        // Nor has one with nothing old enough.
        assert!(roll(text.as_bytes(), 0).is_none());
    }

    #[test]
    fn a_roll_up_keeps_a_line_with_no_end_and_leaves_a_new_file_alone() {
        let dir = temp_dir("roll");
        let path = dir.join(EVENTS);
        let now = (KEEP_DAYS + 1) * DAY + 5;
        // No file: nothing to do.
        assert_eq!(roll_up_in(&dir, now).unwrap(), 0);
        let text = format!("{}\n{}\n{}", light(10, "a", 5.0), light(20, "a", 6.0), r#"{"at":3"#);
        std::fs::write(&path, &text).unwrap();
        assert_eq!(roll_up_in(&dir, now).unwrap(), 2);
        let day = r#"{"at":0,"relay":"a","kind":"day","ms":5.0,"tests":2,"no_answer":0}"#;
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{day}\n{{\"at\":3"));
        // The second time, the file is not written again.
        let inode = std::fs::metadata(&path).unwrap().ino();
        assert_eq!(roll_up_in(&dir, now).unwrap(), 0);
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
        // No temporary file is left.
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, [EVENTS, LOCK]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn appends_while_a_roll_up_holds_the_lock_land_in_the_new_file() {
        let dir = temp_dir("lock");
        let path = dir.join(EVENTS);
        let now = (KEEP_DAYS + 1) * DAY + 5;
        std::fs::write(&path, light(20, "z", 1.0) + "\n").unwrap();
        let held = lock(&dir, true).unwrap();
        let writer = {
            let dir = dir.clone();
            std::thread::spawn(move || append_line_in(&dir, EVENTS, &light(now, "b", 8.0)).unwrap())
        };
        // The append waits for the lock, while a new file takes the place of
        // the old one, as in a roll-up.
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!writer.is_finished());
        let new = dir.join("new.jsonl");
        std::fs::write(&new, light(10, "a", 5.0) + "\n").unwrap();
        std::fs::rename(&new, &path).unwrap();
        drop(held);
        writer.join().unwrap();
        // The line is in the new file, not lost in the old one.
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{}\n{}\n", light(10, "a", 5.0), light(now, "b", 8.0))
        );
        // And the other way: the roll-up waits for the append.
        let appending = lock(&dir, false).unwrap();
        let roller = {
            let dir = dir.clone();
            std::thread::spawn(move || roll_up_in(&dir, now).unwrap())
        };
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!roller.is_finished());
        append_to(&path, &light(now + 1, "c", 9.0)).unwrap();
        drop(appending);
        assert_eq!(roller.join().unwrap(), 1);
        let text = std::fs::read_to_string(&path).unwrap();
        let day = r#"{"at":0,"relay":"a","kind":"day","ms":5.0,"tests":1,"no_answer":0}"#;
        assert_eq!(
            text,
            format!("{day}\n{}\n{}\n", light(now, "b", 8.0), light(now + 1, "c", 9.0))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Each line that a `Follow` got, in order.
    #[derive(Default)]
    struct Lines(Vec<String>);

    impl Fold for Lines {
        fn add(&mut self, line: &str) {
            self.0.push(line.to_owned());
        }
    }

    #[test]
    fn a_follow_reads_only_the_new_whole_lines() {
        let dir = temp_dir("follow");
        let path = dir.join("f.jsonl");
        let mut follow: Follow<Lines> = Follow::new();
        // No file: nothing.
        assert!(follow.update(&path).0.is_empty());
        std::fs::write(&path, "a\nb\nc").unwrap();
        assert_eq!(follow.update(&path).0, ["a", "b"]);
        assert_eq!(follow.read, 4);
        // The line with no end has its end now, and one more comes.
        append_to(&path, "\nd").unwrap();
        assert_eq!(follow.update(&path).0, ["a", "b", "c", "d"]);
        assert_eq!(follow.update(&path).0, ["a", "b", "c", "d"]);
        // A new file in its place, as `roll_up` makes, is read again from the start.
        let other = dir.join("g.jsonl");
        std::fs::write(&other, "x\nb\nc\nd\n").unwrap();
        std::fs::rename(&other, &path).unwrap();
        assert_eq!(follow.update(&path).0, ["x", "b", "c", "d"]);
        // A file changed in place at the same length isn't read again until it
        // grows, and then the last bytes differ, so all of it is read again.
        std::fs::write(&path, "x\nb\nc\ne\n").unwrap();
        append_to(&path, "f").unwrap();
        assert_eq!(follow.update(&path).0, ["x", "b", "c", "e", "f"]);
        // A shorter file.
        std::fs::write(&path, "y\n").unwrap();
        assert_eq!(follow.update(&path).0, ["y"]);
        // No file again.
        std::fs::remove_file(&path).unwrap();
        assert!(follow.update(&path).0.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_follow_counts_from_the_start_after_a_change_in_place() {
        let dir = temp_dir("follow-change");
        let path = dir.join("f.jsonl");
        let mut follow: Follow<Lines> = Follow::new();
        // A file longer than `CHECK`, changed in place to a longer one, is read
        // from the start, and the next read starts at its end.
        let numbered = |n: usize, tag: char| -> String { (0..n).map(|i| format!("{tag}{i:07}\n")).collect() };
        std::fs::write(&path, numbered(10, 'p')).unwrap();
        assert_eq!(follow.update(&path).0.len(), 10);
        assert_eq!(follow.read, 90);
        std::fs::write(&path, numbered(11, 'q')).unwrap();
        assert_eq!(follow.update(&path).0.len(), 11);
        assert_eq!(follow.read, 99);
        // Grown to the length a read counted from the wrong place would expect.
        append_to(&path, &"r".repeat(25)).unwrap();
        assert_eq!(follow.update(&path).0.last().unwrap(), &"r".repeat(25));
        assert_eq!(follow.update(&path).0.len(), 12);
        assert_eq!(follow.read, 125);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_a_follow_keeps_of_the_events() {
        let text = [
            r#"{"at":5,"relay":"a","kind":"change","from":null,"by":"scan"}"#,
            &light(6, "a", 5.0),
            r#"{"at":7,"relay":"b","kind":"change","from":"a","by":"watch"}"#,
            &silent(8, "b"),
            "not json",
        ]
        .join("\n");
        let small: Small = fold(&text);
        assert_eq!(small.last_change.as_deref(), Some("b"));
        assert_eq!(small.tested, HashMap::from([("a".to_owned(), 6)]));
    }
}

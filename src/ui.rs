//! `mullvad-relay-picker ui`: the history as a web page, for this computer only.
//!
//! The server listens on 127.0.0.1, so no other computer can read the history.
//! It has two addresses: `/` is the page, `/data.json` is the data of the page.
//! `/data.json?since=<Unix time>` has only the recent events: see `recent`.
//! `/data.json?outside=1` also checks Mullvad's API and the internet directly:
//! see `crate::outside`. `/recheck.json` is the check of the menu bar app's
//! "Tell me when Mullvad works again": see `crate::recheck`. `/flaky.json` is a
//! step of the app's flaky mode, which can disconnect or reconnect Mullvad: see
//! `crate::flaky`.

use crate::measure::{higher_median, lower_median, weighted_lower_median, Sample};
use crate::relays::{Live, Relays};
use crate::{flaky, mullvad, outside, recheck, store, Res};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

const PAGE: &str = include_str!("ui.html");

/// Take the port. Only this computer can connect to it.
pub fn listen(port: u16) -> Res<TcpListener> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .map_err(|e| format!("cannot use port {port} for the history page: {e}"))?;
    println!("The history page is at http://127.0.0.1:{port}  (Ctrl-C stops it)");
    Ok(listener)
}

/// Answer each request. This function has no end. `countries` are the
/// `--countries` of the test loop, for the pool in the data. See `crate::pool::pool`.
/// Each data.json has the relay list as it is then: see `Live::current`.
pub fn serve(listener: TcpListener, live: &Live, countries: &[String]) {
    std::thread::scope(|scope| {
        for stream in listener.incoming().flatten() {
            scope.spawn(move || {
                let _ = answer(stream, live, countries);
            });
        }
    });
}

/// The most bytes read for the request line and the headers.
const MAX_HEAD: usize = 8192;

/// The most time to read the request line and the headers, and the most time
/// that one write of the reply waits for a client that does not read.
const HEAD_TIME: Duration = Duration::from_secs(5);

/// What the page may load: its own inline style and script, and data.json.
/// Nothing from another site, and no other site can put the page in a frame.
const CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// One request, one reply.
///
/// The reply is only for a `Host` of `127.0.0.1:<port>` or `localhost:<port>`.
/// A website can point its own name at 127.0.0.1 (DNS rebinding): the browser
/// then sends that name as the `Host`. The connection is closed with no reply,
/// so the page of that website cannot read the history, nor see what answered.
///
/// Any website can also make the browser ask 127.0.0.1 itself, with the right
/// `Host`, as an image or a `no-cors` fetch. The browser hides the reply, but
/// the time of the reply shows that the program runs, and each data.json runs
/// `mullvad` 3 times. So a request from another site gets no reply either: one
/// with a `Sec-Fetch-Site` other than `same-origin` or `none`, or with an
/// `Origin` other than this page. The page itself sends `same-origin`, a URL
/// typed or opened by the menu bar app sends `none`, and curl and the menu bar
/// app send neither header. One request from another site is answered: a link
/// to the page `/`, opened in a tab (`Sec-Fetch-Mode: navigate` and
/// `Sec-Fetch-Dest: document`). The reply to `/` itself runs nothing; the page
/// then loads data.json, at once and every 60 s, which runs `mullvad`, as when
/// the user opens it. Its `frame-ancestors 'none'` keeps it out of the frames of
/// other sites, and `Cross-Origin-Opener-Policy: same-origin` takes from the site
/// that opened it its handle on the window.
///
/// A browser without these headers (Safari before 16.4) sends no `Origin` on an
/// image either. So data.json (and recheck.json, which opens a test tunnel,
/// and flaky.json, which can disconnect Mullvad) also needs the header
/// `X-Relay-Picker: 1`: an
/// image or a `no-cors` fetch cannot send it, and a fetch with it from another
/// site first asks with `OPTIONS`, which gets no reply. The page and the menu
/// bar app send it. A request for data.json that passes the other checks but
/// lacks it, as an old script with curl or the address typed in a tab, gets
/// `400` and a line that names the header, and runs nothing either. A request
/// that passes them all but has a `since` that is not a Unix time also gets
/// `400`, with `BAD_SINCE`, and runs nothing.
///
/// A head that is too long, too slow or cut short also gets no reply, and a
/// write of the reply gives up after `HEAD_TIME`.
fn answer(mut stream: TcpStream, live: &Live, countries: &[String]) -> std::io::Result<()> {
    let port = stream.local_addr()?.port();
    stream.set_write_timeout(Some(HEAD_TIME))?;
    let mut timed = Timed {
        stream: &stream,
        deadline: Instant::now() + HEAD_TIME,
    };
    let Some(head) = read_head(&mut timed)? else {
        return Ok(());
    };
    let (status, kind, body) = if allowed(&head, port) {
        match path(&head) {
            "/" => ("200 OK", "text/html; charset=utf-8", PAGE.to_owned()),
            "/data.json" => match since(&head) {
                Ok(since) => (
                    "200 OK",
                    "application/json",
                    data(&live.current(), countries, since, wants_outside(&head)).to_string(),
                ),
                Err(()) => ("400 Bad Request", "text/plain", BAD_SINCE.to_owned()),
            },
            "/recheck.json" => (
                "200 OK",
                "application/json",
                recheck::recheck(&live.current()).json().to_string(),
            ),
            "/flaky.json" => match flaky::Query::parse(query(&head)) {
                Ok(q) => (
                    "200 OK",
                    "application/json",
                    flaky::step(&live.current(), &q).to_string(),
                ),
                Err(()) => ("400 Bad Request", "text/plain", flaky::BAD_QUERY.to_owned()),
            },
            _ => ("404 Not Found", "text/plain", "not found".to_owned()),
        }
    } else if lacks_header(&head, port) {
        ("400 Bad Request", "text/plain", NEEDS_HEADER.to_owned())
    } else {
        return Ok(());
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nContent-Security-Policy: {CSP}\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\nCross-Origin-Opener-Policy: same-origin\r\n\
         Referrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body.as_bytes())
}

/// A connection that gives up at `deadline`: each read waits only for the time
/// that is left. So a client that sends one byte at a time cannot keep it open.
struct Timed<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

/// The request line and the headers, up to the empty line. `None` if the
/// connection ends first, or the head with its empty line is longer than `MAX_HEAD`.
fn read_head(stream: &mut impl Read) -> std::io::Result<Option<String>> {
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    while head.len() < MAX_HEAD {
        let room = chunk.len().min(MAX_HEAD - head.len());
        let n = stream.read(&mut chunk[..room])?;
        if n == 0 {
            return Ok(None);
        }
        // The end can start in the last 3 bytes of the chunks before.
        let from = head.len().saturating_sub(3);
        head.extend_from_slice(&chunk[..n]);
        if let Some(end) = head[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            head.truncate(from + end);
            return Ok(Some(String::from_utf8_lossy(&head).into_owned()));
        }
    }
    Ok(None)
}

/// The target of the request line, as `/data.json?since=1767225600`.
fn target(head: &str) -> &str {
    let line = head.split("\r\n").next().unwrap_or("");
    line.split_whitespace().nth(1).unwrap_or("/")
}

/// The path of the request line, without the query.
fn path(head: &str) -> &str {
    target(head).split('?').next().unwrap_or("/")
}

/// The query of the request line, after the `?`, or "".
fn query(head: &str) -> &str {
    target(head).split_once('?').map_or("", |(_, q)| q)
}

/// True if the query has `outside=1`: the menu bar app asks for the direct
/// checks of `outside::checks` when its own check through the VPN fails, and
/// when Diagnostics opens. Anything else is the same as no `outside`.
fn wants_outside(head: &str) -> bool {
    query(head).split('&').any(|pair| pair == "outside=1")
}

/// The reply to a request for data.json without the header of the page.
const NEEDS_HEADER: &str = "send the header X-Relay-Picker: 1\n";

/// The reply to a request for data.json with a bad `since`.
const BAD_SINCE: &str = "since is a Unix time in seconds, such as since=1767225600\n";

/// The `since` of the query, as in `/data.json?since=1767225600`: only the
/// events from that Unix time on (see `recent`). `Ok(None)` if the query has
/// none, and `Err(())` if it is not a whole number of seconds that fits in a
/// u64, or is there more than once.
fn since(head: &str) -> Result<Option<u64>, ()> {
    let mut values = query(head).split('&').filter_map(|pair| pair.strip_prefix("since="));
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(v), None) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
            v.parse().map(Some).map_err(|_| ())
        }
        _ => Err(()),
    }
}

/// True if the request gets a reply: see `answer`.
fn allowed(head: &str, port: u16) -> bool {
    host_ok(head, port)
        && match path(head) {
            "/" => site_ok(head, port) || navigation(head),
            "/data.json" | "/recheck.json" | "/flaky.json" => site_ok(head, port) && has_header(head),
            _ => site_ok(head, port),
        }
}

/// True if the head has the header of the page, `X-Relay-Picker: 1`, once.
fn has_header(head: &str) -> bool {
    matches!(header(head, "x-relay-picker"), Ok(Some("1")))
}

/// True if the request is for data.json, recheck.json or flaky.json from this
/// computer and not from another site, but without the header of the page: it
/// gets `400` and `NEEDS_HEADER`.
fn lacks_header(head: &str, port: u16) -> bool {
    host_ok(head, port)
        && site_ok(head, port)
        && matches!(path(head), "/data.json" | "/recheck.json" | "/flaky.json")
        && !has_header(head)
}

/// True if the browser opens the request as the page of a tab: a link or a
/// typed URL, not a frame, an image or a fetch.
fn navigation(head: &str) -> bool {
    matches!(header(head, "sec-fetch-mode"), Ok(Some("navigate")))
        && matches!(header(head, "sec-fetch-dest"), Ok(Some("document")))
}

/// True if the head has exactly one `Host` header, and it names this computer
/// at `port`: `127.0.0.1:<port>` or `localhost:<port>` (without the port when it is 80).
fn host_ok(head: &str, port: u16) -> bool {
    matches!(header(head, "host"), Ok(Some(host)) if this_computer(host, port))
}

/// True if the request does not come from another site: a `Sec-Fetch-Site`
/// header, if there is one, is `same-origin` or `none`, and an `Origin` header,
/// if there is one, is `http://` and a `Host` that `host_ok` takes. A header
/// that is there more than once is refused.
fn site_ok(head: &str, port: u16) -> bool {
    let (Ok(site), Ok(origin)) = (header(head, "sec-fetch-site"), header(head, "origin")) else {
        return false;
    };
    let site_ok = matches!(site, None | Some("same-origin" | "none"));
    let origin_ok = origin.is_none_or(|o| o.strip_prefix("http://").is_some_and(|h| this_computer(h, port)));
    site_ok && origin_ok
}

/// The value of the header `name`, in any case, trimmed. `Ok(None)` if the head
/// has no such header, `Err(())` if it has more than one: which one a proxy or
/// browser used is not known.
fn header<'a>(head: &'a str, name: &str) -> Result<Option<&'a str>, ()> {
    let mut values = head
        .split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim());
    match (values.next(), values.next()) {
        (value, None) => Ok(value),
        _ => Err(()),
    }
}

/// True if `host` is `127.0.0.1:<port>` or `localhost:<port>` (without the port when it is 80).
fn this_computer(host: &str, port: u16) -> bool {
    let (name, host_port) = match host.rsplit_once(':') {
        Some((name, p)) => (name, port_number(p)),
        None => (host, Some(80)),
    };
    host_port == Some(port) && (name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost"))
}

/// The port in a `Host`: only ASCII digits, and no 0 in front. `+8765` and
/// `08765` are not a port here, though Rust would read them as 8765.
fn port_number(p: &str) -> Option<u16> {
    let digits = !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    if digits && !p.starts_with('0') {
        p.parse().ok()
    } else {
        None
    }
}

/// Each line of a history file that is valid JSON. A bad line is skipped.
pub fn lines(file: &str) -> Vec<Value> {
    let text = store::dir()
        .ok()
        .and_then(|d| std::fs::read_to_string(d.join(file)).ok())
        .unwrap_or_default();
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

/// The events from the Unix time `since` on, in the order of the file. Three
/// older events stay, as the menu bar app shows them: the newest relay change,
/// the newest change that a --dry-run job would have made (`would_change`),
/// and the newest small test of the `connected` relay. All of them if `since`
/// is `None`. A `day` line, the small tests of a relay on one day older than
/// `store::KEEP_DAYS` (see `store::Event::Day`), counts as any other event for
/// `since`, but is not the newest small test of the relay: the menu bar app only
/// reads `light` and `no_answer`, so it would show no test then either.
fn recent(events: Vec<Value>, since: Option<u64>, connected: Option<&str>) -> Vec<Value> {
    let Some(since) = since else {
        return events;
    };
    let small = |e: &Value| matches!(e["kind"].as_str(), Some("light" | "no_answer"));
    let change = events.iter().rposition(|e| e["kind"] == "change");
    let would_change = events.iter().rposition(|e| e["kind"] == "would_change");
    let newest_small = connected.and_then(|relay| events.iter().rposition(|e| small(e) && e["relay"] == relay));
    events
        .into_iter()
        .enumerate()
        .filter(|(i, e)| {
            e["at"].as_u64().is_some_and(|at| at >= since) || [change, would_change, newest_small].contains(&Some(*i))
        })
        .map(|(_, e)| e)
        .collect()
}

/// The city of each relay that the rows name, one entry for each relay, so the
/// reply stays small even with the whole history.
fn cities<'a>(relays: &Relays, rows: impl Iterator<Item = &'a Value>) -> serde_json::Map<String, Value> {
    let mut cities = serde_json::Map::new();
    for row in rows {
        if let Some(relay) = row["relay"].as_str() {
            cities.entry(relay).or_insert_with(|| json!(relays.city(relay)));
        }
    }
    cities
}

/// The speed in the bar of the menu bar app takes this many newest full tests
/// of the relay: see `bar_speed`.
const BAR_TESTS: usize = 3;
/// Of these, only the tests that are at most this many seconds older than the
/// newest one count. The usual speed of a relay (`store::usual_mbps`) takes the
/// same 7 days, but counts them from now.
const BAR_AGE: u64 = 7 * 24 * 3600;
/// A `day` line stands for a whole UTC day: as the time of its last test, the
/// relay table takes its middle.
const HALF_DAY: u64 = 12 * 3600;

/// Add to `data` what the menu bar app and the page show but do not work out
/// themselves, so that each rule is written once, here and in `measure`:
/// - `failed` and `score` on each sample: see `Sample::failed` and
///   `Sample::score`. A line that is not a sample is left out;
/// - `ranking`: the best relays of the pool, for the menu: see `ranking`;
/// - `relays`: the table of all relays on the page, from `since` on: see `table`;
/// - `bar_speed`: the speed in the bar for the `connected` relay, and where it
///   comes from, or null: see `bar_speed`;
/// - `keep_days`: see `store::KEEP_DAYS`;
/// - `another`: the relay that "Try another relay" in the menu switches to,
///   the best relay of the ranking other than the current one, or null.
///
/// `data` has `samples`, `events`, `connected`, `selected` and `pool` as `data`
/// makes them: `docs/demo-data.py` prints the same, and the hidden `fill-data`
/// command fills it.
pub fn fill(data: &mut Value, since: Option<u64>) {
    let (rows, samples): (Vec<Value>, Vec<Sample>) = match data["samples"].take() {
        Value::Array(rows) => rows.into_iter().filter_map(with_result).unzip(),
        _ => (Vec::new(), Vec::new()),
    };
    let connected = data["connected"].as_str().map(str::to_owned);
    let current = connected
        .clone()
        .or_else(|| data["selected"].as_str().map(str::to_owned));
    let pool: Option<HashSet<String>> = data["pool"]["relays"]
        .as_array()
        .map(|relays| relays.iter().filter_map(|r| r.as_str().map(str::to_owned)).collect());
    let events = data["events"].as_array().map_or(&[][..], Vec::as_slice);
    let table = table(&samples, events, since.unwrap_or(0));
    data["samples"] = json!(rows);
    let ranking = ranking(&samples, pool.as_ref(), current.as_deref());
    data["another"] = json!(ranking
        .iter()
        .filter_map(|r| r["relay"].as_str())
        .find(|&relay| Some(relay) != current.as_deref()));
    data["ranking"] = json!(ranking);
    data["relays"] = json!(table);
    data["bar_speed"] = json!(connected.and_then(|relay| bar_speed(&samples, &relay)));
    data["keep_days"] = json!(store::KEEP_DAYS);
}

/// The sample of a line of samples.jsonl, with `failed` and `score` added to the
/// line. `None` if the line is not a sample.
fn with_result(mut row: Value) -> Option<(Value, Sample)> {
    let sample: Sample = serde_json::from_value(row.clone()).ok()?;
    row["failed"] = json!(sample.failed());
    row["score"] = json!(sample.score());
    Some((row, sample))
}

/// The best relays of the pool, for the menu bar app, best first: each relay of
/// the pool with a full test that gave a result in the whole history, with the
/// median of their scores (`lower_median`), of their download speeds
/// (`higher_median`), and their number. A relay below `MIN_DOWN_RATIO` of the
/// median of these speeds is left out, as `best` leaves it out of a scan. The
/// `current` relay is in it also outside the pool, to compare. With no `pool`
/// (not known), each relay is in it.
fn ranking(samples: &[Sample], pool: Option<&HashSet<String>>, current: Option<&str>) -> Vec<Value> {
    let mut relays: BTreeMap<&str, Vec<&Sample>> = BTreeMap::new();
    for s in samples {
        let mine = pool.is_none_or(|p| p.contains(&s.relay)) || current == Some(s.relay.as_str());
        if mine && s.relay != "direct" && !s.failed() {
            relays.entry(&s.relay).or_default().push(s);
        }
    }
    let mut rows: Vec<(&str, f64, f64, usize)> = relays
        .into_iter()
        .map(|(relay, tests)| {
            let scores: Vec<f64> = tests.iter().map(|s| s.score()).collect();
            let speeds: Vec<f64> = tests.iter().map(|s| s.down_mbps).collect();
            (relay, lower_median(&scores), higher_median(&speeds), tests.len())
        })
        .collect();
    if rows.is_empty() {
        return Vec::new();
    }
    let floor = crate::scan::MIN_DOWN_RATIO * higher_median(&rows.iter().map(|r| r.2).collect::<Vec<_>>());
    rows.retain(|r| r.2 >= floor);
    rows.sort_by(|a, b| a.1.total_cmp(&b.1));
    rows.into_iter()
        .map(|(relay, score, mbps, tests)| json!({"relay": relay, "score": score, "mbps": mbps, "tests": tests}))
        .collect()
}

/// The tests of one relay in the table of the page.
#[derive(Default)]
struct Row {
    tests: usize,
    failed: usize,
    scores: Vec<f64>,
    idle: Vec<f64>,
    speeds: Vec<f64>,
    /// The time of each small test with a handshake, with the number of tests it
    /// stands for (more than 1 for a `day` line).
    small: Vec<(f64, u64)>,
    no_handshake: u64,
    last: u64,
}

impl Row {
    fn full(&mut self, s: &Sample) {
        self.last = self.last.max(s.at);
        if s.failed() {
            self.failed += 1;
            return;
        }
        self.tests += 1;
        self.scores.push(s.score());
        self.idle.push(s.idle_ms);
        self.speeds.push(s.down_mbps);
    }

    /// A small test, a test with no handshake, or a `day` line (see
    /// `store::Event::Day`). Any other event is not added.
    fn small(&mut self, e: &Value, at: u64) {
        let ms = e["ms"].as_f64();
        let (tests, lost, last) = match e["kind"].as_str() {
            Some("light") => (1, 0, at),
            Some("no_answer") => (1, 1, at),
            Some("day") => (
                e["tests"].as_u64().unwrap_or(0),
                e["no_answer"].as_u64().unwrap_or(0),
                at + HALF_DAY,
            ),
            _ => return,
        };
        if let Some(ms) = ms {
            self.small.push((ms, tests.saturating_sub(lost)));
        }
        self.no_handshake += lost;
        self.last = self.last.max(last);
    }

    fn json(&self, relay: &str) -> Value {
        let median = |v: &[f64], of: fn(&[f64]) -> f64| (!v.is_empty()).then(|| of(v));
        json!({
            "relay": relay,
            "tests": self.tests,
            "failed": self.failed,
            "score": median(&self.scores, lower_median),
            "idle_ms": median(&self.idle, lower_median),
            "down_mbps": median(&self.speeds, higher_median),
            "small_ms": weighted_lower_median(&self.small),
            "no_handshake": self.no_handshake,
            "last": self.last,
        })
    }
}

/// The table of all relays on the page: each relay with a test from the Unix
/// time `since` on, not the direct line, best first. The full tests, the failed
/// ones, and the medians of the full tests that gave a result: the score and
/// the idle round trip as `lower_median`, the download speed as
/// `higher_median`. The small tests: their median (`weighted_lower_median`,
/// where a `day` line counts as its tests with a handshake), the tests with no
/// handshake, and the time of the newest test. A relay with no full test that
/// gave a result comes last, and relays with the same score are in the order
/// of their names.
fn table(samples: &[Sample], events: &[Value], since: u64) -> Vec<Value> {
    let mut rows: BTreeMap<&str, Row> = BTreeMap::new();
    for s in samples.iter().filter(|s| s.at >= since && s.relay != "direct") {
        rows.entry(&s.relay).or_default().full(s);
    }
    for e in events {
        let (Some(relay), Some(at)) = (e["relay"].as_str(), e["at"].as_u64()) else {
            continue;
        };
        if at >= since && relay != "direct" {
            rows.entry(relay).or_default().small(e, at);
        }
    }
    let mut table: Vec<(&str, &Row)> = rows
        .iter()
        .filter(|(_, row)| row.last > 0)
        .map(|(r, row)| (*r, row))
        .collect();
    let score = |row: &Row| (!row.scores.is_empty()).then(|| lower_median(&row.scores));
    table.sort_by(|a, b| match (score(a.1), score(b.1)) {
        (Some(x), Some(y)) => x.total_cmp(&y),
        (x, y) => y.is_some().cmp(&x.is_some()),
    });
    table.into_iter().map(|(relay, row)| row.json(relay)).collect()
}

/// The speed in the menu bar for `relay`: the median (`higher_median`) of its
/// newest `BAR_TESTS` full tests with a result, of the `BAR_AGE` before the
/// newest of them, or the newest of them if it is faster. A test can measure a
/// speed that is too low (the line busy with something else, a server that
/// sends little), not one that is too high. So one slow test does not lower the
/// speed, and one fast test raises it at once. `source` says where it comes
/// from, for the menu when it is not the speed of the newest test. `None` if
/// the relay has no full test with a result.
fn bar_speed(samples: &[Sample], relay: &str) -> Option<Value> {
    let mut tests: Vec<&Sample> = samples.iter().filter(|s| s.relay == relay && !s.failed()).collect();
    tests.sort_by_key(|s| std::cmp::Reverse(s.at));
    let newest = *tests.first()?;
    let speeds: Vec<f64> = tests
        .iter()
        .take(BAR_TESTS)
        .filter(|s| newest.at - s.at <= BAR_AGE)
        .map(|s| s.down_mbps)
        .collect();
    let source = match speeds.len() {
        2 => "the faster of the newest 2 full tests with a result".to_owned(),
        n => format!("the median of the newest {n} full tests with a result"),
    };
    Some(json!({"mbps": higher_median(&speeds).max(newest.down_mbps), "source": source}))
}

/// The data of the page and the menu bar app. `checks`: run the direct checks
/// of `outside::checks` (or take their last result), for `outside`.
fn data(relays: &Relays, pool_countries: &[String], since: Option<u64>, checks: bool) -> Value {
    let connected = mullvad::connected_relay().ok().flatten();
    let selected = mullvad::selected_relay().ok().flatten();
    // All the full tests, whatever `since` is: the ranking and the speed in the
    // bar take the whole history (see `fill`), and the menu shows the newest full
    // test of the relay however old it is. They grow by about 30 a day.
    let samples = lines("samples.jsonl");
    let all = lines("events.jsonl");
    // The cities come from the whole history, not only from the events after
    // `since`, so that a relay the page or the menu still shows keeps its city.
    let cities = cities(relays, samples.iter().chain(&all));
    let handshakes = outside::handshakes(&all, store::now());
    let checked = checks.then(outside::checks);
    let events = recent(all, since, connected.as_deref());
    // The menu bar app lists these, so the user can add countries to the pool.
    let countries: Vec<Value> = relays
        .countries()
        .into_iter()
        .map(|(code, name)| json!({"code": code, "name": name}))
        .collect();
    // The relays that the test loop can select from now (of a large pool, it
    // pings and tests only the part near the user: see `crate::pool::ping_set`), and
    // the location set in Mullvad: a country code, "all" for any location, or
    // null if not known.
    // With "mullvad_location_lost", the code is the country of the relay that an
    // earlier version of this program set: the setting from before is not known.
    // It stays after a change of relay.
    // As in the test loop, the countries with no relay in this list are left
    // out, so that the pool stays when one of them loses its relays for a while.
    let constraints = mullvad::constraints().ok();
    let (pool_countries, _) = crate::pool::split_locations(relays, pool_countries);
    let pool = constraints.as_ref().and_then(|c| {
        let (pool, name) = crate::pool::pool_from(relays, &pool_countries, c).ok()?;
        let hostnames: Vec<&str> = pool.iter().map(|r| r.hostname.as_str()).collect();
        Some(json!({"name": name, "relays": hostnames}))
    });
    let mullvad_location_lost = matches!(
        constraints.as_ref().map(|c| &c.location),
        Some(mullvad::Location::Lost(_))
    );
    let mullvad_location = constraints.map(|c| match c.location {
        mullvad::Location::Any => json!("all"),
        mullvad::Location::Country(code) | mullvad::Location::Lost(code) => json!(code),
        // The locations of an earlier `scan`, if they are all countries or one country.
        mullvad::Location::Chosen(chosen) => match &chosen[..] {
            [one] if one == "all" || relays.countries().iter().any(|(code, _)| code == one) => json!(one),
            _ => Value::Null,
        },
        mullvad::Location::Unknown(_) => Value::Null,
    });
    let mut data = json!({
        "connected": connected,
        "selected": selected,
        "cities": cities,
        "countries": countries,
        "pool": pool,
        "mullvad_location": mullvad_location,
        "mullvad_location_lost": mullvad_location_lost,
        "samples": samples,
        "events": events,
        "outside": outside::json(&handshakes, checked.as_ref()),
    });
    fill(&mut data, since);
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(host_lines: &str) -> String {
        format!("GET /data.json HTTP/1.1\r\n{host_lines}Accept: */*")
    }

    #[test]
    fn host_of_this_computer_is_answered() {
        assert!(host_ok(&head("Host: 127.0.0.1:8765\r\n"), 8765));
        assert!(host_ok(&head("host: localhost:8765\r\n"), 8765));
        assert!(host_ok(&head("HOST:LocalHost:8765\r\n"), 8765));
        assert!(host_ok(&head("Host: 127.0.0.1\r\n"), 80));
    }

    #[test]
    fn other_hosts_are_refused() {
        // DNS rebinding: the name of the website, at 127.0.0.1.
        assert!(!host_ok(&head("Host: evil.example:8765\r\n"), 8765));
        assert!(!host_ok(&head("Host: 127.0.0.1.evil.example:8765\r\n"), 8765));
        assert!(!host_ok(&head("Host: localhost.evil.example:8765\r\n"), 8765));
        assert!(!host_ok(&head("Host: 127.0.0.1:8766\r\n"), 8765));
        assert!(!host_ok(&head("Host: 127.0.0.1\r\n"), 8765));
        assert!(!host_ok(&head("Host: [::1]:8765\r\n"), 8765));
        assert!(!host_ok(&head(""), 8765));
        // Two Host headers: which one a proxy or browser used is not known.
        assert!(!host_ok(
            &head("Host: 127.0.0.1:8765\r\nHost: evil.example:8765\r\n"),
            8765
        ));
        // Only the header named Host counts, not one that ends in Host.
        assert!(!host_ok("GET / HTTP/1.1\r\nX-Host: 127.0.0.1:8765", 8765));
        // A host in the request line is not a Host header.
        assert!(!host_ok("GET http://127.0.0.1:8765/ HTTP/1.1\r\nAccept: */*", 8765));
    }

    #[test]
    fn port_is_digits_only_with_no_zero_in_front() {
        assert!(!host_ok(&head("Host: 127.0.0.1:+8765\r\n"), 8765));
        assert!(!host_ok(&head("Host: 127.0.0.1:08765\r\n"), 8765));
        assert!(!host_ok(&head("Host: 127.0.0.1:\r\n"), 8765));
        assert_eq!(port_number("8765"), Some(8765));
        assert_eq!(port_number("+8765"), None);
        assert_eq!(port_number("08765"), None);
        assert_eq!(port_number("0"), None);
        assert_eq!(port_number(" 8765"), None);
        assert_eq!(port_number("65536"), None);
    }

    fn site(lines: &str) -> bool {
        site_ok(&head(&format!("Host: 127.0.0.1:8765\r\n{lines}")), 8765)
    }

    #[test]
    fn requests_of_this_page_are_answered() {
        // curl and the menu bar app send neither header.
        assert!(site(""));
        assert!(site("Sec-Fetch-Site: same-origin\r\n"));
        assert!(site("sec-fetch-site:none\r\n"));
        assert!(site("Origin: http://127.0.0.1:8765\r\n"));
        assert!(site("ORIGIN: http://localhost:8765\r\nSec-Fetch-Site: same-origin\r\n"));
        assert!(site_ok(&head("Origin: http://127.0.0.1\r\n"), 80));
    }

    #[test]
    fn requests_of_other_sites_are_refused() {
        assert!(!site("Sec-Fetch-Site: cross-site\r\n"));
        assert!(!site("Sec-Fetch-Site: same-site\r\n"));
        assert!(!site("Sec-Fetch-Site: \r\n"));
        assert!(!site("Origin: https://evil.example\r\n"));
        assert!(!site("Origin: null\r\n"));
        assert!(!site("Origin: https://127.0.0.1:8765\r\n"));
        assert!(!site("Origin: http://127.0.0.1:8766\r\n"));
        assert!(!site("Origin: http://127.0.0.1:8765/\r\n"));
        assert!(!site("Origin: http://127.0.0.1\r\n"));
        assert!(!site("Origin: http://127.0.0.1:8765\r\nSec-Fetch-Site: cross-site\r\n"));
        // Twice: which one counts is not known.
        assert!(!site("Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site\r\n"));
        assert!(!site("Sec-Fetch-Site: none\r\nsec-fetch-site: none\r\n"));
        assert!(!site(
            "Origin: http://127.0.0.1:8765\r\nOrigin: https://evil.example\r\n"
        ));
    }

    fn allow(path: &str, lines: &str) -> bool {
        allowed(
            &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n{lines}Accept: */*"),
            8765,
        )
    }

    const NAVIGATE: &str = "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n";

    #[test]
    fn link_from_another_site_opens_the_page() {
        assert!(allow("/", NAVIGATE));
        assert!(allow("/?x=1", NAVIGATE));
        assert!(allow(
            "/",
            "Sec-Fetch-Site: same-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n"
        ));
        // A form that posts from another site also opens a tab, with an Origin.
        assert!(allow("/", &format!("{NAVIGATE}Origin: https://evil.example\r\n")));
        // Not in a frame, not as an image or a fetch.
        assert!(!allow(
            "/",
            "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: iframe\r\n"
        ));
        assert!(!allow(
            "/",
            "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: no-cors\r\nSec-Fetch-Dest: image\r\n"
        ));
        assert!(!allow(
            "/",
            "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\n"
        ));
        assert!(!allow(
            "/",
            "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Dest: document\r\n"
        ));
        assert!(!allow("/", &format!("{NAVIGATE}Sec-Fetch-Mode: navigate\r\n")));
        // A link opens only the page, never data.json or another path.
        assert!(!allow("/data.json", &format!("{NAVIGATE}X-Relay-Picker: 1\r\n")));
        assert!(!allow("/other", NAVIGATE));
        // The Host is checked first.
        assert!(!allowed(
            &format!("GET / HTTP/1.1\r\nHost: evil.example:8765\r\n{NAVIGATE}"),
            8765
        ));
    }

    #[test]
    fn flaky_needs_the_header_of_the_page_too() {
        // flaky.json can disconnect Mullvad.
        assert!(allow("/flaky.json?on=1", "X-Relay-Picker: 1\r\n"));
        assert!(!allow("/flaky.json?on=1", ""));
        assert!(!allow(
            "/flaky.json?on=1",
            "X-Relay-Picker: 1\r\nSec-Fetch-Site: cross-site\r\n"
        ));
        assert!(!allow("/flaky.json?on=1", &format!("{NAVIGATE}X-Relay-Picker: 1\r\n")));
    }

    #[test]
    fn data_needs_the_header_of_the_page() {
        assert!(allow("/data.json", "X-Relay-Picker: 1\r\n"));
        assert!(allow(
            "/data.json?t=1",
            "x-relay-picker:1\r\nSec-Fetch-Site: same-origin\r\n"
        ));
        // An image of a browser without Sec-Fetch-Site: no header, no Origin.
        assert!(!allow("/data.json", ""));
        assert!(!allow("/data.json", "X-Relay-Picker: 0\r\n"));
        assert!(!allow("/data.json", "X-Relay-Picker: 1\r\nX-Relay-Picker: 1\r\n"));
        assert!(!allow(
            "/data.json",
            "X-Relay-Picker: 1\r\nSec-Fetch-Site: cross-site\r\n"
        ));
        assert!(!allow(
            "/data.json",
            "X-Relay-Picker: 1\r\nOrigin: https://evil.example\r\n"
        ));
        // recheck.json, which opens a test tunnel, needs it too.
        assert!(allow("/recheck.json", "X-Relay-Picker: 1\r\n"));
        assert!(!allow("/recheck.json", ""));
        assert!(!allow(
            "/recheck.json",
            "X-Relay-Picker: 1\r\nSec-Fetch-Site: cross-site\r\n"
        ));
        assert!(!allow("/recheck.json", &format!("{NAVIGATE}X-Relay-Picker: 1\r\n")));
        // The page and a 404 do not need it.
        assert!(allow("/", ""));
        assert!(allow("/other", ""));
        assert!(!allow("/other", "Sec-Fetch-Site: cross-site\r\n"));
    }

    #[test]
    fn data_without_the_header_gets_a_hint_only_from_this_computer() {
        let lacks = |lines: &str| {
            lacks_header(
                &format!("GET /data.json HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n{lines}Accept: */*"),
                8765,
            )
        };
        assert!(lacks(""));
        assert!(lacks("X-Relay-Picker: 0\r\n"));
        assert!(lacks("Sec-Fetch-Site: none\r\n"));
        assert!(!lacks("X-Relay-Picker: 1\r\n"));
        assert!(!lacks("Sec-Fetch-Site: cross-site\r\n"));
        assert!(!lacks("Origin: https://evil.example\r\n"));
        assert!(!lacks_header(
            "GET /data.json HTTP/1.1\r\nHost: evil.example:8765",
            8765
        ));
        assert!(!lacks_header("GET / HTTP/1.1\r\nHost: 127.0.0.1:8765", 8765));
        assert!(lacks_header("GET /recheck.json HTTP/1.1\r\nHost: 127.0.0.1:8765", 8765));
        assert!(lacks_header(
            "GET /flaky.json?on=1 HTTP/1.1\r\nHost: 127.0.0.1:8765",
            8765
        ));
    }

    #[test]
    fn path_has_no_query() {
        assert_eq!(path("GET /data.json?t=1 HTTP/1.1\r\nHost: x"), "/data.json");
        assert_eq!(path("GET / HTTP/1.1"), "/");
        assert_eq!(path(""), "/");
        // Only the request line has the path, not the headers after it.
        assert_eq!(path("GET\r\nHost: 127.0.0.1:8765"), "/");
    }

    #[test]
    fn outside_is_asked_with_outside_1() {
        let asks = |target: &str| wants_outside(&format!("GET {target} HTTP/1.1\r\nHost: x"));
        assert!(asks("/data.json?outside=1"));
        assert!(asks("/data.json?since=5&outside=1"));
        assert!(!asks("/data.json"));
        assert!(!asks("/data.json?outside=0"));
        assert!(!asks("/data.json?outside=1x"));
        assert!(!asks("/data.json?since=5"));
        // A query with outside=1 has a since that can still be read.
        assert_eq!(since("GET /data.json?outside=1&since=5 HTTP/1.1"), Ok(Some(5)));
    }

    #[test]
    fn since_is_a_unix_time_in_the_query() {
        let since_of = |target: &str| since(&format!("GET {target} HTTP/1.1\r\nHost: x"));
        assert_eq!(since_of("/data.json"), Ok(None));
        assert_eq!(since_of("/data.json?t=1"), Ok(None));
        assert_eq!(since_of("/data.json?since=1767225600"), Ok(Some(1767225600)));
        assert_eq!(since_of("/data.json?t=1&since=0"), Ok(Some(0)));
        // Only the request line has the query, not the headers after it.
        assert_eq!(since("GET /data.json HTTP/1.1\r\nX: ?since=5"), Ok(None));
        for bad in ["", "-5", "+5", "1.5", "5x", " 5", "99999999999999999999", "5&since=6"] {
            assert_eq!(since_of(&format!("/data.json?since={bad}")), Err(()), "{bad}");
        }
    }

    #[test]
    fn recent_keeps_the_events_since_and_what_the_menu_shows() {
        let events: Vec<Value> = [
            r#"{"at":10,"relay":"a","kind":"change","from":"z","by":"watch"}"#,
            r#"{"at":20,"relay":"a","kind":"light","ms":5}"#,
            r#"{"at":30,"relay":"b","kind":"change","from":"a","by":"watch"}"#,
            r#"{"at":40,"relay":"b","kind":"no_answer"}"#,
            r#"{"at":50,"relay":"c","kind":"refused","score":1,"current":"b","current_score":2}"#,
            r#"{"at":60,"relay":"c","kind":"light","ms":7}"#,
            r#"{"at":70,"relay":"b","kind":"light","ms":6}"#,
        ]
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
        let at = |kept: Vec<Value>| kept.iter().map(|e| e["at"].as_u64().unwrap()).collect::<Vec<_>>();

        // No since: all of them, as before.
        assert_eq!(
            at(recent(events.clone(), None, Some("b"))),
            [10, 20, 30, 40, 50, 60, 70]
        );
        // From 50 on, with the newest change (30), in the order of the file.
        assert_eq!(at(recent(events.clone(), Some(50), Some("b"))), [30, 50, 60, 70]);
        assert_eq!(at(recent(events.clone(), Some(0), None)), [10, 20, 30, 40, 50, 60, 70]);
        // Nothing that recent: the newest change, and the newest small test of
        // the connected relay, with or without a handshake.
        assert_eq!(at(recent(events.clone(), Some(80), Some("b"))), [30, 70]);
        assert_eq!(at(recent(events[..6].to_vec(), Some(80), Some("b"))), [30, 40]);
        assert_eq!(at(recent(events.clone(), Some(80), Some("a"))), [20, 30]);
        // Mullvad is not connected: only the newest change.
        assert_eq!(at(recent(events.clone(), Some(80), None)), [30]);
        // A relay with no small test, and a history with no change.
        assert_eq!(
            at(recent(events[1..2].to_vec(), Some(80), Some("x"))),
            Vec::<u64>::new()
        );
        // A day line goes by its time, and is not the newest small test.
        let days: Vec<Value> = [
            r#"{"at":0,"relay":"b","kind":"day","ms":4,"tests":3,"no_answer":1}"#,
            r#"{"at":86400,"relay":"b","kind":"day","tests":2,"no_answer":2}"#,
        ]
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
        assert_eq!(at(recent(days.clone(), Some(80), Some("b"))), [86400]);
        assert_eq!(at(recent(days.clone(), Some(90000), Some("b"))), Vec::<u64>::new());
        assert_eq!(at(recent(days, None, Some("b"))), [0, 86400]);
        // The newest change that --dry-run showed stays too, however old.
        let shown: Vec<Value> = [
            r#"{"at":10,"relay":"c","kind":"would_change","from":"b","by":"watch"}"#,
            r#"{"at":20,"relay":"d","kind":"would_change","from":"b","by":"watch"}"#,
            r#"{"at":30,"relay":"b","kind":"light","ms":6}"#,
        ]
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
        assert_eq!(at(recent(shown.clone(), Some(80), None)), [20]);
        assert_eq!(at(recent(shown, Some(15), Some("b"))), [20, 30]);
    }

    #[test]
    fn cities_come_from_all_the_rows() {
        let rows: Vec<Value> = [
            json!({"at": 10, "relay": "de-fra-wg-001", "kind": "change"}),
            json!({"at": 20, "relay": "se-got-wg-001", "kind": "light", "ms": 5}),
            json!({"at": 30, "relay": "se-got-wg-001", "kind": "light", "ms": 6}),
            json!({"at": 40, "relay": "direct", "dns_ms": 1}),
            json!({"at": 50, "kind": "error"}),
        ]
        .into();
        let cities = cities(&crate::relays::example(), rows.iter());
        // Each relay that a row names gets its city once, and a row with no relay adds nothing.
        assert_eq!(
            Value::Object(cities),
            json!({"de-fra-wg-001": "Frankfurt", "se-got-wg-001": "Gothenburg", "direct": "-"})
        );
    }

    #[test]
    fn timed_gives_up_at_the_deadline() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        // The client sends nothing. If Timed did not stop the read, this would.
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        let start = Instant::now();
        let err = Timed {
            stream: &server,
            deadline: start,
        }
        .read(&mut [0; 1])
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_millis(500));

        let start = Instant::now();
        let deadline = start + Duration::from_millis(50);
        assert!(Timed {
            stream: &server,
            deadline
        }
        .read(&mut [0; 1])
        .is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    /// Gives the bytes `step` at a time, as a socket can.
    struct Slow<'a>(&'a [u8], usize);
    impl Read for Slow<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.len().min(buf.len()).min(self.1);
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn head_is_read_over_several_reads() {
        let request = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\nbody";
        // With 1 or 2 bytes a read, the empty line comes in more than one read.
        for step in [1, 2, 7, 1024] {
            let got = read_head(&mut Slow(request, step)).unwrap();
            assert_eq!(got.as_deref(), Some("GET / HTTP/1.1\r\nHost: 127.0.0.1:8765"));
        }
    }

    #[test]
    fn head_without_end_or_too_long_is_none() {
        assert_eq!(read_head(&mut Slow(b"GET / HTTP/1.1\r\nHost: x", 7)).unwrap(), None);
        let long = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        assert_eq!(read_head(&mut Slow(long.as_bytes(), 7)).unwrap(), None);
        // The head with its empty line fits in MAX_HEAD exactly, or not at all.
        let line = "GET / HTTP/1.1\r\nX: ";
        let fits = format!("{line}{}\r\n\r\n", "a".repeat(MAX_HEAD - line.len() - 4));
        assert!(read_head(&mut Slow(fits.as_bytes(), 1024)).unwrap().is_some());
        let over = format!("{line}{}\r\n\r\n", "a".repeat(MAX_HEAD - line.len() - 3));
        assert_eq!(read_head(&mut Slow(over.as_bytes(), 1024)).unwrap(), None);
    }

    /// The whole reply of the server at `port` to `request`.
    fn ask(port: u16, request: &str) -> Vec<u8> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).unwrap();
        reply
    }

    /// Starts a server of the example relays, and gives its port.
    fn start() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let live: &'static Live = Box::leak(Box::new(crate::relays::example_live()));
        std::thread::spawn(move || serve(listener, live, &[]));
        port
    }

    #[test]
    fn server_answers_only_this_computer() {
        let port = start();

        let reply = ask(port, &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"));
        let reply = String::from_utf8(reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
        assert!(reply.contains("\r\nX-Content-Type-Options: nosniff\r\n"));
        assert!(reply.contains(&format!("\r\nContent-Security-Policy: {CSP}\r\n")));
        assert!(reply.contains("\r\nCross-Origin-Resource-Policy: same-origin\r\n"));
        assert!(reply.contains("\r\nCross-Origin-Opener-Policy: same-origin\r\n"));
        assert!(reply.contains("\r\nReferrer-Policy: no-referrer\r\n"));
        assert!(reply.ends_with(PAGE));

        // DNS rebinding: the connection is closed, with not one byte.
        let reply = ask(port, &format!("GET / HTTP/1.1\r\nHost: evil.example:{port}\r\n\r\n"));
        assert!(reply.is_empty());

        // Another site, with the right Host: no byte either.
        let host = format!("Host: 127.0.0.1:{port}\r\n");
        let request =
            format!("GET /data.json HTTP/1.1\r\n{host}X-Relay-Picker: 1\r\nSec-Fetch-Site: cross-site\r\n\r\n");
        assert!(ask(port, &request).is_empty());
        let request = format!("GET / HTTP/1.1\r\n{host}Origin: https://evil.example\r\n\r\n");
        assert!(ask(port, &request).is_empty());

        // A link from another site opens the page, and only the page.
        let navigate = "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n";
        let reply = ask(port, &format!("GET / HTTP/1.1\r\n{host}{navigate}\r\n"));
        assert!(String::from_utf8(reply).unwrap().starts_with("HTTP/1.1 200 OK\r\n"));
        let request = format!("GET /data.json HTTP/1.1\r\n{host}X-Relay-Picker: 1\r\n{navigate}\r\n");
        assert!(ask(port, &request).is_empty());
    }

    #[test]
    fn server_names_the_header_to_a_request_without_it() {
        let port = start();
        let host = format!("Host: 127.0.0.1:{port}\r\n");
        // data.json without the header of the page, as an old script with curl:
        // 400, and a line that names the header.
        let request = format!("GET /data.json HTTP/1.1\r\n{host}\r\n");
        let reply = String::from_utf8(ask(port, &request)).unwrap();
        assert!(reply.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{reply}");
        assert!(reply.contains("\r\nContent-Type: text/plain\r\n"));
        assert!(reply.contains("\r\nX-Content-Type-Options: nosniff\r\n"));
        assert!(reply.ends_with(&format!("\r\n\r\n{NEEDS_HEADER}")));
        // Without the header from another site: still not one byte.
        let request = format!("GET /data.json HTTP/1.1\r\n{host}Sec-Fetch-Site: cross-site\r\n\r\n");
        assert!(ask(port, &request).is_empty());
    }

    #[test]
    fn server_refuses_a_bad_since() {
        let port = start();
        let host = format!("Host: 127.0.0.1:{port}\r\nX-Relay-Picker: 1\r\n");
        let request = format!("GET /data.json?since=yesterday HTTP/1.1\r\n{host}\r\n");
        let reply = String::from_utf8(ask(port, &request)).unwrap();
        assert!(reply.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{reply}");
        assert!(reply.ends_with(&format!("\r\n\r\n{BAD_SINCE}")));
    }

    /// A line of samples.jsonl: score `dns + loaded`.
    fn full(relay: &str, at: u64, dns: f64, loaded: f64, mbps: f64) -> Value {
        json!({"relay": relay, "at": at, "handshake_ms": 1.0, "dns_ms": dns, "idle_ms": 3.0,
               "loaded_ms": loaded, "down_mbps": mbps})
    }

    fn filled(samples: Vec<Value>, events: Vec<Value>, pool: Option<&[&str]>, connected: Option<&str>) -> Value {
        let mut data = json!({
            "connected": connected,
            "selected": connected,
            "pool": pool.map(|relays| json!({"name": "pool", "relays": relays})),
            "samples": samples,
            "events": events,
        });
        fill(&mut data, None);
        data
    }

    fn names(rows: &Value) -> Vec<&str> {
        rows.as_array()
            .unwrap()
            .iter()
            .map(|r| r["relay"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn each_sample_has_failed_and_score() {
        let samples = vec![
            full("a", 1, 6.0, 30.0, 90.0),
            full("a", 2, 4000.0, 30.0, 90.0),
            full("a", 3, 6.0, 2000.0, 90.0),
            full("a", 4, 6.0, 30.0, 0.0),
            json!({"relay": "a", "at": 5, "note": "not a sample"}),
        ];
        let data = filled(samples, vec![], None, None);
        let rows = data["samples"].as_array().unwrap();
        assert_eq!(rows.len(), 4, "the line that is not a sample is left out");
        assert_eq!(rows[0]["score"], 36.0);
        assert_eq!(rows[0]["dns_ms"], 6.0, "the fields of the line stay");
        let failed: Vec<bool> = rows.iter().map(|r| r["failed"].as_bool().unwrap()).collect();
        assert_eq!(failed, [false, true, true, true]);
        assert_eq!(data["keep_days"], store::KEEP_DAYS);
    }

    #[test]
    fn ranking_is_the_pool_best_median_score_first() {
        let samples = vec![
            full("a", 1, 10.0, 50.0, 90.0),
            full("a", 2, 10.0, 10.0, 80.0),
            full("b", 3, 10.0, 20.0, 100.0),
            // A failed test does not count, nor the direct line.
            full("b", 4, 4000.0, 20.0, 100.0),
            full("direct", 5, 1.0, 1.0, 900.0),
            // Not in the pool, and not the current relay.
            full("x", 6, 1.0, 1.0, 100.0),
            // Not in the pool, but the current relay.
            full("c", 7, 10.0, 70.0, 95.0),
        ];
        let data = filled(samples, vec![], Some(&["a", "b"]), Some("c"));
        assert_eq!(names(&data["ranking"]), ["a", "b", "c"]);
        // The best relay that isn't the current one.
        assert_eq!(data["another"], "a");
        assert_eq!(
            filled(vec![full("a", 1, 1.0, 1.0, 90.0)], vec![], None, Some("a"))["another"],
            Value::Null
        );
        // Of 2 tests, the lower score and the higher speed.
        assert_eq!(
            data["ranking"][0],
            json!({"relay": "a", "score": 20.0, "mbps": 90.0, "tests": 2})
        );
        assert_eq!(data["ranking"][1]["tests"], 1);
    }

    #[test]
    fn ranking_leaves_out_a_slow_relay() {
        // The median speed is 90 Mbps: "slow" is below half of it, "half" just at it.
        let samples = vec![
            full("slow", 1, 1.0, 1.0, 44.0),
            full("half", 2, 1.0, 2.0, 45.0),
            full("a", 3, 10.0, 10.0, 90.0),
            full("b", 4, 10.0, 20.0, 95.0),
        ];
        let data = filled(samples, vec![], None, None);
        assert_eq!(names(&data["ranking"]), ["half", "a", "b"]);
    }

    #[test]
    fn table_has_each_relay_with_a_test_since() {
        let samples = vec![
            full("old", 50, 1.0, 1.0, 90.0),
            full("a", 100, 10.0, 30.0, 80.0),
            full("a", 110, 10.0, 10.0, 90.0),
            full("a", 120, 4000.0, 10.0, 90.0),
            full("b", 130, 5.0, 5.0, 70.0),
        ];
        let events = vec![
            json!({"at": 60, "relay": "old", "kind": "light", "ms": 1.0}),
            json!({"at": 100, "relay": "a", "kind": "light", "ms": 9.0}),
            json!({"at": 140, "relay": "a", "kind": "no_answer"}),
            // A day of 4 tests, 1 with no handshake: 3 tests at 20 ms.
            json!({"at": 100, "relay": "a", "kind": "day", "ms": 20.0, "tests": 4, "no_answer": 1}),
            json!({"at": 150, "relay": "small-only", "kind": "light", "ms": 7.0}),
            json!({"at": 150, "relay": "b", "kind": "change", "from": "a", "by": "watch"}),
        ];
        let mut data = json!({"samples": samples, "events": events});
        fill(&mut data, Some(100));
        assert_eq!(names(&data["relays"]), ["b", "a", "small-only"]);
        assert_eq!(
            data["relays"][1],
            json!({"relay": "a", "tests": 2, "failed": 1, "score": 20.0, "idle_ms": 3.0, "down_mbps": 90.0,
                   "small_ms": 20.0, "no_handshake": 2, "last": 100 + HALF_DAY})
        );
        assert_eq!(data["relays"][2]["score"], Value::Null);
        assert_eq!(data["relays"][0]["last"], 130, "a change is not a test");
    }

    #[test]
    fn bar_speed_is_the_median_of_the_newest_tests_or_the_newest_if_faster() {
        let day = 24 * 3600;
        let tests = |speeds: &[(u64, f64)]| speeds.iter().map(|&(at, mbps)| full("r", at, 1.0, 1.0, mbps)).collect();
        let speed = |samples| filled(samples, vec![], None, Some("r"))["bar_speed"].clone();
        // The newest 3: 100, 50, 120 (the oldest, 10, is not one of them).
        let three = speed(tests(&[(1, 10.0), (2, 120.0), (3, 50.0), (4, 100.0)]));
        assert_eq!(
            three,
            json!({"mbps": 100.0, "source": "the median of the newest 3 full tests with a result"})
        );
        // The newest is faster than the median.
        assert_eq!(speed(tests(&[(1, 10.0), (2, 20.0), (3, 300.0)]))["mbps"], 300.0);
        // A failed newest test does not count; a test more than 7 days before the newest does not either.
        let mut samples: Vec<Value> = tests(&[(1, 5.0), (8 * day, 40.0), (8 * day + 1, 60.0)]);
        samples.push(full("r", 9 * day, 4000.0, 1.0, 999.0));
        let two = speed(samples);
        assert_eq!(
            two,
            json!({"mbps": 60.0, "source": "the faster of the newest 2 full tests with a result"})
        );
        // Not connected, or no test with a result: none.
        assert_eq!(filled(tests(&[(1, 9.0)]), vec![], None, None)["bar_speed"], Value::Null);
        assert_eq!(speed(vec![full("r", 1, 4000.0, 1.0, 9.0)]), Value::Null);
    }
}

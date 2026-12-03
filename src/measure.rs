//! What is measured, and the measurement of the direct line (no VPN).
//! `tunnel.rs` does the same measurement through a relay.
//!
//! The score of a connection is the delay that a new page load gets:
//! one DNS lookup plus one round trip while the line is busy.

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A TCP connect to port 443 of one of these takes one round trip.
pub const PROBE_TARGETS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(9, 9, 9, 9),
];
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
pub const PROBE_GAP: Duration = Duration::from_millis(150);
pub const IDLE_PROBES: usize = 12;

pub const DNS_NAMES: [&str; 5] = ["google.com", "github.com", "wikipedia.org", "amazon.com", "apple.com"];
pub const DNS_TIMEOUT: Duration = Duration::from_secs(4);

/// Large HTTPS files (host, path) that make the line busy.
/// Through a relay, the second is used if the first gives no result: the
/// reasons are in `Sample::skipped`. See `Tunnel::loaded`.
/// On the direct line, each download asks for the other file after a request
/// that fails (see `direct_download`).
/// Cloudflare answers 200 to `bytes=99999999` and 403 from 100000000 (seen
/// 2026-12-01). The limit is not documented and may move, so 90 MB keeps a
/// margin below it.
/// Through a relay each download gets the file once, and only the bytes after
/// the 1 s warm-up count. So the measured speed is highest, about 480 Mbps,
/// when the 4 files (`LOAD_STREAMS`) end just at the end of the 6 s test. On a
/// faster line it is lower, because a file that ends early leaves part of the
/// timed 5 s with no bytes (`Load::ended` shows it): a true 1 Gbps measures
/// about 380 Mbps, and a line that gets all 4 files within the warm-up (about
/// 2.9 Gbps) measures 0, a failed test. The direct line asks for the file
/// again after it ends, so it has no such limit.
pub const LOAD_FILES: [(&str, &str); 2] = [
    ("speed.cloudflare.com", "/__down?bytes=90000000"),
    ("mensura.cdn-apple.com", "/api/v1/gm/large"),
];
pub const LOAD_STREAMS: usize = 4;
pub const LOAD_WARMUP: Duration = Duration::from_secs(1);
pub const LOAD_TIME: Duration = Duration::from_secs(5);
/// A download speed below this part of the usual speed of the relay (see
/// `store::usual_mbps`) is slow: the full test downloads again, and keeps the
/// faster of the two runs. A run can be too slow (the line busy with something
/// else, a server that sends little), not too fast. Only a relay with at
/// least 3 full tests with a result in the last 7 days has a usual speed, so
/// a relay with fewer keeps its single run.
pub const SLOW_RATIO: f64 = 0.25;

#[derive(Serialize, Deserialize, Clone)]
pub struct Sample {
    /// Relay hostname, or "direct" for the line without the VPN.
    pub relay: String,
    /// Unix time of the measurement.
    pub at: u64,
    /// Round trip to the relay itself. Zero for the direct line.
    pub handshake_ms: f64,
    /// Median DNS lookup time.
    pub dns_ms: f64,
    /// Median round trip, line idle.
    pub idle_ms: f64,
    /// Round trip with the line busy. See `Idle::loaded_ms`.
    pub loaded_ms: f64,
    pub down_mbps: f64,
    /// What the downloads got, to explain `down_mbps`. Not in samples of
    /// earlier versions. Through a relay, not there when no file of
    /// `LOAD_FILES` gave a result: `skipped` then has the reason of each
    /// file. On the direct line, not there when no request of a download got
    /// a reply (ureq takes a status of 400 or more as no reply; see
    /// `direct_download`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load: Option<Load>,
    /// Each file of `LOAD_FILES` that gave no result through the relay, as
    /// "host: reason", in order: the file in `load` is the next one (when
    /// there is no `load`, every file is here). The reason is one of:
    /// - "lookup failed": the resolver of the relay gave no address for the
    ///   host;
    /// - "status 429", or another status that is not 200: the server refused
    ///   a download, even if other downloads got a 200. The run stops at once;
    /// - "TLS error": a TLS error in a download, at any time. The run stops at
    ///   once too, as for a status that is not 200. Only these two stop it: a
    ///   download that gets no reply (no connect, or a server that sends
    ///   nothing), or that the server cuts part way, does not; it shows as a
    ///   small number in `Load::stream_bytes`, and the run has a result if
    ///   another download got a 200;
    /// - "no reply": no download got the whole head of a reply of 200 by the
    ///   end of the test: no connect, no TLS handshake, or no whole head;
    /// - "no warm-up" or "no probe result": the test ended before the end of
    ///   `LOAD_WARMUP`, or before a probe of the busy line ended. The test
    ///   runs its whole time unless a run stops at once, so these happen only
    ///   when the program did not run for seconds in the test (it was
    ///   paused);
    /// - "not a valid host name": this cannot happen with the hosts of
    ///   `LOAD_FILES`;
    /// - "TLS setup failed": this should not happen (only if the system gives
    ///   no random bytes).
    ///
    /// Only the first run of each file is there, not a second run of a slow
    /// run (see `SLOW_RATIO`). Not there when the first file gave a result,
    /// nor on the direct line. See `Tunnel::loaded`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
}

/// What the downloads of a full test got.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Load {
    /// The servers of `LOAD_FILES` that sent the file: they replied to at
    /// least one download. Through a relay the reply had the status 200; on
    /// the direct line it could have any status below 400, after redirects
    /// (see `direct_download`). In the tunnel there is one; a direct test can
    /// have both, as a download asks for the other file after a request that
    /// fails.
    pub hosts: Vec<String>,
    /// The bytes of the file that each download got in the timed part, after
    /// `LOAD_WARMUP`: about `LOAD_TIME`. On the direct line it can be up to
    /// about 2 s longer, as `direct_loaded` checks the time only between
    /// probes, and a probe can take `PROBE_TIMEOUT` plus `PROBE_GAP`. The
    /// speed divides the bytes by the real time. The head of the HTTP reply is not counted.
    pub stream_bytes: Vec<u64>,
    /// The downloads whose file ended before the end of the test, warm-up
    /// included: after a reply, the whole file arrived or the server closed
    /// the connection. The reply is one of 200 through a relay; on the direct
    /// line it is any status below 400, after redirects (see
    /// `direct_download`). A download that the client gave up (a timeout), or
    /// that got no such reply, is not counted. Each download counts once:
    /// a direct one then gets the file again, one in the tunnel stops.
    pub ended: usize,
    /// The download ran two times (see `SLOW_RATIO`): the speed of the run
    /// that was not kept. Not there if the second run had no result (for one
    /// of the reasons in `Sample::skipped`): then the first run is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_mbps: Option<f64>,
}

/// True if `mbps` is slow for a relay with the usual speed `usual`: see `SLOW_RATIO`.
pub fn slow(mbps: f64, usual: Option<f64>) -> bool {
    usual.is_some_and(|u| mbps < SLOW_RATIO * u)
}

impl Sample {
    pub fn new(relay: &str, handshake_ms: f64, dns_ms: f64, idle_ms: f64, (loaded_ms, down_mbps): (f64, f64)) -> Self {
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        Sample {
            relay: relay.to_owned(),
            at,
            handshake_ms,
            dns_ms,
            idle_ms,
            loaded_ms,
            down_mbps,
            load: None,
            skipped: Vec::new(),
        }
    }

    /// A timeout value (DNS 4 s, round trip 2 s), or no download: no result.
    /// data.json has it on each sample, for the app and the page: see `ui::fill`.
    pub fn failed(&self) -> bool {
        self.dns_ms >= ms(DNS_TIMEOUT) - 1.0 || self.loaded_ms >= ms(PROBE_TIMEOUT) - 1.0 || self.down_mbps <= 0.0
    }

    /// Lower is better.
    pub fn score(&self) -> f64 {
        self.dns_ms + self.loaded_ms
    }
}

/// The median of `times`, not empty. With an even count, the lower of the two
/// in the middle: a time can come out too long (the line busy with something
/// else), not too short. Scores and small tests take their medians this way.
pub fn lower_median(times: &[f64]) -> f64 {
    let mut v = times.to_vec();
    v.sort_by(|a, b| a.total_cmp(b));
    v[(v.len() - 1) / 2]
}

/// The median of `speeds`, not empty. With an even count, the higher of the
/// two in the middle, for the opposite reason to `lower_median`: a run can
/// measure a speed that is too low (the line busy with something else, a
/// server that sends little), not one that is too high.
pub fn higher_median(speeds: &[f64]) -> f64 {
    let mut v = speeds.to_vec();
    v.sort_by(|a, b| a.total_cmp(b));
    v[v.len() / 2]
}

/// The median of `times` that each stand for a number of tests, taken as
/// `lower_median` takes it: the time that the middle test, or the lower of the
/// two in the middle, has. A time that stands for no test counts for nothing.
/// `None` if they stand for no test.
pub fn weighted_lower_median(times: &[(f64, u64)]) -> Option<f64> {
    let mut v: Vec<(f64, u64)> = times.iter().copied().filter(|&(_, n)| n > 0).collect();
    v.sort_by(|a, b| a.0.total_cmp(&b.0));
    let half = v.iter().map(|&(_, n)| n).sum::<u64>().div_ceil(2);
    let mut seen = 0;
    v.into_iter()
        .find(|&(_, n)| {
            seen += n;
            seen >= half
        })
        .map(|(time, _)| time)
}

pub fn quantile(values: &[f64], q: f64) -> f64 {
    let mut v = values.to_vec();
    v.sort_by(|a, b| a.total_cmp(b));
    let rank = (q * v.len() as f64).ceil() as usize;
    v[rank.clamp(1, v.len()) - 1]
}

/// Idle round trips to the probe targets. A probe is (index in `PROBE_TARGETS`, ms).
pub struct Idle {
    /// Median of all probes.
    pub ms: f64,
    by_target: [f64; 3],
}

impl Idle {
    pub fn new(probes: &[(usize, f64)]) -> Idle {
        let of = |target| {
            probes
                .iter()
                .filter(|p| target == 3 || p.0 == target)
                .map(|p| p.1)
                .collect::<Vec<_>>()
        };
        Idle {
            ms: quantile(&of(3), 0.5),
            by_target: [0, 1, 2].map(|t| quantile(&of(t), 0.5)),
        }
    }

    /// The round trip with the line busy: the idle round trip plus the 90th
    /// percentile of the increase under load. Each probe is compared with the
    /// idle time of its own target, because the targets are at different distances.
    pub fn loaded_ms(&self, probes: &[(usize, f64)]) -> f64 {
        let increases: Vec<f64> = probes
            .iter()
            .map(|&(target, time)| (time - self.by_target[target]).max(0.0))
            .collect();
        self.ms + quantile(&increases, 0.9)
    }
}

pub fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// A DNS query for the A record of `name`.
pub fn dns_query(name: &str, id: u16) -> Vec<u8> {
    let mut packet = Vec::from(id.to_be_bytes());
    packet.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // recursion desired, one question
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend(label.as_bytes());
    }
    packet.extend([0, 0, 1, 0, 1]); // end of name, type A, class IN
    packet
}

/// The first A record of a DNS reply.
pub fn dns_answer(reply: &[u8]) -> Option<Ipv4Addr> {
    // A name is a list of labels that ends with 0, or ends with a 2-byte pointer.
    let skip_name = |mut i: usize| loop {
        match *reply.get(i)? {
            0 => return Some(i + 1),
            n if n >= 0xc0 => return Some(i + 2),
            n => i += 1 + n as usize,
        }
    };
    let answers = u16::from_be_bytes([*reply.get(6)?, *reply.get(7)?]);
    let mut i = skip_name(12)? + 4;
    for _ in 0..answers {
        i = skip_name(i)?;
        let record_type = u16::from_be_bytes([*reply.get(i)?, *reply.get(i + 1)?]);
        let length = u16::from_be_bytes([*reply.get(i + 8)?, *reply.get(i + 9)?]) as usize;
        let data = reply.get(i + 10..i + 10 + length)?;
        if record_type == 1 && length == 4 {
            return Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
        }
        i += 10 + length;
    }
    None
}

/// Measure the line without the VPN, with the sockets of the system.
pub fn direct() -> Sample {
    let dns = direct_dns_ms();
    let probes: Vec<_> = (0..IDLE_PROBES)
        .map(|i| (i % 3, direct_round_trip_ms(PROBE_TARGETS[i % 3])))
        .collect();
    let idle = Idle::new(&probes);
    let (probes, mbps, load) = direct_loaded();
    let mut sample = Sample::new("direct", 0.0, dns, idle.ms, (idle.loaded_ms(&probes), mbps));
    // No server sent the file: there is nothing to explain.
    sample.load = Some(load).filter(|l| !l.hosts.is_empty());
    sample
}

fn direct_round_trip_ms(target: Ipv4Addr) -> f64 {
    let start = Instant::now();
    match TcpStream::connect_timeout(&SocketAddr::from((target, 443)), PROBE_TIMEOUT) {
        Ok(_) => ms(start.elapsed()),
        Err(_) => ms(PROBE_TIMEOUT),
    }
}

/// What the direct downloads share: the bytes of each one, whether its file
/// ended (see `Load::ended`), the servers.
#[derive(Default)]
struct Downloads {
    bytes: [AtomicU64; LOAD_STREAMS],
    ended: [AtomicBool; LOAD_STREAMS],
    hosts: Mutex<Vec<String>>,
    stop: AtomicBool,
}

/// The probes while `LOAD_STREAMS` downloads run, the download speed in Mbps,
/// and what the downloads got.
fn direct_loaded() -> (Vec<(usize, f64)>, f64, Load) {
    let shared = Downloads::default();
    thread::scope(|scope| {
        for stream in 0..LOAD_STREAMS {
            let shared = &shared;
            scope.spawn(move || direct_download(shared, stream));
        }
        thread::sleep(LOAD_WARMUP);
        let start = Instant::now();
        let bytes = || {
            shared
                .bytes
                .iter()
                .map(|b| b.load(Ordering::Relaxed))
                .collect::<Vec<_>>()
        };
        let at_start = bytes();
        let mut times = Vec::new();
        while start.elapsed() < LOAD_TIME {
            let target = times.len() % 3;
            times.push((target, direct_round_trip_ms(PROBE_TARGETS[target])));
            thread::sleep(PROBE_GAP);
        }
        let stream_bytes: Vec<u64> = bytes().iter().zip(&at_start).map(|(b, s)| b - s).collect();
        let mbps = stream_bytes.iter().sum::<u64>() as f64 * 8.0 / 1e6 / start.elapsed().as_secs_f64();
        let ended = shared.ended.iter().filter(|e| e.load(Ordering::Relaxed)).count();
        shared.stop.store(true, Ordering::Relaxed);
        let mut hosts = shared.hosts.lock().map(|h| h.clone()).unwrap_or_default();
        hosts.sort();
        let load = Load {
            hosts,
            stream_bytes,
            ended,
            other_mbps: None,
        };
        (times, mbps, load)
    })
}

/// True if a read of a download body that gave no bytes means that the file
/// ended: all of it arrived (0), or the server closed or broke the connection.
/// False for a timeout of the read: the client gave up.
fn file_ended(read: &std::io::Result<usize>) -> bool {
    match read {
        Ok(n) => *n == 0,
        Err(e) => e.kind() != std::io::ErrorKind::TimedOut,
    }
}

/// One download, `stream` of `LOAD_STREAMS`, until `stop`. It asks for the
/// first file of `LOAD_FILES`. After a request that fails, it waits 200 ms and
/// asks for the other file. After a file that ends, or a read that times out,
/// it asks for the same file again.
fn direct_download(shared: &Downloads, stream: usize) {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(4))
        .timeout_read(Duration::from_secs(2))
        .build();
    let mut buf = vec![0u8; 64 * 1024];
    let mut file = 0;
    while !shared.stop.load(Ordering::Relaxed) {
        let (host, path) = LOAD_FILES[file % LOAD_FILES.len()];
        let Ok(response) = agent.get(&format!("https://{host}{path}")).call() else {
            file += 1;
            thread::sleep(Duration::from_millis(200));
            continue;
        };
        if let Ok(mut hosts) = shared.hosts.lock() {
            if !hosts.iter().any(|h| h == host) {
                hosts.push(host.to_owned());
            }
        }
        let mut body = response.into_reader();
        while !shared.stop.load(Ordering::Relaxed) {
            match body.read(&mut buf) {
                Ok(n) if n > 0 => shared.bytes[stream].fetch_add(n as u64, Ordering::Relaxed),
                read => {
                    shared.ended[stream].fetch_or(file_ended(&read), Ordering::Relaxed);
                    break;
                }
            };
        }
    }
}

/// The first IPv4 DNS server of the system.
fn nameserver() -> Option<Ipv4Addr> {
    let (list, prefix) = if cfg!(target_os = "macos") {
        let out = Command::new("scutil").arg("--dns").output().ok()?;
        (String::from_utf8_lossy(&out.stdout).into_owned(), "nameserver[")
    } else {
        (std::fs::read_to_string("/etc/resolv.conf").ok()?, "nameserver")
    };
    list.lines()
        .filter(|l| l.trim_start().starts_with(prefix))
        .filter_map(|l| l.split([' ', '\t']).next_back()?.parse().ok())
        .next()
}

fn direct_dns_ms() -> f64 {
    let Some(server) = nameserver() else {
        return ms(DNS_TIMEOUT);
    };
    let times: Vec<f64> = (0u16..)
        .zip(DNS_NAMES)
        .map(|(id, name)| direct_lookup_ms(server, name, id))
        .collect();
    quantile(&times, 0.5)
}

fn direct_lookup_ms(server: Ipv4Addr, name: &str, id: u16) -> f64 {
    let attempt = || -> std::io::Result<Duration> {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(DNS_TIMEOUT))?;
        let start = Instant::now();
        socket.send_to(&dns_query(name, id), (server, 53))?;
        let mut buf = [0u8; 512];
        loop {
            let n = socket.recv(&mut buf)?;
            if n >= 2 && buf[..2] == id.to_be_bytes() {
                return Ok(start.elapsed());
            }
        }
    };
    attempt().map_or(ms(DNS_TIMEOUT), ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantiles() {
        let v = [5.0, 1.0, 4.0, 2.0, 3.0];
        assert_eq!(quantile(&v, 0.5), 3.0);
        assert_eq!(quantile(&v, 0.9), 5.0);
        assert_eq!(quantile(&[7.0], 0.9), 7.0);
    }

    #[test]
    fn the_median_of_a_speed_is_the_higher_of_the_two_in_the_middle() {
        assert_eq!(higher_median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(higher_median(&[90.0, 1.0]), 90.0);
        assert_eq!(higher_median(&[4.0, 1.0, 3.0, 2.0]), 3.0);
        assert_eq!(higher_median(&[7.0]), 7.0);
    }

    #[test]
    fn the_median_of_a_time_is_the_lower_of_the_two_in_the_middle() {
        assert_eq!(lower_median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(lower_median(&[90.0, 1.0]), 1.0);
        assert_eq!(lower_median(&[4.0, 1.0, 3.0, 2.0]), 2.0);
        assert_eq!(lower_median(&[7.0]), 7.0);
    }

    #[test]
    fn a_weighted_median_counts_each_time_as_its_tests() {
        // One test each: the same as `lower_median`.
        assert_eq!(
            weighted_lower_median(&[(4.0, 1), (1.0, 1), (3.0, 1), (2.0, 1)]),
            Some(2.0)
        );
        // A day of 5 tests at 9 ms outweighs 2 single tests.
        assert_eq!(weighted_lower_median(&[(9.0, 5), (1.0, 1), (2.0, 1)]), Some(9.0));
        // 3 tests on each side: the lower of the two in the middle.
        assert_eq!(weighted_lower_median(&[(9.0, 3), (1.0, 3)]), Some(1.0));
        // A day with no handshake stands for no test.
        assert_eq!(weighted_lower_median(&[(50.0, 0), (2.0, 1)]), Some(2.0));
        assert_eq!(weighted_lower_median(&[(50.0, 0)]), None);
        assert_eq!(weighted_lower_median(&[]), None);
    }

    #[test]
    fn load_increase_is_per_target() {
        // Target 2 is far (300 ms idle). That distance is not an effect of load.
        let idle = Idle::new(&[(0, 10.0), (1, 12.0), (2, 300.0), (0, 10.0), (1, 12.0), (2, 300.0)]);
        assert_eq!(idle.ms, 12.0);
        assert_eq!(idle.loaded_ms(&[(0, 10.0), (1, 12.0), (2, 300.0)]), 12.0);
        assert_eq!(idle.loaded_ms(&[(0, 60.0), (1, 12.0), (2, 290.0)]), 62.0);
    }

    #[test]
    fn dns_reply_with_cname_then_a() {
        let mut reply = dns_query("a.io", 7);
        reply[7] = 2; // two answers
        reply.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 2, 0xc0, 12]); // CNAME
        reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 10, 2, 3, 4]); // A
        assert_eq!(dns_answer(&reply), Some(Ipv4Addr::new(10, 2, 3, 4)));
        assert_eq!(dns_answer(&reply[..20]), None);
    }

    #[test]
    fn dns_query_bytes() {
        let expected = [
            0x12, 0x34, // id
            0x01, 0x00, // recursion desired
            0, 1, 0, 0, 0, 0, 0, 0, // one question, no other records
            1, b'a', 2, b'i', b'o', 0, // the name a.io
            0, 1, 0, 1, // type A, class IN
        ];
        assert_eq!(dns_query("a.io", 0x1234), expected);
    }

    #[test]
    fn score_is_dns_plus_loaded_round_trip() {
        let sample = Sample::new("se-got-wg-001", 5.0, 6.0, 7.0, (30.0, 90.0));
        assert_eq!(sample.score(), 36.0);
        assert_eq!(sample.down_mbps, 90.0);
    }

    #[test]
    fn a_speed_far_below_the_usual_one_is_slow() {
        assert!(slow(20.0, Some(100.0)));
        assert!(!slow(25.0, Some(100.0)));
        // With no usual speed, nothing is slow.
        assert!(!slow(0.5, None));
    }

    #[test]
    fn a_read_ends_the_file_at_its_end_or_when_the_server_closes_but_not_at_a_timeout() {
        use std::io::{Error, ErrorKind};
        assert!(file_ended(&Ok(0)));
        assert!(!file_ended(&Ok(5)));
        assert!(file_ended(&Err(Error::from(ErrorKind::UnexpectedEof))));
        assert!(file_ended(&Err(Error::from(ErrorKind::ConnectionReset))));
        assert!(!file_ended(&Err(Error::from(ErrorKind::TimedOut))));
    }

    #[test]
    fn a_test_with_a_timeout_or_no_download_failed() {
        let ok = Sample::new("r", 5.0, 6.0, 7.0, (30.0, 90.0));
        assert!(!ok.failed());
        assert!(Sample::new("r", 5.0, 4000.0, 7.0, (30.0, 90.0)).failed());
        assert!(Sample::new("r", 5.0, 6.0, 7.0, (2000.0, 90.0)).failed());
        assert!(Sample::new("r", 5.0, 6.0, 7.0, (30.0, 0.0)).failed());
    }

    #[test]
    fn samples_of_earlier_versions_have_no_load() {
        let line = r#"{"relay":"r","at":5,"handshake_ms":1,"dns_ms":1,"idle_ms":1,"loaded_ms":1,"down_mbps":1}"#;
        let sample: Sample = serde_json::from_str(line).unwrap();
        assert_eq!(sample.load, None);
        // A sample with no load is written as before.
        let written = serde_json::to_string(&sample).unwrap();
        assert!(!written.contains(r#""load""#) && !written.contains("skipped"));
        let mut sample = sample;
        sample.load = Some(Load {
            hosts: vec!["speed.cloudflare.com".into()],
            stream_bytes: vec![1, 2],
            ended: 1,
            other_mbps: Some(0.5),
        });
        let line = serde_json::to_string(&sample).unwrap();
        assert!(line.ends_with(
            r#""load":{"hosts":["speed.cloudflare.com"],"stream_bytes":[1,2],"ended":1,"other_mbps":0.5}}"#
        ));
        assert_eq!(serde_json::from_str::<Sample>(&line).unwrap().load, sample.load);
    }

    #[test]
    fn skipped_files_are_written_only_when_there_are_some() {
        let mut sample = Sample::new("r", 5.0, 6.0, 7.0, (30.0, 90.0));
        sample.load = Some(Load {
            hosts: vec!["mensura.cdn-apple.com".into()],
            stream_bytes: vec![1, 2],
            ended: 0,
            other_mbps: None,
        });
        sample.skipped = vec!["speed.cloudflare.com: status 429".into()];
        let line = serde_json::to_string(&sample).unwrap();
        assert!(line.ends_with(r#""ended":0},"skipped":["speed.cloudflare.com: status 429"]}"#));
        let back: Sample = serde_json::from_str(&line).unwrap();
        assert_eq!(back.load, sample.load);
        assert_eq!(back.skipped, sample.skipped);
    }
}

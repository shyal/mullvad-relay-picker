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

/// Large HTTPS files (host, path) that make the line busy. The second is used if the first refuses.
pub const LOAD_FILES: [(&str, &str); 2] = [
    ("speed.cloudflare.com", "/__down?bytes=100000000"),
    ("mensura.cdn-apple.com", "/api/v1/gm/large"),
];
pub const LOAD_STREAMS: usize = 4;
pub const LOAD_WARMUP: Duration = Duration::from_secs(1);
pub const LOAD_TIME: Duration = Duration::from_secs(5);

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
        }
    }

    /// Lower is better.
    pub fn score(&self) -> f64 {
        self.dns_ms + self.loaded_ms
    }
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
    let (probes, mbps) = direct_loaded();
    Sample::new("direct", 0.0, dns, idle.ms, (idle.loaded_ms(&probes), mbps))
}

fn direct_round_trip_ms(target: Ipv4Addr) -> f64 {
    let start = Instant::now();
    match TcpStream::connect_timeout(&SocketAddr::from((target, 443)), PROBE_TIMEOUT) {
        Ok(_) => ms(start.elapsed()),
        Err(_) => ms(PROBE_TIMEOUT),
    }
}

/// The probes while `LOAD_STREAMS` downloads run, and the download speed in Mbps.
fn direct_loaded() -> (Vec<(usize, f64)>, f64) {
    let bytes = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        for _ in 0..LOAD_STREAMS {
            scope.spawn(|| direct_download(&bytes, &stop));
        }
        thread::sleep(LOAD_WARMUP);
        let start = Instant::now();
        let bytes_at_start = bytes.load(Ordering::Relaxed);
        let mut times = Vec::new();
        while start.elapsed() < LOAD_TIME {
            let target = times.len() % 3;
            times.push((target, direct_round_trip_ms(PROBE_TARGETS[target])));
            thread::sleep(PROBE_GAP);
        }
        let received = bytes.load(Ordering::Relaxed) - bytes_at_start;
        let mbps = received as f64 * 8.0 / 1e6 / start.elapsed().as_secs_f64();
        stop.store(true, Ordering::Relaxed);
        (times, mbps)
    })
}

fn direct_download(bytes: &AtomicU64, stop: &AtomicBool) {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(4))
        .timeout_read(Duration::from_secs(2))
        .build();
    let mut buf = vec![0u8; 64 * 1024];
    let mut file = 0;
    while !stop.load(Ordering::Relaxed) {
        let (host, path) = LOAD_FILES[file % LOAD_FILES.len()];
        let Ok(response) = agent.get(&format!("https://{host}{path}")).call() else {
            file += 1;
            thread::sleep(Duration::from_millis(200));
            continue;
        };
        let mut body = response.into_reader();
        while !stop.load(Ordering::Relaxed) {
            match body.read(&mut buf) {
                Ok(n) if n > 0 => bytes.fetch_add(n as u64, Ordering::Relaxed),
                _ => break,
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
}

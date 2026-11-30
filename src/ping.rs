//! Round trip to many relays at the same time, from a TCP connect.
//!
//! This finds the nearest relays without the WireGuard key: Mullvad stops
//! answering a key that sends handshakes to hundreds of relays. ICMP echo is
//! not used, because the line drops most of the replies of a large batch.

use crate::measure::ms;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// The relays accept TCP on these ports. Each port gives one try. An address
/// with no answer gets the ports one more time.
const PORTS: [u16; 2] = [443, 5001];
const TIMEOUT: Duration = Duration::from_secs(1);
/// Connects that run at the same time.
const PARALLEL: usize = 48;

/// Round trip in ms to each address that answered: the lowest of the tries.
pub fn round_trips(addresses: &[Ipv4Addr]) -> HashMap<Ipv4Addr, f64> {
    let mut best: HashMap<Ipv4Addr, f64> = HashMap::new();
    for port in PORTS {
        try_all(addresses, port, &mut best);
    }
    let silent: Vec<Ipv4Addr> = addresses.iter().copied().filter(|a| !best.contains_key(a)).collect();
    for port in PORTS {
        try_all(&silent, port, &mut best);
    }
    best
}

fn try_all(addresses: &[Ipv4Addr], port: u16, best: &mut HashMap<Ipv4Addr, f64>) {
    for chunk in addresses.chunks(PARALLEL) {
        // The connects of one chunk run at the same time. `None` is no answer.
        let times: Vec<Option<f64>> = std::thread::scope(|scope| {
            let tries: Vec<_> = chunk
                .iter()
                .map(|a| scope.spawn(move || round_trip(*a, port)))
                .collect();
            tries.into_iter().map(|one_try| one_try.join().ok().flatten()).collect()
        });
        for (address, time) in chunk.iter().zip(times) {
            if let Some(time) = time {
                best.entry(*address).and_modify(|b| *b = b.min(time)).or_insert(time);
            }
        }
    }
}

/// An accepted connect and a refused connect each take one round trip.
fn round_trip(address: Ipv4Addr, port: u16) -> Option<f64> {
    let start = Instant::now();
    match TcpStream::connect_timeout(&SocketAddr::from((address, port)), TIMEOUT) {
        Ok(_) => Some(ms(start.elapsed())),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => Some(ms(start.elapsed())),
        Err(_) => None,
    }
}

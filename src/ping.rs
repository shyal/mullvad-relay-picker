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
    round_trips_on(addresses, &PORTS, &|address, port| round_trip(address, port, TIMEOUT))
}

/// Like `round_trips`, with the ports and the connect for one try passed in,
/// so the tests can use their own. `connect` gives `None` when the address
/// does not answer.
fn round_trips_on(
    addresses: &[Ipv4Addr],
    ports: &[u16],
    connect: &(dyn Fn(Ipv4Addr, u16) -> Option<f64> + Sync),
) -> HashMap<Ipv4Addr, f64> {
    let mut best: HashMap<Ipv4Addr, f64> = HashMap::new();
    for &port in ports {
        try_all(addresses, port, connect, &mut best);
    }
    let silent: Vec<Ipv4Addr> = addresses.iter().copied().filter(|a| !best.contains_key(a)).collect();
    for &port in ports {
        try_all(&silent, port, connect, &mut best);
    }
    best
}

fn try_all(
    addresses: &[Ipv4Addr],
    port: u16,
    connect: &(dyn Fn(Ipv4Addr, u16) -> Option<f64> + Sync),
    best: &mut HashMap<Ipv4Addr, f64>,
) {
    for chunk in addresses.chunks(PARALLEL) {
        // The connects of one chunk run at the same time. `None` is no answer.
        let times: Vec<Option<f64>> = std::thread::scope(|scope| {
            let tries: Vec<_> = chunk.iter().map(|a| scope.spawn(move || connect(*a, port))).collect();
            tries.into_iter().map(|one_try| one_try.join().ok().flatten()).collect()
        });
        for (address, time) in chunk.iter().zip(times) {
            if let Some(time) = time {
                best.entry(*address).and_modify(|b| *b = b.min(time)).or_insert(time);
            }
        }
    }
}

/// An accepted connect and a refused connect each take one round trip. No
/// answer within `timeout` is `None`.
fn round_trip(address: Ipv4Addr, port: u16, timeout: Duration) -> Option<f64> {
    let start = Instant::now();
    match TcpStream::connect_timeout(&SocketAddr::from((address, port)), timeout) {
        Ok(_) => Some(ms(start.elapsed())),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => Some(ms(start.elapsed())),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Mutex;

    /// A port on 127.0.0.1 that nothing listens on: it was free a moment ago.
    fn closed_port() -> u16 {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn a_listener_answers_and_so_does_a_closed_port() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let open = listener.local_addr().unwrap().port();
        assert!(round_trip(Ipv4Addr::LOCALHOST, open, TIMEOUT).is_some());
        // The refusal comes back from the address, so it is a round trip too.
        assert!(round_trip(Ipv4Addr::LOCALHOST, closed_port(), TIMEOUT).is_some());
    }

    #[test]
    fn an_address_that_never_answers_is_none() {
        // 192.0.2.1 is kept for documentation, so nothing answers it. A
        // network that drops the packet times out, and one with no route to
        // it fails at once: neither is an answer.
        let silent = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(round_trip(silent, 443, Duration::from_millis(50)), None);
    }

    #[test]
    fn a_silent_address_is_left_out_and_only_it_is_tried_again() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let ports = [listener.local_addr().unwrap().port(), closed_port()];
        // This connect never sends a packet to 192.0.2.1, an address kept for
        // documentation: it just says it is silent, so the test does not
        // depend on how the network routes it.
        let silent = Ipv4Addr::new(192, 0, 2, 1);
        let tries = Mutex::new(Vec::new());
        let connect = |address: Ipv4Addr, port| {
            tries.lock().unwrap().push((address, port));
            if address == silent {
                None
            } else {
                round_trip(address, port, TIMEOUT)
            }
        };
        let best = round_trips_on(&[Ipv4Addr::LOCALHOST, silent], &ports, &connect);
        assert_eq!(best.keys().collect::<Vec<_>>(), [&Ipv4Addr::LOCALHOST]);
        let tries = tries.into_inner().unwrap();
        let count = |address| tries.iter().filter(|t| t.0 == address).count();
        assert_eq!(count(Ipv4Addr::LOCALHOST), ports.len());
        assert_eq!(count(silent), 2 * ports.len());
    }

    #[test]
    fn the_lowest_time_of_the_tries_is_kept() {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        let best = round_trips_on(&[address], &[20, 10, 30], &|_, port| Some(port as f64));
        assert_eq!(best[&address], 10.0);
    }
}

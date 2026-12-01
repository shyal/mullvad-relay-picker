//! `mullvad-relay-picker ui`: the history as a web page, for this computer only.
//!
//! The server listens on 127.0.0.1, so no other computer can read the history.
//! It has two addresses: `/` is the page, `/data.json` is the data of the page.

use crate::relays::Relays;
use crate::{mullvad, store, Res};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::Duration;

const PAGE: &str = include_str!("ui.html");

/// Take the port. Only this computer can connect to it.
pub fn listen(port: u16) -> Res<TcpListener> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .map_err(|e| format!("cannot use port {port} for the history page: {e}"))?;
    println!("The history page is at http://127.0.0.1:{port}  (Ctrl-C stops it)");
    Ok(listener)
}

/// Answer each request. This function has no end. `countries` are the
/// `--countries` of the test loop, for the pool in the data. See `crate::pool`.
pub fn serve(listener: TcpListener, relays: &Relays, countries: &[String]) {
    std::thread::scope(|scope| {
        for stream in listener.incoming().flatten() {
            scope.spawn(move || {
                let _ = answer(stream, relays, countries);
            });
        }
    });
}

/// The most bytes read for the request line and the headers.
const MAX_HEAD: usize = 8192;

/// What the page may load: its own inline style and script, and data.json.
/// Nothing from another site, and no other site can put the page in a frame.
const CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// One request, one reply.
///
/// The reply is only for a `Host` of `127.0.0.1:<port>` or `localhost:<port>`.
/// A website can point its own name at 127.0.0.1 (DNS rebinding): the browser
/// then sends that name as the `Host`, and gets 403, so the page of that
/// website cannot read the history.
fn answer(mut stream: TcpStream, relays: &Relays, countries: &[String]) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let port = stream.local_addr()?.port();
    let (status, kind, body) = match read_head(&mut stream)? {
        None => ("400 Bad Request", "text/plain", "bad request".to_owned()),
        Some(head) if !host_ok(&head, port) => ("403 Forbidden", "text/plain", "forbidden".to_owned()),
        Some(head) => {
            let path = head.split_whitespace().nth(1).unwrap_or("/");
            match path.split('?').next().unwrap_or("/") {
                "/" => ("200 OK", "text/html; charset=utf-8", PAGE.to_owned()),
                "/data.json" => ("200 OK", "application/json", data(relays, countries).to_string()),
                _ => ("404 Not Found", "text/plain", "not found".to_owned()),
            }
        }
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nContent-Security-Policy: {CSP}\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body.as_bytes())
}

/// The request line and the headers, up to the empty line. `None` if the
/// connection ends first, or the head is longer than `MAX_HEAD`.
fn read_head(stream: &mut impl Read) -> std::io::Result<Option<String>> {
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            head.truncate(end);
            return Ok(Some(String::from_utf8_lossy(&head).into_owned()));
        }
        if head.len() >= MAX_HEAD {
            return Ok(None);
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(None);
        }
        head.extend_from_slice(&chunk[..n]);
    }
}

/// True if the head has exactly one `Host` header, and it names this computer
/// at `port`: `127.0.0.1:<port>` or `localhost:<port>` (without the port when it is 80).
fn host_ok(head: &str, port: u16) -> bool {
    let mut hosts = head
        .split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.trim());
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return false;
    };
    let (name, host_port) = match host.rsplit_once(':') {
        Some((name, p)) => (name, p.parse::<u16>().ok()),
        None => (host, Some(80)),
    };
    host_port == Some(port) && (name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost"))
}

/// Each line of a history file that is valid JSON. A bad line is skipped.
fn lines(file: &str) -> Vec<Value> {
    let text = store::dir()
        .ok()
        .and_then(|d| std::fs::read_to_string(d.join(file)).ok())
        .unwrap_or_default();
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

fn data(relays: &Relays, pool_countries: &[String]) -> Value {
    let connected = mullvad::connected_relay().ok().flatten();
    let selected = mullvad::selected_relay().ok().flatten();
    let samples = lines("samples.jsonl");
    let events = lines("events.jsonl");
    // The city of each relay that is in the history.
    let mut cities = serde_json::Map::new();
    for row in samples.iter().chain(&events) {
        if let Some(relay) = row["relay"].as_str() {
            cities.entry(relay).or_insert_with(|| json!(relays.city(relay)));
        }
    }
    // The menu bar app lists these, so the user can add countries to the pool.
    let countries: Vec<Value> = relays
        .countries()
        .into_iter()
        .map(|(code, name)| json!({"code": code, "name": name}))
        .collect();
    // The relays that the test loop selects from now, and the location set in
    // Mullvad: a country code, "all" for any location, or null if not known.
    // With "mullvad_location_lost", the code is the country of the relay that an
    // earlier version of this program set: the setting from before is not known.
    // It stays after a change of relay.
    let constraints = mullvad::constraints().ok();
    let pool = constraints.as_ref().and_then(|c| {
        let (pool, name) = crate::pool_from(relays, pool_countries, c).ok()?;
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
    json!({
        "connected": connected,
        "selected": selected,
        "cities": cities,
        "countries": countries,
        "pool": pool,
        "mullvad_location": mullvad_location,
        "mullvad_location_lost": mullvad_location_lost,
        "samples": samples,
        "events": events,
    })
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
        // A Host in the request line is not a header.
        assert!(!host_ok("GET / HTTP/1.1\r\nX-Host: 127.0.0.1:8765", 8765));
    }

    /// Gives the bytes a few at a time, as a socket can.
    struct Slow<'a>(&'a [u8]);
    impl Read for Slow<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.len().min(buf.len()).min(7);
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn head_is_read_over_several_reads() {
        let request = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\nbody";
        let got = read_head(&mut Slow(request)).unwrap();
        assert_eq!(got.as_deref(), Some("GET / HTTP/1.1\r\nHost: 127.0.0.1:8765"));
    }

    #[test]
    fn head_without_end_or_too_long_is_none() {
        assert_eq!(read_head(&mut Slow(b"GET / HTTP/1.1\r\nHost: x")).unwrap(), None);
        let long = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        assert_eq!(read_head(&mut Slow(long.as_bytes())).unwrap(), None);
    }
}

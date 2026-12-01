//! `mullvad-relay-picker ui`: the history as a web page, for this computer only.
//!
//! The server listens on 127.0.0.1, so no other computer can read the history.
//! It has two addresses: `/` is the page, `/data.json` is the data of the page.

use crate::relays::Relays;
use crate::{mullvad, store, Res};
use serde_json::{json, Value};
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
/// image either. So data.json also needs the header `X-Relay-Picker: 1`: an
/// image or a `no-cors` fetch cannot send it, and a fetch with it from another
/// site first asks with `OPTIONS`, which gets no reply. The page and the menu
/// bar app send it. A request for data.json that passes the other checks but
/// lacks it, as an old script with curl or the address typed in a tab, gets
/// `400` and a line that names the header. That runs nothing either.
///
/// A head that is too long, too slow or cut short also gets no reply, and a
/// write of the reply gives up after `HEAD_TIME`.
fn answer(mut stream: TcpStream, relays: &Relays, countries: &[String]) -> std::io::Result<()> {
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
            "/data.json" => ("200 OK", "application/json", data(relays, countries).to_string()),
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

/// The path of the request line, without the query.
fn path(head: &str) -> &str {
    let line = head.split("\r\n").next().unwrap_or("");
    let target = line.split_whitespace().nth(1).unwrap_or("/");
    target.split('?').next().unwrap_or("/")
}

/// The reply to a request for data.json without the header of the page.
const NEEDS_HEADER: &str = "send the header X-Relay-Picker: 1\n";

/// True if the request gets a reply: see `answer`.
fn allowed(head: &str, port: u16) -> bool {
    host_ok(head, port)
        && match path(head) {
            "/" => site_ok(head, port) || navigation(head),
            "/data.json" => site_ok(head, port) && has_header(head),
            _ => site_ok(head, port),
        }
}

/// True if the head has the header of the page, `X-Relay-Picker: 1`, once.
fn has_header(head: &str) -> bool {
    matches!(header(head, "x-relay-picker"), Ok(Some("1")))
}

/// True if the request is for data.json from this computer and not from another
/// site, but without the header of the page: it gets `400` and `NEEDS_HEADER`.
fn lacks_header(head: &str, port: u16) -> bool {
    host_ok(head, port) && site_ok(head, port) && path(head) == "/data.json" && !has_header(head)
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
    // The relays that the test loop can select from now (of a large pool, it
    // pings and tests only the part near the user: see `crate::ping_set`), and
    // the location set in Mullvad: a country code, "all" for any location, or
    // null if not known.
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
        let relays: &'static Relays = Box::leak(Box::new(crate::relays::example()));
        std::thread::spawn(move || serve(listener, relays, &[]));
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
}

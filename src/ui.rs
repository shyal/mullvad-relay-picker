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

/// Answer each request. This function has no end.
pub fn serve(listener: TcpListener, relays: &Relays) {
    std::thread::scope(|scope| {
        for stream in listener.incoming().flatten() {
            scope.spawn(move || {
                let _ = answer(stream, relays);
            });
        }
    });
}

/// One request, one reply. The request line is all that is read.
fn answer(mut stream: TcpStream, relays: &Relays) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut request = [0u8; 2048];
    let n = stream.read(&mut request)?;
    let line = String::from_utf8_lossy(&request[..n]);
    let path = line.split_whitespace().nth(1).unwrap_or("/");
    let (status, kind, body) = match path.split('?').next().unwrap_or("/") {
        "/" => ("200 OK", "text/html; charset=utf-8", PAGE.to_owned()),
        "/data.json" => ("200 OK", "application/json", data(relays).to_string()),
        _ => ("404 Not Found", "text/plain", "not found".to_owned()),
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body.as_bytes())
}

/// Each line of a history file that is valid JSON. A bad line is skipped.
fn lines(file: &str) -> Vec<Value> {
    let text = store::dir()
        .ok()
        .and_then(|d| std::fs::read_to_string(d.join(file)).ok())
        .unwrap_or_default();
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

fn data(relays: &Relays) -> Value {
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
    json!({
        "connected": connected,
        "selected": selected,
        "cities": cities,
        "samples": samples,
        "events": events,
    })
}

//! The WireGuard key of this program: one device on the Mullvad account.
//! The Mullvad app does not share its own key, so this program has one.

use crate::relays::Relays;
use crate::tunnel::{self, Tunnel};
use crate::{mullvad, Res};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

const API_HOST: &str = "api.mullvad.net";

#[derive(Serialize, Deserialize)]
pub struct Key {
    pub private_key: String,
    /// The address that Mullvad gave to this key, used inside each tunnel.
    pub address: Ipv4Addr,
    /// The device name on the Mullvad account, for example "quiet otter".
    #[serde(default)]
    pub name: String,
}

impl Key {
    fn public(&self) -> Res<String> {
        Ok(BASE64.encode(PublicKey::from(&StaticSecret::from(decode(&self.private_key)?)).as_bytes()))
    }
}

/// `MULLVAD_RELAY_PICKER_KEY` names a different key file.
fn path() -> Res<PathBuf> {
    if let Ok(path) = std::env::var("MULLVAD_RELAY_PICKER_KEY") {
        return Ok(path.into());
    }
    Ok(PathBuf::from(std::env::var("HOME")?).join(".config/mullvad-relay-picker/key.json"))
}

pub fn load() -> Res<Key> {
    let text = std::fs::read_to_string(path()?).map_err(|_| "no key; run: mullvad-relay-picker setup")?;
    Ok(serde_json::from_str(&text)?)
}

pub fn decode(key: &str) -> Res<[u8; 32]> {
    BASE64
        .decode(key)?
        .try_into()
        .map_err(|_| "a key must have 32 bytes".into())
}

/// The way to the Mullvad API. The calls carry the account number, so they
/// must not leave from the IP address of the computer while the VPN is on:
/// that would link the address to the account at Mullvad.
enum Route {
    /// The connection of the computer: through the Mullvad tunnel, or with
    /// the VPN off from the address of the computer, as all its traffic.
    Direct,
    /// A test tunnel of this program to the connected relay, for a program in
    /// the split tunnel list: its own packets go around the Mullvad tunnel.
    Tunnel(Box<Tunnel>),
}

impl Route {
    /// `exe` is the path of this program, as in the split tunnel list.
    fn choose(relays: &Relays, exe: &str) -> Res<Route> {
        let Some(hostname) = mullvad::connected_relay()? else {
            return Ok(Route::Direct);
        };
        if mullvad::exits_through_mullvad()? {
            return Ok(Route::Direct);
        }
        let old = load().map_err(|_| {
            format!(
                "this program is in the Mullvad split tunnel list and has no key. A new key \
                 from here would show the IP address of this computer to Mullvad. Remove the \
                 program from the list, then run setup again (it adds the program back):\n  \
                 mullvad split-tunnel app remove {exe}"
            )
        })?;
        let relay = relays
            .get(&hostname)
            .ok_or("the current relay is not in the relay list")?;
        let tunnel = Tunnel::open(&old, relay, relays.dns).map_err(|e| {
            format!(
                "no tunnel to {hostname} with the old key ({e}), so the calls to the Mullvad API \
                 cannot go through Mullvad. Disconnect Mullvad and run setup again, or remove \
                 the program from the split tunnel list first: mullvad split-tunnel app remove {exe}"
            )
        })?;
        Ok(Route::Tunnel(Box::new(tunnel)))
    }

    /// One call to the Mullvad API, as the account of the Mullvad app.
    fn api(&mut self, token: Option<&str>, method: &str, path: &str, body: Option<Value>) -> Res<Value> {
        let (status, text) = match self {
            Route::Direct => direct(token, method, path, body)?,
            Route::Tunnel(tunnel) => {
                let request = request(token, method, path, body.as_ref());
                http_reply(&tunnel.https(&tunnel::tls_config(), API_HOST, request.as_bytes())?)?
            }
        };
        if !(200..300).contains(&status) {
            return Err(format!("Mullvad refused {method} {path} ({status}): {text}").into());
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
    }
}

fn direct(token: Option<&str>, method: &str, path: &str, body: Option<Value>) -> Res<(u16, String)> {
    let mut request = mullvad::http()
        .request(method, &format!("https://{API_HOST}{path}"))
        .set("Content-Type", "application/json");
    if let Some(token) = token {
        request = request.set("Authorization", &format!("Bearer {token}"));
    }
    let reply = match body {
        Some(body) => request.send_string(&body.to_string()),
        None => request.call(),
    };
    match reply {
        Ok(r) => Ok((r.status(), r.into_string()?)),
        Err(ureq::Error::Status(code, r)) => Ok((code, r.into_string().unwrap_or_default())),
        Err(e) => Err(e.into()),
    }
}

/// The API call as HTTP/1.0, for the tunnel: the server closes the connection
/// after its reply, so the end of the reply is clear.
fn request(token: Option<&str>, method: &str, path: &str, body: Option<&Value>) -> String {
    let body = body.map(Value::to_string).unwrap_or_default();
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    format!(
        "{method} {path} HTTP/1.0\r\nHost: {API_HOST}\r\nContent-Type: application/json\r\n{auth}\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// The status and the body of a whole HTTP reply. A reply with less body than
/// its `Content-Length` was cut, and is an error. A chunked body is joined.
fn http_reply(reply: &[u8]) -> Res<(u16, String)> {
    let end = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("the reply of the Mullvad API has no end of headers")?;
    let head = String::from_utf8_lossy(&reply[..end]);
    let mut body = &reply[end + 4..];
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("the reply of the Mullvad API has no status")?;
    let header = |name: &str| {
        head.split("\r\n")
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .find(|(n, _)| n.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_owned())
    };
    let joined;
    if header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        joined = unchunk(body).ok_or("the reply of the Mullvad API was cut")?;
        body = &joined;
    } else if let Some(length) = header("content-length") {
        let length: usize = length
            .parse()
            .map_err(|_| "bad Content-Length in the reply of the Mullvad API")?;
        if body.len() < length {
            return Err("the reply of the Mullvad API was cut".into());
        }
        body = &body[..length];
    }
    Ok((status, String::from_utf8_lossy(body).into_owned()))
}

/// A chunked body as one body. `None` if the last chunk is missing.
fn unchunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&data[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Some(body);
        }
        body.extend_from_slice(data.get(..size)?);
        data = data.get(size + 2..)?;
    }
}

fn token(route: &mut Route) -> Res<String> {
    let reply = route.api(
        None,
        "POST",
        "/auth/v1/token",
        Some(json!({ "account_number": mullvad::account()? })),
    )?;
    Ok(reply["access_token"].as_str().ok_or("no access token")?.to_owned())
}

/// Make a key, add it to the Mullvad account as a device and save it.
/// The old key of this program, if there is one, is removed from the account.
/// The calls to the Mullvad API go through Mullvad when the VPN is on: see `Route`.
/// `exe` is the path of this program, for the advice in an error.
pub fn create(relays: &Relays, exe: &str) -> Res<Key> {
    let mut route = Route::choose(relays, exe)?;
    let token = token(&mut route)?;
    // The old device goes first, so a full account has a free slot. A tunnel
    // with the old key still works for the next calls: the relays learn of a
    // removed key only some time later.
    if let Ok(public) = load().and_then(|old| old.public()) {
        let devices = route.api(Some(&token), "GET", "/accounts/v1/devices", None)?;
        let old = devices
            .as_array()
            .into_iter()
            .flatten()
            .find(|d| d["pubkey"] == public.as_str());
        if let Some(id) = old.and_then(|d| d["id"].as_str()) {
            route.api(Some(&token), "DELETE", &format!("/accounts/v1/devices/{id}"), None)?;
        }
    }

    let secret = StaticSecret::random_from_rng(rand_core::OsRng);
    let public = BASE64.encode(PublicKey::from(&secret).as_bytes());
    let body = json!({ "pubkey": public, "hijack_dns": false });
    let device = route.api(Some(&token), "POST", "/accounts/v1/devices", Some(body))?;
    // "10.64.0.2/32"
    let address = device["ipv4_address"]
        .as_str()
        .and_then(|a| a.split('/').next()?.parse().ok());
    let key = Key {
        private_key: BASE64.encode(secret.to_bytes()),
        address: address.ok_or_else(|| format!("no address in the reply: {device}"))?,
        name: device["name"].as_str().unwrap_or_default().to_owned(),
    };

    let path = path()?;
    std::fs::create_dir_all(path.parent().ok_or("no parent directory")?)?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(serde_json::to_string_pretty(&key)?.as_bytes())?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_32_bytes_in_base64() {
        assert_eq!(decode(&BASE64.encode([7u8; 32])).unwrap(), [7u8; 32]);
        let short = decode(&BASE64.encode([7u8; 31])).err().unwrap().to_string();
        assert!(short.contains("32 bytes"), "{short}");
        assert!(decode("not base64 !").is_err());
    }

    #[test]
    fn request_is_http_1_0_with_its_length() {
        let body = json!({ "pubkey": "abc" });
        let text = request(Some("t0k"), "POST", "/accounts/v1/devices", Some(&body));
        let (head, sent) = text.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("POST /accounts/v1/devices HTTP/1.0\r\nHost: api.mullvad.net\r\n"));
        assert!(head.contains("\r\nAuthorization: Bearer t0k\r\n"));
        assert!(head.contains(&format!("\r\nContent-Length: {}\r\n", sent.len())));
        assert_eq!(sent, body.to_string());
        let plain = request(None, "GET", "/x", None);
        assert!(!plain.contains("Authorization"));
        assert!(plain.ends_with("Content-Length: 0\r\nConnection: close\r\n\r\n"));
    }

    #[test]
    fn reply_with_length_chunks_or_none() {
        let sized = b"HTTP/1.1 201 Created\r\ncontent-length: 7\r\n\r\n{\"a\":1}";
        assert_eq!(http_reply(sized).unwrap(), (201, "{\"a\":1}".to_owned()));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3;x=y\r\n:1}\r\n0\r\n\r\n";
        assert_eq!(http_reply(chunked).unwrap(), (200, "{\"a\":1}".to_owned()));
        let closed = b"HTTP/1.0 400 Bad Request\r\nServer: x\r\n\r\nno";
        assert_eq!(http_reply(closed).unwrap(), (400, "no".to_owned()));
        let empty = b"HTTP/1.1 204 No Content\r\n\r\n";
        assert_eq!(http_reply(empty).unwrap(), (204, String::new()));
    }

    #[test]
    fn cut_or_bad_reply_is_an_error() {
        assert!(http_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}").is_err());
        assert!(http_reply(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n").is_err());
        assert!(http_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 2").is_err());
        assert!(http_reply(b"garbage\r\n\r\n").is_err());
    }

    #[test]
    fn public_key_of_a_private_key() {
        // RFC 7748, section 6.1: the private key of Alice and her public key.
        let key = Key {
            private_key: "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=".into(),
            address: Ipv4Addr::new(10, 64, 0, 2),
            name: String::new(),
        };
        assert_eq!(key.public().unwrap(), "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=");
    }
}

//! The WireGuard key of this program: one device on the Mullvad account.
//! The Mullvad app does not share its own key, so this program has one.

use crate::mullvad::{self, State};
use crate::relays::Relays;
use crate::tunnel::{self, Tunnel};
use crate::Res;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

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

/// The decision of `Route::choose`, before a tunnel is open.
#[derive(Debug, PartialEq)]
enum Way {
    Direct,
    /// Through a test tunnel to the connected relay with this hostname, with the old key.
    Tunnel(String),
}

/// The way to the Mullvad API. Direct only with Mullvad off (and no lockdown),
/// or with the packets of this program exiting through Mullvad. With Mullvad
/// connected and the program around it, through a tunnel with the old key. In
/// any other case, an error: never direct in a state that is not known.
/// `exits_through_mullvad` makes a request, so it runs only when Mullvad is
/// connected. `exe`: the path of this program, for the advice in an error.
fn way(state: &State, exits_through_mullvad: impl FnOnce() -> Res<bool>, has_key: bool, exe: &str) -> Res<Way> {
    let hostname = match state {
        State::Disconnected => return Ok(Way::Direct),
        State::Unsettled(text) => return Err(mullvad::unsettled(text, "setup").into()),
        State::Connected(hostname) => hostname,
    };
    if exits_through_mullvad()? {
        return Ok(Way::Direct);
    }
    if !has_key {
        return Err(format!(
            "this program goes around Mullvad and has no key, and a new key from here would show \
             the address of this computer to Mullvad. {}",
            leave_split_tunnel(exe)
        )
        .into());
    }
    Ok(Way::Tunnel(hostname.clone()))
}

/// How to make setup run inside Mullvad, for an error. One line: the menu bar
/// app shows only the last line of the output.
fn leave_split_tunnel(exe: &str) -> String {
    if cfg!(target_os = "linux") {
        // On Linux the list has processes: setup excludes none, but a shell can.
        "Run setup from a shell that Mullvad does not exclude (not under mullvad-exclude).".to_owned()
    } else {
        format!(
            "Remove the program from the Mullvad split tunnel list, then run setup again (it adds \
             the program back): mullvad split-tunnel app remove {}",
            shell_quote(exe)
        )
    }
}

/// `text` as one word for the shell.
fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

impl Route {
    /// `exe` is the path of this program, as in the split tunnel list.
    fn choose(relays: &Relays, exe: &str) -> Res<Route> {
        let old = load().ok();
        let hostname = match way(&mullvad::state()?, mullvad::exits_through_mullvad, old.is_some(), exe)? {
            Way::Direct => return Ok(Route::Direct),
            Way::Tunnel(hostname) => hostname,
        };
        let old = old.ok_or("no key")?;
        let relay = relays.get(&hostname).ok_or_else(|| {
            format!(
                "the current relay {hostname} is not in the relay list of the Mullvad app, so no \
                 tunnel to it can carry the calls to the Mullvad API. Select a different relay in \
                 Mullvad and run setup again. {}",
                leave_split_tunnel(exe)
            )
        })?;
        let tunnel = Tunnel::open(&old, relay, relays.dns).map_err(|e| {
            format!(
                "no tunnel to {hostname} with the old key ({e}), so the calls to the Mullvad API \
                 cannot go through Mullvad. {}",
                leave_split_tunnel(exe)
            )
        })?;
        Ok(Route::Tunnel(Box::new(tunnel)))
    }

    /// One call to the Mullvad API, as the account of the Mullvad app.
    /// Returns the body of the reply.
    fn api(&mut self, token: Option<&str>, method: &str, path: &str, body: Option<Value>) -> Res<String> {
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
        Ok(text)
    }
}

/// The JSON of a reply of the Mullvad API. `what`: the call, for the error.
fn json_reply(text: &str, what: &str) -> Res<Value> {
    serde_json::from_str(text).map_err(|_| {
        let start: String = text.chars().take(200).collect();
        format!("the Mullvad API gave no JSON for {what}: {start}").into()
    })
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
    let text = route.api(
        None,
        "POST",
        "/auth/v1/token",
        Some(json!({ "account_number": mullvad::account()? })),
    )?;
    let reply = json_reply(&text, "the token")?;
    Ok(reply["access_token"].as_str().ok_or("no access token")?.to_owned())
}

const DEVICES: &str = "/accounts/v1/devices";

/// The device slots of a Mullvad account.
const MAX_DEVICES: usize = 5;

/// The order of the calls that replace the device of this program.
#[derive(Debug, PartialEq)]
enum Plan {
    /// No old device of this program on the account: add the new one.
    Add,
    /// Add the new device, then remove the old one with this id. If the add
    /// fails, the old key still works.
    AddThenRemove(String),
    /// The account is full: remove the old device with this id, then add.
    RemoveThenAdd(String),
}

/// The plan for the devices on the account. `old_pubkey`: the public key of
/// the old key of this program, if it has one.
fn plan(devices: &[Value], old_pubkey: Option<&str>) -> Res<Plan> {
    let full = devices.len() >= MAX_DEVICES;
    match old_pubkey.and_then(|p| device_id(devices, p)) {
        Some(id) if full => Ok(Plan::RemoveThenAdd(id)),
        Some(id) => Ok(Plan::AddThenRemove(id)),
        None if full => Err(format!(
            "the Mullvad account has {} devices, none of them with the key of this program: \
             remove one in the Mullvad app, then run setup again",
            devices.len()
        )
        .into()),
        None => Ok(Plan::Add),
    }
}

/// The id of the device with this public key.
fn device_id(devices: &[Value], pubkey: &str) -> Option<String> {
    devices
        .iter()
        .find(|d| d["pubkey"] == pubkey)
        .and_then(|d| d["id"].as_str())
        .map(str::to_owned)
}

fn devices(route: &mut Route, token: &str) -> Res<Vec<Value>> {
    match json_reply(&route.api(Some(token), "GET", DEVICES, None)?, "the devices")? {
        Value::Array(devices) => Ok(devices),
        other => Err(format!("the Mullvad API gave no list of devices: {other}").into()),
    }
}

fn remove(route: &mut Route, token: &str, id: &str) -> Res<()> {
    route.api(Some(token), "DELETE", &format!("{DEVICES}/{id}"), None)?;
    Ok(())
}

/// Make a key, add it to the Mullvad account as a device and save it.
/// The old key of this program, if there is one, is removed from the account.
/// The calls to the Mullvad API go through Mullvad when the VPN is on: see `Route`.
/// `exe` is the path of this program, for the advice in an error.
pub fn create(relays: &Relays, exe: &str) -> Res<Key> {
    let mut route = Route::choose(relays, exe)?;
    let token = token(&mut route)?;
    let old_pubkey = load().and_then(|old| old.public()).ok();
    match plan(&devices(&mut route, &token)?, old_pubkey.as_deref())? {
        Plan::Add => add(&mut route, &token),
        Plan::AddThenRemove(id) => {
            let key = add(&mut route, &token)?;
            // The new key works: an old device that stays is only a used slot.
            if let Err(e) = remove(&mut route, &token, &id) {
                eprintln!(
                    "The old device of this program stays on the Mullvad account ({e}): remove it in the Mullvad app."
                );
            }
            Ok(key)
        }
        // A tunnel with the old key still works for the add: the relays learn
        // of a removed key only some time later.
        Plan::RemoveThenAdd(id) => {
            remove(&mut route, &token, &id)?;
            add(&mut route, &token).map_err(set_aside)
        }
    }
}

/// Add a new key to the account as a device, and save it. During the call its
/// private key is in a file next to the key file (".new"): if the reply is
/// lost, the device can be on the account with that key.
fn add(route: &mut Route, token: &str) -> Res<Key> {
    let secret = StaticSecret::random_from_rng(rand_core::OsRng);
    let private_key = BASE64.encode(secret.to_bytes());
    let public = BASE64.encode(PublicKey::from(&secret).as_bytes());
    let path = path()?;
    let pending = with_suffix(&path, ".new");
    write_private(
        &pending,
        &json!({ "private_key": private_key, "pubkey": public }).to_string(),
    )?;
    let body = json!({ "pubkey": public, "hijack_dns": false });
    let key = route
        .api(Some(token), "POST", DEVICES, Some(body))
        .and_then(|text| key_from_reply(private_key, &json_reply(&text, "the new device")?))
        .map_err(|e| format!("{e} (the private key of the new device is in {})", pending.display()))?;
    write_private(&path, &serde_json::to_string_pretty(&key)?)?;
    let _ = std::fs::remove_file(&pending);
    Ok(key)
}

/// The key of the device in the reply of the Mullvad API.
fn key_from_reply(private_key: String, device: &Value) -> Res<Key> {
    // "10.64.0.2/32"
    let address = device["ipv4_address"]
        .as_str()
        .and_then(|a| a.split('/').next()?.parse().ok());
    Ok(Key {
        private_key,
        address: address.ok_or_else(|| format!("no address in the reply: {device}"))?,
        name: device["name"].as_str().unwrap_or_default().to_owned(),
    })
}

/// After the old device left the account and the new one did not come: the
/// old key is dead, so the key file moves aside (".removed"). The next setup
/// then makes a new key, and does not use a dead one.
fn set_aside(error: Box<dyn std::error::Error>) -> Box<dyn std::error::Error> {
    let moved = path().and_then(|path| {
        let aside = with_suffix(&path, ".removed");
        std::fs::rename(&path, &aside)?;
        Ok(aside)
    });
    let what = "The old device of this program is off the account";
    match moved {
        Ok(aside) => format!(
            "{error}. {what}, so its key is moved to {}: run setup again.",
            aside.display()
        ),
        Err(e) => {
            format!("{error}. {what}, and its key file did not move aside ({e}): delete it, then run setup again.")
        }
    }
    .into()
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Write a file that only the user can read.
fn write_private(path: &Path, text: &str) -> Res<()> {
    std::fs::create_dir_all(path.parent().ok_or("no parent directory")?)?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(text.as_bytes())?;
    Ok(())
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

    fn connected() -> State {
        State::Connected("se-got-wg-001".into())
    }

    fn not_asked() -> Res<bool> {
        panic!("the path check makes a request, and is not needed here")
    }

    #[test]
    fn direct_only_when_off_or_through_mullvad() {
        assert_eq!(way(&State::Disconnected, not_asked, false, "/x").unwrap(), Way::Direct);
        // Not in the split tunnel list yet: the calls exit through Mullvad. No key is needed.
        assert_eq!(way(&connected(), || Ok(true), false, "/x").unwrap(), Way::Direct);
    }

    #[test]
    fn around_mullvad_the_calls_take_a_tunnel_with_the_old_key() {
        assert_eq!(
            way(&connected(), || Ok(false), true, "/x").unwrap(),
            Way::Tunnel("se-got-wg-001".into())
        );
        let error = way(&connected(), || Ok(false), false, "/a b/it's")
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("has no key"), "{error}");
        assert!(
            !error.contains('\n'),
            "the menu bar app shows the last line only: {error}"
        );
        if cfg!(target_os = "macos") {
            assert!(
                error.ends_with(r"mullvad split-tunnel app remove '/a b/it'\''s'"),
                "{error}"
            );
        }
        // No answer from the path check: no call at all.
        assert!(way(&connected(), || Err("no internet".into()), true, "/x").is_err());
    }

    #[test]
    fn no_call_while_mullvad_is_between_states() {
        for state in [
            "connecting",
            "disconnecting",
            "error",
            "disconnected with lockdown mode on",
        ] {
            let error = way(&State::Unsettled(state.into()), not_asked, true, "/x")
                .err()
                .unwrap()
                .to_string();
            assert!(error.starts_with(&format!("Mullvad is {state}: ")), "{error}");
            assert!(error.ends_with("then run setup again"), "{error}");
        }
    }

    fn device(id: &str, pubkey: &str) -> Value {
        json!({ "id": id, "name": "quiet otter", "pubkey": pubkey, "ipv4_address": "10.64.0.2/32" })
    }

    #[test]
    fn the_new_device_comes_first_if_the_account_has_a_free_slot() {
        let devices = [device("1", "a"), device("2", "old")];
        assert_eq!(device_id(&devices, "old").as_deref(), Some("2"));
        assert_eq!(device_id(&devices, "other"), None);
        assert_eq!(plan(&devices, Some("old")).unwrap(), Plan::AddThenRemove("2".into()));
        // The old key is not on the account, or there is none: nothing to remove.
        assert_eq!(plan(&devices, Some("other")).unwrap(), Plan::Add);
        assert_eq!(plan(&devices, None).unwrap(), Plan::Add);
        assert_eq!(plan(&[], None).unwrap(), Plan::Add);
    }

    #[test]
    fn a_full_account_loses_the_old_device_first() {
        let mut devices: Vec<Value> = (1..5).map(|i| device(&i.to_string(), "x")).collect();
        devices.push(device("5", "old"));
        assert_eq!(plan(&devices, Some("old")).unwrap(), Plan::RemoveThenAdd("5".into()));
        // Full, and no device of this program: no slot for a new one.
        let error = plan(&devices, Some("other")).err().unwrap().to_string();
        assert!(error.contains("5 devices"), "{error}");
        assert!(plan(&devices, None).is_err());
    }

    #[test]
    fn key_of_the_device_in_the_reply() {
        let key = key_from_reply("k".into(), &device("1", "p")).unwrap();
        assert_eq!(
            (key.address, key.name.as_str()),
            (Ipv4Addr::new(10, 64, 0, 2), "quiet otter")
        );
        assert!(key_from_reply("k".into(), &json!({ "name": "x" })).is_err());
        assert!(json_reply("<html>busy</html>", "the devices").is_err());
        assert_eq!(json_reply("[]", "the devices").unwrap(), json!([]));
    }

    #[test]
    fn files_next_to_the_key_file() {
        let path = Path::new("/h/.config/key.json");
        assert_eq!(with_suffix(path, ".new"), Path::new("/h/.config/key.json.new"));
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

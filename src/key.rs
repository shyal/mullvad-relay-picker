//! The WireGuard key of this program: one device on the Mullvad account.
//! The Mullvad app does not share its own key, so this program has one.

use crate::error::{Command, Error};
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

/// The advice after tests with no handshake.
pub const KEY_HINT: &str = "if no relay gives a handshake, the key of this program may be blocked or \
                            removed from the Mullvad account: see \"When no relay answers your key\" in docs/setup.md";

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
        public_key(&self.private_key)
    }
}

/// The public key of a private key, both in base64.
fn public_key(private_key: &str) -> Res<String> {
    Ok(BASE64.encode(PublicKey::from(&StaticSecret::from(decode(private_key)?)).as_bytes()))
}

/// `MULLVAD_RELAY_PICKER_KEY` names a different key file.
fn path() -> Res<PathBuf> {
    if let Ok(path) = std::env::var("MULLVAD_RELAY_PICKER_KEY") {
        return Ok(path.into());
    }
    Ok(PathBuf::from(std::env::var("HOME")?).join(".config/mullvad-relay-picker/key.json"))
}

pub fn load() -> Res<Key> {
    load_from(&path()?)
}

fn load_from(path: &Path) -> Res<Key> {
    let text = std::fs::read_to_string(path).map_err(|_| Error::NoKey)?;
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
/// connected, with the hostname of the relay. `exe`: the path of this program,
/// and `command` the command that runs, for the advice in an error.
fn way(
    state: &State,
    exits_through_mullvad: impl FnOnce(&str) -> Res<bool>,
    has_key: bool,
    exe: &str,
    command: Command,
) -> Result<Way, Error> {
    let hostname = match state {
        State::Disconnected => return Ok(Way::Direct),
        State::Unsettled { text, locked_down } => {
            return Err(Error::Unsettled {
                state: text.clone(),
                locked_down: *locked_down,
                command,
            })
        }
        State::Connected(hostname) => hostname,
    };
    if exits_through_mullvad(hostname)? {
        return Ok(Way::Direct);
    }
    if !has_key {
        // With no key there is no tunnel. Uninstall can have a key in ".new" only.
        let (what, again) = if command.is_uninstall() {
            ("the calls to remove its device", command)
        } else {
            ("a new key", Command::Setup)
        };
        return Err(Error::Advised {
            error: format!(
                "this program goes around Mullvad and has no key, and {what} from here would show \
                 the address of this computer to Mullvad"
            ),
            advice: leave_split_tunnel(exe, again),
        });
    }
    Ok(Way::Tunnel(hostname.clone()))
}

/// How to make setup (or uninstall) run inside Mullvad, for an error. One
/// line: the menu bar app shows only the last line of the output. `command`:
/// the command to run then.
fn leave_split_tunnel(exe: &str, command: Command) -> String {
    if cfg!(target_os = "linux") {
        // On Linux the list has processes: setup excludes none, but a shell can.
        format!(
            "Run {} from a shell that Mullvad does not exclude (not under mullvad-exclude).",
            command.name()
        )
    } else if command.is_uninstall() {
        // Uninstall takes the program out of the list before its calls (see
        // `remove_device`): only this process can still go around Mullvad.
        format!(
            "The program has left the Mullvad split tunnel list now: {}.",
            command.run_again()
        )
    } else {
        format!(
            "Remove the program from the Mullvad split tunnel list, then {} (it adds the program \
             back): mullvad split-tunnel app remove {}",
            command.run_again(),
            shell_quote(exe)
        )
    }
}

/// `text` as one word for the shell.
fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

impl Route {
    /// `exe` is the path of this program, as in the split tunnel list. `path`:
    /// the key file. A tunnel needs the old key, so it runs only with a key:
    /// for `setup --new-key`, and for plain `setup` through `recover`. With no
    /// key, `way` gives an error. `command`: the command that runs, for the
    /// advice in an error (see `tunnel_advice`).
    fn choose(relays: &Relays, exe: &str, path: &Path, command: Command) -> Result<Route, Error> {
        let old = load_from(path).ok();
        let hostname = match way(
            &mullvad::state()?,
            mullvad::exits_through_mullvad,
            old.is_some(),
            exe,
            command,
        )? {
            Way::Direct => return Ok(Route::Direct),
            Way::Tunnel(hostname) => hostname,
        };
        let old = old.ok_or("no key")?;
        let relay = relays
            .get(&hostname)
            .ok_or_else(|| not_listed(&hostname, exe, command))?;
        let tunnel =
            Tunnel::open(&old, relay, relays.dns).map_err(|e| no_tunnel(&hostname, &e.to_string(), exe, command))?;
        Ok(Route::Tunnel(Box::new(tunnel)))
    }

    /// How to run setup again after the old key moved aside: see `again`.
    fn again(&self, exe: &str) -> String {
        again(matches!(self, Route::Tunnel(_)), exe)
    }
}

/// How to run setup again after the old key moved aside (see `set_aside`).
/// With the key aside, the next setup has no key for a tunnel: after a call
/// through a tunnel (`tunnel`), setup must run inside Mullvad.
fn again(tunnel: bool, exe: &str) -> String {
    if tunnel {
        leave_split_tunnel(exe, Command::Setup)
    } else {
        "Run setup again.".to_owned()
    }
}

/// One call to the Mullvad API, as the account of the Mullvad app. Returns the
/// body of the reply, or `Error::Refused` for a status that is not 2xx.
/// `Route` makes the real calls; a test gives its own replies.
trait Api {
    fn call(&mut self, token: Option<&str>, method: &str, path: &str, body: Option<Value>) -> Result<String, Error>;
}

impl Api for Route {
    fn call(&mut self, token: Option<&str>, method: &str, path: &str, body: Option<Value>) -> Result<String, Error> {
        let (status, text) = match self {
            Route::Direct => direct(token, method, path, body)?,
            Route::Tunnel(tunnel) => {
                let request = request(token, method, path, body.as_ref());
                http_reply(&tunnel.https(&tunnel::tls_config(), API_HOST, request.as_bytes())?)?
            }
        };
        if !(200..300).contains(&status) {
            let message = format!("Mullvad refused {method} {path} ({status}): {text}");
            return Err(Error::Refused { status, message });
        }
        Ok(text)
    }
}

/// The error when the current relay is not in the relay list. One line: see
/// `leave_split_tunnel`. `command`: see `tunnel_advice`.
fn not_listed(hostname: &str, exe: &str, command: Command) -> Error {
    let error = format!(
        "the current relay {hostname} is not in the relay list of the Mullvad app, so no tunnel to \
         it can carry the calls to the Mullvad API"
    );
    tunnel_advice(error, command, exe, || {
        format!(
            "Select a different relay in Mullvad and {}. {}",
            command.run_again(),
            leave_split_tunnel(exe, command)
        )
    })
}

/// The error when the old key gives no tunnel to the current relay. One line:
/// see `leave_split_tunnel`. `command`: see `tunnel_advice`.
fn no_tunnel(hostname: &str, error: &str, exe: &str, command: Command) -> Error {
    let error = format!(
        "no tunnel to {hostname} with the old key ({error}): the key is likely blocked or removed \
         from the Mullvad account, so the calls to the Mullvad API cannot go through Mullvad"
    );
    tunnel_advice(error, command, exe, || {
        format!(
            "Run {} with Mullvad disconnected (the calls then leave from the address of this \
             computer). Or: {}",
            command.name(),
            leave_split_tunnel(exe, command)
        )
    })
}

/// `error` with the advice that `advice` makes after it, for `command`. Plain
/// `setup` (see `recover`) gets no advice: it does not run again outside
/// Mullvad, nor make a key that the user did not ask for. Its error says that
/// the next setup tries again (see `install::setup`). On macOS, uninstall has
/// taken the program out of the split tunnel list: its next run goes through
/// the VPN with no tunnel, so the only advice is to run it again (see
/// `leave_split_tunnel`), and `advice` does not run.
fn tunnel_advice(error: String, command: Command, exe: &str, advice: impl FnOnce() -> String) -> Error {
    if command == Command::Setup {
        return error.into();
    }
    let advice = if command.is_uninstall() && cfg!(target_os = "macos") {
        leave_split_tunnel(exe, command)
    } else {
        advice()
    };
    Error::Advised { error, advice }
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

fn token(api: &mut dyn Api) -> Res<String> {
    let text = api.call(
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
/// the old key of this program, if it has one. `command`: the command to run
/// again, for the advice in an error.
fn plan(devices: &[Value], old_pubkey: Option<&str>, command: Command) -> Res<Plan> {
    let full = devices.len() >= MAX_DEVICES;
    match old_pubkey.and_then(|p| device_id(devices, p)) {
        Some(id) if full => Ok(Plan::RemoveThenAdd(id)),
        Some(id) => Ok(Plan::AddThenRemove(id)),
        None if full => Err(format!(
            "the Mullvad account has {} devices, none of them with the key of this program: \
             remove one in the Mullvad app, then {}",
            devices.len(),
            command.run_again()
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

fn devices(api: &mut dyn Api, token: &str) -> Res<Vec<Value>> {
    match json_reply(&api.call(Some(token), "GET", DEVICES, None)?, "the devices")? {
        Value::Array(devices) => Ok(devices),
        other => Err(format!("the Mullvad API gave no list of devices: {other}").into()),
    }
}

fn remove(api: &mut dyn Api, token: &str, id: &str) -> Res<()> {
    api.call(Some(token), "DELETE", &format!("{DEVICES}/{id}"), None)?;
    Ok(())
}

/// Remove the old device when the new one is on the account: an old device
/// that stays is only a used slot.
fn remove_or_warn(api: &mut dyn Api, token: &str, id: &str) {
    if let Err(e) = remove(api, token, id) {
        eprintln!("The old device of this program stays on the Mullvad account ({e}): remove it in the Mullvad app.");
    }
}

/// Remove a device. If the reply is lost, the list of devices shows if the
/// device went. Before the add on a full account: if it went, its key is dead
/// and the add must follow. For `uninstall`: if it went, it is done.
fn remove_checked(api: &mut dyn Api, token: &str, id: &str) -> Res<()> {
    let Err(e) = remove(api, token, id) else {
        return Ok(());
    };
    match devices(api, token) {
        Ok(devices) if !has_device(&devices, id) => Ok(()),
        _ => Err(e),
    }
}

fn has_device(devices: &[Value], id: &str) -> bool {
    devices.iter().any(|d| d["id"] == id)
}

/// Make a key, add it to the Mullvad account as a device and save it.
/// The old key of this program, if there is one, is removed from the account.
/// A new key of an add whose reply was lost comes first: see `take_pending`.
/// The calls to the Mullvad API go through Mullvad when the VPN is on: see `Route`.
/// `exe` is the path of this program, and `command` the command that was run,
/// `setup --new-key` or plain `setup` (with no key): both for the advice in an error.
pub fn create(relays: &Relays, exe: &str, command: Command) -> Res<Key> {
    let path = path()?;
    // Plain setup runs this only with no key, and with no key `way` gives an
    // error before any tunnel: the tunnel errors of plain setup (see
    // `tunnel_advice`) are only for `recover`.
    let mut route = Route::choose(relays, exe, &path, command)?;
    let token = token(&mut route)?;
    let again = route.again(exe);
    replace(&mut route, &token, &path, &again, command)
}

/// The calls of `create`, after the token. `path`: the key file. `again`: see
/// `again`. `command`: the command to run again after a full account, see `plan`.
fn replace(api: &mut dyn Api, token: &str, path: &Path, again: &str, command: Command) -> Res<Key> {
    let old_pubkey = load_from(path).and_then(|old| old.public()).ok();
    let devices = devices(api, token)?;
    if let Some(key) = adopt_pending(api, token, path, &devices, old_pubkey.as_deref())? {
        return Ok(key);
    }
    match plan(&devices, old_pubkey.as_deref(), command)? {
        Plan::Add => add(api, token, path),
        Plan::AddThenRemove(id) => {
            let key = add(api, token, path)?;
            remove_or_warn(api, token, &id);
            Ok(key)
        }
        // A tunnel with the old key still works for the add: the relays learn
        // of a removed key only some time later.
        Plan::RemoveThenAdd(id) => {
            remove_checked(api, token, &id)?;
            add(api, token, path).map_err(|e| set_aside(path, e, again))
        }
    }
}

/// `uninstall --remove-device`: remove the device of mullvad-relay-picker from
/// the Mullvad account (all its copies on this computer share the key file),
/// and the device of a key in ".new" (see `take_pending`), then delete the key
/// files. On macOS `uninstall` takes this program out of the split tunnel list
/// first: then its calls exit through Mullvad and go direct, inside the VPN. If
/// Mullvad still sends this process around the VPN, they go through a tunnel
/// with key.json, as in `create` (see `Route`). Returns what was done, in words.
/// `command`: `uninstall --remove-device`, from the command line or from the
/// menu bar app, for the advice in an error.
pub fn remove_device(relays: &Relays, exe: &str, command: Command) -> Res<String> {
    remove_device_at(&path()?, command, |path| Route::choose(relays, exe, path, command))
}

/// `remove_device` with the key file `path`. `choose` gives the way to the
/// Mullvad API (see `Route::choose`): it runs only if there is a key. A key
/// file that is there but gives no key is an error, and stays: its device may
/// be on the account, and only the key shows which device it is. An error
/// after that check gets the advice to run it again: see `may_stay`.
fn remove_device_at<A: Api>(
    path: &Path,
    command: Command,
    choose: impl FnOnce(&Path) -> Result<A, Error>,
) -> Res<String> {
    for file in [path.to_path_buf(), with_suffix(path, ".new")] {
        if !matches!(file.try_exists(), Ok(false)) && file_public_key(&file).is_none() {
            return Err(format!(
                "{} gives no key that this program can read, so it cannot tell which device on the \
                 Mullvad account is its own: remove the device of mullvad-relay-picker in the \
                 Mullvad app, delete that file, then {}",
                file.display(),
                command.run_again()
            )
            .into());
        }
    }
    if file_public_key(path).is_none() && file_public_key(&with_suffix(path, ".new")).is_none() {
        delete_key_files(path);
        return Ok("mullvad-relay-picker has no key on this computer, so it has no device to remove.".to_owned());
    }
    let removed = choose(path).and_then(|mut api| {
        let token = token(&mut api)?;
        Ok(remove_devices(&mut api, &token, path)?)
    });
    removed.map_err(|e| may_stay(e, command).into())
}

/// The error of a device removal that failed (see `remove_device_at`), with the
/// advice to run `command` again. A part can have gone before the error (the
/// device of ".new", or a removal whose reply was lost), so the device "may"
/// still be there. An error with advice of its own (from `way` and
/// `tunnel_advice`) stays as it is. An error that ends with "." gets no second one.
fn may_stay(error: Error, command: Command) -> Error {
    if matches!(error, Error::Unsettled { .. } | Error::Advised { .. }) {
        return error;
    }
    let error = error.to_string();
    format!(
        "{}. The device of mullvad-relay-picker may still be on the Mullvad account: {}",
        error.trim_end_matches('.'),
        command.run_again()
    )
    .into()
}

/// The public key of the private key in a key file, or in a ".new" file (which
/// has no address: see `add`). `None` if there is no file or no key in it.
fn file_public_key(file: &Path) -> Option<String> {
    let text = std::fs::read_to_string(file).ok()?;
    let key: Value = serde_json::from_str(&text).ok()?;
    public_key(key["private_key"].as_str()?).ok()
}

/// The calls of `remove_device`, after the token. `path`: the key file. Each
/// key file goes right after its device, or at once if its device is not on the
/// account: after an error the files of the devices that stay are kept, so that
/// `uninstall --remove-device` can run again, and no file has a dead key.
/// ".new" comes first: key.json can carry the calls through a tunnel (see
/// `Route`) if this has to run again. Both files can hold the same key: its
/// device goes once.
fn remove_devices(api: &mut dyn Api, token: &str, path: &Path) -> Res<String> {
    let devices = devices(api, token)?;
    let mut done: Vec<String> = Vec::new();
    let mut removed = Vec::new();
    for file in [with_suffix(path, ".new"), path.to_path_buf()] {
        let Some(pubkey) = file_public_key(&file) else { continue };
        let device = devices.iter().find(|d| d["pubkey"] == pubkey.as_str());
        if let Some(device) = device.filter(|_| !done.contains(&pubkey)) {
            remove_checked(api, token, device["id"].as_str().ok_or("a device has no id")?)?;
            removed.push(format!("\"{}\"", device["name"].as_str().unwrap_or_default()));
        }
        done.push(pubkey);
        std::fs::remove_file(&file)?;
    }
    delete_key_files(path);
    Ok(if removed.is_empty() {
        "The device of mullvad-relay-picker was not on the Mullvad account. Its key is deleted.".to_owned()
    } else {
        format!(
            "Removed the device {} of mullvad-relay-picker from the Mullvad account, and deleted its key.",
            removed.join(" and ")
        )
    })
}

/// Delete the key file and its ".new" and ".removed" files, if they exist.
fn delete_key_files(path: &Path) {
    for suffix in ["", ".new", ".removed"] {
        let _ = std::fs::remove_file(with_suffix(path, suffix));
    }
}

/// `setup` with a key: a key in ".new" from a `setup --new-key` whose reply was
/// lost is adopted or deleted, as in `create` (see `take_pending`), and no new
/// key is made. The macOS app runs only `setup`, so this is where its ".new"
/// goes. Returns the adopted key; `None` if there was none, its device is not
/// on the account, or it is the key in key.json already. With no ".new", no
/// call to the Mullvad API.
pub fn recover(relays: &Relays, exe: &str) -> Res<Option<Key>> {
    recover_at(&path()?, |path| Route::choose(relays, exe, path, Command::Setup))
}

/// `recover` with the key file `path`. `choose` gives the way to the Mullvad
/// API (see `Route::choose`): it runs only if there is a ".new".
fn recover_at<A: Api>(path: &Path, choose: impl FnOnce(&Path) -> Result<A, Error>) -> Res<Option<Key>> {
    if !with_suffix(path, ".new").exists() {
        return Ok(None);
    }
    let mut api = choose(path)?;
    let token = token(&mut api)?;
    recover_with(&mut api, &token, path)
}

/// The calls of `recover`, after the token. `path`: the key file.
fn recover_with(api: &mut dyn Api, token: &str, path: &Path) -> Res<Option<Key>> {
    let old_pubkey = load_from(path).and_then(|old| old.public()).ok();
    let devices = devices(api, token)?;
    adopt_pending(api, token, path, &devices, old_pubkey.as_deref())
}

/// The key in ".new", if its device is on the account: see `take_pending`. It
/// replaces the old key (`old_pubkey`), so the old device is removed. If it is
/// the old key (the key file was saved, and the stop came before ".new" went),
/// nothing changes: `None`, so that no one takes it for a new device.
fn adopt_pending(
    api: &mut dyn Api,
    token: &str,
    path: &Path,
    devices: &[Value],
    old_pubkey: Option<&str>,
) -> Res<Option<Key>> {
    let Some(key) = take_pending(path, devices)? else {
        return Ok(None);
    };
    if old_pubkey == Some(key.public()?.as_str()) {
        return Ok(None);
    }
    if let Some(id) = old_pubkey.and_then(|old| device_id(devices, old)) {
        remove_or_warn(api, token, &id);
    }
    Ok(Some(key))
}

/// A key in ".new" is from an add whose reply did not come (see `add`). If its
/// device is on the account, that device is the one of this program now: its
/// key is saved, so no retry adds one more device. If not, the add did not
/// happen. Then or now, ".new" goes. `path`: the key file.
fn take_pending(path: &Path, devices: &[Value]) -> Res<Option<Key>> {
    let pending = with_suffix(path, ".new");
    let Ok(text) = std::fs::read_to_string(&pending) else {
        return Ok(None);
    };
    let key = adopt(&text, devices);
    if let Some(key) = &key {
        write_private(path, &serde_json::to_string_pretty(key)?)?;
    }
    std::fs::remove_file(&pending)?;
    Ok(key)
}

/// The key in the text of ".new", if a device in `devices` has its public key.
fn adopt(pending: &str, devices: &[Value]) -> Option<Key> {
    let pending: Value = serde_json::from_str(pending).ok()?;
    let private_key = pending["private_key"].as_str()?;
    let pubkey = public_key(private_key).ok()?;
    let device = devices.iter().find(|d| d["pubkey"] == pubkey.as_str())?;
    key_from_reply(private_key.to_owned(), device).ok()
}

/// Add a new key to the account as a device, and save it in `path`. During the
/// call its private key is in a file next to the key file (".new"): if the
/// reply is lost, the device can be on the account with that key. The next
/// setup, with or without --new-key, then finds it: see `take_pending`. A
/// refusal goes with its ".new": see `failed_add`.
fn add(api: &mut dyn Api, token: &str, path: &Path) -> Res<Key> {
    let secret = StaticSecret::random_from_rng(rand_core::OsRng);
    let private_key = BASE64.encode(secret.to_bytes());
    let public = BASE64.encode(PublicKey::from(&secret).as_bytes());
    let pending = with_suffix(path, ".new");
    write_private(
        &pending,
        &json!({ "private_key": private_key, "pubkey": public }).to_string(),
    )?;
    let body = json!({ "pubkey": public, "hijack_dns": false });
    let key = api
        .call(Some(token), "POST", DEVICES, Some(body))
        .and_then(|text| Ok(key_from_reply(private_key, &json_reply(&text, "the new device")?)?))
        .map_err(|e| failed_add(e, &pending))?;
    write_private(path, &serde_json::to_string_pretty(&key)?)?;
    let _ = std::fs::remove_file(&pending);
    Ok(key)
}

/// The error of an add that gave no key. `pending`: the ".new" file of the add.
/// After a refusal (see `Error::not_done`) there is no device with its key, so
/// it goes now: a later setup makes no call for it (the macOS app runs setup at
/// each start, maybe with the VPN off). After any other error the device can be
/// on the account, so the file stays for the next setup.
fn failed_add(error: Error, pending: &Path) -> Box<dyn std::error::Error> {
    if error.not_done() {
        let _ = std::fs::remove_file(pending);
        return error.into();
    }
    format!(
        "{error} (the key of the new device is in {}: the next setup keeps that device if the add \
         happened, or deletes the file)",
        pending.display()
    )
    .into()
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
/// old key is dead, so the key file (`path`) moves aside (".removed"). The next
/// setup then makes a new key, and does not use a dead one. `again`: how to run
/// setup again, see `leave_split_tunnel`.
fn set_aside(path: &Path, error: Box<dyn std::error::Error>, again: &str) -> Box<dyn std::error::Error> {
    let aside = with_suffix(path, ".removed");
    let what = "The old device of this program is off the account";
    match std::fs::rename(path, &aside) {
        Ok(()) => format!("{error}. {what}, so its key is moved to {}. {again}", aside.display()),
        Err(e) => format!("{error}. {what}, and its key file did not move aside ({e}): delete it. {again}"),
    }
    .into()
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Write a file that only the user can read. Through a temporary file and a
/// rename, as `mullvad::write_origin`: a stop in the middle leaves the old file
/// or the new one, never a part.
fn write_private(path: &Path, text: &str) -> Res<()> {
    std::fs::create_dir_all(path.parent().ok_or("no parent directory")?)?;
    let temporary = with_suffix(path, &format!(".{}.tmp", std::process::id()));
    // A file left from a stop has the mode of its time: a new one has 0600.
    let _ = std::fs::remove_file(&temporary);
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&temporary, path)?;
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

    fn not_asked(_: &str) -> Res<bool> {
        panic!("the path check makes a request, and is not needed here")
    }

    #[test]
    fn direct_only_when_off_or_through_mullvad() {
        assert_eq!(
            way(&State::Disconnected, not_asked, false, "/x", Command::NewKey).unwrap(),
            Way::Direct
        );
        // Not in the split tunnel list yet: the calls exit through Mullvad. No key is needed.
        assert_eq!(
            way(&connected(), |_| Ok(true), false, "/x", Command::NewKey).unwrap(),
            Way::Direct
        );
    }

    #[test]
    fn around_mullvad_the_calls_take_a_tunnel_with_the_old_key() {
        // The path check gets the relay that the state showed.
        let check = |hostname: &str| {
            assert_eq!(hostname, "se-got-wg-001");
            Ok(false)
        };
        assert_eq!(
            way(&connected(), check, true, "/x", Command::NewKey).unwrap(),
            Way::Tunnel("se-got-wg-001".into())
        );
        let error = way(&connected(), |_| Ok(false), false, "/a b/it's", Command::NewKey)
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
        assert!(way(&connected(), |_| Err("no internet".into()), true, "/x", Command::NewKey).is_err());
    }

    #[test]
    fn no_call_while_mullvad_is_between_states() {
        for (state, locked_down) in [
            ("connecting", false),
            ("disconnecting", false),
            ("in an error state that blocks traffic", false),
            ("disconnected with lockdown mode on", true),
        ] {
            for command in [Command::NewKey, Command::Setup] {
                let unsettled = State::Unsettled {
                    text: state.into(),
                    locked_down,
                };
                let error = way(&unsettled, not_asked, true, "/x", command)
                    .err()
                    .unwrap()
                    .to_string();
                assert!(error.starts_with(&format!("Mullvad is {state}: ")), "{error}");
                assert!(error.ends_with(&format!("then {}", command.run_again())), "{error}");
                assert_eq!(error.contains(": connect it, then"), locked_down, "{error}");
            }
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
        assert_eq!(
            plan(&devices, Some("old"), Command::NewKey).unwrap(),
            Plan::AddThenRemove("2".into())
        );
        // The old key is not on the account, or there is none: nothing to remove.
        assert_eq!(plan(&devices, Some("other"), Command::NewKey).unwrap(), Plan::Add);
        assert_eq!(plan(&devices, None, Command::NewKey).unwrap(), Plan::Add);
        assert_eq!(plan(&[], None, Command::NewKey).unwrap(), Plan::Add);
    }

    #[test]
    fn a_full_account_loses_the_old_device_first() {
        let mut devices: Vec<Value> = (1..5).map(|i| device(&i.to_string(), "x")).collect();
        devices.push(device("5", "old"));
        assert_eq!(
            plan(&devices, Some("old"), Command::NewKey).unwrap(),
            Plan::RemoveThenAdd("5".into())
        );
        // Full, and no device of this program: no slot for a new one.
        let error = plan(&devices, Some("other"), Command::NewKey)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("5 devices"), "{error}");
        assert!(error.ends_with("then run setup --new-key again"), "{error}");
        let error = plan(&devices, Some("other"), Command::Setup).err().unwrap().to_string();
        assert!(error.ends_with("then run setup again"), "{error}");
        assert!(plan(&devices, None, Command::NewKey).is_err());
    }

    #[test]
    fn plain_setup_with_no_key_is_told_to_run_setup() {
        // No key: an error before any tunnel, so no tunnel error without advice.
        let error = way(&connected(), |_| Ok(false), false, "/x", Command::Setup)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("has no key"), "{error}");
        assert!(!error.contains("--new-key"), "{error}");
        // A full account with no device of this program: run setup again, as it was run.
        let path = key_file("plain-full", None);
        let mut api = script(vec![Some(others_and(device("5", "y")))]);
        let error = replace(&mut api, "t0k", &path, "Run setup again.", Command::Setup)
            .err()
            .unwrap()
            .to_string();
        assert_eq!(api.calls, [LIST]);
        assert!(error.ends_with("then run setup again"), "{error}");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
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
    fn no_key_file_is_no_key() {
        let error = load_from(Path::new("/nonexistent/key.json")).err().unwrap();
        assert!(matches!(error.downcast_ref::<Error>(), Some(Error::NoKey)), "{error}");
    }

    #[test]
    fn files_next_to_the_key_file() {
        let path = Path::new("/h/.config/key.json");
        assert_eq!(with_suffix(path, ".new"), Path::new("/h/.config/key.json.new"));
    }

    /// The private key of Alice in RFC 7748, section 6.1, and her public key.
    const ALICE: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
    const ALICE_PUBLIC: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";

    /// An empty directory for one test. The tests run at the same time, so
    /// each has its own, and the path goes to the functions as a parameter.
    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mullvad-relay-picker-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn pending_text() -> String {
        json!({ "private_key": ALICE, "pubkey": ALICE_PUBLIC }).to_string()
    }

    #[test]
    fn a_new_key_of_a_lost_reply_is_adopted_if_its_device_is_there() {
        let devices = [device("1", "a"), device("2", ALICE_PUBLIC)];
        let key = adopt(&pending_text(), &devices).unwrap();
        assert_eq!(
            (key.private_key.as_str(), key.address, key.name.as_str()),
            (ALICE, Ipv4Addr::new(10, 64, 0, 2), "quiet otter")
        );
        // The add did not happen, or the file is not a key.
        assert!(adopt(&pending_text(), &[device("1", "a")]).is_none());
        assert!(adopt("{", &devices).is_none());
        // The public key counts as the private key gives it, not as the file says.
        let wrong = json!({ "private_key": BASE64.encode([7u8; 32]), "pubkey": ALICE_PUBLIC }).to_string();
        assert!(adopt(&wrong, &devices).is_none());
    }

    #[test]
    fn the_new_key_file_is_saved_or_removed() {
        let dir = temp_dir("pending");
        let path = dir.join("key.json");
        let pending = with_suffix(&path, ".new");
        // No file: nothing to do.
        assert!(take_pending(&path, &[]).unwrap().is_none());
        // The device is on the account: its key is the key of this program now.
        std::fs::write(&pending, pending_text()).unwrap();
        let key = take_pending(&path, &[device("2", ALICE_PUBLIC)]).unwrap().unwrap();
        assert_eq!(load_from(&path).unwrap().private_key, key.private_key);
        assert!(!pending.exists());
        // It is not: the file goes, and the key file stays as it was.
        std::fs::write(&pending, pending_text()).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(take_pending(&path, &[device("1", "a")]).unwrap().is_none());
        assert!(!pending.exists() && !path.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_dead_key_moves_aside() {
        let dir = temp_dir("aside");
        let path = dir.join("key.json");
        write_private(&path, "{}").unwrap();
        let error = set_aside(&path, "Mullvad refused POST".into(), "Run setup again.").to_string();
        let aside = with_suffix(&path, ".removed");
        assert!(aside.exists() && !path.exists());
        assert!(error.starts_with("Mullvad refused POST. The old device"), "{error}");
        assert!(
            error.ends_with(&format!("moved to {}. Run setup again.", aside.display())),
            "{error}"
        );
        // No key file to move: the user gets the advice to delete it.
        let error = set_aside(&path, "x".into(), "Run setup again.").to_string();
        assert!(error.contains("did not move aside"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn key_file_is_private_and_whole() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("write");
        let path = dir.join("sub/key.json");
        write_private(&path, "one").unwrap();
        write_private(&path, "two").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        // No temporary file stays.
        assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_removed_device_is_not_in_the_list() {
        let devices = [device("1", "a"), device("2", "b")];
        assert!(has_device(&devices, "2"));
        assert!(!has_device(&devices, "3"));
    }

    #[test]
    fn a_dead_old_key_gives_the_way_out() {
        let error = no_tunnel("se-got-wg-001", "no handshake", "/x", Command::NewKey).to_string();
        assert!(error.contains("blocked or removed"), "{error}");
        assert!(error.contains("with Mullvad disconnected"), "{error}");
        assert!(!error.contains('\n'), "{error}");
        if cfg!(target_os = "macos") {
            assert!(
                error.ends_with(
                    "run setup --new-key again (it adds the program back): mullvad split-tunnel app remove '/x'"
                ),
                "{error}"
            );
        }
    }

    #[test]
    fn plain_setup_gets_no_advice_to_make_a_key() {
        // Plain setup only looks for a lost new key: no --new-key, no change
        // of the split tunnel list. The next setup tries again.
        for error in [
            no_tunnel("se-got-wg-001", "no handshake", "/x", Command::Setup).to_string(),
            not_listed("se-got-wg-001", "/x", Command::Setup).to_string(),
        ] {
            assert!(!error.contains("--new-key") && !error.contains("split"), "{error}");
        }
        let error = not_listed("se-got-wg-001", "/x", Command::NewKey).to_string();
        assert!(error.contains("run setup --new-key again"), "{error}");
        assert!(error.contains("not in the relay list"), "{error}");
    }

    /// The Mullvad API of a test: its replies in order, the calls it got, as
    /// "GET /accounts/v1/devices", and the body of each call.
    struct Script {
        replies: std::collections::VecDeque<Result<String, Error>>,
        calls: Vec<String>,
        bodies: Vec<Option<Value>>,
    }

    impl Api for Script {
        fn call(
            &mut self,
            token: Option<&str>,
            method: &str,
            path: &str,
            body: Option<Value>,
        ) -> Result<String, Error> {
            assert_eq!(token, Some("t0k"));
            self.calls.push(format!("{method} {path}"));
            self.bodies.push(body);
            self.replies.pop_front().expect("a reply for each call")
        }
    }

    impl Script {
        /// The body of the add, which must send the public key of the key
        /// file `path`, and keep the DNS of this program.
        fn assert_added(&self, path: &Path) {
            let at = self.calls.iter().position(|c| c == ADD).expect("an add");
            let pubkey = public_key(&saved_key(path)).unwrap();
            assert_eq!(self.bodies[at], Some(json!({ "pubkey": pubkey, "hijack_dns": false })));
        }
    }

    /// A refusal of the Mullvad API with this status.
    fn refused(status: u16) -> Result<String, Error> {
        let message = format!("Mullvad refused POST /accounts/v1/devices ({status}): no");
        Err(Error::Refused { status, message })
    }

    /// `replies`: the text of each reply, or `None` for a call that fails.
    fn script(replies: Vec<Option<Value>>) -> Script {
        let reply = |r: Option<Value>| r.map(|v| v.to_string()).ok_or_else(|| "no reply".into());
        Script {
            replies: replies.into_iter().map(reply).collect(),
            calls: Vec::new(),
            bodies: Vec::new(),
        }
    }

    const LIST: &str = "GET /accounts/v1/devices";
    const ADD: &str = "POST /accounts/v1/devices";

    /// A key file with `private_key` in a new directory for one test.
    fn key_file(name: &str, private_key: Option<&str>) -> PathBuf {
        let path = temp_dir(name).join("key.json");
        if let Some(private_key) = private_key {
            let key = json!({ "private_key": private_key, "address": "10.64.0.2", "name": "old" });
            write_private(&path, &key.to_string()).unwrap();
        }
        path
    }

    fn saved_key(path: &Path) -> String {
        load_from(path).unwrap().private_key
    }

    /// Four devices of other programs, and `more`: a full account with one more.
    fn others_and(more: Value) -> Value {
        let mut devices: Vec<Value> = (1..5).map(|i| device(&i.to_string(), "x")).collect();
        devices.push(more);
        Value::Array(devices)
    }

    #[test]
    fn create_adds_a_device_and_saves_its_key() {
        let path = key_file("add", None);
        let mut api = script(vec![Some(json!([device("1", "a")])), Some(device("9", "new"))]);
        let key = replace(&mut api, "t0k", &path, "Run setup again.", Command::NewKey).unwrap();
        assert_eq!(api.calls, [LIST, ADD]);
        assert_eq!(saved_key(&path), key.private_key);
        api.assert_added(&path);
        assert!(!with_suffix(&path, ".new").exists());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn create_adds_the_new_device_then_removes_the_old_one() {
        let path = key_file("add-remove", Some(ALICE));
        let devices = json!([device("1", "a"), device("2", ALICE_PUBLIC)]);
        let mut api = script(vec![Some(devices), Some(device("9", "new")), Some(json!({}))]);
        let key = replace(&mut api, "t0k", &path, "Run setup again.", Command::NewKey).unwrap();
        assert_eq!(api.calls, [LIST, ADD, "DELETE /accounts/v1/devices/2"]);
        assert_ne!(key.private_key, ALICE);
        assert_eq!(saved_key(&path), key.private_key);
        api.assert_added(&path);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_refused_add_deletes_its_new_key_at_once() {
        // A full account: the old device went, then Mullvad refused the add.
        let path = key_file("refused", Some(ALICE));
        let mut api = script(vec![Some(others_and(device("5", ALICE_PUBLIC))), Some(json!({}))]);
        api.replies.push_back(refused(400));
        let error = replace(&mut api, "t0k", &path, "Run setup again.", Command::NewKey)
            .err()
            .unwrap()
            .to_string();
        assert_eq!(api.calls, [LIST, "DELETE /accounts/v1/devices/5", ADD]);
        // No device has the new key: no later setup needs to call for it.
        assert!(!with_suffix(&path, ".new").exists());
        assert!(with_suffix(&path, ".removed").exists());
        assert!(error.starts_with("Mullvad refused POST"), "{error}");
        assert!(!error.contains("the next setup keeps"), "{error}");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        // A 5xx: the add can have happened, so the new key stays.
        let path = key_file("server-error", None);
        let mut api = script(vec![Some(json!([]))]);
        api.replies.push_back(refused(503));
        let error = replace(&mut api, "t0k", &path, "", Command::NewKey)
            .err()
            .unwrap()
            .to_string();
        assert!(with_suffix(&path, ".new").exists());
        assert!(error.contains("the next setup keeps that device"), "{error}");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_failed_add_on_a_full_account_moves_the_dead_key_aside() {
        let path = key_file("full", Some(ALICE));
        let mut api = script(vec![Some(others_and(device("5", ALICE_PUBLIC))), Some(json!({})), None]);
        let error = replace(&mut api, "t0k", &path, &again(true, "/x"), Command::NewKey)
            .err()
            .unwrap()
            .to_string();
        assert_eq!(api.calls, [LIST, "DELETE /accounts/v1/devices/5", ADD]);
        assert!(!path.exists() && with_suffix(&path, ".removed").exists());
        // The key of the add stays for the next setup, which can find its device.
        assert!(with_suffix(&path, ".new").exists());
        assert!(error.contains("the next setup keeps that device"), "{error}");
        assert!(!error.contains('\n'), "{error}");
        if cfg!(target_os = "macos") {
            assert!(error.ends_with("mullvad split-tunnel app remove '/x'"), "{error}");
        }
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_advice_after_a_dead_key_follows_the_route() {
        assert_eq!(again(false, "/x"), "Run setup again.");
        let tunnel = again(true, "/x");
        assert!(
            tunnel.contains("then run setup again") || tunnel.contains("Run setup from a shell"),
            "{tunnel}"
        );
    }

    #[test]
    fn a_lost_reply_of_the_remove_counts_if_the_device_went() {
        let path = key_file("lost-remove", Some(ALICE));
        let full = others_and(device("5", ALICE_PUBLIC));
        let gone = others_and(device("6", "y"));
        let mut api = script(vec![Some(full.clone()), None, Some(gone), Some(device("9", "new"))]);
        let key = replace(&mut api, "t0k", &path, "Run setup again.", Command::NewKey).unwrap();
        let delete = "DELETE /accounts/v1/devices/5";
        assert_eq!(api.calls, [LIST, delete, LIST, ADD]);
        assert_eq!(saved_key(&path), key.private_key);
        api.assert_added(&path);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        // The device is still there: no add, and the key file stays.
        let path = key_file("kept-remove", Some(ALICE));
        let mut api = script(vec![Some(full.clone()), None, Some(full)]);
        let error = replace(&mut api, "t0k", &path, "Run setup again.", Command::NewKey)
            .err()
            .unwrap()
            .to_string();
        assert_eq!(error, "no reply");
        assert_eq!(api.calls, [LIST, delete, LIST]);
        assert_eq!(saved_key(&path), ALICE);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn an_adopted_key_removes_the_old_device_only_if_it_is_a_different_key() {
        let other = BASE64.encode([9u8; 32]);
        let other_public = public_key(&other).unwrap();
        let path = key_file("adopt", Some(&other));
        let pending = with_suffix(&path, ".new");
        std::fs::write(&pending, pending_text()).unwrap();
        let devices = json!([device("2", &other_public), device("3", ALICE_PUBLIC)]);
        let mut api = script(vec![Some(devices.clone()), Some(json!({}))]);
        let key = replace(&mut api, "t0k", &path, "Run setup again.", Command::NewKey).unwrap();
        assert_eq!(api.calls, [LIST, "DELETE /accounts/v1/devices/2"]);
        assert_eq!((key.private_key.as_str(), saved_key(&path).as_str()), (ALICE, ALICE));
        assert!(!pending.exists());
        // The key file has the key of ".new" already: ".new" goes, and that
        // key is not a new one. --new-key goes on to make one, and plain
        // setup adopts nothing.
        std::fs::write(&pending, pending_text()).unwrap();
        let mut api = script(vec![Some(devices.clone()), Some(device("9", "new")), Some(json!({}))]);
        let key = replace(&mut api, "t0k", &path, "", Command::NewKey).unwrap();
        assert_ne!(key.private_key, ALICE);
        assert_eq!(api.calls, [LIST, ADD, "DELETE /accounts/v1/devices/3"]);
        assert!(!pending.exists());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        let path = key_file("adopt-same", Some(ALICE));
        let pending = with_suffix(&path, ".new");
        std::fs::write(&pending, pending_text()).unwrap();
        let mut api = script(vec![Some(devices)]);
        assert!(recover_with(&mut api, "t0k", &path).unwrap().is_none());
        assert_eq!(api.calls, [LIST]);
        assert_eq!(saved_key(&path), ALICE);
        assert!(!pending.exists());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn plain_setup_chooses_a_route_only_with_a_new_key_file() {
        let path = key_file("recover-at", Some(ALICE));
        let never = |_: &Path| -> Result<Script, Error> { panic!("no .new: no route and no call") };
        assert!(recover_at(&path, never).unwrap().is_none());
        // With ".new", the route comes first: here it fails, so no call.
        std::fs::write(with_suffix(&path, ".new"), pending_text()).unwrap();
        let no_route = |_: &Path| -> Result<Script, Error> { Err("no route".into()) };
        assert_eq!(recover_at(&path, no_route).err().unwrap().to_string(), "no route");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn setup_with_a_key_adopts_or_deletes_the_new_key_and_makes_none() {
        let other = BASE64.encode([9u8; 32]);
        let other_public = public_key(&other).unwrap();
        let path = key_file("recover", Some(&other));
        let pending = with_suffix(&path, ".new");
        // The add did not happen: ".new" goes, and the key file stays.
        std::fs::write(&pending, pending_text()).unwrap();
        let mut api = script(vec![Some(json!([device("2", &other_public)]))]);
        assert!(recover_with(&mut api, "t0k", &path).unwrap().is_none());
        assert_eq!(api.calls, [LIST]);
        assert_eq!(saved_key(&path), other);
        assert!(!pending.exists());
        // It happened: the new key replaces the old one, and the old device goes.
        std::fs::write(&pending, pending_text()).unwrap();
        let devices = json!([device("2", &other_public), device("3", ALICE_PUBLIC)]);
        let mut api = script(vec![Some(devices), Some(json!({}))]);
        assert_eq!(
            recover_with(&mut api, "t0k", &path).unwrap().unwrap().private_key,
            ALICE
        );
        assert_eq!(api.calls, [LIST, "DELETE /accounts/v1/devices/2"]);
        assert_eq!(saved_key(&path), ALICE);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn public_key_of_a_private_key() {
        // RFC 7748, section 6.1: the private key of Alice and her public key.
        let key = Key {
            private_key: ALICE.into(),
            address: Ipv4Addr::new(10, 64, 0, 2),
            name: String::new(),
        };
        assert_eq!(key.public().unwrap(), ALICE_PUBLIC);
    }

    #[test]
    fn uninstall_removes_the_device_then_the_key_files() {
        let path = key_file("uninstall", Some(ALICE));
        write_private(&with_suffix(&path, ".removed"), "{}").unwrap();
        let mut api = script(vec![
            Some(json!([device("1", "x"), device("2", ALICE_PUBLIC)])),
            Some(json!({})),
        ]);
        let said = remove_devices(&mut api, "t0k", &path).unwrap();
        assert_eq!(api.calls, [LIST, "DELETE /accounts/v1/devices/2"]);
        assert!(said.starts_with("Removed the device \"quiet otter\""), "{said}");
        for suffix in ["", ".new", ".removed"] {
            assert!(!with_suffix(&path, suffix).exists(), "{suffix}");
        }
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn uninstall_with_no_device_on_the_account_only_deletes_the_key() {
        let path = key_file("uninstall-none", Some(ALICE));
        let mut api = script(vec![Some(json!([device("1", "x")]))]);
        let said = remove_devices(&mut api, "t0k", &path).unwrap();
        assert_eq!(api.calls, [LIST]);
        assert!(said.contains("was not on the Mullvad account"), "{said}");
        assert!(!path.exists());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn uninstall_keeps_the_key_if_the_device_stays() {
        let path = key_file("uninstall-fail", Some(ALICE));
        // The removal fails and the list still has the device.
        let list = json!([device("2", ALICE_PUBLIC)]);
        let mut api = script(vec![Some(list.clone()), None, Some(list)]);
        assert!(remove_devices(&mut api, "t0k", &path).is_err());
        assert_eq!(api.calls, [LIST, "DELETE /accounts/v1/devices/2", LIST]);
        assert!(
            path.exists(),
            "the key stays, so uninstall --remove-device can run again"
        );
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn uninstall_removes_the_device_of_a_new_key_first() {
        // ".new" has no address (see `add`), only the private key.
        let other = BASE64.encode([9u8; 32]);
        let other_public = public_key(&other).unwrap();
        let path = key_file("uninstall-new", Some(&other));
        let pending = with_suffix(&path, ".new");
        std::fs::write(&pending, pending_text()).unwrap();
        let devices = json!([device("2", &other_public), device("3", ALICE_PUBLIC)]);
        let mut api = script(vec![Some(devices.clone()), Some(json!({})), Some(json!({}))]);
        let said = remove_devices(&mut api, "t0k", &path).unwrap();
        let delete = |id: &str| format!("DELETE /accounts/v1/devices/{id}");
        assert_eq!(api.calls, [LIST.to_owned(), delete("3"), delete("2")]);
        assert!(said.contains("\"quiet otter\" and \"quiet otter\""), "{said}");
        assert!(!pending.exists() && !path.exists());
        // The device of key.json stays after an error: ".new" is gone with its
        // device, and key.json, whose device still works, stays.
        let path = key_file("uninstall-new-fail", Some(&other));
        let pending = with_suffix(&path, ".new");
        std::fs::write(&pending, pending_text()).unwrap();
        let mut api = script(vec![Some(devices.clone()), Some(json!({})), None, Some(devices)]);
        assert!(remove_devices(&mut api, "t0k", &path).is_err());
        assert!(!pending.exists());
        assert_eq!(saved_key(&path), other);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn uninstall_with_only_a_new_key_removes_its_device() {
        let path = key_file("uninstall-only-new", None);
        let pending = with_suffix(&path, ".new");
        std::fs::write(&pending, pending_text()).unwrap();
        assert_eq!(file_public_key(&pending).as_deref(), Some(ALICE_PUBLIC));
        let mut api = script(vec![Some(json!([device("3", ALICE_PUBLIC)])), Some(json!({}))]);
        let said = remove_devices(&mut api, "t0k", &path).unwrap();
        assert_eq!(api.calls, [LIST, "DELETE /accounts/v1/devices/3"]);
        assert!(said.starts_with("Removed the device"), "{said}");
        assert!(!pending.exists());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        // Around Mullvad, no key for a tunnel: the advice is for uninstall.
        let error = way(&connected(), |_| Ok(false), false, "/x", Command::Uninstall)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("the calls to remove its device"), "{error}");
        assert!(!error.contains("a new key"), "{error}");
        if cfg!(target_os = "macos") {
            assert!(
                error.ends_with("has left the Mullvad split tunnel list now: run uninstall --remove-device again."),
                "{error}"
            );
        }
    }

    #[test]
    fn uninstall_advice_is_to_run_it_again() {
        // Uninstall has taken the program out of the list before its calls.
        let advice = leave_split_tunnel("/x/mullvad-relay-picker", Command::Uninstall);
        if cfg!(target_os = "macos") {
            assert!(advice.contains("run uninstall --remove-device again."), "{advice}");
            assert!(!advice.contains("app remove"), "{advice}");
            assert!(leave_split_tunnel("/x", Command::NewKey).contains("(it adds the program back)"));
        }
    }

    #[test]
    fn uninstall_with_the_same_key_in_both_files_removes_its_device_once() {
        let path = key_file("uninstall-same", Some(ALICE));
        std::fs::write(with_suffix(&path, ".new"), pending_text()).unwrap();
        let mut api = script(vec![Some(json!([device("3", ALICE_PUBLIC)])), Some(json!({}))]);
        let said = remove_devices(&mut api, "t0k", &path).unwrap();
        assert_eq!(api.calls, [LIST, "DELETE /accounts/v1/devices/3"]);
        assert!(said.starts_with("Removed the device \"quiet otter\" of"), "{said}");
        assert!(!path.exists() && !with_suffix(&path, ".new").exists());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn uninstall_with_no_key_makes_no_call_and_deletes_the_removed_file() {
        let path = key_file("uninstall-no-key", None);
        let removed = with_suffix(&path, ".removed");
        write_private(&removed, "{}").unwrap();
        let said = remove_device_at(&path, Command::Uninstall, |_| -> Result<Script, Error> {
            panic!("no call without a key")
        })
        .unwrap();
        assert_eq!(
            said,
            "mullvad-relay-picker has no key on this computer, so it has no device to remove."
        );
        assert!(!removed.exists());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn uninstall_keeps_a_key_file_that_gives_no_key() {
        // Its device may be on the account: the user removes it in the Mullvad app.
        let (bad_json, bad_key) = ("{", r#"{"private_key":"x"}"#);
        for (file, text) in [
            ("key.json", bad_json),
            ("key.json", bad_key),
            ("key.json.new", bad_json),
            ("key.json.new", bad_key),
        ] {
            let path = key_file(&format!("uninstall-unreadable-{file}-{}", text.len()), None);
            let bad = path.with_file_name(file);
            std::fs::write(&bad, text).unwrap();
            let error = remove_device_at(&path, Command::UninstallApp, |_| -> Result<Script, Error> {
                panic!("no call")
            })
            .err()
            .unwrap()
            .to_string();
            assert!(
                error.contains("remove the device of mullvad-relay-picker in the Mullvad app"),
                "{error}"
            );
            assert!(
                error.ends_with("then choose \"Uninstall…\" in the menu again, with the check box for the device"),
                "{error}"
            );
            assert!(bad.exists(), "{file}");
            std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }
    }

    #[test]
    fn a_failed_removal_says_to_run_it_again() {
        // A key, and the list of devices gets no reply: the device may still be there.
        let path = key_file("uninstall-list-fails", Some(ALICE));
        let mut api = script(vec![None]);
        let error = remove_devices(&mut api, "t0k", &path).err().unwrap();
        let error = may_stay(error.into(), Command::UninstallApp).to_string();
        assert_eq!(
            error,
            "no reply. The device of mullvad-relay-picker may still be on the Mullvad account: choose \
             \"Uninstall…\" in the menu again, with the check box for the device"
        );
        assert!(path.exists(), "the key stays for the next run");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        // The error of `choose` (no change yet) gets the advice too.
        let path = key_file("uninstall-no-route", Some(ALICE));
        let error = remove_device_at(&path, Command::Uninstall, |_| -> Result<Script, Error> {
            Err("no internet".into())
        })
        .err()
        .unwrap()
        .to_string();
        assert!(
            error.ends_with("may still be on the Mullvad account: run uninstall --remove-device again"),
            "{error}"
        );
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        // An error with advice of its own gets no more.
        let unsettled = || Error::Unsettled {
            state: "connecting".into(),
            locked_down: false,
            command: Command::Uninstall,
        };
        assert_eq!(
            may_stay(unsettled(), Command::Uninstall).to_string(),
            unsettled().to_string()
        );
        let around = way(&connected(), |_| Ok(false), false, "/x", Command::Uninstall)
            .err()
            .unwrap();
        let text = around.to_string();
        assert_eq!(may_stay(around, Command::Uninstall).to_string(), text);
        assert_eq!(
            may_stay(
                no_tunnel("se-got-wg-001", "no handshake", "/x", Command::Uninstall),
                Command::Uninstall
            )
            .to_string(),
            no_tunnel("se-got-wg-001", "no handshake", "/x", Command::Uninstall).to_string()
        );
        // An error that ends with a full stop gets no second one.
        assert_eq!(
            may_stay(
                "Run it from a shell (not under mullvad-exclude).".into(),
                Command::Uninstall
            )
            .to_string(),
            "Run it from a shell (not under mullvad-exclude). The device of mullvad-relay-picker may still \
             be on the Mullvad account: run uninstall --remove-device again"
        );
    }

    #[test]
    fn the_app_gets_advice_for_its_menu() {
        let unsettled = |command| {
            Error::Unsettled {
                state: "connecting".into(),
                locked_down: false,
                command,
            }
            .to_string()
        };
        assert!(
            unsettled(Command::UninstallApp)
                .ends_with("then choose \"Uninstall…\" in the menu again, with the check box for the device"),
            "{}",
            unsettled(Command::UninstallApp)
        );
        assert!(unsettled(Command::Uninstall).ends_with("then run uninstall --remove-device again"));
        let error = way(&connected(), |_| Ok(false), false, "/x", Command::UninstallApp)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("the calls to remove its device"), "{error}");
        if cfg!(target_os = "macos") {
            for error in [
                error,
                no_tunnel("se-got-wg-001", "no handshake", "/x", Command::UninstallApp).to_string(),
                not_listed("se-got-wg-001", "/x", Command::UninstallApp).to_string(),
            ] {
                assert!(
                    !error.contains("uninstall --remove-device") && !error.contains("run "),
                    "{error}"
                );
                assert!(
                    error.ends_with(
                        "has left the Mullvad split tunnel list now: choose \"Uninstall…\" in the menu again, with \
                         the check box for the device."
                    ),
                    "{error}"
                );
            }
        }
    }
}

//! The Mullvad app, through its `mullvad` command.

use crate::error::{Command, Error};
use crate::Res;

/// An HTTP client that gives up after some seconds, for a dead network.
pub fn http() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(10))
        .build()
}

fn run(args: &[&str]) -> Res<String> {
    let out = std::process::Command::new("mullvad")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run mullvad: {e}"))?;
    if !out.status.success() {
        return Err(format!("mullvad {}: {}", args[0], String::from_utf8_lossy(&out.stderr).trim()).into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The hostname of the relay that Mullvad is connected to.
pub fn connected_relay() -> Res<Option<String>> {
    parse_connected(&run(&["status", "-j"])?)
}

/// `mullvad status -j`: the relay hostname, only in the state "connected".
fn parse_connected(status_json: &str) -> Res<Option<String>> {
    Ok(match parse_state(status_json)? {
        State::Connected(hostname) => Some(hostname),
        _ => None,
    })
}

/// The state of the Mullvad VPN.
#[derive(Clone, Debug, PartialEq)]
pub enum State {
    /// Connected to the relay with this hostname.
    Connected(String),
    /// Off, with lockdown mode off: all traffic leaves from the address of the computer.
    Disconnected,
    /// Any other state, for example connecting, disconnecting, an error that
    /// blocks the traffic, or off with lockdown mode on. `text` says which.
    /// `locked_down`: off with lockdown mode on, which lasts until the user
    /// connects Mullvad or turns lockdown mode off.
    Unsettled { text: String, locked_down: bool },
}

/// The relay that Mullvad is connected to, or `None` with Mullvad off. An error
/// in any other state, so a direct measurement never runs between two states.
/// `command`: the command that runs, for the advice (see `Error::Unsettled`).
pub fn connected_or_off(command: Command) -> Res<Option<String>> {
    match state()? {
        State::Connected(hostname) => Ok(Some(hostname)),
        State::Disconnected => Ok(None),
        State::Unsettled { text, locked_down } => Err(Error::Unsettled {
            state: text,
            locked_down,
            command,
        }
        .into()),
    }
}

pub fn state() -> Res<State> {
    parse_state(&run(&["status", "-j"])?)
}

/// `mullvad connect`, for flaky mode (see `flaky`). It returns once Mullvad
/// has the command, not once the tunnel is up.
pub fn connect() -> Res<()> {
    run(&["connect"]).map(drop)
}

/// `mullvad disconnect`, for flaky mode (see `flaky`).
pub fn disconnect() -> Res<()> {
    run(&["disconnect"]).map(drop)
}

/// True if Mullvad's "Block traffic when the VPN is disconnected" (lockdown
/// mode) is on, from `mullvad lockdown-mode get`.
pub fn lockdown() -> Res<bool> {
    parse_lockdown(&run(&["lockdown-mode", "get"])?)
}

/// `mullvad lockdown-mode get`, as "Block traffic when the VPN is
/// disconnected: off". Anything but a last word of "on" or "off" is an error,
/// so that a new wording is never taken for off.
fn parse_lockdown(text: &str) -> Res<bool> {
    match text.trim().rsplit([':', ' ']).next() {
        Some("on") => Ok(true),
        Some("off") => Ok(false),
        _ => Err(format!("cannot read mullvad lockdown-mode get, which says \"{}\"", text.trim()).into()),
    }
}

/// `mullvad status -j`. Off counts as off only with `locked_down` false: a
/// state that this program does not know is never taken for off, and off with
/// `locked_down` true or missing counts as locked down. The text of
/// `State::Unsettled` follows "Mullvad is" in an error: see `Error::Unsettled`.
fn parse_state(status_json: &str) -> Res<State> {
    let v: serde_json::Value = serde_json::from_str(status_json)?;
    let state = v["state"].as_str().unwrap_or("");
    let hostname = v["details"]["location"]["hostname"].as_str();
    let unsettled = |text: &str| State::Unsettled {
        text: text.to_owned(),
        locked_down: false,
    };
    Ok(match (state, hostname) {
        ("connected", Some(hostname)) => State::Connected(hostname.to_owned()),
        ("connected", None) => unsettled("connected, with no relay name yet"),
        ("disconnected", _) if v["details"]["locked_down"] == false => State::Disconnected,
        ("disconnected", _) => State::Unsettled {
            text: "disconnected with lockdown mode on".into(),
            locked_down: true,
        },
        ("connecting" | "disconnecting", _) => unsettled(state),
        ("error", _) => unsettled("in an error state that blocks traffic"),
        ("", _) => unsettled("in an unknown state"),
        _ => unsettled(&format!("in the unknown state \"{state}\"")),
    })
}

/// Set the relay. If Mullvad is connected, it reconnects to this relay.
/// The location setting from before is saved: see `origin`. It is saved first,
/// for the new relay and the relay in Mullvad now, so a process stopped between
/// the two steps loses nothing. After the change, it is saved for the new relay only.
/// If the setting cannot be read, the relay is set all the same.
/// `chosen`: the locations that the user gave `scan`. They are saved in place of
/// the setting from before, so they stay the pool: see `CHOSEN`.
pub fn select(hostname: &str, chosen: &[String]) -> Res<()> {
    let before = run(&["relay", "get"]).and_then(|text| read_before(&text, saved().as_ref(), chosen));
    let location = match before {
        Ok((now, location)) => {
            let both = match now {
                Some(now) if now != hostname => format!("{hostname} {now}"),
                _ => hostname.to_owned(),
            };
            if let Err(e) = write_origin(&both, &location) {
                eprintln!("cannot save the location setting of Mullvad: {e}");
            }
            Some(location)
        }
        Err(e) => {
            eprintln!("the location setting of Mullvad is not saved: {e}");
            None
        }
    };
    run(&["relay", "set", "location", hostname])?;
    if let Some(location) = location {
        if let Err(e) = write_origin(hostname, &location) {
            eprintln!("cannot save the location setting of Mullvad: {e}");
        }
    }
    Ok(())
}

/// What `select` reads from `mullvad relay get` before the change: the relay
/// that Mullvad has now, if it is one relay, and the location to save (see
/// `before`), or an `Unreadable` error if the output can't be read.
fn read_before(relay_get: &str, saved: Option<&(String, String)>, chosen: &[String]) -> Res<(Option<String>, String)> {
    let location = before(relay_get, saved, chosen).map_err(|e| unreadable(&e))?;
    Ok((parse_selected(relay_get), location))
}

/// `scan`, when Mullvad has the best relay already: the locations that the user
/// gave are saved as in `select`, with no change of relay. No locations: nothing to save.
pub fn keep(hostname: &str, chosen: &[String]) -> Res<()> {
    if chosen.is_empty() {
        return Ok(());
    }
    write_origin(hostname, &before("", None, chosen)?)
}

/// The location to save in `select`: the locations that the user chose, or the
/// setting from before (see `origin`).
fn before(relay_get: &str, saved: Option<&(String, String)>, chosen: &[String]) -> Res<String> {
    if !chosen.is_empty() {
        return Ok(format!("{CHOSEN}{}", chosen.join(",")));
    }
    let origin = origin(relay_get, saved)?;
    if origin != LOST {
        return Ok(origin);
    }
    // The relay of the earlier version is about to change: save its country,
    // not the country of the next relay.
    let location = setting(relay_get, "Location:")?;
    Ok(match parse_location(location) {
        Location::Country(code) => format!("{LOST} {code}"),
        _ => location.to_owned(),
    })
}

/// The file with the relay that this program set last, and the location
/// setting of Mullvad before this program changed it, separated by a tab.
/// During a change, the first field has two relays, separated by a space.
fn origin_path() -> Res<std::path::PathBuf> {
    Ok(crate::store::dir()?.join("mullvad-location"))
}

/// The `before` in the file for a relay that an earlier version of this program
/// set: that version saved no file, so the setting from before is not known.
/// The pool is then the country of that relay. The first change of relay saves
/// that country after it, for example "lost se", so the pool stays there.
const LOST: &str = "lost";

/// The start of the `before` in the file after `scan` with locations, which
/// follow, separated by commas, for example "chosen jp,sg". The user chose them,
/// so they are the pool from then on, in place of the setting from before.
const CHOSEN: &str = "chosen ";

/// The file, or with no file but a relay change in the history (an earlier
/// version of this program set that relay), that relay with `LOST`.
pub fn saved() -> Option<(String, String)> {
    read_origin().or_else(|| Some((crate::store::last_change()?, LOST.to_owned())))
}

/// True if this program set `hostname` in Mullvad, and the user did not set a
/// different relay after that. The user can select the same relay again by hand:
/// the output of `mullvad relay get` is then the same, and this is not known here.
/// `saved`: see `saved`.
pub fn set_by_this_program(saved: Option<&(String, String)>, hostname: &str) -> bool {
    saved.is_some_and(|(hostnames, _)| hostnames.split(' ').next() == Some(hostname))
}

fn read_origin() -> Option<(String, String)> {
    let text = std::fs::read_to_string(origin_path().ok()?).ok()?;
    let (hostname, location) = text.trim_end().split_once('\t')?;
    Some((hostname.to_owned(), location.to_owned()))
}

/// Through a temporary file and a rename, so that a reader at the same time, or
/// after a stop in the middle, sees the old file or the new one, never a part.
fn write_origin(hostname: &str, location: &str) -> Res<()> {
    std::fs::create_dir_all(crate::store::dir()?)?;
    let path = origin_path()?;
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    std::fs::write(&temporary, format!("{hostname}\t{location}\n"))?;
    std::fs::rename(&temporary, &path)?;
    Ok(())
}

/// The location setting that the user gave Mullvad. After this program sets a
/// relay, Mullvad shows that relay, for example "city fra, de, hostname
/// de-fra-wg-001", and the setting "any" of the user is lost. While Mullvad has
/// the relay that this program set, the setting from before counts.
fn origin(relay_get: &str, saved: Option<&(String, String)>) -> Res<String> {
    let location = setting(relay_get, "Location:")?;
    let selected = parse_selected(relay_get);
    Ok(match saved {
        Some((hostnames, before)) if hostnames.split(' ').any(|h| selected.as_deref() == Some(h)) => before.clone(),
        _ => location.to_owned(),
    })
}

/// The value of the first line that starts with `name` in `mullvad relay get`.
/// Its error says what the output has, as the other errors of
/// `parse_constraints` do, since `Unreadable::Output` puts it after "which has".
fn setting<'a>(relay_get: &'a str, name: &str) -> Res<&'a str> {
    Ok(relay_get
        .lines()
        .find_map(|l| l.trim().strip_prefix(name))
        .map(str::trim)
        .ok_or_else(|| format!("no \"{name}\" line"))?)
}

/// The error for a `mullvad relay get` that this program cannot read, with the
/// reason. Its output is text for people, with no JSON form, so a new version of
/// Mullvad can change it. The tests read the output of each version that this
/// program was checked against: see tests/fixtures/mullvad-relay-get.
fn unreadable(reason: &dyn std::fmt::Display) -> Box<dyn std::error::Error> {
    Box::new(Unreadable::Output(reason.to_string()))
}

/// An error that names the installed version of Mullvad, since the output of
/// `mullvad relay get` may have changed in it. The version is looked up only
/// when the message is shown, so a caller that drops the error, like the menu
/// bar's `data.json` every minute, never runs `mullvad --version`, and `watch`
/// compares errors with `error_key`.
#[derive(Debug)]
pub enum Unreadable {
    /// The output cannot be read, because it has this, for example `no
    /// "Location:" line`.
    Output(String),
    /// A location setting in none of the forms this program knows, which is
    /// either a custom list or a new format.
    Location(String),
}

impl Unreadable {
    /// `version`: for example "mullvad-cli 2026.5", from `mullvad --version`, or
    /// `None` if that failed.
    fn message(&self, version: Option<&str>) -> String {
        let version = version.unwrap_or("the installed version of Mullvad");
        match self {
            Unreadable::Output(reason) => format!(
                "cannot read the output of mullvad relay get, which has {reason}, so its format may have changed in \
                 {version}"
            ),
            Unreadable::Location(location) => format!(
                "the location \"{location}\" of Mullvad is not known here: it's a custom list, or mullvad relay get \
                 has a new format in {version}, so give the countries yourself, as in scan se ch or watch \
                 --countries se,ch"
            ),
        }
    }
}

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message(version().as_deref()))
    }
}

impl std::error::Error for Unreadable {}

/// The output of `mullvad --version`, for example "mullvad-cli 2026.5", or
/// `None` if it fails. It isn't kept, because a `watch` that runs for days can
/// outlive an update of Mullvad.
fn version() -> Option<String> {
    run(&["--version"])
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// The error as text, but without running `mullvad --version` for an
/// `Unreadable`, so that `watch` can tell whether an error is the same as the
/// last one at every step without running it each time.
pub fn error_key(e: &(dyn std::error::Error + 'static)) -> String {
    match e.downcast_ref::<Unreadable>() {
        Some(unreadable) => unreadable.message(None),
        None => e.to_string(),
    }
}

pub fn account() -> Res<String> {
    Ok(parse_account(&run(&["account", "get"])?).ok_or("Mullvad is not logged in")?)
}

/// `mullvad account get`: the account number, which has 16 digits.
fn parse_account(text: &str) -> Option<String> {
    text.split(|c: char| !c.is_ascii_digit())
        .find(|t| t.len() == 16)
        .map(str::to_owned)
}

/// macOS: true if this program is in the split tunnel list of Mullvad.
pub fn is_excluded(exe: &str) -> Res<bool> {
    Ok(parse_excluded(&run(&["split-tunnel", "get"])?, exe))
}

/// `mullvad split-tunnel get`: true if one line is exactly this program path.
fn parse_excluded(list: &str, exe: &str) -> bool {
    list.lines().any(|l| l.trim() == exe)
}

/// macOS: add this program to the split tunnel list. The packets of a
/// program in that list go around the Mullvad tunnel.
pub fn exclude(exe: &str) -> Res<()> {
    run(&["split-tunnel", "app", "add", exe]).map(|_| ())
}

/// macOS: remove a program from the split tunnel list.
pub fn include(exe: &str) -> Res<()> {
    run(&["split-tunnel", "app", "remove", exe]).map(|_| ())
}

/// macOS: the programs in the split tunnel list, by path.
pub fn excluded_paths() -> Res<Vec<String>> {
    Ok(parse_paths(&run(&["split-tunnel", "get"])?))
}

/// `mullvad split-tunnel get`: the lines that are a path.
fn parse_paths(list: &str) -> Vec<String> {
    list.lines()
        .map(str::trim)
        .filter(|l| l.starts_with('/'))
        .map(str::to_owned)
        .collect()
}

/// Linux: the split tunnel list has processes, not programs.
pub fn exclude_process(pid: u32) -> Res<()> {
    run(&["split-tunnel", "add", &pid.to_string()]).map(|_| ())
}

/// The relay in the Mullvad settings, if the setting is one relay and not a city or country.
pub fn selected_relay() -> Res<Option<String>> {
    Ok(parse_selected(&run(&["relay", "get"])?))
}

/// `mullvad relay get`: the hostname in the "Location:" line, if it has one.
fn parse_selected(relay_get: &str) -> Option<String> {
    let line = relay_get.lines().find(|l| l.contains("Location:")).unwrap_or("");
    line.split([' ', ',']).find(|w| w.contains("-wg-")).map(str::to_owned)
}

/// The location setting of Mullvad, as far as the pool needs it.
#[derive(Debug, PartialEq)]
pub enum Location {
    /// The setting "any".
    Any,
    /// A country, a city in it, or a relay in it.
    Country(String),
    /// A setting that this program does not read, for example a custom list,
    /// or a new format of `mullvad relay get`: see `Unreadable::Location`.
    Unknown(String),
    /// An earlier version of this program set a relay, and the setting from
    /// before that is not known. See `LOST`. The country of that relay.
    Lost(String),
    /// The locations that the user gave `scan`. See `CHOSEN`.
    Chosen(Vec<String>),
}

/// The relay settings of Mullvad that limit where the VPN exits.
#[derive(Debug, PartialEq)]
pub struct Constraints {
    pub location: Location,
    /// `None` for any provider.
    pub providers: Option<Vec<String>>,
    /// `Some(true)`: relays that Mullvad owns only. `Some(false)`: rented relays only.
    pub owned: Option<bool>,
}

pub fn constraints() -> Res<Constraints> {
    let relay_get = run(&["relay", "get"])?;
    let mut saved = saved();
    if let Some(entry) = settled(&relay_get, saved.as_ref()) {
        if let Err(e) = write_origin(&entry.0, &entry.1) {
            eprintln!("cannot save the location setting of Mullvad: {e}");
        }
        saved = Some(entry);
    }
    read_constraints(&relay_get, saved.as_ref())
}

/// `parse_constraints`, with an `Unreadable` error if the output of `mullvad
/// relay get` can't be read.
fn read_constraints(relay_get: &str, saved: Option<&(String, String)>) -> Res<Constraints> {
    parse_constraints(relay_get, saved).map_err(|e| unreadable(&e))
}

/// A stop between the two writes of `select` leaves the relay from before the
/// change in the file. Once Mullvad has the new relay, the file gets the new
/// relay only, so a later selection of the old relay by the user is their own
/// setting. Returns the new content of the file, or `None` for no change.
fn settled(relay_get: &str, saved: Option<&(String, String)>) -> Option<(String, String)> {
    let (hostnames, before) = saved?;
    let (new, _) = hostnames.split_once(' ')?;
    (parse_selected(relay_get).as_deref() == Some(new)).then(|| (new.to_owned(), before.clone()))
}

/// `mullvad relay get`. The first line of each setting is the exit; the
/// multihop entry comes later. `saved`: see `origin`.
fn parse_constraints(relay_get: &str, saved: Option<&(String, String)>) -> Res<Constraints> {
    let value = |name: &str| setting(relay_get, name);
    let location = match origin(relay_get, saved)?.as_str() {
        // The setting now is the relay itself, so it gives the country of the relay.
        LOST => match parse_location(value("Location:")?) {
            Location::Country(code) => Location::Lost(code),
            other => other,
        },
        location => match (location.strip_prefix(CHOSEN), location.strip_prefix(LOST)) {
            (Some(list), _) => Location::Chosen(list.split(',').map(str::to_owned).collect()),
            // The country of the relay of the earlier version, saved at the first change.
            (_, Some(code)) if code.starts_with(' ') => Location::Lost(code.trim().to_owned()),
            _ => parse_location(location),
        },
    };
    let providers = match value("Provider(s):")? {
        "any" => None,
        list => Some(list.split(',').map(|p| p.trim().to_owned()).collect()),
    };
    let ownership = value("Ownership:")?;
    let owned = match ownership.to_lowercase() {
        o if o == "any" => None,
        o if o.contains("rented") => Some(false),
        o if o.contains("owned") => Some(true),
        _ => return Err(format!("an ownership \"{ownership}\" that is not known here").into()),
    };
    Ok(Constraints {
        location,
        providers,
        owned,
    })
}

/// "any", "country se", "city got, se" or "city got, se, hostname se-got-wg-001".
/// An unknown location is not an error here: with --countries, it is not used.
fn parse_location(location: &str) -> Location {
    let parts: Vec<&str> = location.split(',').map(str::trim).collect();
    if location == "any" {
        Location::Any
    } else if let Some(code) = parts[0].strip_prefix("country ") {
        Location::Country(code.to_owned())
    } else if parts[0].starts_with("city ") && parts.len() > 1 {
        Location::Country(parts[1].to_owned())
    } else {
        Location::Unknown(location.to_owned())
    }
}

/// True if a request from this program leaves through the Mullvad tunnel.
/// `hostname`: the relay that Mullvad is connected to, as the caller saw it.
/// False if Mullvad is no longer connected to that relay: then its exit address
/// is not the one to look for, and while it is off, the address in its status
/// is the address of the computer. The request uses an IP address, because the
/// system DNS can fail for a program in the split tunnel list.
pub fn exits_through_mullvad(hostname: &str) -> Res<bool> {
    let Some(exit) = exit_address(&run(&["status", "-j"])?, hostname)? else {
        return Ok(false);
    };
    let trace = http()
        .get("https://1.1.1.1/cdn-cgi/trace")
        .call()
        .map_err(|e| format!("no internet: {e}"))?
        .into_string()?;
    Ok(trace.lines().any(|l| l.strip_prefix("ip=") == Some(exit.as_str())))
}

/// `mullvad status -j`: the exit address of the relay `hostname`, `None` if
/// Mullvad is not connected to that relay.
fn exit_address(status_json: &str, hostname: &str) -> Res<Option<String>> {
    if parse_state(status_json)? != State::Connected(hostname.to_owned()) {
        return Ok(None);
    }
    let status: serde_json::Value = serde_json::from_str(status_json)?;
    // Right after a connect, Mullvad can have no exit address yet.
    let exit = status["details"]["location"]["ipv4"]
        .as_str()
        .ok_or("Mullvad has no exit address yet: try again in a moment")?;
    Ok(Some(exit.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_tunnel_paths_are_the_lines_with_a_path() {
        let list = "Split tunneling state: on\nExcluded applications:\n/Applications/A.app/Contents/MacOS/a\n  /x/mullvad-relay-picker  \n";
        assert_eq!(
            parse_paths(list),
            ["/Applications/A.app/Contents/MacOS/a", "/x/mullvad-relay-picker"]
        );
        assert!(parse_paths("Split tunneling state: off\n").is_empty());
    }

    #[test]
    fn lockdown_mode_is_on_or_off_and_nothing_else() {
        assert!(parse_lockdown("Block traffic when the VPN is disconnected: on\n").unwrap());
        assert!(!parse_lockdown("Block traffic when the VPN is disconnected: off\n").unwrap());
        assert!(parse_lockdown("").is_err());
        assert!(parse_lockdown("Block traffic when the VPN is disconnected: maybe").is_err());
    }

    #[test]
    fn connected_relay_only_in_the_connected_state() {
        let connected = r#"{"state":"connected","details":{"endpoint":{},"location":{"hostname":"se-got-wg-001","ipv4":"203.0.113.9"}}}"#;
        assert_eq!(parse_connected(connected).unwrap().as_deref(), Some("se-got-wg-001"));
        // With the VPN off, Mullvad gives the place of the computer and no hostname.
        let off = r#"{"state":"disconnected","details":{"location":{"city":"Gothenburg","hostname":null},"locked_down":false}}"#;
        assert_eq!(parse_connected(off).unwrap(), None);
        // During a reconnect the relay is known, but the tunnel is not up.
        let connecting = r#"{"state":"connecting","details":{"location":{"hostname":"se-got-wg-001"}}}"#;
        assert_eq!(parse_connected(connecting).unwrap(), None);
        assert!(parse_connected("not json").is_err());
    }

    #[test]
    fn off_only_when_disconnected_with_no_lockdown() {
        let connected =
            r#"{"state":"connected","details":{"location":{"hostname":"ph-mnl-wg-002","ipv4":"203.0.113.9"}}}"#;
        assert_eq!(
            parse_state(connected).unwrap(),
            State::Connected("ph-mnl-wg-002".into())
        );
        let off = r#"{"state":"disconnected","details":{"location":{"hostname":null},"locked_down":false}}"#;
        assert_eq!(parse_state(off).unwrap(), State::Disconnected);
        let locked = r#"{"state":"disconnected","details":{"location":null,"locked_down":true}}"#;
        let lockdown = State::Unsettled {
            text: "disconnected with lockdown mode on".into(),
            locked_down: true,
        };
        assert_eq!(parse_state(locked).unwrap(), lockdown);
        // No "locked_down": not known, so not off.
        let unknown = r#"{"state":"disconnected","details":{}}"#;
        assert_eq!(parse_state(unknown).unwrap(), lockdown);
        let unsettled = |text: &str| State::Unsettled {
            text: text.into(),
            locked_down: false,
        };
        let between = [
            ("connecting", "connecting"),
            ("disconnecting", "disconnecting"),
            ("error", "in an error state that blocks traffic"),
            ("paused", "in the unknown state \"paused\""),
            // An unknown state with "lockdown" in its name is not taken for lockdown mode.
            ("lockdown", "in the unknown state \"lockdown\""),
        ];
        for (state, text) in between {
            let status = format!(r#"{{"state":"{state}","details":{{"location":{{"hostname":"ph-mnl-wg-002"}}}}}}"#);
            assert_eq!(parse_state(&status).unwrap(), unsettled(text));
        }
        assert_eq!(parse_state("{}").unwrap(), unsettled("in an unknown state"));
        let no_name = r#"{"state":"connected","details":{"location":{}}}"#;
        assert_eq!(
            parse_state(no_name).unwrap(),
            unsettled("connected, with no relay name yet")
        );
        assert!(parse_state("not json").is_err());
    }

    #[test]
    fn exit_address_only_of_the_relay_that_the_caller_saw() {
        let connected =
            r#"{"state":"connected","details":{"location":{"hostname":"se-got-wg-001","ipv4":"203.0.113.9"}}}"#;
        assert_eq!(
            exit_address(connected, "se-got-wg-001").unwrap().as_deref(),
            Some("203.0.113.9")
        );
        // A different relay, or off: the address in the status is not the exit to look for.
        assert_eq!(exit_address(connected, "de-fra-wg-001").unwrap(), None);
        let off = r#"{"state":"disconnected","details":{"location":{"ipv4":"198.51.100.7","hostname":null},"locked_down":false}}"#;
        assert_eq!(exit_address(off, "se-got-wg-001").unwrap(), None);
        let no_exit = r#"{"state":"connected","details":{"location":{"hostname":"se-got-wg-001"}}}"#;
        assert!(exit_address(no_exit, "se-got-wg-001").is_err());
    }

    #[test]
    fn account_number_has_16_digits() {
        let text = "Mullvad account:    1234567890123456\nExpires at:         2030-01-02 03:04:05 +00:00\n";
        assert_eq!(parse_account(text).as_deref(), Some("1234567890123456"));
        assert_eq!(parse_account("Not logged in on any account\n"), None);
    }

    #[test]
    fn split_tunnel_list_has_the_exact_path() {
        let list = "Split tunneling state: on\nExcluded applications:\n/opt/tools/gh\n/home/a/target/release/mullvad-relay-picker\n";
        assert!(parse_excluded(list, "/home/a/target/release/mullvad-relay-picker"));
        // A path that only starts the same is a different program.
        assert!(!parse_excluded(list, "/home/a/target/release/mullvad-relay"));
        assert!(!parse_excluded(
            "Split tunneling state: on\nExcluded applications:\n",
            "/opt/tools/gh"
        ));
    }

    #[test]
    fn selected_relay_from_the_location_line() {
        let one = "Generic constraints\n    Location:               city got, se, hostname se-got-wg-001\n    Provider(s):            any\n";
        assert_eq!(parse_selected(one).as_deref(), Some("se-got-wg-001"));
        // A city or a country is not one relay.
        let city = "Generic constraints\n    Location:               city got, se\n";
        assert_eq!(parse_selected(city), None);
        assert_eq!(parse_selected("    Location:               country se\n"), None);
        assert_eq!(parse_selected(""), None);
    }

    #[test]
    fn every_checked_version_of_relay_get_can_be_read() {
        // One file for each version of Mullvad that the program was checked
        // against, named after `mullvad --version`, with what the program should
        // read from it in this table. Each newly checked version gets a file and a
        // row of its own even if its output is the same, and the old ones stay.
        let expected = [(
            "2026.5.txt",
            Constraints {
                location: Location::Country("ph".into()),
                providers: None,
                owned: None,
            },
            Some("ph-mnl-wg-002"),
        )];
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mullvad-relay-get");
        let mut read = Vec::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            // Files that the system adds, like .DS_Store.
            if name.starts_with('.') {
                continue;
            }
            assert!(
                path.extension().is_some_and(|e| e == "txt"),
                "{name}: name it after the version, for example 2026.5.txt, so that this test reads it"
            );
            let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
            let Some((_, constraints, selected)) = expected.iter().find(|(file, ..)| *file == name) else {
                panic!("{name}: add what the program should read from it to the table in this test");
            };
            // What `constraints` and `select` read from it.
            let read_now =
                read_constraints(&text, None).unwrap_or_else(|e| panic!("{name}: {}", error_key(e.as_ref())));
            assert!(
                !matches!(read_now.location, Location::Unknown(_)),
                "{name}: the location is not known here"
            );
            assert_eq!(&read_now, constraints, "{name}");
            let (now, _) =
                read_before(&text, None, &[]).unwrap_or_else(|e| panic!("{name}: {}", error_key(e.as_ref())));
            assert_eq!(now.as_deref(), *selected, "{name}");
            read.push(name);
        }
        for (file, ..) in &expected {
            assert!(read.iter().any(|name| name == file), "no {file} in {}", dir.display());
        }
    }

    #[test]
    fn unreadable_relay_get_names_the_mullvad_version() {
        let new_format = "Relay settings\n    Exit location: city mnl, ph\n";
        // Both `constraints` and `select` give an error that names the version.
        let e = read_constraints(new_format, None).unwrap_err();
        let unreadable = e.downcast_ref::<Unreadable>().expect("an Unreadable error");
        assert!(matches!(unreadable, Unreadable::Output(_)), "{unreadable:?}");
        let e = read_before(new_format, None, &[]).unwrap_err();
        assert!(
            matches!(e.downcast_ref::<Unreadable>(), Some(Unreadable::Output(_))),
            "{e:?}"
        );
        assert_eq!(
            unreadable.message(Some("mullvad-cli 2027.1")),
            "cannot read the output of mullvad relay get, which has no \"Location:\" line, so its format may have changed in mullvad-cli 2027.1"
        );
        // `mullvad --version` failed.
        assert_eq!(
            unreadable.message(None),
            "cannot read the output of mullvad relay get, which has no \"Location:\" line, so its format may have changed in the installed version of Mullvad"
        );
        assert_eq!(
            Unreadable::Location("Sweden".into()).message(Some("mullvad-cli 2027.1")),
            "the location \"Sweden\" of Mullvad is not known here: it's a custom list, or mullvad relay get has a new \
             format in mullvad-cli 2027.1, so give the countries yourself, as in scan se ch or watch --countries \
             se,ch"
        );
        // `watch` compares errors without running `mullvad --version`.
        let boxed: Box<dyn std::error::Error> = Box::new(Unreadable::Location("Sweden".into()));
        assert_eq!(
            error_key(boxed.as_ref()),
            Unreadable::Location("Sweden".into()).message(None)
        );
        assert_eq!(
            error_key(Box::<dyn std::error::Error>::from("no internet").as_ref()),
            "no internet"
        );
    }

    #[test]
    fn constraints_of_the_exit() {
        let relay = "Generic constraints\n    Location:               city mnl, ph, hostname ph-mnl-wg-002\n    Provider(s):            any\n    Ownership:              any\nWireGuard constraints\n    Multihop entry:         country se\n";
        let c = parse_constraints(relay, None).unwrap();
        assert_eq!(
            c,
            Constraints {
                location: Location::Country("ph".into()),
                providers: None,
                owned: None
            }
        );
        let country = "    Location:               country se\n    Provider(s):            31173, DataPacket\n    Ownership:              Mullvad-owned servers\n";
        let c = parse_constraints(country, None).unwrap();
        assert_eq!(c.location, Location::Country("se".into()));
        assert_eq!(c.providers, Some(vec!["31173".into(), "DataPacket".into()]));
        assert_eq!(c.owned, Some(true));
        let city = "    Location:               city got, se\n    Provider(s):            any\n    Ownership:              Rented servers\n";
        let c = parse_constraints(city, None).unwrap();
        assert_eq!((c.location, c.owned), (Location::Country("se".into()), Some(false)));
        let any = "    Location:               any\n    Provider(s):            any\n    Ownership:              any\n";
        assert_eq!(parse_constraints(any, None).unwrap().location, Location::Any);
        // A custom list is not known here, but the provider and ownership still are.
        let list = "    Location:               custom list fast\n    Provider(s):            a\n    Ownership:              any\n";
        let c = parse_constraints(list, None).unwrap();
        assert_eq!(c.location, Location::Unknown("custom list fast".into()));
        assert_eq!(c.providers, Some(vec!["a".into()]));
        assert!(parse_constraints("", None).is_err());
    }

    #[test]
    fn location_from_before_this_program_set_a_relay() {
        let set = "    Location:               city fra, de, hostname de-fra-wg-001\n    Provider(s):            any\n    Ownership:              any\n";
        let saved = ("de-fra-wg-001".to_owned(), "any".to_owned());
        // Mullvad has the relay that this program set: the setting "any" of the user counts.
        assert_eq!(parse_constraints(set, Some(&saved)).unwrap().location, Location::Any);
        assert_eq!(origin(set, Some(&saved)).unwrap(), "any");
        // The user set a different relay or location after that: it counts.
        let other = ("se-got-wg-001".to_owned(), "any".to_owned());
        assert_eq!(
            parse_constraints(set, Some(&other)).unwrap().location,
            Location::Country("de".into())
        );
        let country = "    Location:               country se\n    Provider(s):            any\n    Ownership:              any\n";
        assert_eq!(origin(country, Some(&saved)).unwrap(), "country se");
        // During a change the file has the new relay and the old one: both count.
        let during = ("se-got-wg-001 de-fra-wg-001".to_owned(), "any".to_owned());
        assert_eq!(origin(set, Some(&during)).unwrap(), "any");
        let during = ("de-fra-wg-001 se-got-wg-001".to_owned(), "any".to_owned());
        assert_eq!(origin(set, Some(&during)).unwrap(), "any");
    }

    #[test]
    fn locations_given_to_scan_replace_the_setting_from_before() {
        // Mullvad has a relay that this program set, and the setting from before was "country se".
        let set = "    Location:               city got, se, hostname se-got-wg-001\n    Provider(s):            any\n    Ownership:              any\n";
        let saved = ("se-got-wg-001".to_owned(), "country se".to_owned());
        assert_eq!(before(set, Some(&saved), &[]).unwrap(), "country se");
        // `scan jp sg`: the user chose these, so they are saved instead.
        let chosen = ["jp".to_owned(), "sg".to_owned()];
        assert_eq!(before(set, Some(&saved), &chosen).unwrap(), "chosen jp,sg");
        // After that scan, Mullvad has a relay in Japan: the pool is Japan and Singapore,
        // also after a later change by `watch`, which saves the same again.
        let jp = "    Location:               city tyo, jp, hostname jp-tyo-wg-001\n    Provider(s):            any\n    Ownership:              any\n";
        let saved = ("jp-tyo-wg-001".to_owned(), "chosen jp,sg".to_owned());
        assert_eq!(
            parse_constraints(jp, Some(&saved)).unwrap().location,
            Location::Chosen(vec!["jp".into(), "sg".into()])
        );
        assert_eq!(before(jp, Some(&saved), &[]).unwrap(), "chosen jp,sg");
        // The user then sets a location in Mullvad: it counts.
        let country = "    Location:               country fr\n    Provider(s):            any\n    Ownership:              any\n";
        assert_eq!(
            parse_constraints(country, Some(&saved)).unwrap().location,
            Location::Country("fr".into())
        );
    }

    #[test]
    fn the_old_relay_leaves_the_file_after_a_change() {
        let set = "    Location:               city fra, de, hostname de-fra-wg-001\n";
        // Mullvad has the new relay: the old one goes.
        let during = ("de-fra-wg-001 se-got-wg-001".to_owned(), "any".to_owned());
        assert_eq!(
            settled(set, Some(&during)),
            Some(("de-fra-wg-001".into(), "any".into()))
        );
        // Mullvad still has the old relay: the change did not happen, the file stays.
        let during = ("se-got-wg-001 de-fra-wg-001".to_owned(), "any".to_owned());
        assert_eq!(settled(set, Some(&during)), None);
        let done = ("de-fra-wg-001".to_owned(), "any".to_owned());
        assert_eq!(settled(set, Some(&done)), None);
        assert_eq!(settled(set, None), None);
    }

    #[test]
    fn a_relay_of_an_earlier_version_keeps_its_country() {
        let set = "    Location:               city fra, de, hostname de-fra-wg-001\n    Provider(s):            any\n    Ownership:              any\n";
        let saved = ("de-fra-wg-001".to_owned(), LOST.to_owned());
        // The setting from before is not known: the country of the relay counts.
        assert_eq!(
            parse_constraints(set, Some(&saved)).unwrap().location,
            Location::Lost("de".into())
        );
        // The user selected a different relay after that: it counts.
        let other = ("se-got-wg-001".to_owned(), LOST.to_owned());
        assert_eq!(
            parse_constraints(set, Some(&other)).unwrap().location,
            Location::Country("de".into())
        );
    }

    #[test]
    fn a_relay_change_keeps_the_country_of_the_earlier_version() {
        // Mullvad has the relay of the earlier version, in Sweden.
        let se = "    Location:               city got, se, hostname se-got-wg-001\n    Provider(s):            any\n    Ownership:              any\n";
        let saved = ("se-got-wg-001".to_owned(), LOST.to_owned());
        // `watch --countries de` selects a relay in Germany: Sweden is saved.
        let location = before(se, Some(&saved), &[]).unwrap();
        assert_eq!(location, "lost se");
        // Then a plain `watch`: the pool is Sweden, not the country of the relay now.
        let de = "    Location:               city fra, de, hostname de-fra-wg-001\n    Provider(s):            any\n    Ownership:              any\n";
        let saved = ("de-fra-wg-001".to_owned(), location);
        assert_eq!(
            parse_constraints(de, Some(&saved)).unwrap().location,
            Location::Lost("se".into())
        );
        // A later change saves Sweden again.
        assert_eq!(before(de, Some(&saved), &[]).unwrap(), "lost se");
        // The user then sets a location in Mullvad: it counts.
        let country = "    Location:               country fr\n    Provider(s):            any\n    Ownership:              any\n";
        assert_eq!(
            parse_constraints(country, Some(&saved)).unwrap().location,
            Location::Country("fr".into())
        );
    }
}

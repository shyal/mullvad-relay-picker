//! The Mullvad app, through its `mullvad` command.

use crate::Res;
use std::process::Command;

/// An HTTP client that gives up after some seconds, for a dead network.
pub fn http() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(10))
        .build()
}

fn run(args: &[&str]) -> Res<String> {
    let out = Command::new("mullvad")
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
    let v: serde_json::Value = serde_json::from_str(status_json)?;
    let hostname = v["details"]["location"]["hostname"].as_str().map(str::to_owned);
    Ok(hostname.filter(|_| v["state"] == "connected"))
}

/// Set the relay. If Mullvad is connected, it reconnects to this relay.
pub fn select(hostname: &str) -> Res<()> {
    run(&["relay", "set", "location", hostname]).map(|_| ())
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

/// True if a request from this program leaves through the Mullvad tunnel.
/// The request uses an IP address, because the system DNS can fail for a
/// program in the split tunnel list.
pub fn exits_through_mullvad() -> Res<bool> {
    let status: serde_json::Value = serde_json::from_str(&run(&["status", "-j"])?)?;
    let Some(exit) = status["details"]["location"]["ipv4"].as_str() else {
        return Ok(false);
    };
    let trace = http()
        .get("https://1.1.1.1/cdn-cgi/trace")
        .call()
        .map_err(|e| format!("no internet: {e}"))?
        .into_string()?;
    Ok(trace.lines().any(|l| l.strip_prefix("ip=") == Some(exit)))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}

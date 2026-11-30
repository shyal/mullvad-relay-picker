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
    let v: serde_json::Value = serde_json::from_str(&run(&["status", "-j"])?)?;
    let hostname = v["details"]["location"]["hostname"].as_str().map(str::to_owned);
    Ok(hostname.filter(|_| v["state"] == "connected"))
}

/// Set the relay. If Mullvad is connected, it reconnects to this relay.
pub fn select(hostname: &str) -> Res<()> {
    run(&["relay", "set", "location", hostname]).map(|_| ())
}

pub fn account() -> Res<String> {
    let text = run(&["account", "get"])?;
    let number = text.split(|c: char| !c.is_ascii_digit()).find(|t| t.len() == 16);
    Ok(number.ok_or("Mullvad is not logged in")?.to_owned())
}

/// macOS: true if this program is in the split tunnel list of Mullvad.
pub fn is_excluded(exe: &str) -> Res<bool> {
    Ok(run(&["split-tunnel", "get"])?.lines().any(|l| l.trim() == exe))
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
    let text = run(&["relay", "get"])?;
    let line = text.lines().find(|l| l.contains("Location:")).unwrap_or("");
    Ok(line.split([' ', ',']).find(|w| w.contains("-wg-")).map(str::to_owned))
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

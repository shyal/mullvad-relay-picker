//! The relay list that the Mullvad app stores on disk.

use crate::Res;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;

#[cfg(target_os = "macos")]
const CACHE: &str = "/Library/Caches/mullvad-vpn/relays.json";
#[cfg(target_os = "linux")]
const CACHE: &str = "/var/cache/mullvad-vpn/relays.json";

#[derive(Deserialize)]
pub struct Location {
    pub city: String,
}

#[derive(Deserialize, Clone)]
pub struct Relay {
    pub hostname: String,
    pub active: bool,
    /// Key into `Relays::locations`: "<country>-<city>", for example "sg-sin".
    pub location: String,
    pub public_key: String,
    pub ipv4_addr_in: Ipv4Addr,
}

#[derive(Deserialize)]
struct Wireguard {
    /// The DNS server inside each tunnel.
    ipv4_gateway: Ipv4Addr,
    relays: Vec<Relay>,
}

#[derive(Deserialize)]
struct CacheFile {
    locations: HashMap<String, Location>,
    wireguard: Wireguard,
}

pub struct Relays {
    pub locations: HashMap<String, Location>,
    pub relays: Vec<Relay>,
    pub dns: Ipv4Addr,
}

impl Relays {
    pub fn get(&self, hostname: &str) -> Option<&Relay> {
        self.relays.iter().find(|r| r.hostname == hostname)
    }

    pub fn city(&self, hostname: &str) -> &str {
        self.get(hostname)
            .and_then(|r| self.locations.get(&r.location))
            .map_or("-", |l| l.city.as_str())
    }

    /// The relays that match one of the filters: a hostname, a city code or a
    /// country code. No filter gives all relays.
    pub fn matching(&self, filters: &[String]) -> Res<Vec<&Relay>> {
        if filters.is_empty() {
            return Ok(self.relays.iter().collect());
        }
        let matches = |r: &Relay, f: &String| {
            let (country, city) = r.location.split_once('-').unwrap_or((&r.location, ""));
            &r.hostname == f || &r.location == f || country == f || city == f
        };
        if let Some(f) = filters.iter().find(|f| !self.relays.iter().any(|r| matches(r, f))) {
            return Err(format!("no relay, city or country matches \"{f}\"").into());
        }
        Ok(self
            .relays
            .iter()
            .filter(|r| filters.iter().any(|f| matches(r, f)))
            .collect())
    }
}

pub fn load() -> Res<Relays> {
    let text = std::fs::read_to_string(CACHE).map_err(|e| format!("cannot read {CACHE}: {e}"))?;
    let file: CacheFile = serde_json::from_str(&text)?;
    let relays = file.wireguard.relays.into_iter().filter(|r| r.active).collect();
    Ok(Relays {
        locations: file.locations,
        relays,
        dns: file.wireguard.ipv4_gateway,
    })
}

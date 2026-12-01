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
    pub country: String,
}

#[derive(Deserialize, Clone)]
pub struct Relay {
    pub hostname: String,
    pub active: bool,
    /// Key into `Relays::locations`: "<country>-<city>", for example "sg-sin".
    pub location: String,
    pub public_key: String,
    pub ipv4_addr_in: Ipv4Addr,
    #[serde(default)]
    pub provider: String,
    /// True for a relay that Mullvad owns, false for a rented one.
    #[serde(default)]
    pub owned: bool,
}

impl Relay {
    /// The country code, for example "se".
    pub fn country(&self) -> &str {
        self.location
            .split_once('-')
            .map_or(&self.location, |(country, _)| country)
    }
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

    /// The code and the name of each country with a relay, by name.
    pub fn countries(&self) -> Vec<(String, String)> {
        let mut countries: Vec<(String, String)> = self
            .relays
            .iter()
            .filter_map(|r| Some((r.country().to_owned(), self.locations.get(&r.location)?.country.clone())))
            .collect();
        countries.sort_by(|a, b| a.1.cmp(&b.1));
        countries.dedup();
        countries
    }

    /// The relays that match one of the filters: a hostname, a city code or a
    /// country code. No filter, or the filter "all", gives all relays.
    pub fn matching(&self, filters: &[String]) -> Res<Vec<&Relay>> {
        if filters.is_empty() || filters.iter().any(|f| f == "all") {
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
    parse(&text)
}

/// The relay list from the text of Mullvad's file. A relay that is not active is left out.
fn parse(text: &str) -> Res<Relays> {
    let file: CacheFile = serde_json::from_str(text)?;
    let relays = file.wireguard.relays.into_iter().filter(|r| r.active).collect();
    Ok(Relays {
        locations: file.locations,
        relays,
        dns: file.wireguard.ipv4_gateway,
    })
}

/// The relay list of the tests: se-got-wg-001 (provider a), se-sto-wg-001
/// (provider b, owned by Mullvad) and de-fra-wg-001 (provider b).
#[cfg(test)]
pub fn example() -> Relays {
    parse(tests::FILE).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The form of Mullvad's relays.json, with fields that this program does not use.
    pub(super) const FILE: &str = r#"{
      "etag": "\"x\"",
      "locations": {
        "se-got": {"city": "Gothenburg", "country": "Sweden", "latitude": 57.7, "longitude": 11.9},
        "se-sto": {"city": "Stockholm", "country": "Sweden", "latitude": 59.3, "longitude": 18.0},
        "de-fra": {"city": "Frankfurt", "country": "Germany", "latitude": 50.1, "longitude": 8.6}
      },
      "wireguard": {
        "ipv4_gateway": "10.64.0.1",
        "port_ranges": [[53, 53]],
        "relays": [
          {"hostname": "se-got-wg-001", "active": true, "location": "se-got", "provider": "a",
           "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "ipv4_addr_in": "192.0.2.1", "weight": 100},
          {"hostname": "se-got-wg-002", "active": false, "location": "se-got", "provider": "a",
           "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "ipv4_addr_in": "192.0.2.2", "weight": 100},
          {"hostname": "se-sto-wg-001", "active": true, "location": "se-sto", "provider": "b", "owned": true,
           "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "ipv4_addr_in": "192.0.2.3", "weight": 100},
          {"hostname": "de-fra-wg-001", "active": true, "location": "de-fra", "provider": "b",
           "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "ipv4_addr_in": "192.0.2.4", "weight": 100}
        ]
      },
      "bridge": {"relays": []}
    }"#;

    fn names(relays: Vec<&Relay>) -> Vec<&str> {
        relays.iter().map(|r| r.hostname.as_str()).collect()
    }

    #[test]
    fn reads_the_file_and_leaves_out_a_relay_that_is_not_active() {
        let relays = parse(FILE).unwrap();
        assert_eq!(relays.dns, Ipv4Addr::new(10, 64, 0, 1));
        assert_eq!(
            names(relays.matching(&[]).unwrap()),
            ["se-got-wg-001", "se-sto-wg-001", "de-fra-wg-001"]
        );
        assert!(relays.get("se-got-wg-002").is_none());
        assert_eq!(
            relays.get("se-sto-wg-001").unwrap().ipv4_addr_in,
            Ipv4Addr::new(192, 0, 2, 3)
        );
        assert!(parse("{}").is_err());
    }

    #[test]
    fn city_of_a_relay() {
        let relays = parse(FILE).unwrap();
        assert_eq!(relays.city("de-fra-wg-001"), "Frankfurt");
        assert_eq!(relays.city("direct"), "-");
    }

    #[test]
    fn filter_by_country_city_location_and_hostname() {
        let relays = parse(FILE).unwrap();
        let filter = |f: &[&str]| relays.matching(&f.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(names(filter(&["se"]).unwrap()), ["se-got-wg-001", "se-sto-wg-001"]);
        assert_eq!(names(filter(&["sto"]).unwrap()), ["se-sto-wg-001"]);
        assert_eq!(names(filter(&["de-fra"]).unwrap()), ["de-fra-wg-001"]);
        assert_eq!(
            names(filter(&["de-fra-wg-001", "got"]).unwrap()),
            ["se-got-wg-001", "de-fra-wg-001"]
        );
        // One filter with no match is an error, also if an other filter has a match.
        let error = filter(&["se", "xx"]).err().unwrap().to_string();
        assert!(error.contains("\"xx\""), "{error}");
        // A relay that is not active is not found by its hostname.
        assert!(filter(&["se-got-wg-002"]).is_err());
        assert_eq!(filter(&["all", "se"]).unwrap().len(), 3);
    }

    #[test]
    fn country_provider_and_ownership_of_a_relay() {
        let relays = parse(FILE).unwrap();
        let sto = relays.get("se-sto-wg-001").unwrap();
        assert_eq!((sto.country(), sto.provider.as_str(), sto.owned), ("se", "b", true));
        // A relay with no "owned" field is rented.
        assert!(!relays.get("de-fra-wg-001").unwrap().owned);
        assert_eq!(
            relays.countries(),
            [
                ("de".to_owned(), "Germany".to_owned()),
                ("se".to_owned(), "Sweden".to_owned())
            ]
        );
    }
}

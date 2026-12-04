//! The relay list that the Mullvad app stores on disk.

use crate::Res;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

#[cfg(target_os = "macos")]
const CACHE: &str = "/Library/Caches/mullvad-vpn/relays.json";
#[cfg(target_os = "linux")]
const CACHE: &str = "/var/cache/mullvad-vpn/relays.json";

#[derive(Deserialize)]
pub struct Location {
    pub city: String,
    pub country: String,
    /// The place of the city, in degrees.
    #[serde(default)]
    pub latitude: Option<f64>,
    #[serde(default)]
    pub longitude: Option<f64>,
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

    /// The name of the city of a relay, or "-". A relay that Mullvad has
    /// deactivated isn't in `relays`, but `locations` still lists its place, so
    /// its city comes from the location at the start of its hostname, which
    /// keeps the city of a relay that the history still shows after a new list.
    pub fn city(&self, hostname: &str) -> &str {
        self.get(hostname)
            .map(|r| r.location.as_str())
            .or_else(|| location_of(hostname))
            .and_then(|location| self.locations.get(location))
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

    /// The place of the city of the relay: (latitude, longitude), in degrees.
    fn coordinates(&self, relay: &Relay) -> Option<(f64, f64)> {
        let location = self.locations.get(&relay.location)?;
        Some((location.latitude?, location.longitude?))
    }

    /// The relays of the cities of `pool` nearest to `center`, by the
    /// great-circle distance between the cities, and the relays for which
    /// `keep` is true, in the order of `pool`. The cities count whole, until
    /// they have `count` relays or more: the last city can take the number over
    /// `count`, by less than the relays of that city. Thus no relay of a city is
    /// always left out of the tests. With no place for the city of `center`,
    /// the relays of its country take the place of the nearest.
    pub fn near<'a>(
        &self,
        pool: Vec<&'a Relay>,
        center: &Relay,
        count: usize,
        keep: &dyn Fn(&str) -> bool,
    ) -> Vec<&'a Relay> {
        let nearest: Vec<&str> = match self.coordinates(center) {
            Some(from) => {
                let distance = |r: &Relay| self.coordinates(r).map_or(f64::INFINITY, |to| distance_km(from, to));
                let mut by_distance: Vec<(&'a Relay, f64)> = pool.iter().map(|r| (*r, distance(r))).collect();
                // The relays of one city stay together, also next to a city at the same distance.
                by_distance.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.location.cmp(&b.0.location)));
                whole_cities(&by_distance, count)
            }
            None => pool
                .iter()
                .filter(|r| r.country() == center.country())
                .map(|r| r.hostname.as_str())
                .collect(),
        };
        pool.into_iter()
            .filter(|r| keep(&r.hostname) || nearest.contains(&r.hostname.as_str()))
            .collect()
    }

    /// One relay of each city of `pool`, for the scout ping: the first by
    /// hostname of those for which `prefer` is true (a relay with a recent
    /// result), else the first by hostname. In the order of the city codes.
    pub fn scouts<'a>(pool: &[&'a Relay], prefer: &dyn Fn(&str) -> bool) -> Vec<&'a Relay> {
        let mut sorted = pool.to_vec();
        sorted.sort_by_cached_key(|r| (!prefer(&r.hostname), r.hostname.clone()));
        let mut by_city: BTreeMap<&str, &'a Relay> = BTreeMap::new();
        for relay in sorted {
            by_city.entry(relay.location.as_str()).or_insert(relay);
        }
        by_city.into_values().collect()
    }

    /// The relays that match one of the filters: a hostname, a city code or a
    /// country code. No filter, or the filter "all", gives all relays.
    pub fn matching(&self, filters: &[String]) -> Res<Vec<&Relay>> {
        if filters.is_empty() || filters.iter().any(|f| f == "all") {
            return Ok(self.relays.iter().collect());
        }
        let matches = |r: &Relay, f: &String| &r.hostname == f || in_location(&r.location, f);
        if let Some(f) = filters.iter().find(|f| !self.relays.iter().any(|r| matches(r, f))) {
            return Err(format!("no relay, city or country matches \"{f}\"").into());
        }
        Ok(self
            .relays
            .iter()
            .filter(|r| filters.iter().any(|f| matches(r, f)))
            .collect())
    }

    /// Whether `place` is a location, city code or country code in Mullvad's
    /// file, even one with no active relay now, which tells a place whose relays
    /// are only deactivated for a while from one that the file doesn't list,
    /// because Mullvad removed its relays or because it was never there.
    pub fn knows(&self, place: &str) -> bool {
        self.locations.keys().any(|location| in_location(location, place))
    }
}

/// The location "<country>-<city>" at the start of a hostname such as
/// "se-got-wg-001", as every hostname in Mullvad's file has it.
fn location_of(hostname: &str) -> Option<&str> {
    let end = hostname.match_indices('-').nth(1)?.0;
    Some(&hostname[..end])
}

/// Whether `filter` names the location "<country>-<city>" or its country or city.
fn in_location(location: &str, filter: &str) -> bool {
    let (country, city) = location.split_once('-').unwrap_or((location, ""));
    location == filter || country == filter || city == filter
}

/// The hostnames of the first relays of `sorted`, with the relays of a city
/// together, until there are `count` or more: the city that reaches `count`
/// comes whole.
fn whole_cities<'a>(sorted: &[(&'a Relay, f64)], count: usize) -> Vec<&'a str> {
    let mut hostnames = Vec::new();
    let mut city = "";
    for (relay, _) in sorted {
        if hostnames.len() >= count && relay.location != city {
            break;
        }
        city = &relay.location;
        hostnames.push(relay.hostname.as_str());
    }
    hostnames
}

/// The great-circle distance between two places (latitude, longitude, in
/// degrees), in km, on a round earth.
fn distance_km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (la1, lo1, la2, lo2) = (a.0.to_radians(), a.1.to_radians(), b.0.to_radians(), b.1.to_radians());
    let h = ((la2 - la1) / 2.0).sin().powi(2) + la1.cos() * la2.cos() * ((lo2 - lo1) / 2.0).sin().powi(2);
    2.0 * 6371.0 * h.sqrt().asin()
}

fn read(path: &Path) -> Res<Relays> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    parse(&text)
}

/// What `Live` compares to tell whether Mullvad changed its file: the
/// modification time and the length, which one stat gives.
type Version = (SystemTime, u64);

fn version(path: &Path) -> std::io::Result<Version> {
    let meta = std::fs::metadata(path)?;
    Ok((meta.modified()?, meta.len()))
}

/// Mullvad's relay list, for a process that can run for weeks (`watch`, `ui`
/// and `run`). Mullvad updates its file from time to time, and `current` reads
/// it again whenever its modification time or length has changed, so that new
/// relays reach the pool and a relay with a new key is tested with that key.
/// The test loop and the history page share one `Live`, so they both get the
/// new list.
pub struct Live {
    path: PathBuf,
    state: Mutex<State>,
}

struct State {
    relays: Arc<Relays>,
    /// The version of the file that `relays` came from, if the stat worked.
    version: Option<Version>,
    /// A read failed after the last one that worked, and the log has said so.
    failed: bool,
    /// The version of a file that couldn't be parsed, so that it isn't read
    /// again at every call while it stays that way.
    broken: Option<Version>,
}

impl Live {
    /// Read Mullvad's relay list. Without it the program can't start.
    pub fn load() -> Res<Live> {
        Live::open(Path::new(CACHE))
    }

    fn open(path: &Path) -> Res<Live> {
        // The stat comes before the read, so that if the file changes in
        // between, the next `current` reads it again.
        let version = version(path).ok();
        let state = State {
            relays: Arc::new(read(path)?),
            version,
            failed: false,
            broken: None,
        };
        Ok(Live {
            path: path.to_owned(),
            state: Mutex::new(state),
        })
    }

    /// The relay list, read again first if Mullvad changed its file, which
    /// costs one stat when it hasn't. If the file can't be read, for example
    /// because Mullvad is in the middle of writing it, the old list stays and
    /// the next call whose stat differs tries again, with one line in the log
    /// until a read works.
    pub fn current(&self) -> Arc<Relays> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let read = match version(&self.path) {
            Ok(version) if [state.version, state.broken].contains(&Some(version)) => return Arc::clone(&state.relays),
            Ok(version) => {
                let read = read(&self.path);
                state.broken = read.is_err().then_some(version);
                read.map(|relays| (relays, version))
            }
            Err(e) => Err(format!("cannot read {}: {e}", self.path.display()).into()),
        };
        match read {
            Ok((relays, version)) => {
                crate::watch::log(format!(
                    "Mullvad's relay list changed, so it was read again: {} active relays",
                    relays.relays.len()
                ));
                *state = State {
                    relays: Arc::new(relays),
                    version: Some(version),
                    failed: false,
                    broken: None,
                };
            }
            Err(e) if !state.failed => {
                crate::watch::log(format!(
                    "Mullvad's relay list changed but can't be read, so the old one stays: {e}"
                ));
                state.failed = true;
            }
            Err(_) => {}
        }
        Arc::clone(&state.relays)
    }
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

/// The relay list of `example` as a `Live` whose file isn't there, so that it
/// keeps that list, and counts as having logged that already.
#[cfg(test)]
pub fn example_live() -> Live {
    let state = State {
        relays: Arc::new(example()),
        version: None,
        failed: true,
        broken: None,
    };
    Live {
        path: PathBuf::from("/nonexistent/relays.json"),
        state: Mutex::new(state),
    }
}

#[cfg(test)]
impl Live {
    /// Make `relays` the list, as if Mullvad had changed its file and
    /// `current` had read it again.
    pub fn replace(&self, relays: Relays) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).relays = Arc::new(relays);
    }
}

/// A relay list for the tests: for each city (location, latitude, longitude,
/// count), `count` relays named "<location>-wg-001" and up.
#[cfg(test)]
pub fn cities(cities: &[(&str, f64, f64, usize)]) -> Relays {
    let mut relays = Relays {
        locations: HashMap::new(),
        relays: Vec::new(),
        dns: Ipv4Addr::new(10, 64, 0, 1),
    };
    for (i, (location, latitude, longitude, count)) in cities.iter().enumerate() {
        let place = Location {
            city: location.to_string(),
            country: location[..2].to_owned(),
            latitude: Some(*latitude),
            longitude: Some(*longitude),
        };
        relays.locations.insert(location.to_string(), place);
        relays.relays.extend((1..=*count).map(|n| Relay {
            hostname: format!("{location}-wg-{n:03}"),
            active: true,
            location: location.to_string(),
            public_key: String::new(),
            ipv4_addr_in: Ipv4Addr::new(10, 0, i as u8, n as u8),
            provider: String::new(),
            owned: false,
        }));
    }
    relays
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
        // A relay that is not active, or no longer in the file, keeps the city
        // of the location in its hostname while the file lists that location.
        assert!(relays.get("se-got-wg-002").is_none());
        assert_eq!(relays.city("se-got-wg-002"), "Gothenburg");
        assert_eq!(relays.city("de-fra-wg-009"), "Frankfurt");
        assert_eq!(relays.city("xx-abc-wg-001"), "-");
        assert_eq!(relays.city("se-got"), "-");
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
        // A place in the file is known, also with no active relay.
        assert!(["se", "fra", "de-fra"].iter().all(|p| relays.knows(p)));
        assert!(!relays.knows("xx") && !relays.knows("se-got-wg-001"));
    }

    #[test]
    fn distance_between_two_cities() {
        // Gothenburg to Stockholm is about 400 km, to Frankfurt about 900 km.
        let got = (57.7, 11.9);
        assert!((distance_km(got, (59.3, 18.0)) - 397.0).abs() < 10.0);
        assert!((distance_km(got, (50.1, 8.6)) - 870.0).abs() < 20.0);
        assert_eq!(distance_km(got, got), 0.0);
    }

    #[test]
    fn nearest_relays_and_the_relays_to_keep() {
        let relays = parse(FILE).unwrap();
        let all = || relays.matching(&[]).unwrap();
        let got = relays.get("se-got-wg-001").unwrap();
        let none = |_: &str| false;
        assert_eq!(
            names(relays.near(all(), got, 2, &none)),
            ["se-got-wg-001", "se-sto-wg-001"]
        );
        assert_eq!(names(relays.near(all(), got, 1, &none)), ["se-got-wg-001"]);
        // A relay with a result stays, however far.
        let fra = |h: &str| h == "de-fra-wg-001";
        assert_eq!(
            names(relays.near(all(), got, 1, &fra)),
            ["se-got-wg-001", "de-fra-wg-001"]
        );
    }

    #[test]
    fn the_city_that_reaches_the_count_comes_whole() {
        let relays = cities(&[
            ("se-got", 57.7, 11.9, 3),
            ("se-sto", 59.3, 18.0, 4),
            ("de-fra", 50.1, 8.6, 2),
        ]);
        let got = relays.get("se-got-wg-001").unwrap();
        let near = |count| relays.near(relays.matching(&[]).unwrap(), got, count, &|_| false);
        // 3 of Gothenburg, then all 4 of Stockholm, not 1 or 2 of them.
        assert_eq!(near(4).len(), 7);
        assert_eq!(near(5).len(), 7);
        assert_eq!(near(3).len(), 3);
        assert_eq!(near(8).len(), 9);
        assert!(near(0).is_empty());
    }

    #[test]
    fn cities_at_the_same_distance_stay_whole_in_the_order_of_their_codes() {
        // Berlin and Oslo, here as far north and south of the center.
        let relays = cities(&[
            ("se-got", 0.0, 0.0, 1),
            ("no-osl", 10.0, 0.0, 2),
            ("de-ber", -10.0, 0.0, 2),
        ]);
        let place = |r: &str| relays.coordinates(relays.get(r).unwrap()).unwrap();
        let from = place("se-got-wg-001");
        assert_eq!(
            distance_km(from, place("no-osl-wg-001")),
            distance_km(from, place("de-ber-wg-001"))
        );
        // The relays of the two cities mixed in the pool.
        let pool: Vec<&Relay> = [
            "se-got-wg-001",
            "no-osl-wg-001",
            "de-ber-wg-001",
            "no-osl-wg-002",
            "de-ber-wg-002",
        ]
        .iter()
        .map(|h| relays.get(h).unwrap())
        .collect();
        let got = relays.get("se-got-wg-001").unwrap();
        // Berlin comes before Oslo, de before no, and whole: not one of each.
        assert_eq!(
            names(relays.near(pool, got, 2, &|_| false)),
            ["se-got-wg-001", "de-ber-wg-001", "de-ber-wg-002"]
        );
    }

    #[test]
    fn one_scout_in_each_city() {
        let relays = cities(&[("us-nyc", 40.7, -74.0, 3), ("se-got", 57.7, 11.9, 2)]);
        let mut pool: Vec<&Relay> = relays.matching(&[]).unwrap();
        // The order of the pool does not count.
        pool.reverse();
        let none = |_: &str| false;
        assert_eq!(names(Relays::scouts(&pool, &none)), ["se-got-wg-001", "us-nyc-wg-001"]);
        // A relay with a recent result is the scout of its city.
        let recent = |h: &str| h == "us-nyc-wg-003" || h == "us-nyc-wg-002";
        assert_eq!(
            names(Relays::scouts(&pool, &recent)),
            ["se-got-wg-001", "us-nyc-wg-002"]
        );
        assert!(Relays::scouts(&[], &none).is_empty());
    }

    #[test]
    fn with_no_place_the_country_of_the_center() {
        let mut relays = parse(FILE).unwrap();
        relays.locations.get_mut("se-got").unwrap().latitude = None;
        let all: Vec<Relay> = relays.relays.clone();
        let pool: Vec<&Relay> = all.iter().collect();
        let got = relays.get("se-got-wg-001").unwrap();
        assert_eq!(
            names(relays.near(pool, got, 1, &|_| false)),
            ["se-got-wg-001", "se-sto-wg-001"]
        );
    }

    /// Write `text` as the file at `path`, with its modification time `secs`
    /// after `start`, as a file that Mullvad changed: two writes in one test
    /// can come within one tick of the clock of the file system.
    fn write(path: &Path, text: &str, start: SystemTime, secs: u64) {
        std::fs::write(path, text).unwrap();
        let file = std::fs::File::options().write(true).open(path).unwrap();
        file.set_modified(start + std::time::Duration::from_secs(secs)).unwrap();
    }

    #[test]
    fn a_changed_file_is_read_again_and_a_broken_one_keeps_the_old_list() {
        let dir = std::env::temp_dir().join(format!("mullvad-relay-picker-{}-reload", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("relays.json");
        let start = SystemTime::now();
        write(&path, FILE, start, 0);
        let live = Live::open(&path).unwrap();
        let first = live.current();
        let key = |relays: &Relays| relays.get("se-got-wg-001").unwrap().public_key.clone();
        assert_eq!(key(&first), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        // The file didn't change: the same list, not read again.
        assert!(Arc::ptr_eq(&first, &live.current()));

        // Mullvad gives se-got-wg-001 a new key, adds a relay and removes de-fra-wg-001.
        let new_key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
        let added = r#"{"hostname": "se-got-wg-003", "active": true, "location": "se-got", "provider": "a",
           "public_key": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=", "ipv4_addr_in": "192.0.2.5"},"#;
        let fra = FILE
            .find(
                r#",
          {"hostname": "de-fra-wg-001""#,
            )
            .unwrap();
        let fra_end = fra + FILE[fra..].find('}').unwrap() + 1;
        let changed = format!("{}{}", &FILE[..fra], &FILE[fra_end..])
            .replacen("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", new_key, 1)
            .replacen(r#""relays": ["#, &format!(r#""relays": [{added}"#), 1);
        write(&path, &changed, start, 10);
        let second = live.current();
        assert_eq!(key(&second), new_key);
        assert_eq!(
            names(second.matching(&["got".into()]).unwrap()),
            ["se-got-wg-003", "se-got-wg-001"]
        );
        assert!(second.get("de-fra-wg-001").is_none());
        // Whoever still holds the old list keeps it whole.
        assert_eq!(key(&first), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert!(first.get("de-fra-wg-001").is_some());

        // In the middle of a write: the list stays. A half-written file of the
        // same length and modification time as the finished one would look the
        // same to the stat, so once the broken version has failed, the finished
        // file with that stat isn't read either.
        let broken = FILE.replacen('{', " ", 1);
        write(&path, &broken, start, 20);
        assert!(Arc::ptr_eq(&second, &live.current()));
        assert!(live.state.lock().unwrap().failed);
        write(&path, FILE, start, 20);
        assert!(Arc::ptr_eq(&second, &live.current()));
        // And then gone: the list stays.
        std::fs::remove_file(&path).unwrap();
        assert!(Arc::ptr_eq(&second, &live.current()));
        // Once the write is done, the list is new.
        write(&path, FILE, start, 30);
        assert_eq!(key(&live.current()), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert!(!live.state.lock().unwrap().failed);
        std::fs::remove_dir_all(&dir).unwrap();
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

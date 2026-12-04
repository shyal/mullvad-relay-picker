//! The pool: the relays that `scan` and `watch` can select, from the
//! locations given, the location set in Mullvad and its other settings. Also
//! the part of a large pool that is pinged, and the rule of how many relays
//! must answer a ping.

use crate::relays::{Relay, Relays};
use crate::world::{History, Vpn};
use crate::{mullvad, ping, Res};
use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A pool with more relays than this is pinged in part: see `ping_set`. All
/// relays would be hundreds of TCP connects from the address of the computer
/// at each ping. 50 relays, or a few more for whole cities, cover the cities
/// around the fastest one.
pub const NEAR_RELAYS: usize = 50;
/// A relay with a small or full test in this time stays in the part of a
/// large pool that is pinged: see `ping_set`.
const RECENT: Duration = Duration::from_secs(7 * 86400);

/// The relays that answer a ping, fastest first. The ping uses no key.
pub fn by_ping<'a>(pool: &[&'a Relay]) -> Vec<&'a Relay> {
    let round_trips = ping::round_trips(&pool.iter().map(|r| r.ipv4_addr_in).collect::<Vec<_>>());
    let mut reached: Vec<(&Relay, f64)> = pool
        .iter()
        .filter_map(|r| Some((*r, *round_trips.get(&r.ipv4_addr_in)?)))
        .collect();
    reached.sort_by(|a, b| a.1.total_cmp(&b.1));
    reached.into_iter().map(|(relay, _)| relay).collect()
}

/// The relays that `scan` and `watch` can select, and a name for them. These are
/// the relays in `locations`, or with no locations, the relays in the country set
/// in Mullvad, or in the locations given to an earlier `scan`. The provider and ownership settings of Mullvad apply too. Thus a
/// change of relay never leaves the country of the user without their consent.
/// A large pool is pinged in part: see `ping_set`.
pub fn pool<'a>(vpn: &dyn Vpn, relays: &'a Relays, locations: &[String]) -> Res<(Vec<&'a Relay>, String)> {
    pool_from(relays, locations, &vpn.constraints()?)
}

/// The relays of `pool` to ping, and to select from. A pool of up to
/// `NEAR_RELAYS` relays is all of them. A larger pool, for example with Mullvad
/// set to any location, first gets the scout ping: one relay of each city (see
/// `Relays::scouts`). The city of the fastest scout is the center, and the
/// relays are those of the cities nearest to it, at least `NEAR_RELAYS` (see
/// `Relays::near`), and the relays for which `keep` is true: those with a
/// recent result (see `RECENT`), and the current relay. Thus the center follows
/// the user, also to a different continent. Returns the relays and the center
/// (`None` for a small pool), or `None` if too few of the scouts answered
/// (see `healthy`): with few answers, the fastest scout can be on a
/// different continent. `ping`: see `by_ping`.
pub fn ping_set<'a>(
    relays: &Relays,
    pool: Vec<&'a Relay>,
    keep: &dyn Fn(&str) -> bool,
    ping: &dyn Fn(&[&'a Relay]) -> Vec<&'a Relay>,
) -> Option<(Vec<&'a Relay>, Option<&'a Relay>)> {
    if pool.len() <= NEAR_RELAYS {
        return Some((pool, None));
    }
    let scouts = Relays::scouts(&pool, keep);
    let answered = ping(&scouts);
    if !healthy(answered.len(), scouts.len()) {
        return None;
    }
    let center = *answered.first()?;
    Some((relays.near(pool, center, NEAR_RELAYS, keep), Some(center)))
}

/// The relays to keep in the part of a large pool that is pinged: see `ping_set`.
/// `current`: the relay that Mullvad has.
pub fn keep_set(history: &dyn History, current: Option<&str>) -> HashSet<String> {
    let since = SystemTime::now()
        .checked_sub(RECENT)
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    let mut keep = history.tested_since(since);
    keep.extend(current.map(str::to_owned));
    keep
}

/// The text of the log for the relays of `ping_set`. `name`: the name of the pool.
pub fn ping_set_name(relays: &Relays, center: Option<&Relay>, name: &str) -> String {
    match center {
        None => name.to_owned(),
        Some(center) => format!(
            "{name}; of these, the relays of the cities nearest to {} (the city of the fastest \
             scout), {NEAR_RELAYS} or a few more, the relays with a test in the last {} days, and \
             the current relay",
            relays.city(&center.hostname),
            RECENT.as_secs() / 86400
        ),
    }
}

pub fn pool_from<'a>(
    relays: &'a Relays,
    locations: &[String],
    constraints: &mullvad::Constraints,
) -> Res<(Vec<&'a Relay>, String)> {
    use mullvad::Location;
    // The locations of the setting in Mullvad. Those given to an earlier scan
    // that have no relay now are left out, as `split_locations` does for
    // `--countries`, unless none of them has one: then `matching` names them.
    let from_mullvad: Vec<String> = match &constraints.location {
        Location::Country(country) | Location::Lost(country) => vec![country.clone()],
        Location::Chosen(chosen) => match split_locations(relays, chosen) {
            (kept, _) if kept.is_empty() => chosen.clone(),
            (kept, _) => kept,
        },
        _ => Vec::new(),
    };
    let (filters, name) = match &constraints.location {
        _ if !locations.is_empty() => (locations, locations.join(", ")),
        Location::Country(country) => (&from_mullvad[..], format!("{country}, the country set in Mullvad")),
        // An earlier version of this program set a relay, and the setting from
        // before is not known. The pool is the country of that relay: a change
        // never goes to a country where the VPN did not exit at the update.
        Location::Lost(country) => (
            &from_mullvad[..],
            format!("{country}, the country of the relay of an earlier version: the location setting from before is not known"),
        ),
        Location::Any => (
            &from_mullvad[..],
            "all countries: Mullvad is set to any location".to_owned(),
        ),
        Location::Chosen(_) => (
            &from_mullvad[..],
            format!("{}, given to scan", from_mullvad.join(", ")),
        ),
        // A custom list, or a format of `mullvad relay get` that this program
        // can't read, and since it can't tell which, the error gives both along
        // with the installed Mullvad version.
        Location::Unknown(location) => return Err(mullvad::Unreadable::Location(location.clone()).into()),
    };
    let pool: Vec<&Relay> = relays
        .matching(filters)?
        .into_iter()
        .filter(|r| constraints.providers.as_ref().is_none_or(|p| p.contains(&r.provider)))
        .filter(|r| constraints.owned.is_none_or(|owned| r.owned == owned))
        .collect();
    if pool.is_empty() {
        return Err(format!("no relay in {name} has the provider and ownership set in Mullvad").into());
    }
    Ok((pool, name))
}

/// In pools with fewer relays than this, one answer is enough for the network
/// check: there, one relay that drops the ping is already half of them.
pub const MIN_CHECKED_POOL: usize = 4;

/// The network check of a ping: at least half of the pool answered.
/// In a small pool, at least one relay. See `MIN_CHECKED_POOL`.
pub fn healthy(answered: usize, pool: usize) -> bool {
    answered > 0 && (pool < MIN_CHECKED_POOL || answered * 2 >= pool)
}

/// What failed in a ping that too few answered, in words: none answered when
/// one answer was the rule (`one_is_enough`, see `healthy`), otherwise less
/// than half. `what`: "relays" or "scouts".
pub fn too_few(one_is_enough: bool, what: &str) -> String {
    if one_is_enough {
        format!("none of the {what} answered the ping")
    } else {
        format!("less than half of the {what} answered the ping")
    }
}

/// The locations of `locations` that have an active relay in `relays`, and the
/// others. `watch` and the history page keep `--countries` as given and split
/// them against each new relay list, so that a country whose last relay Mullvad
/// removes leaves the pool while the rest stay, and comes back once it has a
/// relay again; a country the menu bar app saved before it lost its relays is
/// kept the same way. With none left, the pool is the location set in Mullvad.
pub fn split_locations(relays: &Relays, locations: &[String]) -> (Vec<String>, Vec<String>) {
    locations
        .iter()
        .cloned()
        .partition(|l| relays.matching(std::slice::from_ref(l)).is_ok())
}

/// The log line for the locations of `--countries` that have no active relay,
/// `missing`, with `kept` the others. A place that Mullvad's file still lists
/// has only lost its relays for now, so the line says so, while one it doesn't
/// list reads as matching nothing, and not as a typo: the file lists only the
/// places that have a relay, active or not, so a country whose relays Mullvad
/// removed is missing from it as well.
pub fn missing_line(relays: &Relays, missing: &[String], kept: &[String]) -> String {
    let (empty, unknown): (Vec<&String>, Vec<&String>) = missing.iter().partition(|l| relays.knows(l));
    let mut why = Vec::new();
    if !empty.is_empty() {
        why.push(format!("no active relay in {} for now", join(&empty)));
    }
    if !unknown.is_empty() {
        why.push(format!("nothing in Mullvad's relay list matches {}", join(&unknown)));
    }
    let rest = if kept.is_empty() {
        "the location set in Mullvad".to_owned()
    } else {
        kept.join(", ")
    };
    format!("{}, so the pool is {rest}", why.join("; "))
}

fn join(locations: &[&String]) -> String {
    locations.iter().map(|l| l.as_str()).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::relays;

    pub fn constraints(country: Option<&str>, providers: Option<&[&str]>, owned: Option<bool>) -> mullvad::Constraints {
        mullvad::Constraints {
            location: country.map_or(mullvad::Location::Any, |c| mullvad::Location::Country(c.to_owned())),
            providers: providers.map(|p| p.iter().map(|s| s.to_string()).collect()),
            owned,
        }
    }

    fn pool_names(locations: &[&str], c: &mullvad::Constraints) -> Res<Vec<String>> {
        let relays = relays::example();
        let locations: Vec<String> = locations.iter().map(|s| s.to_string()).collect();
        let (pool, _) = pool_from(&relays, &locations, c)?;
        Ok(pool.iter().map(|r| r.hostname.clone()).collect())
    }

    #[test]
    fn pool_is_the_country_set_in_mullvad_by_default() {
        let se = constraints(Some("se"), None, None);
        assert_eq!(pool_names(&[], &se).unwrap(), ["se-got-wg-001", "se-sto-wg-001"]);
        // Mullvad set to any location: all relays.
        assert_eq!(pool_names(&[], &constraints(None, None, None)).unwrap().len(), 3);
    }

    #[test]
    fn pool_has_the_countries_that_the_user_gives() {
        let se = constraints(Some("se"), None, None);
        assert_eq!(pool_names(&["de"], &se).unwrap(), ["de-fra-wg-001"]);
        assert_eq!(pool_names(&["se", "de"], &se).unwrap().len(), 3);
        assert_eq!(pool_names(&["all"], &se).unwrap().len(), 3);
        assert!(pool_names(&["xx"], &se).is_err());
    }

    #[test]
    fn pool_has_the_provider_and_ownership_set_in_mullvad() {
        let b = constraints(None, Some(&["b"]), None);
        assert_eq!(pool_names(&[], &b).unwrap(), ["se-sto-wg-001", "de-fra-wg-001"]);
        let owned = constraints(Some("se"), None, Some(true));
        assert_eq!(pool_names(&[], &owned).unwrap(), ["se-sto-wg-001"]);
        let rented = constraints(None, Some(&["b"]), Some(false));
        assert_eq!(pool_names(&[], &rented).unwrap(), ["de-fra-wg-001"]);
        // No relay left: an error, not an empty pool.
        let none = constraints(Some("de"), None, Some(true));
        assert!(pool_names(&[], &none).is_err());
    }

    #[test]
    fn unknown_mullvad_location_needs_the_countries_of_the_user() {
        let list = mullvad::Constraints {
            location: mullvad::Location::Unknown("custom list fast".into()),
            providers: None,
            owned: None,
        };
        // An `Unreadable::Location`, so that `watch` can compare it with
        // `mullvad::error_key` without running `mullvad --version` at each step.
        let e = pool_names(&[], &list).unwrap_err();
        assert!(
            matches!(e.downcast_ref::<mullvad::Unreadable>(), Some(mullvad::Unreadable::Location(l)) if l == "custom list fast"),
            "{e:?}"
        );
        assert_eq!(pool_names(&["de"], &list).unwrap(), ["de-fra-wg-001"]);
    }

    #[test]
    fn locations_given_to_scan_are_the_pool_after_it() {
        let chosen = mullvad::Constraints {
            location: mullvad::Location::Chosen(vec!["de".into()]),
            providers: None,
            owned: None,
        };
        assert_eq!(pool_names(&[], &chosen).unwrap(), ["de-fra-wg-001"]);
        // --countries counts before them.
        assert_eq!(pool_names(&["se"], &chosen).unwrap().len(), 2);
        // One with no relay now is left out, but with none left the pool is an error.
        let chosen = |l: &[&str]| mullvad::Constraints {
            location: mullvad::Location::Chosen(l.iter().map(|s| s.to_string()).collect()),
            providers: None,
            owned: None,
        };
        assert_eq!(pool_names(&[], &chosen(&["ee", "de"])).unwrap(), ["de-fra-wg-001"]);
        let relays = relays::example();
        assert_eq!(
            pool_from(&relays, &[], &chosen(&["ee", "de"])).unwrap().1,
            "de, given to scan"
        );
        assert!(pool_names(&[], &chosen(&["ee"])).is_err());
    }

    #[test]
    fn relay_of_an_earlier_version_gives_the_pool_its_country() {
        let lost = mullvad::Constraints {
            location: mullvad::Location::Lost("se".into()),
            providers: None,
            owned: None,
        };
        assert_eq!(pool_names(&[], &lost).unwrap(), ["se-got-wg-001", "se-sto-wg-001"]);
        assert_eq!(pool_names(&["all"], &lost).unwrap().len(), 3);
    }

    /// 75 relays in four cities: 30 in Gothenburg, 15 in Stockholm, 20 in New
    /// York and 10 in Chicago.
    pub fn far_apart() -> Relays {
        relays::cities(&[
            ("se-got", 57.7, 11.9, 30),
            ("se-sto", 59.3, 18.0, 15),
            ("us-nyc", 40.7, -74.0, 20),
            ("us-chi", 41.9, -87.6, 10),
        ])
    }

    /// A ping in which the relays of `fast_first` (city codes) answer, in that
    /// order, and the relays of the other cities do not.
    fn fake_ping<'a>(fast_first: &'a [&'a str]) -> impl Fn(&[&'a Relay]) -> Vec<&'a Relay> + 'a {
        move |pool: &[&'a Relay]| {
            let rank = |r: &Relay| fast_first.iter().position(|c| *c == r.location);
            let mut reached: Vec<&'a Relay> = pool.iter().copied().filter(|r| rank(r).is_some()).collect();
            reached.sort_by_key(|r| rank(r));
            reached
        }
    }

    /// A ping in which all relays answer, in the order given. Each list of
    /// hostnames that it pings goes to `pinged`.
    fn recording<'a>(pinged: &'a std::cell::RefCell<Vec<Vec<String>>>) -> impl Fn(&[&'a Relay]) -> Vec<&'a Relay> + 'a {
        move |pool: &[&'a Relay]| {
            pinged
                .borrow_mut()
                .push(pool.iter().map(|r| r.hostname.clone()).collect());
            pool.to_vec()
        }
    }

    fn count_in(set: &[&Relay], location: &str) -> usize {
        set.iter().filter(|r| r.location == location).count()
    }

    #[test]
    fn a_large_pool_is_pinged_near_the_fastest_scout() {
        let relays = far_apart();
        let pool = relays.matching(&[]).unwrap();
        assert!(pool.len() > NEAR_RELAYS);
        let keep = |h: &str| h == "se-sto-wg-007" || h == "se-got-wg-030";
        // The user is in New York: the scout there is the fastest.
        let ping = fake_ping(&["us-nyc", "us-chi", "se-got"]);
        let (set, center) = ping_set(&relays, pool.clone(), &keep, &ping).unwrap();
        assert_eq!(center.unwrap().location, "us-nyc");
        // New York and Chicago (30), then Gothenburg, the nearest of the rest:
        // all of it, so 60 relays. Of Stockholm, the relay to keep only.
        assert_eq!(count_in(&set, "us-nyc"), 20);
        assert_eq!(count_in(&set, "us-chi"), 10);
        assert_eq!(count_in(&set, "se-got"), 30);
        assert_eq!(count_in(&set, "se-sto"), 1);
        assert_eq!(set.len(), 61);

        // The same user in Gothenburg: the center follows the fastest scout.
        // Gothenburg and Stockholm (45), then all of New York, the nearer of the two US cities.
        let ping = fake_ping(&["se-got", "se-sto", "us-nyc"]);
        let (set, center) = ping_set(&relays, pool, &keep, &ping).unwrap();
        assert_eq!(center.unwrap().location, "se-got");
        assert_eq!((count_in(&set, "se-got"), count_in(&set, "se-sto")), (30, 15));
        assert_eq!((count_in(&set, "us-nyc"), count_in(&set, "us-chi")), (20, 0));
    }

    #[test]
    fn the_scout_ping_has_one_relay_of_each_city() {
        let relays = far_apart();
        let pool = relays.matching(&[]).unwrap();
        let pinged = std::cell::RefCell::new(Vec::new());
        let keep = |h: &str| h == "us-chi-wg-004";
        ping_set(&relays, pool, &keep, &recording(&pinged)).unwrap();
        assert_eq!(
            pinged.borrow()[0],
            ["se-got-wg-001", "se-sto-wg-001", "us-chi-wg-004", "us-nyc-wg-001"]
        );
    }

    #[test]
    fn less_than_half_of_the_scouts_is_no_set() {
        let relays = far_apart();
        let none = |_: &str| false;
        let pool = || relays.matching(&[]).unwrap();
        assert!(ping_set(&relays, pool(), &none, &fake_ping(&[])).is_none());
        // One of four scouts answers, after a drop: its city can be far from the user.
        assert!(ping_set(&relays, pool(), &none, &fake_ping(&["se-got"])).is_none());
        let (_, center) = ping_set(&relays, pool(), &none, &fake_ping(&["us-nyc", "se-got"])).unwrap();
        assert_eq!(center.unwrap().location, "us-nyc");
    }

    #[test]
    fn a_small_pool_is_pinged_whole_with_no_scout() {
        let relays = far_apart();
        let pool = relays.matching(&["us".into()]).unwrap();
        assert_eq!(pool.len(), 30);
        let no_scout = |_: &[&Relay]| -> Vec<&Relay> { panic!("a small pool has no scout ping") };
        let (set, center) = ping_set(&relays, pool, &|_| false, &no_scout).unwrap();
        assert_eq!((set.len(), center.map(|r| r.hostname.as_str())), (30, None));
    }

    #[test]
    fn small_pool_needs_one_answer() {
        assert!(healthy(1, 1));
        assert!(healthy(1, 3));
        // No answer at all is never healthy: the order would be empty for an hour.
        assert!(!healthy(0, 1));
        assert!(!healthy(0, 3));
        assert!(healthy(2, 4));
        assert!(!healthy(1, 4));
        assert!(!healthy(0, 10));
    }

    #[test]
    fn locations_with_no_relay_are_left_out() {
        let relays = relays::example();
        let given = |l: &[&str]| split_locations(&relays, &l.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(given(&["se", "xx"]), (vec!["se".into()], vec!["xx".into()]));
        assert_eq!(given(&["xx"]).0, Vec::<String>::new());
        assert_eq!(given(&["all"]).0, ["all"]);
    }

    #[test]
    fn a_location_that_mullvad_does_not_list_matches_nothing() {
        let relays = relays::example();
        assert_eq!(
            missing_line(&relays, &["xx".into()], &[]),
            "nothing in Mullvad's relay list matches xx, so the pool is the location set in Mullvad"
        );
    }
}

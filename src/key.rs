//! The WireGuard key of this program: one device on the Mullvad account.
//! The Mullvad app does not share its own key, so this program has one.

use crate::{mullvad, Res};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

const API: &str = "https://api.mullvad.net";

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

/// One call to the Mullvad API, as the account of the Mullvad app.
fn api(token: Option<&str>, method: &str, path: &str, body: Option<Value>) -> Res<Value> {
    let mut request = mullvad::http()
        .request(method, &format!("{API}{path}"))
        .set("Content-Type", "application/json");
    if let Some(token) = token {
        request = request.set("Authorization", &format!("Bearer {token}"));
    }
    let reply = match body {
        Some(body) => request.send_string(&body.to_string()),
        None => request.call(),
    };
    match reply {
        Ok(r) => Ok(serde_json::from_str(&r.into_string()?).unwrap_or(Value::Null)),
        Err(ureq::Error::Status(code, r)) => Err(format!(
            "Mullvad refused {method} {path} ({code}): {}",
            r.into_string().unwrap_or_default()
        )
        .into()),
        Err(e) => Err(e.into()),
    }
}

fn token() -> Res<String> {
    let reply = api(
        None,
        "POST",
        "/auth/v1/token",
        Some(json!({ "account_number": mullvad::account()? })),
    )?;
    Ok(reply["access_token"].as_str().ok_or("no access token")?.to_owned())
}

/// Make a key, add it to the Mullvad account as a device and save it.
/// The old key of this program, if there is one, is removed from the account.
pub fn create() -> Res<Key> {
    let token = token()?;
    if let Ok(public) = load().and_then(|old| old.public()) {
        let devices = api(Some(&token), "GET", "/accounts/v1/devices", None)?;
        let old = devices
            .as_array()
            .into_iter()
            .flatten()
            .find(|d| d["pubkey"] == public.as_str());
        if let Some(id) = old.and_then(|d| d["id"].as_str()) {
            api(Some(&token), "DELETE", &format!("/accounts/v1/devices/{id}"), None)?;
        }
    }

    let secret = StaticSecret::random_from_rng(rand_core::OsRng);
    let public = BASE64.encode(PublicKey::from(&secret).as_bytes());
    let body = json!({ "pubkey": public, "hijack_dns": false });
    let device = api(Some(&token), "POST", "/accounts/v1/devices", Some(body))?;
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

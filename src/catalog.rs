//! `catalog.json` and its signature.

use std::collections::BTreeMap;
use std::io::Cursor;

use mostik_plugin_api::Permission;
use mostik_plugin_host::publisher_id;
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::entry::{Entry, Revocation};
use crate::module::{self, Checked};

/// Bump only on breaking format changes.
pub const FORMAT: u32 = 1;
/// Catalog lifetime. Re-signed weekly; Mostik will not install from an expired one.
pub const VALID_DAYS: i64 = 30;
/// What Mostik reads at most: a larger catalog is refused, the rest cut off.
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PLUGINS: usize = 1000;
const MAX_RELEASES: usize = 100;

#[derive(Debug, Serialize)]
pub struct Catalog {
    pub format: u32,
    /// Signing time in seconds. Mostik rejects older than seen.
    pub sequence: i64,
    pub expires: String,
    pub plugins: Vec<Plugin>,
    pub revoked: Vec<Revocation>,
}

#[derive(Debug, Serialize)]
pub struct Plugin {
    pub id: String,
    pub name: Texts,
    pub summary: Texts,
    pub publisher: String,
    pub official: bool,
    pub repo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<Icon>,
    /// Newest to oldest.
    pub releases: Vec<Release>,
}

#[derive(Debug, Serialize)]
pub struct Texts {
    pub ru: String,
    pub en: String,
}

#[derive(Debug, Serialize)]
pub struct Icon {
    /// Relative to catalog.json.
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Serialize)]
pub struct Release {
    pub version: String,
    pub api: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mostik: Option<String>,
    pub sha256: String,
    pub size: u64,
    /// The catalog's copy, which Mostik downloads.
    pub url: String,
    pub minisig: String,
    pub permissions: Vec<Permission>,
}

/// The catalog, its icons by path, the releases it serves (entry and release indices, whose copies
/// go to the releases of the catalog) and those it withdraws (whose copies go away).
pub struct Built {
    pub catalog: Catalog,
    pub icons: BTreeMap<String, Vec<u8>>,
    pub served: Vec<(usize, usize)>,
    pub withdrawn: Vec<(usize, usize)>,
}

/// Whether `revoked` withdraws `release` of `entry`: its module, or its publisher's key by the
/// Ed25519 key, whatever key ID it carries.
pub fn withdraws(revoked: &[Revocation], entry: &Entry, release: &crate::entry::Release) -> bool {
    let id = publisher_id(&entry.publisher);
    revoked.iter().any(|r| {
        r.sha256.as_ref() == Some(&release.sha256)
            || (id.is_some() && r.publisher.as_deref().and_then(publisher_id) == id)
    })
}

/// Builds the catalog without revoked items, from the checks of the releases it does not withdraw.
pub fn assemble(
    entries: &[(Entry, Vec<Option<Checked>>)],
    revoked: &[Revocation],
    now: OffsetDateTime,
    catalog_repo: &str,
) -> Result<Built, String> {
    let now = now.replace_nanosecond(0).map_err(|e| e.to_string())?;
    let expires = now + time::Duration::days(VALID_DAYS);
    let mut built = Built {
        catalog: Catalog {
            format: FORMAT,
            sequence: now.unix_timestamp(),
            expires: expires.format(&Rfc3339).map_err(|e| e.to_string())?,
            plugins: Vec::new(),
            revoked: revoked.to_vec(),
        },
        icons: BTreeMap::new(),
        served: Vec::new(),
        withdrawn: Vec::new(),
    };
    for (e, (entry, checked)) in entries.iter().enumerate() {
        let mut releases = Vec::new();
        for (r, release) in entry.releases.iter().enumerate().rev() {
            if withdraws(revoked, entry, release) {
                built.withdrawn.push((e, r));
            } else if let Some(checked) = &checked[r]
                && releases.len() < MAX_RELEASES
            {
                releases.push((r, release, checked));
            }
        }
        let Some(&(_, _, newest)) = releases.first() else {
            continue;
        };
        let icon = match &newest.en.icon {
            Some(png) => {
                let bytes = mostik_plugin_api::icon_png(png).ok_or_else(|| format!("{}: the picture", entry.id))?;
                let sha256 = module::sha256_hex(&bytes);
                let path = format!("icons/{sha256}.png");
                built.icons.insert(path.clone(), bytes);
                Some(Icon { path, sha256 })
            }
            None => None,
        };
        built.served.extend(releases.iter().map(|&(r, _, _)| (e, r)));
        built.catalog.plugins.push(Plugin {
            id: entry.id.clone(),
            name: Texts {
                ru: newest.ru.name.clone(),
                en: newest.en.name.clone(),
            },
            summary: Texts {
                ru: newest.ru.description.clone(),
                en: newest.en.description.clone(),
            },
            publisher: entry.publisher.clone(),
            official: entry.official,
            repo: format!("https://github.com/{}", entry.repo),
            icon,
            releases: releases
                .iter()
                .map(|&(_, release, checked)| Release {
                    version: release.version().into(),
                    api: checked.api,
                    mostik: release.mostik.clone(),
                    sha256: release.sha256.clone(),
                    size: checked.size,
                    url: module::mirror_url(catalog_repo, entry, release),
                    minisig: checked.minisig.clone(),
                    permissions: checked.en.permissions.clone(),
                })
                .collect(),
        });
    }
    if built.catalog.plugins.len() > MAX_PLUGINS {
        return Err(format!("more than {MAX_PLUGINS} plugins: Mostik reads no more"));
    }
    Ok(built)
}

/// Signs `data` with the catalog key, encrypted with `password` (the minisign crate reads no key
/// the minisign tool wrote unencrypted), and verifies it against `catalog.pub`.
pub fn sign(data: &[u8], secret_key: &str, password: &str, public_key: &str, sequence: i64) -> Result<String, String> {
    let sk = minisign::SecretKeyBox::from_string(secret_key)
        .and_then(|b| b.into_secret_key(Some(password.into())))
        .map_err(|e| format!("the signing key: {e}"))?;
    let pk = minisign::PublicKeyBox::from_string(public_key)
        .and_then(|b| b.into_public_key())
        .map_err(|e| format!("catalog.pub: {e}"))?;
    let trusted = format!("catalog.json sequence:{sequence}");
    let signature = minisign::sign(
        None,
        &sk,
        Cursor::new(data),
        Some(&trusted),
        Some("signature of Mostik's plugin catalog"),
    )
    .map_err(|e| format!("signing: {e}"))?;
    minisign::verify(&pk, &signature, Cursor::new(data), true, false, false)
        .map_err(|_| "the signing key is not the one of catalog.pub".to_string())?;
    Ok(signature.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry;
    use base64::Engine;

    fn checked(name: &str, permissions: Vec<Permission>) -> Checked {
        let manifest = mostik_plugin_api::Manifest {
            name: name.into(),
            description: format!("{name} does things"),
            permissions,
            ..Default::default()
        };
        Checked {
            size: 10,
            api: 4,
            minisig: "sig".into(),
            fingerprint: "AAAA".into(),
            ru: mostik_plugin_api::Manifest {
                name: format!("{name} ru"),
                ..manifest.clone()
            },
            en: manifest,
        }
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_796_000_000).unwrap() + time::Duration::milliseconds(250)
    }

    #[test]
    fn newest_first_with_the_newest_texts() {
        let e = entry::parse("org.example.hello.toml", &entry::tests::text(&entry::tests::key())).unwrap();
        let checks = vec![
            Some(checked("Old", vec![Permission::Commands])),
            Some(checked("New", vec![Permission::Commands, Permission::Drafts])),
        ];
        let built = assemble(&[(e, checks)], &[], now(), "mostik-dev/mostik-catalog").unwrap();
        assert!(built.icons.is_empty());
        assert_eq!(built.served, [(0, 1), (0, 0)]);
        let catalog = built.catalog;
        assert_eq!(catalog.sequence, 1_796_000_000);
        assert_eq!(catalog.expires, "2026-12-30T00:53:20Z");
        let plugin = &catalog.plugins[0];
        assert_eq!(plugin.name.en, "New");
        assert_eq!(plugin.name.ru, "New ru");
        assert_eq!(plugin.repo, "https://github.com/example/mostik-plugin-hello");
        let versions: Vec<&str> = plugin.releases.iter().map(|r| r.version.as_str()).collect();
        assert_eq!(versions, ["1.1.0", "1.0.0"]);
        assert_eq!(
            plugin.releases[0].url,
            format!(
                "https://github.com/mostik-dev/mostik-catalog/releases/download/org.example.hello-1.1.0-{}/hello.wasm",
                "b".repeat(12)
            )
        );
        let json = serde_json::to_value(&catalog).unwrap();
        assert_eq!(
            json["plugins"][0]["releases"][0]["permissions"],
            serde_json::json!(["commands", "drafts"])
        );
        assert_eq!(json["plugins"][0]["releases"][0]["mostik"], "0.9.0");
        assert!(json["plugins"][0]["releases"][1].get("mostik").is_none());
    }

    #[test]
    fn leaves_out_what_is_revoked() {
        let key = entry::tests::key();
        let mut e = entry::parse("org.example.hello.toml", &entry::tests::text(&key)).unwrap();
        e.releases[1].sha256 = "d".repeat(64);
        // The withdrawn release is not checked.
        let checks = || vec![Some(checked("Old", vec![])), None];
        let module = Revocation {
            sha256: Some("d".repeat(64)),
            publisher: None,
            reason: "Bad".into(),
        };
        let built = assemble(&[(e.clone(), checks())], std::slice::from_ref(&module), now(), "c/c").unwrap();
        assert_eq!(built.catalog.plugins[0].releases.len(), 1);
        assert_eq!(built.catalog.plugins[0].name.en, "Old");
        assert_eq!(built.catalog.revoked, vec![module]);
        assert_eq!((built.served, built.withdrawn), (vec![(0, 0)], vec![(0, 1)]));
        // The same Ed25519 key under another key ID is the same publisher.
        let mut other_id = base64::engine::general_purpose::STANDARD.decode(&key).unwrap();
        other_id[2] ^= 1;
        for publisher in [key.clone(), base64::engine::general_purpose::STANDARD.encode(other_id)] {
            let revocation = Revocation {
                sha256: None,
                publisher: Some(publisher),
                reason: "Leaked".into(),
            };
            let built = assemble(&[(e.clone(), checks())], &[revocation], now(), "c/c").unwrap();
            assert!(built.catalog.plugins.is_empty());
            assert_eq!(built.withdrawn, [(0, 1), (0, 0)]);
        }
    }

    #[test]
    fn signs_with_the_key_of_catalog_pub() {
        let pair = minisign::KeyPair::generate_encrypted_keypair(Some("pw".into())).unwrap();
        let secret = pair.sk.to_box(None).unwrap().into_string();
        let public = pair.pk.to_box().unwrap().into_string();
        let signature = sign(b"{}", &secret, "pw", &public, 7).unwrap();
        assert!(signature.contains("trusted comment: catalog.json sequence:7"));
        let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let other_public = other.pk.to_box().unwrap().into_string();
        assert!(
            sign(b"{}", &secret, "pw", &other_public, 7)
                .unwrap_err()
                .contains("catalog.pub")
        );
        assert!(sign(b"{}", &secret, "wrong", &public, 7).is_err());
    }
}

//! `catalog.json` and its signature.

use std::collections::BTreeMap;
use std::io::Cursor;

use base64::Engine;
use mostik_plugin_api::Permission;
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::entry::{Entry, Revocation};
use crate::module::{self, Checked};

/// Bump only on breaking format changes.
pub const FORMAT: u32 = 1;
/// Catalog lifetime. Re-signed weekly; Mostik will not install from an expired one.
pub const VALID_DAYS: i64 = 30;

#[derive(Debug, Serialize)]
pub struct Catalog {
    pub format: u32,
    /// Signing time in seconds. Mostik rejects older than seen.
    pub sequence: i64,
    pub generated: String,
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
    /// Fingerprint of `publisher`, as Mostik shows it.
    pub publisher_id: String,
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
    pub tag: String,
    pub commit: String,
    pub api: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mostik: Option<String>,
    pub sha256: String,
    pub size: u64,
    /// The catalog's copy, which Mostik downloads.
    pub url: String,
    /// The author's release.
    pub source: String,
    pub minisig: String,
    pub permissions: Vec<Permission>,
    pub added: String,
}

/// Builds the catalog without revoked items. Also returns icons by path.
pub fn assemble(
    entries: &[(Entry, Vec<Checked>)],
    revoked: &[Revocation],
    now: OffsetDateTime,
    catalog_repo: &str,
) -> Result<(Catalog, BTreeMap<String, Vec<u8>>), String> {
    let now = now.replace_nanosecond(0).map_err(|e| e.to_string())?;
    let expires = now + time::Duration::days(VALID_DAYS);
    let mut icons = BTreeMap::new();
    let mut plugins = Vec::new();
    for (entry, checked) in entries {
        let key_revoked = revoked.iter().any(|r| r.publisher.as_ref() == Some(&entry.publisher));
        if key_revoked {
            continue;
        }
        let mut releases: Vec<(&crate::entry::Release, &Checked)> = entry
            .releases
            .iter()
            .zip(checked)
            .filter(|(release, _)| !revoked.iter().any(|r| r.sha256.as_ref() == Some(&release.sha256)))
            .collect();
        releases.reverse();
        let Some((_, newest)) = releases.first() else {
            continue;
        };
        let icon = match &newest.en.icon {
            Some(png) => {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(png)
                    .map_err(|e| format!("{}: the picture: {e}", entry.id))?;
                let sha256 = module::sha256_hex(&bytes);
                let path = format!("icons/{sha256}.png");
                icons.insert(path.clone(), bytes);
                Some(Icon { path, sha256 })
            }
            None => None,
        };
        plugins.push(Plugin {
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
            publisher_id: newest.fingerprint.clone(),
            official: entry.official,
            repo: format!("https://github.com/{}", entry.repo),
            icon,
            releases: releases
                .iter()
                .map(|(release, checked)| Release {
                    version: release.version().into(),
                    tag: release.tag.clone(),
                    commit: release.commit.clone(),
                    api: checked.api,
                    mostik: release.mostik.clone(),
                    sha256: release.sha256.clone(),
                    size: checked.size,
                    url: module::mirror_url(catalog_repo, entry, release, &entry.asset),
                    source: module::source_url(entry, release, &entry.asset),
                    minisig: checked.minisig.clone(),
                    permissions: checked.permissions().to_vec(),
                    added: release.added.clone(),
                })
                .collect(),
        });
    }
    let catalog = Catalog {
        format: FORMAT,
        sequence: now.unix_timestamp(),
        generated: now.format(&Rfc3339).map_err(|e| e.to_string())?,
        expires: expires.format(&Rfc3339).map_err(|e| e.to_string())?,
        plugins,
        revoked: revoked.to_vec(),
    };
    Ok((catalog, icons))
}

/// Signs `data` with the catalog key and verifies it against `catalog.pub`.
pub fn sign(
    data: &[u8],
    secret_key: &str,
    password: Option<&str>,
    public_key: &str,
    sequence: i64,
) -> Result<String, String> {
    let sk_box = minisign::SecretKeyBox::from_string(secret_key).map_err(|e| format!("the signing key: {e}"))?;
    let sk = match password {
        Some(password) => sk_box.into_secret_key(Some(password.into())),
        None => sk_box.into_unencrypted_secret_key(),
    }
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
            checked("Old", vec![Permission::Commands]),
            checked("New", vec![Permission::Commands, Permission::Drafts]),
        ];
        let (catalog, icons) = assemble(&[(e, checks)], &[], now(), "mostik-dev/mostik-catalog").unwrap();
        assert!(icons.is_empty());
        assert_eq!(catalog.sequence, 1_796_000_000);
        assert_eq!(catalog.generated, "2026-11-30T00:53:20Z");
        assert_eq!(catalog.expires, "2026-12-30T00:53:20Z");
        let plugin = &catalog.plugins[0];
        assert_eq!(plugin.name.en, "New");
        assert_eq!(plugin.name.ru, "New ru");
        assert_eq!(plugin.repo, "https://github.com/example/mostik-plugin-hello");
        let versions: Vec<&str> = plugin.releases.iter().map(|r| r.version.as_str()).collect();
        assert_eq!(versions, ["1.1.0", "1.0.0"]);
        let newest = &plugin.releases[0];
        assert_eq!(
            newest.url,
            "https://github.com/mostik-dev/mostik-catalog/releases/download/org.example.hello-1.1.0/hello.wasm"
        );
        assert_eq!(
            newest.source,
            "https://github.com/example/mostik-plugin-hello/releases/download/v1.1.0/hello.wasm"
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
        let checks = || vec![checked("Old", vec![]), checked("New", vec![])];
        let module = Revocation {
            sha256: Some("d".repeat(64)),
            publisher: None,
            reason: "Bad".into(),
        };
        let (catalog, _) = assemble(&[(e.clone(), checks())], std::slice::from_ref(&module), now(), "c/c").unwrap();
        assert_eq!(catalog.plugins[0].releases.len(), 1);
        assert_eq!(catalog.plugins[0].name.en, "Old");
        assert_eq!(catalog.revoked, vec![module]);
        let publisher = Revocation {
            sha256: None,
            publisher: Some(key),
            reason: "Leaked".into(),
        };
        let (catalog, _) = assemble(&[(e, checks())], &[publisher], now(), "c/c").unwrap();
        assert!(catalog.plugins.is_empty());
    }

    #[test]
    fn signs_with_the_key_of_catalog_pub() {
        let pair = minisign::KeyPair::generate_encrypted_keypair(Some("pw".into())).unwrap();
        let secret = pair.sk.to_box(None).unwrap().into_string();
        let public = pair.pk.to_box().unwrap().into_string();
        let signature = sign(b"{}", &secret, Some("pw"), &public, 7).unwrap();
        assert!(signature.contains("trusted comment: catalog.json sequence:7"));
        let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let other_public = other.pk.to_box().unwrap().into_string();
        assert!(
            sign(b"{}", &secret, Some("pw"), &other_public, 7)
                .unwrap_err()
                .contains("catalog.pub")
        );
        assert!(sign(b"{}", &secret, Some("wrong"), &public, 7).is_err());
    }
}

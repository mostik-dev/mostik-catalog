//! Catalog sources: one `plugins/<id>.toml` per plugin, and `revoked.toml`.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// A plugin: where its releases are and their signing key.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Plugin ID, as in the manifest and file name.
    pub id: String,
    /// GitHub `owner/name`.
    pub repo: String,
    /// Module file in each release, signed by `<asset>.minisig`.
    pub asset: String,
    /// Publisher's minisign key (base64 line of `minisign.pub`).
    pub publisher: String,
    /// Made by Mostik developers.
    #[serde(default)]
    pub official: bool,
    /// Oldest to newest.
    #[serde(rename = "release", default)]
    pub releases: Vec<Release>,
}

/// An accepted version, pinned by hash and commit.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    /// `v` plus the manifest version.
    pub tag: String,
    /// Tag commit at acceptance.
    pub commit: String,
    /// Module SHA-256, hex.
    pub sha256: String,
    /// Minimum Mostik version beyond the contract, if any.
    #[serde(default)]
    pub mostik: Option<String>,
}

impl Release {
    pub fn version(&self) -> &str {
        self.tag.strip_prefix('v').unwrap_or(&self.tag)
    }
}

/// A revoked module or publisher key: Mostik disables what it installed.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Shown to the user, one line.
    pub reason: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokedFile {
    #[serde(default)]
    revoked: Vec<Revocation>,
}

const MAX_REASON: usize = 300;
/// The owner of Mostik's own plugins, the only ones `official`.
const OFFICIAL_OWNER: &str = "mostik-dev/";

/// Parses an entry and runs checks that need no module.
pub fn parse(file_name: &str, text: &str) -> Result<Entry, String> {
    let entry: Entry = toml::from_str(text).map_err(|e| e.to_string())?;
    entry.validate(file_name)?;
    Ok(entry)
}

/// Entries of `dir`, sorted by ID; empty if there is no directory.
pub fn load_dir(dir: &Path) -> Result<Vec<Entry>, Vec<String>> {
    let read = match std::fs::read_dir(dir) {
        Ok(read) => read,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(vec![format!("{}: {e}", dir.display())]),
    };
    let mut names: Vec<String> = Vec::new();
    let mut errors = Vec::new();
    for item in read {
        match item {
            Ok(item) => names.push(item.file_name().to_string_lossy().into_owned()),
            Err(e) => errors.push(format!("{}: {e}", dir.display())),
        }
    }
    names.sort();
    let mut entries = Vec::new();
    for name in names {
        if !name.ends_with(".toml") {
            errors.push(format!("plugins/{name}: only <id>.toml files belong here"));
            continue;
        }
        let result = std::fs::read_to_string(dir.join(&name))
            .map_err(|e| e.to_string())
            .and_then(|text| parse(&name, &text));
        match result {
            Ok(entry) => entries.push(entry),
            Err(e) => errors.push(format!("plugins/{name}: {e}")),
        }
    }
    if errors.is_empty() { Ok(entries) } else { Err(errors) }
}

/// Parses `revoked.toml`.
pub fn parse_revoked(text: &str) -> Result<Vec<Revocation>, String> {
    let file: RevokedFile = toml::from_str(text).map_err(|e| e.to_string())?;
    for (i, r) in file.revoked.iter().enumerate() {
        let n = i + 1;
        match (&r.sha256, &r.publisher) {
            (Some(sha), None) if hex_ok(sha, 64) => {}
            (None, Some(key)) if mostik_plugin_host::publisher_id(key).is_some() => {}
            (Some(_), None) => return Err(format!("revocation {n}: sha256 is 64 lowercase hex digits")),
            (None, Some(_)) => return Err(format!("revocation {n}: publisher is not a minisign public key")),
            _ => return Err(format!("revocation {n}: either sha256 or publisher, one of them")),
        }
        if r.reason.trim().is_empty() || r.reason.chars().count() > MAX_REASON || r.reason.chars().any(char::is_control)
        {
            return Err(format!(
                "revocation {n}: the reason is one line of 1 to {MAX_REASON} characters"
            ));
        }
    }
    Ok(file.revoked)
}

impl Entry {
    fn validate(&self, file_name: &str) -> Result<(), String> {
        if !mostik_plugin_api::id_ok(&self.id) {
            return Err(format!("{:?} is not a plugin ID", self.id));
        }
        if file_name != format!("{}.toml", self.id) {
            return Err(format!("the file of {:?} is named {}.toml", self.id, self.id));
        }
        if !repo_ok(&self.repo) {
            return Err(format!("repo {:?}: owner/name of a GitHub repository", self.repo));
        }
        if self.official && !self.repo.starts_with(OFFICIAL_OWNER) {
            return Err(format!("official: only plugins of {OFFICIAL_OWNER}"));
        }
        if !asset_ok(&self.asset) {
            return Err(format!(
                "asset {:?}: a file name of Latin letters, digits, . _ - ending in .wasm",
                self.asset
            ));
        }
        if mostik_plugin_host::publisher_id(&self.publisher).is_none() {
            return Err("publisher is not a minisign public key (the base64 line of minisign.pub)".into());
        }
        if self.releases.is_empty() {
            return Err("no [[release]]".into());
        }
        let mut previous: Option<semver::Version> = None;
        for release in &self.releases {
            let version = release
                .validate()
                .map_err(|e| format!("release {}: {e}", release.tag))?;
            if let Some(previous) = &previous
                && version <= *previous
            {
                return Err(format!(
                    "release {}: releases go from the oldest to the newest, each newer than the one before",
                    release.tag
                ));
            }
            previous = Some(version);
        }
        Ok(())
    }
}

impl Release {
    fn validate(&self) -> Result<semver::Version, String> {
        let version = version_of(&self.tag).ok_or("the tag is v and a released version: v1.2.3")?;
        if !commit_ok(&self.commit) {
            return Err("commit is a commit in lowercase hex: 40 digits, 64 in a SHA-256 repository".into());
        }
        if !hex_ok(&self.sha256, 64) {
            return Err("sha256 is 64 lowercase hex digits".into());
        }
        if let Some(mostik) = &self.mostik {
            semver::Version::parse(mostik).map_err(|_| "mostik is a version of Mostik: 0.9.0")?;
        }
        Ok(version)
    }
}

/// The version of tag `v1.2.3`. Released versions alone: Mostik orders pre-releases otherwise and
/// takes no build metadata.
pub fn version_of(tag: &str) -> Option<semver::Version> {
    tag.strip_prefix('v')
        .and_then(|v| semver::Version::parse(v).ok())
        .filter(|v| v.pre.is_empty() && v.build.is_empty())
}

pub fn hex_ok(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A git commit: SHA-1, or SHA-256 in a repository of that format.
pub fn commit_ok(s: &str) -> bool {
    hex_ok(s, 40) || hex_ok(s, 64)
}

fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
}

pub fn repo_ok(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    let part = |s: &str| !s.is_empty() && s.len() <= 100 && !s.starts_with(['-', '.']) && s.chars().all(name_char);
    part(owner) && part(name) && !owner.contains(['_', '.']) && name != ".."
}

pub fn asset_ok(asset: &str) -> bool {
    asset.len() > ".wasm".len()
        && asset.len() <= 100
        && asset.ends_with(".wasm")
        && !asset.starts_with(['-', '.'])
        && asset.chars().all(name_char)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A public key with a discarded secret.
    pub fn key() -> String {
        minisign::KeyPair::generate_unencrypted_keypair()
            .unwrap()
            .pk
            .to_base64()
    }

    pub fn text(key: &str) -> String {
        format!(
            r#"
id = "org.example.hello"
repo = "example/mostik-plugin-hello"
asset = "hello.wasm"
publisher = "{key}"

[[release]]
tag = "v1.0.0"
commit = "{commit}"
sha256 = "{sha}"

[[release]]
tag = "v1.1.0"
commit = "{commit}"
sha256 = "{sha}"
mostik = "0.9.0"
"#,
            commit = "a".repeat(40),
            sha = "b".repeat(64)
        )
    }

    #[test]
    fn reads_an_entry() {
        let key = key();
        let entry = parse("org.example.hello.toml", &text(&key)).unwrap();
        assert_eq!(entry.publisher, key);
        assert!(!entry.official);
        assert_eq!(entry.releases.len(), 2);
        assert_eq!(entry.releases[1].version(), "1.1.0");
        assert_eq!(entry.releases[1].mostik.as_deref(), Some("0.9.0"));
    }

    #[test]
    fn a_commit_is_sha1_or_sha256() {
        let key = key();
        let sha256 = text(&key).replace(&"a".repeat(40), &"a".repeat(64));
        assert!(parse("org.example.hello.toml", &sha256).is_ok());
        let short = text(&key).replace(&"a".repeat(40), &"a".repeat(39));
        assert!(parse("org.example.hello.toml", &short).unwrap_err().contains("commit"));
    }

    #[test]
    fn the_file_is_named_by_the_id() {
        assert!(
            parse("hello.toml", &text(&key()))
                .unwrap_err()
                .contains("named org.example.hello.toml")
        );
    }

    #[test]
    fn refuses_what_is_not_its_own() {
        let key = key();
        let cases = [
            ("org.example.hello", "org.example.hello."),
            ("example/mostik-plugin-hello", "example/../x"),
            ("example/mostik-plugin-hello", "example"),
            ("hello.wasm", "../hello.wasm"),
            ("hello.wasm", "hello.js"),
            ("tag = \"v1.0.0\"", "tag = \"1.0.0\""),
            ("tag = \"v1.1.0\"", "tag = \"v0.9.0\""),
            ("tag = \"v1.1.0\"", "tag = \"v1.1.0-rc1\""),
            ("tag = \"v1.1.0\"", "tag = \"v1.1.0+1\""),
            ("asset = \"hello.wasm\"", "asset = \"hello.wasm\"\nofficial = true"),
            ("mostik = \"0.9.0\"", "mostik = \">=0.9\""),
            ("asset = \"hello.wasm\"", "asset = \"hello.wasm\"\nicon = \"x\""),
        ];
        for (from, to) in cases {
            let text = text(&key).replacen(from, to, 1);
            assert!(parse("org.example.hello.toml", &text).is_err(), "{to}");
        }
        let upper = text(&key).replace(&"b".repeat(64), &"B".repeat(64));
        assert!(parse("org.example.hello.toml", &upper).is_err());
        let whole = text(&key);
        let head = &whole[..whole.find("[[release]]").unwrap()];
        assert!(
            parse("org.example.hello.toml", head)
                .unwrap_err()
                .contains("no [[release]]")
        );
        let official = head.replace("example/", "mostik-dev/") + "official = true\n" + &whole[head.len()..];
        assert!(parse("org.example.hello.toml", &official).is_ok());
    }

    #[test]
    fn reads_revocations() {
        let key = key();
        let text = format!(
            "[[revoked]]\nsha256 = \"{}\"\nreason = \"Reads more than it says\"\n\n[[revoked]]\npublisher = \"{key}\"\nreason = \"The key leaked\"\n",
            "c".repeat(64)
        );
        let revoked = parse_revoked(&text).unwrap();
        assert_eq!(revoked.len(), 2);
        assert_eq!(revoked[1].publisher.as_deref(), Some(key.as_str()));
        assert!(parse_revoked("").unwrap().is_empty());
        let both = format!(
            "[[revoked]]\nsha256 = \"{}\"\npublisher = \"{key}\"\nreason = \"x\"\n",
            "c".repeat(64)
        );
        assert!(parse_revoked(&both).is_err());
        let lines = format!("[[revoked]]\nsha256 = \"{}\"\nreason = \"a\\nb\"\n", "c".repeat(64));
        assert!(parse_revoked(&lines).is_err());
    }
}

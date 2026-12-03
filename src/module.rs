//! Release modules: download, hash pin and the checks Mostik runs on install.

use std::path::{Path, PathBuf};
use std::process::Command;

use mostik_plugin_api::{Lang, Manifest, abi, limits};
use mostik_plugin_host::{Runtime, verify_publisher};
use sha2::{Digest, Sha256};

use crate::entry::{Entry, Release};

/// Data taken from a checked module.
#[derive(Debug, Clone)]
pub struct Checked {
    pub size: u64,
    /// `mostik_api_version()`.
    pub api: u32,
    /// Contents of `.minisig`.
    pub minisig: String,
    /// Publisher key fingerprint, as Mostik shows it.
    pub fingerprint: String,
    pub ru: Manifest,
    pub en: Manifest,
}

pub const MAX_MINISIG: u64 = 1024;
/// Fuel for start and version call; less than Mostik gives for a manifest.
const VERSION_FUEL: u64 = 20_000_000;
/// The memory of a plugin in Mostik (mostik-plugin-host's `MAX_MEMORY_BYTES`, its other limits below).
const MAX_MEMORY_BYTES: usize = 32 * 1024 * 1024;

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// The author's URL.
pub fn source_url(repo: &str, tag: &str, file: &str) -> String {
    format!("https://github.com/{repo}/releases/download/{tag}/{file}")
}

/// Tag of the catalog's copy. With the module's hash: copies are never replaced, so a version
/// taken in again with another module gets a copy of its own.
pub fn mirror_tag(entry: &Entry, release: &Release) -> String {
    format!("{}-{}-{}", entry.id, release.version(), &release.sha256[..12])
}

/// URL of the catalog's copy of the module.
pub fn mirror_url(catalog_repo: &str, entry: &Entry, release: &Release) -> String {
    source_url(catalog_repo, &mirror_tag(entry, release), &entry.asset)
}

/// Cache dir: `<work>/modules/<id>/<version>/`.
pub fn dir(work: &Path, entry: &Entry, release: &Release) -> PathBuf {
    work.join("modules").join(&entry.id).join(release.version())
}

/// Module and signature, from the catalog's copy or else the author's release: the first whose
/// module has the pinned hash. A cached module is reused only if its hash matches.
pub fn fetch(work: &Path, catalog_repo: &str, entry: &Entry, release: &Release) -> Result<(Vec<u8>, String), String> {
    let dir = dir(work, entry, release);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let wasm_path = dir.join(&entry.asset);
    let sig_path = dir.join(format!("{}.minisig", entry.asset));
    let pinned = |wasm: &Vec<u8>| sha256_hex(wasm) == release.sha256;
    if let Some(wasm) = std::fs::read(&wasm_path).ok().filter(pinned)
        && let Ok(minisig) = std::fs::read_to_string(&sig_path)
    {
        return Ok((wasm, minisig));
    }
    let mirror = mirror_url(catalog_repo, entry, release);
    let source = source_url(&entry.repo, &release.tag, &entry.asset);
    let mut failed = Vec::new();
    for url in [mirror, source] {
        let got = download(&url, &wasm_path, limits::MAX_MODULE_BYTES as u64)
            .and_then(|()| std::fs::read(&wasm_path).map_err(|e| e.to_string()))
            .and_then(|wasm| pinned(&wasm).then_some(wasm).ok_or("another file".to_string()))
            .and_then(|wasm| {
                download(&format!("{url}.minisig"), &sig_path, MAX_MINISIG)?;
                let minisig = std::fs::read_to_string(&sig_path).map_err(|_| "the .minisig is not text")?;
                Ok((wasm, minisig))
            });
        match got {
            Ok(got) => return Ok(got),
            Err(e) => failed.push(format!("{url}: {e}")),
        }
    }
    let _ = std::fs::remove_file(&wasm_path);
    Err(failed.join("; "))
}

/// Downloads `url` to `dest` with curl, over HTTPS alone (GitHub redirects included).
pub fn download(url: &str, dest: &Path, limit: u64) -> Result<(), String> {
    let part = dest.with_extension("part");
    let status = Command::new("curl")
        .args(["--fail", "--silent", "--show-error", "--location", "--retry", "2"])
        .args(["--proto", "=https", "--proto-redir", "=https"])
        .args(["--max-filesize", &limit.to_string(), "--output"])
        .arg(&part)
        .arg(url)
        .status()
        .map_err(|e| format!("curl: {e}"))?;
    if status.success() {
        std::fs::rename(&part, dest).map_err(|e| e.to_string())
    } else {
        let _ = std::fs::remove_file(&part);
        Err("could not download".into())
    }
}

/// Whether `minisig` reads as the text of a minisign signature: short, with no control characters
/// but line breaks and the tabs of minisign's own trusted comment (`timestamp:…<TAB>file:…<TAB>hashed`).
fn signature_text(minisig: &str) -> bool {
    minisig.len() as u64 <= MAX_MINISIG
        && !minisig
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}

/// Checks a module as Mostik does on install, and against the entry.
pub fn check(entry: &Entry, release: &Release, wasm: &[u8], minisig: &str) -> Result<Checked, String> {
    let sha256 = sha256_hex(wasm);
    if sha256 != release.sha256 {
        return Err(format!(
            "the module's SHA-256 is {sha256}, the entry pins {}",
            release.sha256
        ));
    }
    if !signature_text(minisig) {
        return Err("the .minisig is not a minisign signature".into());
    }
    let fingerprint = verify_publisher(wasm, &entry.publisher, minisig)?;
    let plugin = Runtime::default().load(wasm).map_err(|e| e.to_string())?;
    let ru = plugin.manifest_in(Lang::Ru).clone();
    let en = plugin.manifest_in(Lang::En).clone();
    if en.id != entry.id {
        return Err(format!("the module is plugin {:?}, not {:?}", en.id, entry.id));
    }
    if en.version != release.version() {
        return Err(format!(
            "the module is version {:?}, the tag {}",
            en.version, release.tag
        ));
    }
    if en.publisher.as_deref() != Some(entry.publisher.as_str()) {
        return Err("the manifest's publisher is not the entry's".into());
    }
    let api = api_version(wasm)?;
    Ok(Checked {
        size: wasm.len() as u64,
        api,
        minisig: minisig.replace("\r\n", "\n"),
        fingerprint,
        ru,
        en,
    })
}

/// `mostik_api_version()` of an already validated module, with the memory Mostik gives (a module
/// that grows its memory may answer otherwise where it can); host calls fail.
fn api_version(wasm: &[u8]) -> Result<u32, String> {
    let run = || -> Result<i32, wasmi::Error> {
        let mut config = wasmi::Config::default();
        config.consume_fuel(true);
        let engine = wasmi::Engine::new(&config);
        let module = wasmi::Module::new(&engine, wasm)?;
        // As mostik-plugin-host limits a plugin.
        let limits = wasmi::StoreLimitsBuilder::new()
            .memory_size(MAX_MEMORY_BYTES)
            .memories(1)
            .tables(1)
            .table_elements(100_000)
            .instances(1)
            .trap_on_grow_failure(false)
            .build();
        let mut store = wasmi::Store::new(&engine, limits);
        store.limiter(|limits| limits);
        store.set_fuel(VERSION_FUEL)?;
        let mut linker = wasmi::Linker::<wasmi::StoreLimits>::new(&engine);
        linker.func_wrap(
            abi::MODULE,
            abi::HOST_CALL,
            |_: i32, _: i32| -> Result<i32, wasmi::Error> { Err(wasmi::Error::new("no host")) },
        )?;
        linker.func_wrap(abi::MODULE, abi::HOST_TAKE, |_: i32| -> Result<(), wasmi::Error> {
            Err(wasmi::Error::new("no host"))
        })?;
        let instance = linker.instantiate_and_start(&mut store, &module)?;
        let version = instance.get_typed_func::<(), i32>(&store, abi::API_VERSION)?;
        version.call(&mut store, ())
    };
    let version = run().map_err(|e| format!("the module's contract version: {e}"))?;
    u32::try_from(version).map_err(|_| format!("the module's contract version is {version}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minisigns_own_signature_is_text() {
        // As `minisign -S` writes it: tabs in the trusted comment.
        let signed = "untrusted comment: signature from minisign secret key\nRUSVidyLCm9SC9FBeI7S/To9pZS4sebp7saVDzAEu72U4yt2dkwWmLqi2ZAjOClXVjcaVaM4tB30giGsMdIdSmHYDPhDPfn4DAo=\ntrusted comment: timestamp:1796254536\tfile:mostik_plugin_mcp.wasm\thashed\nReFseXoZ+swbLmCf290pfoCj90QDluQFtDyAL+upHRexq8+Q/SJjb9F7AbRGxFfmjH1MwJY5ZYLGKSGUAUopCg==\n";
        assert!(signature_text(signed));
        assert!(!signature_text("untrusted comment: x\u{1b}[31m\n"));
        assert!(!signature_text(&"a".repeat(MAX_MINISIG as usize + 1)));
    }
}

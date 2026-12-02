//! Release modules: download, hash pin and the checks Mostik runs on install.

use std::path::{Path, PathBuf};
use std::process::Command;

use mostik_plugin_api::{Lang, Manifest, Permission, abi, limits};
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

impl Checked {
    pub fn permissions(&self) -> &[Permission] {
        &self.en.permissions
    }
}

const MAX_MINISIG: u64 = 1024;
/// Fuel for start and version call; less than Mostik gives for a manifest.
const VERSION_FUEL: u64 = 20_000_000;

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// The author's URL.
pub fn source_url(entry: &Entry, release: &Release, file: &str) -> String {
    format!(
        "https://github.com/{}/releases/download/{}/{file}",
        entry.repo, release.tag
    )
}

/// Tag of the catalog's copy.
pub fn mirror_tag(entry: &Entry, release: &Release) -> String {
    format!("{}-{}", entry.id, release.version())
}

/// URL of the catalog's copy.
pub fn mirror_url(catalog_repo: &str, entry: &Entry, release: &Release, file: &str) -> String {
    format!(
        "https://github.com/{catalog_repo}/releases/download/{}/{file}",
        mirror_tag(entry, release)
    )
}

/// Cache dir: `<work>/modules/<id>/<version>/`.
pub fn dir(work: &Path, entry: &Entry, release: &Release) -> PathBuf {
    work.join("modules").join(&entry.id).join(release.version())
}

/// Module and signature, from the catalog's copy or the author's release.
/// A cached module is reused only if its hash matches.
pub fn fetch(work: &Path, catalog_repo: &str, entry: &Entry, release: &Release) -> Result<(Vec<u8>, String), String> {
    let dir = dir(work, entry, release);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let wasm_path = dir.join(&entry.asset);
    let sig_file = format!("{}.minisig", entry.asset);
    let sig_path = dir.join(&sig_file);
    let kept = std::fs::read(&wasm_path)
        .ok()
        .filter(|wasm| sha256_hex(wasm) == release.sha256);
    let wasm = match kept {
        Some(wasm) => wasm,
        None => {
            let urls = [
                mirror_url(catalog_repo, entry, release, &entry.asset),
                source_url(entry, release, &entry.asset),
            ];
            download(&urls, &wasm_path, limits::MAX_MODULE_BYTES as u64)?;
            let _ = std::fs::remove_file(&sig_path);
            std::fs::read(&wasm_path).map_err(|e| e.to_string())?
        }
    };
    if !sig_path.exists() {
        let urls = [
            mirror_url(catalog_repo, entry, release, &sig_file),
            source_url(entry, release, &sig_file),
        ];
        download(&urls, &sig_path, MAX_MINISIG)?;
    }
    let minisig = std::fs::read_to_string(&sig_path).map_err(|_| format!("{sig_file} is not text"))?;
    Ok((wasm, minisig))
}

/// Downloads a module or signature to `dest`.
pub fn download_to(url: &str, dest: &Path, module: bool) -> Result<(), String> {
    let limit = if module {
        limits::MAX_MODULE_BYTES as u64
    } else {
        MAX_MINISIG
    };
    download(&[url.to_string()], dest, limit)
}

/// Downloads the first working URL with curl (follows GitHub redirects).
fn download(urls: &[String], dest: &Path, limit: u64) -> Result<(), String> {
    let part = dest.with_extension("part");
    let mut failed = Vec::new();
    for url in urls {
        let status = Command::new("curl")
            .args(["--fail", "--silent", "--show-error", "--location", "--retry", "2"])
            .args(["--proto", "=https", "--max-filesize", &limit.to_string()])
            .arg("--output")
            .arg(&part)
            .arg(url)
            .status()
            .map_err(|e| format!("curl: {e}"))?;
        if status.success() {
            return std::fs::rename(&part, dest).map_err(|e| e.to_string());
        }
        failed.push(url.as_str());
    }
    let _ = std::fs::remove_file(&part);
    Err(format!("could not download {}", failed.join(" nor ")))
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
    if minisig.len() as u64 > MAX_MINISIG || minisig.chars().any(|c| c.is_control() && c != '\n' && c != '\r') {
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

/// `mostik_api_version()` of an already validated module; host calls fail.
fn api_version(wasm: &[u8]) -> Result<u32, String> {
    let run = || -> Result<i32, wasmi::Error> {
        let mut config = wasmi::Config::default();
        config.consume_fuel(true);
        let engine = wasmi::Engine::new(&config);
        let module = wasmi::Module::new(&engine, wasm)?;
        let mut store = wasmi::Store::new(&engine, ());
        store.set_fuel(VERSION_FUEL)?;
        let mut linker = wasmi::Linker::<()>::new(&engine);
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

//! Mostik's plugin catalog: checks `plugins/*.toml` and their modules, builds the signed `catalog.json`.

mod catalog;
mod entry;
mod module;
mod report;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use crate::entry::{Entry, Revocation};
use crate::report::Checks;
use mostik_plugin_api::limits;

const USAGE: &str = "\
mostik-catalog check [--base <git revision>]
    Checks plugins/ and revoked.toml and every module they pin. With --base, writes what the
    change brings since that revision to work/report.md and its new modules to work/attest.tsv.
mostik-catalog build [--out <dir>]
    Checks as above and writes catalog.json and icons/ to <dir> (site/ by default), and the
    copies to publish to work/mirror.tsv. Signs it when CATALOG_SIGNING_KEY is set (its password
    in CATALOG_SIGNING_PASSWORD).
mostik-catalog add <owner/repo> <tag> [--asset <file.wasm>] [--official]
    Takes a release of a plugin's repository into plugins/<id>.toml.";

const PLUGINS: &str = "plugins";
const REVOKED: &str = "revoked.toml";
const PUBLIC_KEY: &str = "catalog.pub";
const WORK: &str = "work";
const DEFAULT_CATALOG_REPO: &str = "mostik-dev/mostik-catalog";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("check") => check(&args[1..]),
        Some("build") => build(&args[1..]),
        Some("add") => add(&args[1..]),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(errors) => {
            for e in errors {
                eprintln!("error: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

/// Positional arguments, and options with values.
type Parsed = (Vec<String>, Vec<(String, String)>);

/// Result of [`load`].
type Loaded = (Vec<Checks>, Vec<Revocation>, Vec<String>);

/// Parses `--name value` options; unknown ones are errors.
fn options(args: &[String], takes: &[&str], flags: &[&str]) -> Result<Parsed, Vec<String>> {
    let mut positional = Vec::new();
    let mut found = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if flags.contains(&arg.as_str()) {
            found.push((arg.clone(), String::new()));
        } else if takes.contains(&arg.as_str()) {
            let value = args.get(i + 1).ok_or_else(|| vec![format!("{arg} needs a value")])?;
            found.push((arg.clone(), value.clone()));
            i += 1;
        } else if arg.starts_with("--") {
            return Err(vec![format!("unknown option {arg}\n\n{USAGE}")]);
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }
    Ok((positional, found))
}

fn option<'a>(found: &'a [(String, String)], name: &str) -> Option<&'a str> {
    found.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

fn catalog_repo() -> String {
    std::env::var("GITHUB_REPOSITORY")
        .ok()
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| DEFAULT_CATALOG_REPO.into())
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), Vec<String>> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| vec![format!("{}: {e}", dir.display())])?;
    }
    std::fs::write(path, bytes).map_err(|e| vec![format!("{}: {e}", path.display())])
}

/// Entries with release checks, revocations and errors.
fn load() -> Result<Loaded, Vec<String>> {
    let entries = entry::load_dir(Path::new(PLUGINS))?;
    let revoked = match std::fs::read_to_string(REVOKED) {
        Ok(text) => entry::parse_revoked(&text).map_err(|e| vec![format!("{REVOKED}: {e}")])?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(vec![format!("{REVOKED}: {e}")]),
    };
    let work = Path::new(WORK);
    let catalog_repo = catalog_repo();
    let mut errors = Vec::new();
    let mut checked = Vec::new();
    for entry in entries {
        // What the catalog withdraws is not fetched: its copy is taken down, its source may be gone.
        let checks: Vec<_> = entry
            .releases
            .iter()
            .map(|release| {
                (!catalog::withdraws(&revoked, &entry, release)).then(|| {
                    eprintln!("checking {} {}", entry.id, release.tag);
                    module::fetch(work, &catalog_repo, &entry, release)
                        .and_then(|(wasm, minisig)| module::check(&entry, release, &wasm, &minisig))
                })
            })
            .collect();
        for (release, check) in entry.releases.iter().zip(&checks) {
            if let Some(Err(e)) = check {
                errors.push(format!("{} {}: {e}", entry.id, release.tag));
            }
        }
        checked.push((entry, checks));
    }
    errors.extend(name_clashes(&checked));
    Ok((checked, revoked, errors))
}

/// Plugins whose names read alike, as Mostik tells them (one of them would not install).
fn name_clashes(checked: &[Checks]) -> Vec<String> {
    let mut seen: Vec<(&str, &str)> = Vec::new();
    let mut errors = Vec::new();
    for (entry, checks) in checked {
        let Some(newest) = checks.iter().rev().find_map(|c| c.as_ref()?.as_ref().ok()) else {
            continue;
        };
        for name in [&newest.ru.name, &newest.en.name] {
            match seen
                .iter()
                .find(|(n, id)| *id != entry.id && mostik_plugin_api::names_alike(n, name))
            {
                Some((_, other)) => errors.push(format!("{}: the name {name:?} reads as {other}'s", entry.id)),
                None => seen.push((name, &entry.id)),
            }
        }
    }
    errors
}

/// The catalog of what passed its checks, as JSON within what Mostik reads.
fn assemble(checked: Vec<Checks>, revoked: &[Revocation]) -> Result<(Vec<Entry>, catalog::Built, String), Vec<String>> {
    let (entries, checks): (Vec<Entry>, Vec<Vec<Option<module::Checked>>>) = checked
        .into_iter()
        .map(|(entry, checks)| (entry, checks.into_iter().map(|c| c.and_then(Result::ok)).collect()))
        .unzip();
    let pairs: Vec<_> = entries.iter().cloned().zip(checks).collect();
    let built =
        catalog::assemble(&pairs, revoked, time::OffsetDateTime::now_utc(), &catalog_repo()).map_err(|e| vec![e])?;
    let mut json = serde_json::to_string_pretty(&built.catalog).map_err(|e| vec![e.to_string()])?;
    json.push('\n');
    if json.len() > catalog::MAX_BYTES {
        return Err(vec![format!(
            "catalog.json is {} bytes, Mostik reads {} at most",
            json.len(),
            catalog::MAX_BYTES
        )]);
    }
    Ok((entries, built, json))
}

fn check(args: &[String]) -> Result<(), Vec<String>> {
    let (positional, found) = options(args, &["--base"], &[])?;
    if !positional.is_empty() {
        return Err(vec![USAGE.into()]);
    }
    let (checked, revoked, mut errors) = load()?;
    if let Some(base) = option(&found, "--base") {
        let (base_entries, base_revoked) = report::base_entries(base).map_err(|e| vec![e])?;
        let head: Vec<Entry> = checked.iter().map(|(e, _)| e.clone()).collect();
        let diff = report::diff(&head, &base_entries, &revoked, &base_revoked);
        errors.extend(diff.errors.iter().cloned());
        let work = Path::new(WORK);
        let text = report::render(&checked, &diff, &errors);
        write(&work.join("report.md"), text.as_bytes())?;
        write(
            &work.join("attest.tsv"),
            report::attestations(&checked, &diff, work).as_bytes(),
        )?;
        print!("{text}");
    }
    if errors.is_empty() {
        let n = checked.len();
        assemble(checked, &revoked)?;
        eprintln!("{n} plugins checked");
        Ok(())
    } else {
        Err(errors)
    }
}

fn build(args: &[String]) -> Result<(), Vec<String>> {
    let (positional, found) = options(args, &["--out"], &[])?;
    if !positional.is_empty() {
        return Err(vec![USAGE.into()]);
    }
    let out = PathBuf::from(option(&found, "--out").unwrap_or("site"));
    let (checked, revoked, errors) = load()?;
    if !errors.is_empty() {
        return Err(errors);
    }
    let (entries, built, json) = assemble(checked, &revoked)?;
    write(&out.join("catalog.json"), json.as_bytes())?;
    for (path, bytes) in &built.icons {
        write(&out.join(path), bytes)?;
    }
    let key = std::env::var("CATALOG_SIGNING_KEY").unwrap_or_default();
    let signature = out.join("catalog.json.minisig");
    if key.trim().is_empty() {
        let _ = std::fs::remove_file(&signature);
        eprintln!("CATALOG_SIGNING_KEY is not set: catalog.json is not signed");
    } else {
        let public = std::fs::read_to_string(PUBLIC_KEY).map_err(|e| vec![format!("{PUBLIC_KEY}: {e}")])?;
        let password = std::env::var("CATALOG_SIGNING_PASSWORD").unwrap_or_default();
        let text =
            catalog::sign(json.as_bytes(), &key, &password, &public, built.catalog.sequence).map_err(|e| vec![e])?;
        write(&signature, text.as_bytes())?;
    }
    // The copies to publish, and those of what is withdrawn, to take down.
    let work = Path::new(WORK);
    let rows = |pairs: &[(usize, usize)], files: bool| -> String {
        pairs
            .iter()
            .map(|&(e, r)| {
                let (entry, release) = (&entries[e], &entries[e].releases[r]);
                let tag = module::mirror_tag(entry, release);
                if !files {
                    return format!("{tag}\n");
                }
                let dir = module::dir(work, entry, release);
                let wasm = dir.join(&entry.asset);
                let sig = dir.join(format!("{}.minisig", entry.asset));
                format!("{tag}\t{}\t{}\n", wasm.display(), sig.display())
            })
            .collect()
    };
    write(&work.join("mirror.tsv"), rows(&built.served, true).as_bytes())?;
    write(&work.join("withdrawn.tsv"), rows(&built.withdrawn, false).as_bytes())?;
    eprintln!(
        "{}: {} plugins, sequence {}",
        out.join("catalog.json").display(),
        built.catalog.plugins.len(),
        built.catalog.sequence
    );
    Ok(())
}

fn add(args: &[String]) -> Result<(), Vec<String>> {
    let (positional, found) = options(args, &["--asset"], &["--official"])?;
    let [repo, tag] = positional.as_slice() else {
        return Err(vec![USAGE.into()]);
    };
    let existing = entry::load_dir(Path::new(PLUGINS))?;
    let known = existing.iter().find(|e| &e.repo == repo);
    let asset = match (option(&found, "--asset"), known) {
        (Some(asset), Some(entry)) if asset != entry.asset => {
            return Err(vec![format!("{} keeps its module {}", entry.id, entry.asset)]);
        }
        (Some(asset), _) => asset.to_string(),
        (None, Some(entry)) => entry.asset.clone(),
        (None, None) => {
            return Err(vec![format!(
                "{repo} is new to the catalog: name its module with --asset"
            )]);
        }
    };
    if !entry::repo_ok(repo) || entry::version_of(tag).is_none() || !entry::asset_ok(&asset) {
        return Err(vec![format!(
            "{repo} {tag} {asset}: owner/name of a GitHub repository, a tag v1.2.3, a file .wasm"
        )]);
    }
    let dir = Path::new(WORK).join("add").join(repo.replace('/', "__")).join(tag);
    std::fs::create_dir_all(&dir).map_err(|e| vec![format!("{}: {e}", dir.display())])?;
    let wasm_path = dir.join(&asset);
    let sig_path = dir.join(format!("{asset}.minisig"));
    let url = module::source_url(repo, tag, &asset);
    module::download(&url, &wasm_path, limits::MAX_MODULE_BYTES as u64).map_err(|e| vec![format!("{url}: {e}")])?;
    module::download(&format!("{url}.minisig"), &sig_path, module::MAX_MINISIG).map_err(|e| {
        vec![format!(
            "{url}.minisig: {e}; the catalog takes only modules signed by their publisher"
        )]
    })?;
    let wasm = std::fs::read(&wasm_path).map_err(|e| vec![e.to_string()])?;
    let minisig = std::fs::read_to_string(&sig_path).map_err(|e| vec![e.to_string()])?;
    let plugin = mostik_plugin_host::Runtime::default()
        .load(&wasm)
        .map_err(|e| vec![e.to_string()])?;
    let manifest = plugin.manifest;
    let publisher = manifest
        .publisher
        .clone()
        .filter(|key| mostik_plugin_host::publisher_id(key).is_some())
        .ok_or_else(|| {
            vec!["the manifest names no publisher's key: the catalog takes only signed plugins".to_string()]
        })?;
    let commit = tag_commit(repo, tag).map_err(|e| vec![e])?;
    let block = format!(
        "\n[[release]]\ntag = \"{tag}\"\ncommit = \"{commit}\"\nsha256 = \"{}\"\n",
        module::sha256_hex(&wasm)
    );
    let file_name = format!("{}.toml", manifest.id);
    let path = Path::new(PLUGINS).join(&file_name);
    let text = match existing.iter().find(|e| e.id == manifest.id) {
        Some(entry) => {
            if entry.repo != *repo {
                return Err(vec![format!("{} is in the catalog from {}", entry.id, entry.repo)]);
            }
            let mut text = std::fs::read_to_string(&path).map_err(|e| vec![e.to_string()])?;
            if !text.ends_with('\n') {
                text.push('\n');
            }
            text + &block
        }
        None => format!(
            "id = \"{}\"\nrepo = \"{repo}\"\nasset = \"{asset}\"\npublisher = \"{publisher}\"\nofficial = {}\n{block}",
            manifest.id,
            option(&found, "--official").is_some()
        ),
    };
    let entry = entry::parse(&file_name, &text).map_err(|e| vec![format!("{file_name}: {e}")])?;
    let release = entry.releases.last().expect("the release just added");
    let checked = module::check(&entry, release, &wasm, &minisig).map_err(|e| vec![e])?;
    write(&path, text.as_bytes())?;
    eprintln!(
        "{}: {} {} (contract {}, publisher {}). Open a pull request with it.",
        path.display(),
        entry.id,
        release.version(),
        checked.api,
        checked.fingerprint
    );
    Ok(())
}

/// The commit of `tag` in `repo`, from GitHub.
fn tag_commit(repo: &str, tag: &str) -> Result<String, String> {
    let url = format!("https://github.com/{repo}");
    let out = Command::new("git")
        .args(["ls-remote", "--tags", &url])
        .arg(format!("refs/tags/{tag}"))
        .arg(format!("refs/tags/{tag}^{{}}"))
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git ls-remote {url}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines: Vec<(&str, &str)> = text.lines().filter_map(|l| l.split_once('\t')).collect();
    // Annotated tags: prefer the peeled commit over the tag object.
    lines.sort_by_key(|(_, name)| !name.ends_with("^{}"));
    lines
        .first()
        .map(|(sha, _)| sha.to_string())
        .filter(|sha| entry::commit_ok(sha))
        .ok_or_else(|| format!("{repo} has no tag {tag}"))
}

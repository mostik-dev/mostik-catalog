//! PR report for the reviewer: new plugins, versions, permissions and code links.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::process::Command;

use mostik_plugin_api::Permission;

use crate::entry::{Entry, Revocation};
use crate::module::Checked;

/// An entry with its release checks; none for a release the catalog withdraws (not even downloaded:
/// its module may be gone).
pub type Checks = (Entry, Vec<Option<Result<Checked, String>>>);

#[derive(Debug, Default, PartialEq)]
pub struct Diff {
    /// (entry, release) in `head` but not in `base`.
    pub new_releases: Vec<(usize, usize)>,
    pub new_plugins: Vec<String>,
    /// (ID, tag, the version of Mostik it needed, and needs now).
    pub mostik_changed: Vec<(String, String, Option<String>, Option<String>)>,
    /// IDs with a changed publisher key.
    pub key_changed: Vec<String>,
    /// IDs with a changed repository.
    pub repo_changed: Vec<String>,
    /// IDs that became official, or stopped being so.
    pub official_changed: Vec<String>,
    /// Revocations added and taken back.
    pub revoked: Vec<Revocation>,
    pub unrevoked: Vec<Revocation>,
    pub errors: Vec<String>,
}

/// Entries of `plugins/` and revocations at git revision `base`.
pub fn base_entries(base: &str) -> Result<(Vec<Entry>, Vec<Revocation>), String> {
    let git = |args: &[&str]| -> Result<String, String> {
        let out = Command::new("git")
            .args(args)
            .output()
            .map_err(|e| format!("git: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        String::from_utf8(out.stdout).map_err(|e| e.to_string())
    };
    let files = git(&["ls-tree", "--name-only", base, "--", "plugins/"])?;
    let mut entries = Vec::new();
    for path in files.lines().filter(|p| p.ends_with(".toml")) {
        let text = git(&["show", &format!("{base}:{path}")])?;
        // An unparsable base entry has nothing to preserve.
        if let Ok(entry) = toml::from_str::<Entry>(&text) {
            entries.push(entry);
        }
    }
    let revoked = git(&["show", &format!("{base}:revoked.toml")])
        .ok()
        .and_then(|text| crate::entry::parse_revoked(&text).ok())
        .unwrap_or_default();
    Ok((entries, revoked))
}

/// Why nothing taken in leaves plugins/: the copies of a release withdrawn later are found by it.
const KEPT: &str = "what was taken in stays in plugins/; withdraw it in revoked.toml instead";

pub fn diff(head: &[Entry], base: &[Entry], head_revoked: &[Revocation], base_revoked: &[Revocation]) -> Diff {
    let mut diff = Diff {
        revoked: head_revoked
            .iter()
            .filter(|r| !base_revoked.contains(r))
            .cloned()
            .collect(),
        unrevoked: base_revoked
            .iter()
            .filter(|r| !head_revoked.contains(r))
            .cloned()
            .collect(),
        ..Diff::default()
    };
    for (e, entry) in head.iter().enumerate() {
        let Some(old) = base.iter().find(|b| b.id == entry.id) else {
            diff.new_plugins.push(entry.id.clone());
            diff.new_releases.extend((0..entry.releases.len()).map(|r| (e, r)));
            continue;
        };
        if old.publisher != entry.publisher {
            diff.key_changed.push(entry.id.clone());
        }
        if old.repo != entry.repo {
            diff.repo_changed.push(entry.id.clone());
        }
        if old.official != entry.official {
            diff.official_changed.push(entry.id.clone());
        }
        if old.asset != entry.asset {
            diff.errors.push(format!(
                "{}: asset stays {:?}: the copies of its releases are kept under that name",
                entry.id, old.asset
            ));
        }
        for (r, release) in entry.releases.iter().enumerate() {
            match old.releases.iter().find(|o| o.tag == release.tag) {
                None => diff.new_releases.push((e, r)),
                Some(o) if o.sha256 != release.sha256 || o.commit != release.commit => diff.errors.push(format!(
                    "{} {}: a release taken in stays as it is; publish a new version instead",
                    entry.id, release.tag
                )),
                Some(o) if o.mostik != release.mostik => diff.mostik_changed.push((
                    entry.id.clone(),
                    release.tag.clone(),
                    o.mostik.clone(),
                    release.mostik.clone(),
                )),
                Some(_) => {}
            }
        }
        for o in &old.releases {
            if !entry.releases.iter().any(|r| r.tag == o.tag) {
                diff.errors.push(format!("{} {}: {KEPT}", entry.id, o.tag));
            }
        }
    }
    for old in base {
        if !head.iter().any(|h| h.id == old.id) {
            diff.errors.push(format!("{}: {KEPT}", old.id));
        }
    }
    // A release whose withdrawal is taken back is taken in again: checked and attested as a new one.
    for (e, entry) in head.iter().enumerate() {
        let key = mostik_plugin_host::publisher_id(&entry.publisher);
        for (r, release) in entry.releases.iter().enumerate() {
            let back = diff.unrevoked.iter().any(|u| {
                u.sha256.as_ref() == Some(&release.sha256)
                    || (key.is_some() && u.publisher.as_deref().and_then(mostik_plugin_host::publisher_id) == key)
            });
            if back && !diff.new_releases.contains(&(e, r)) {
                diff.new_releases.push((e, r));
            }
        }
    }
    diff
}

fn names(permissions: &[Permission]) -> BTreeSet<String> {
    permissions
        .iter()
        .map(|p| {
            serde_json::to_value(p)
                .ok()
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_default()
        })
        .collect()
}

fn list(items: &BTreeSet<String>) -> String {
    if items.is_empty() {
        "нет".into()
    } else {
        items.iter().map(|p| format!("`{p}`")).collect::<Vec<_>>().join(", ")
    }
}

/// Markdown report of `diff`, with `errors` at the end.
pub fn render(head: &[Checks], diff: &Diff, errors: &[String]) -> String {
    let mut out = String::from("## Каталог: что меняет этот PR\n\n");
    if diff.new_releases.is_empty()
        && diff.mostik_changed.is_empty()
        && diff.key_changed.is_empty()
        && diff.repo_changed.is_empty()
        && diff.official_changed.is_empty()
        && diff.revoked.is_empty()
        && diff.unrevoked.is_empty()
    {
        out.push_str("Плагины и версии не меняются.\n\n");
    }
    for &(e, r) in &diff.new_releases {
        let (entry, checks) = &head[e];
        let release = &entry.releases[r];
        let new = diff.new_plugins.contains(&entry.id);
        let _ = writeln!(
            out,
            "### {} {}{}\n",
            entry.id,
            release.version(),
            if new { " (новый плагин)" } else { "" }
        );
        match &checks[r] {
            None => {
                let _ = writeln!(out, "- Отозвана в revoked.toml");
            }
            Some(Ok(c)) => {
                let official = if entry.official {
                    ", от разработчиков Мостика"
                } else {
                    ""
                };
                let _ = writeln!(out, "- {} / {}{official}", c.ru.name, c.en.name);
                let _ = writeln!(
                    out,
                    "- Модуль: {} байт, контракт {}, SHA-256 `{}`",
                    c.size, c.api, release.sha256
                );
                let _ = writeln!(out, "- Издатель: `{}`", c.fingerprint);
                let now = names(&c.en.permissions);
                let _ = writeln!(out, "- Права: {}", list(&now));
                // The newest before it that is served, withdrawn ones skipped.
                let previous = checks[..r].iter().rev().find_map(|c| c.as_ref()?.as_ref().ok());
                if let Some(previous) = previous {
                    let before = names(&previous.en.permissions);
                    let added: BTreeSet<String> = now.difference(&before).cloned().collect();
                    let gone: BTreeSet<String> = before.difference(&now).cloned().collect();
                    if !added.is_empty() {
                        let _ = writeln!(out, "- **Новые права:** {}", list(&added));
                    }
                    if !gone.is_empty() {
                        let _ = writeln!(out, "- Права больше не нужны: {}", list(&gone));
                    }
                }
            }
            Some(Err(e)) => {
                let _ = writeln!(out, "- **Не прошла проверку:** {e}");
            }
        }
        let code = match r.checked_sub(1).map(|p| &entry.releases[p]) {
            Some(previous) => format!(
                "https://github.com/{}/compare/{}...{}",
                entry.repo, previous.commit, release.commit
            ),
            None => format!("https://github.com/{}/tree/{}", entry.repo, release.commit),
        };
        let _ = writeln!(out, "- Код: {code}\n");
    }
    for id in &diff.key_changed {
        let _ = writeln!(
            out,
            "**Внимание:** у `{id}` другой ключ издателя. Прежние версии подписаны старым и отзываются по sha256 в revoked.toml; установленные копии выключатся, плагин ставится заново.\n"
        );
    }
    for id in &diff.official_changed {
        let _ = writeln!(
            out,
            "**Внимание:** у `{id}` меняется пометка «от разработчиков Мостика».\n"
        );
    }
    for (title, list) in [("Отзывается", &diff.revoked), ("**Отзыв снимается**", &diff.unrevoked)]
    {
        for r in list {
            let what = match (&r.sha256, &r.publisher) {
                (Some(sha), _) => format!("модуль `{sha}`"),
                (_, Some(key)) => format!("ключ издателя `{key}`"),
                _ => continue,
            };
            let _ = writeln!(out, "{title}: {what}. Причина: {}\n", r.reason);
        }
    }
    for id in &diff.repo_changed {
        let _ = writeln!(out, "У `{id}` другой репозиторий: проверьте, что это тот же автор.\n");
    }
    for (id, tag, was, now) in &diff.mostik_changed {
        let version = |v: &Option<String>| v.clone().unwrap_or_else(|| "любой".into());
        let _ = writeln!(
            out,
            "**Внимание:** у `{id}` {tag} меняется наименьшая версия Мостика: была {}, стала {}.\n",
            version(was),
            version(now)
        );
    }
    if !errors.is_empty() {
        out.push_str("### Ошибки\n\n");
        for e in errors {
            let _ = writeln!(out, "- {e}");
        }
        out.push('\n');
    }
    out
}

/// `<module>\t<repo>\t<tag>\t<commit>` for passed new releases, for `gh attestation verify`.
pub fn attestations(head: &[Checks], diff: &Diff, work: &std::path::Path) -> String {
    let mut out = String::new();
    for &(e, r) in &diff.new_releases {
        let (entry, checks) = &head[e];
        if matches!(checks[r], Some(Ok(_))) {
            let release = &entry.releases[r];
            let path = crate::module::dir(work, entry, release).join(&entry.asset);
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}",
                path.display(),
                entry.repo,
                release.tag,
                release.commit
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{
        self,
        tests::{key, text},
    };

    fn entry(key: &str) -> Entry {
        entry::parse("org.example.hello.toml", &text(key)).unwrap()
    }

    #[test]
    fn new_and_removed() {
        let key = key();
        let head = entry(&key);
        let mut base = head.clone();
        base.releases.truncate(1);
        let diff = super::diff(std::slice::from_ref(&head), &[base.clone()], &[], &[]);
        assert_eq!(diff.new_releases, [(0, 1)]);
        assert!(diff.new_plugins.is_empty() && diff.errors.is_empty());

        // Nothing taken in leaves: its copies are found by it when it is withdrawn.
        let diff = super::diff(&[base.clone()], std::slice::from_ref(&head), &[], &[]);
        assert!(diff.errors[0].starts_with("org.example.hello v1.1.0: what was taken in stays"));

        let diff = super::diff(std::slice::from_ref(&head), &[], &[], &[]);
        assert_eq!(diff.new_plugins, ["org.example.hello"]);
        assert_eq!(diff.new_releases, [(0, 0), (0, 1)]);
        let gone = super::diff(&[], std::slice::from_ref(&head), &[], &[]);
        assert!(gone.errors[0].starts_with("org.example.hello: what was taken in stays"));

        // A release whose withdrawal is taken back is checked and attested again (both releases of the
        // sample have one module).
        let back = Revocation {
            sha256: Some(head.releases[0].sha256.clone()),
            publisher: None,
            reason: "x".into(),
        };
        let diff = super::diff(std::slice::from_ref(&head), std::slice::from_ref(&head), &[], &[back]);
        assert_eq!(diff.new_releases, [(0, 0), (0, 1)]);

        // A release needs another Mostik now: told.
        let mut needs = head.clone();
        needs.releases[0].mostik = Some("99.0.0".into());
        let diff = super::diff(&[needs], &[head], &[], &[]);
        assert_eq!(
            diff.mostik_changed,
            [("org.example.hello".into(), "v1.0.0".into(), None, Some("99.0.0".into()))]
        );
    }

    #[test]
    fn a_release_taken_in_stays() {
        let key = key();
        let base = entry(&key);
        let mut head = base.clone();
        head.releases[0].sha256 = "e".repeat(64);
        head.asset = "other.wasm".into();
        head.publisher = entry::tests::key();
        head.official = true;
        let revocation = Revocation {
            sha256: Some("c".repeat(64)),
            publisher: None,
            reason: "Bad".into(),
        };
        let diff = diff(&[head], &[base], &[], std::slice::from_ref(&revocation));
        assert_eq!(diff.errors.len(), 2);
        assert!(diff.errors[1].contains("v1.0.0"));
        assert_eq!(diff.key_changed, ["org.example.hello"]);
        assert_eq!(diff.official_changed, ["org.example.hello"]);
        assert_eq!(diff.unrevoked, [revocation]);
    }

    #[test]
    fn the_report_names_new_rights() {
        let key = key();
        let e = entry(&key);
        let checked = |permissions| Checked {
            size: 1,
            api: 4,
            minisig: String::new(),
            fingerprint: "ABCD".into(),
            ru: Default::default(),
            en: mostik_plugin_api::Manifest {
                name: "Hello".into(),
                permissions,
                ..Default::default()
            },
        };
        let head: Vec<Checks> = vec![(
            e.clone(),
            vec![
                Some(Ok(checked(vec![Permission::Commands, Permission::Notices]))),
                Some(Ok(checked(vec![Permission::Commands, Permission::ReadChats]))),
            ],
        )];
        let mut base = e;
        base.releases.truncate(1);
        let diff = diff(&[head[0].0.clone()], &[base], &[], &[]);
        let report = render(&head, &diff, &["plugins/x.toml: bad".into()]);
        assert!(report.contains("### org.example.hello 1.1.0\n"), "{report}");
        assert!(report.contains("**Новые права:** `read_chats`"), "{report}");
        assert!(report.contains("Права больше не нужны: `notices`"), "{report}");
        assert!(
            report.contains(&format!("compare/{0}...{0}", "a".repeat(40))),
            "{report}"
        );
        assert!(report.contains("### Ошибки\n\n- plugins/x.toml: bad"), "{report}");
        let lines = attestations(&head, &diff, std::path::Path::new("work"));
        assert_eq!(
            lines,
            format!(
                "work/modules/org.example.hello/1.1.0/hello.wasm\texample/mostik-plugin-hello\tv1.1.0\t{}\n",
                "a".repeat(40)
            )
        );
    }
}

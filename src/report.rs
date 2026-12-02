//! PR report for the reviewer: new plugins, versions, permissions and code links.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::process::Command;

use mostik_plugin_api::Permission;

use crate::entry::Entry;
use crate::module::Checked;

/// An entry with its release checks.
pub type Checks = (Entry, Vec<Result<Checked, String>>);

#[derive(Debug, Default, PartialEq)]
pub struct Diff {
    /// (entry, release) in `head` but not in `base`.
    pub new_releases: Vec<(usize, usize)>,
    pub new_plugins: Vec<String>,
    pub removed_plugins: Vec<String>,
    /// (ID, tag).
    pub removed_releases: Vec<(String, String)>,
    /// IDs with a changed publisher key.
    pub key_changed: Vec<String>,
    /// IDs with a changed repository.
    pub repo_changed: Vec<String>,
    pub errors: Vec<String>,
}

/// Entries of `plugins/` at git revision `base`.
pub fn base_entries(base: &str) -> Result<Vec<Entry>, String> {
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
    Ok(entries)
}

pub fn diff(head: &[Entry], base: &[Entry]) -> Diff {
    let mut diff = Diff::default();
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
                Some(_) => {}
            }
        }
        for o in &old.releases {
            if !entry.releases.iter().any(|r| r.tag == o.tag) {
                diff.removed_releases.push((entry.id.clone(), o.tag.clone()));
            }
        }
    }
    for old in base {
        if !head.iter().any(|h| h.id == old.id) {
            diff.removed_plugins.push(old.id.clone());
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
        && diff.removed_plugins.is_empty()
        && diff.removed_releases.is_empty()
        && diff.key_changed.is_empty()
        && diff.repo_changed.is_empty()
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
            Ok(c) => {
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
                let now = names(c.permissions());
                let _ = writeln!(out, "- Права: {}", list(&now));
                let previous = r.checked_sub(1).and_then(|p| checks[p].as_ref().ok());
                if let Some(previous) = previous {
                    let before = names(previous.permissions());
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
            Err(e) => {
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
            "**Внимание:** у `{id}` другой ключ издателя. Установленные копии обновятся из каталога, а из файла только модулем с новым ключом.\n"
        );
    }
    for id in &diff.repo_changed {
        let _ = writeln!(out, "У `{id}` другой репозиторий: проверьте, что это тот же автор.\n");
    }
    for (id, tag) in &diff.removed_releases {
        let _ = writeln!(out, "Из каталога убрана версия `{id}` {tag}.\n");
    }
    for id in &diff.removed_plugins {
        let _ = writeln!(out, "Из каталога убран плагин `{id}`.\n");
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
        if checks[r].is_ok() {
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
        let diff = diff(std::slice::from_ref(&head), &[base.clone()]);
        assert_eq!(diff.new_releases, [(0, 1)]);
        assert!(diff.new_plugins.is_empty() && diff.errors.is_empty());

        let diff = super::diff(&[base.clone()], std::slice::from_ref(&head));
        assert_eq!(
            diff.removed_releases,
            [("org.example.hello".to_string(), "v1.1.0".to_string())]
        );

        let diff = super::diff(std::slice::from_ref(&head), &[]);
        assert_eq!(diff.new_plugins, ["org.example.hello"]);
        assert_eq!(diff.new_releases, [(0, 0), (0, 1)]);
        assert_eq!(super::diff(&[], &[head]).removed_plugins, ["org.example.hello"]);
    }

    #[test]
    fn a_release_taken_in_stays() {
        let key = key();
        let base = entry(&key);
        let mut head = base.clone();
        head.releases[0].sha256 = "e".repeat(64);
        head.asset = "other.wasm".into();
        head.publisher = entry::tests::key();
        let diff = diff(&[head], &[base]);
        assert_eq!(diff.errors.len(), 2);
        assert!(diff.errors[1].contains("v1.0.0"));
        assert_eq!(diff.key_changed, ["org.example.hello"]);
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
                Ok(checked(vec![Permission::Commands, Permission::Notices])),
                Ok(checked(vec![Permission::Commands, Permission::ReadChats])),
            ],
        )];
        let mut base = e;
        base.releases.truncate(1);
        let diff = diff(&[head[0].0.clone()], &[base]);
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

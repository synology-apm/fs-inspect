//! `gen notices` and the check that the Python package's copies are the root's files, for the
//! license files the releases ship:
//!
//! - `THIRD-PARTY-NOTICES.txt`: every third-party crate the CLI, the C library and the Python
//!   binding link (normal dependencies, on every release target), its license expression, and
//!   the text of each license, made by cargo-about (`about.toml`) from the crates' own license
//!   files. It names crates without versions, so a version update leaves it current unless a
//!   crate or a license text changes;
//! - `crates/fs-inspect-py/LICENSE` and `crates/fs-inspect-py/THIRD-PARTY-NOTICES.txt`: copies
//!   of the root's `LICENSE` and notices, which the Python package's wheel and sdist ship
//!   (`license-files` in its `pyproject.toml` takes only paths inside the package's directory).
//!
//! `lint` and `test-fast` check only the copies; the release commit regenerates the notices
//! (docs/api-stability.md). `dist` puts `LICENSE` and the notices in each release archive.

use crate::support::{cargo, fail, need_tool, root, run, step};
use std::collections::{BTreeMap, BTreeSet};

/// The notices, relative to the root.
pub const NOTICES: &str = "THIRD-PARTY-NOTICES.txt";
/// The crates whose builds are released.
const SHIPPED: [&str; 3] = ["fs-inspect-cli", "fs-inspect-ffi", "fs-inspect-py"];
/// The copies the Python package ships (copy, original), relative to the root.
const COPIES: [(&str, &str); 2] =
    [("crates/fs-inspect-py/LICENSE", "LICENSE"), ("crates/fs-inspect-py/THIRD-PARTY-NOTICES.txt", NOTICES)];

/// The opening paragraph of the notices.
const HEADER: &str = "\
Third-party notices

fs-inspect (the fs-inspect CLI, the C library and the Python package synology-fs-inspect) is
licensed under the Apache License 2.0 (LICENSE). Its builds include the crates below, each
under its own license; the text of each license follows the list.

Made by `cargo xtask gen notices` from the crates' license files; do not edit.
";

/// What cargo-about found, merged over the shipped crates.
#[derive(Debug, Default, PartialEq, Eq)]
struct Found {
    /// Each crate's name and the license expressions of its versions.
    crates: BTreeMap<String, BTreeSet<String>>,
    /// Each license text (its name, SPDX id and text) and the crates under it.
    texts: BTreeMap<(String, String, String), BTreeSet<String>>,
}

impl Found {
    /// Adds cargo-about's JSON output for one crate.
    fn add(&mut self, json: &str) -> Result<(), String> {
        let v: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("cargo about's output: {e}"))?;
        let str_of = |v: &serde_json::Value, k: &str| v.get(k).and_then(serde_json::Value::as_str).map(str::to_owned);
        for c in v.get("crates").and_then(serde_json::Value::as_array).into_iter().flatten() {
            let pkg = c.get("package").ok_or("cargo about: a crate without its package")?;
            let name = str_of(pkg, "name").ok_or("cargo about: a crate without a name")?;
            let license = str_of(c, "license").ok_or_else(|| format!("cargo about: no license for {name}"))?;
            self.crates.entry(name).or_default().insert(license);
        }
        for l in v.get("licenses").and_then(serde_json::Value::as_array).into_iter().flatten() {
            let (Some(name), Some(id), Some(text)) = (str_of(l, "name"), str_of(l, "id"), str_of(l, "text")) else {
                return Err("cargo about: a license without its name, id or text".into());
            };
            let users = self.texts.entry((name, id, tidy(&text))).or_default();
            for u in l.get("used_by").and_then(serde_json::Value::as_array).into_iter().flatten() {
                users.extend(u.get("crate").and_then(|c| str_of(c, "name")));
            }
        }
        Ok(())
    }

    /// The notices' text.
    fn render(&self) -> String {
        let mut out = String::from(HEADER);
        out.push_str("\nCrates\n\n");
        let width = self.crates.keys().map(String::len).max().unwrap_or(0);
        for (name, licenses) in &self.crates {
            let licenses: Vec<&str> = licenses.iter().map(String::as_str).collect();
            out.push_str(&format!("  {name:width$}  {}\n", licenses.join("; ")));
        }
        // By license, then by the first crate under each text.
        let mut texts: Vec<_> = self.texts.iter().filter(|(_, users)| !users.is_empty()).collect();
        texts.sort_by(|((an, ai, at), au), ((bn, bi, bt), bu)| (an, ai, au.first(), at).cmp(&(bn, bi, bu.first(), bt)));
        for ((name, id, text), users) in texts {
            out.push_str(&format!("\n{}\n\n{name} ({id})\n\n", "=".repeat(80)));
            out.push_str(&wrap("Used by: ", &users.iter().map(String::as_str).collect::<Vec<_>>().join(", ")));
            out.push_str(&format!("\n{text}\n"));
        }
        out
    }
}

/// `text` with LF line endings, no trailing spaces and no blank lines around it.
fn tidy(text: &str) -> String {
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    let start = lines.iter().position(|l| !l.is_empty()).unwrap_or(lines.len());
    let end = lines.iter().rposition(|l| !l.is_empty()).map_or(start, |e| e + 1);
    lines[start..end].join("\n")
}

/// `prefix` and `items`, wrapped at 100 columns at the spaces after commas.
fn wrap(prefix: &str, items: &str) -> String {
    let mut out = String::new();
    let mut line = prefix.to_owned();
    for word in items.split(' ') {
        if line.len() + 1 + word.len() > 100 && line.len() > prefix.len() {
            out.push_str(line.trim_end());
            out.push('\n');
            line = " ".repeat(prefix.len());
        } else if line.len() > prefix.len() {
            line.push(' ');
        }
        line.push_str(word);
    }
    out.push_str(&line);
    out.push('\n');
    out
}

/// What cargo-about makes of the shipped crates now.
fn generate() -> Result<String, String> {
    if !need_tool("cargo-about") {
        return Err("cargo-about is needed".into());
    }
    // cargo-about reads the license files of the crates of every target `about.toml` names,
    // offline: fetch them first (a build fetches only the host's).
    let mut fetch = cargo();
    fetch.args(["fetch", "--locked", "--quiet"]);
    if !run("fetch the dependencies of every target", fetch) {
        return Err("cargo fetch failed".into());
    }
    // Its output goes to a file: on Windows it refuses to write to a pipe.
    let out = tempfile::tempdir().map_err(|e| format!("a scratch directory: {e}"))?;
    let mut found = Found::default();
    for krate in SHIPPED {
        let json = out.path().join(format!("{krate}.json"));
        let mut c = cargo();
        c.args(["about", "generate", "--format", "json", "--locked", "--offline", "--fail", "-c", "about.toml", "-m"])
            .arg(format!("crates/{krate}/Cargo.toml"))
            .arg("-o")
            .arg(&json);
        if !run(&format!("licenses of {krate}'s dependencies (cargo about)"), c) {
            return Err(format!("cargo about failed for {krate}"));
        }
        found.add(&std::fs::read_to_string(&json).map_err(|e| format!("{}: {e}", json.display()))?)?;
    }
    Ok(found.render())
}

/// The text of `path` (relative to the root), LF line endings.
fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(root().join(path)).map(|t| t.replace("\r\n", "\n")).map_err(|e| format!("{path}: {e}"))
}

fn write_file(path: &str, text: &str) -> bool {
    match std::fs::write(root().join(path), text) {
        Ok(()) => {
            eprintln!("wrote {path}");
            true
        }
        Err(e) => fail(format!("{path}: {e}")),
    }
}

/// `gen notices`: the notices, then the Python package's copies.
pub fn write() -> bool {
    let notices = match generate() {
        Ok(n) => n,
        Err(e) => return fail(e),
    };
    write_file(NOTICES, &notices)
        && COPIES.iter().all(|(copy, original)| match read(original) {
            Ok(text) => write_file(copy, &text),
            Err(e) => fail(e),
        })
}

/// Whether the Python package's copies are the root's files.
pub fn copies_current() -> bool {
    step("the Python package's copies of LICENSE and THIRD-PARTY-NOTICES.txt");
    COPIES.iter().all(|(copy, original)| match (read(copy), read(original)) {
        (Ok(c), Ok(o)) if c == o => true,
        (Ok(_), Ok(_)) => crate::generate::stale(copy, "notices"),
        (Err(e), _) | (_, Err(e)) => fail(e),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// cargo-about's JSON for one crate, as it writes it (the fields read here, and others).
    const ONE: &str = r#"{
      "overview": [],
      "crates": [
        {"package": {"name": "zeta", "version": "1.0.0", "authors": []}, "license": "MIT"},
        {"package": {"name": "alpha", "version": "2.1.0"}, "license": "MIT OR Apache-2.0"}
      ],
      "licenses": [
        {"name": "MIT License", "id": "MIT", "first_of_kind": true, "source_path": "x",
         "text": "\r\nCopyright zeta  \r\n\r\nPermission is granted.\r\n\r\n",
         "used_by": [{"crate": {"name": "zeta", "version": "1.0.0"}, "path": null}]},
        {"name": "Apache License 2.0", "id": "Apache-2.0", "first_of_kind": true,
         "text": "Apache text\n",
         "used_by": [{"crate": {"name": "alpha", "version": "2.1.0"}}]}
      ]
    }"#;

    /// The same crates at other versions from another shipped crate (alpha with another license,
    /// zeta with its text as plain LF), and beta with a text of its own.
    const TWO: &str = r#"{
      "crates": [
        {"package": {"name": "zeta", "version": "1.1.0"}, "license": "MIT"},
        {"package": {"name": "beta", "version": "0.1.0"}, "license": "MIT"},
        {"package": {"name": "alpha", "version": "3.0.0"}, "license": "Apache-2.0"}
      ],
      "licenses": [
        {"name": "MIT License", "id": "MIT", "text": "Copyright zeta\n\nPermission is granted.\n",
         "used_by": [{"crate": {"name": "zeta", "version": "1.1.0"}}]},
        {"name": "MIT License", "id": "MIT", "text": "Copyright beta\nPermission is granted.",
         "used_by": [{"crate": {"name": "beta", "version": "0.1.0"}}]}
      ]
    }"#;

    #[test]
    fn crates_are_merged_without_versions_and_texts_kept_once() {
        let mut f = Found::default();
        f.add(ONE).unwrap();
        f.add(TWO).unwrap();
        assert_eq!(f.crates.keys().collect::<Vec<_>>(), ["alpha", "beta", "zeta"]);
        assert_eq!(f.crates["alpha"].iter().collect::<Vec<_>>(), ["Apache-2.0", "MIT OR Apache-2.0"]);
        // Line endings, trailing spaces and blank lines around a text are tidied, so zeta's two
        // versions share one text; texts that still differ are kept apart, each with its crates.
        assert_eq!(f.texts.len(), 3);
        let mit = |text: &str| f.texts[&("MIT License".into(), "MIT".into(), text.into())].iter().collect::<Vec<_>>();
        assert_eq!(mit("Copyright zeta\n\nPermission is granted."), ["zeta"]);
        assert_eq!(mit("Copyright beta\nPermission is granted."), ["beta"]);
    }

    #[test]
    fn the_notices_list_crates_then_texts_by_license() {
        let mut f = Found::default();
        f.add(ONE).unwrap();
        let text = f.render();
        assert!(text.starts_with(HEADER));
        let crates = text.find("\nCrates\n\n  alpha  MIT OR Apache-2.0\n  zeta   MIT\n").unwrap();
        let apache = text.find("Apache License 2.0 (Apache-2.0)\n\nUsed by: alpha\n\nApache text\n").unwrap();
        let mit =
            text.find("MIT License (MIT)\n\nUsed by: zeta\n\nCopyright zeta\n\nPermission is granted.\n").unwrap();
        assert!(crates < apache && apache < mit);
        assert!(!text.contains('\r') && !text.lines().any(|l| l.ends_with(' ')));
        // The shipped crates' outputs give the same text in either order.
        let (mut ab, mut ba) = (Found::default(), Found::default());
        ab.add(ONE).unwrap();
        ab.add(TWO).unwrap();
        ba.add(TWO).unwrap();
        ba.add(ONE).unwrap();
        assert_eq!(ab.render(), ba.render());
    }

    #[test]
    fn long_lists_wrap_under_their_prefix() {
        let items: Vec<String> = (0..30).map(|i| format!("crate-{i:02}")).collect();
        let text = wrap("Used by: ", &items.join(", "));
        assert!(text.lines().count() > 1);
        assert!(text.lines().all(|l| l.len() <= 100));
        assert!(text.lines().skip(1).all(|l| l.starts_with("         c")));
        assert_eq!(text.split_whitespace().filter(|w| w.starts_with("crate-")).count(), 30);
    }

    #[test]
    fn output_without_a_license_name_fails() {
        let bad = r#"{"crates": [], "licenses": [{"id": "MIT", "text": "t", "used_by": []}]}"#;
        assert!(Found::default().add(bad).is_err());
        assert!(Found::default().add("not json").is_err());
        let no_license = r#"{"crates": [{"package": {"name": "a"}}], "licenses": []}"#;
        assert_eq!(Found::default().add(no_license).unwrap_err(), "cargo about: no license for a");
    }

    /// about.toml's targets are the release's (release.yml's matrices).
    #[test]
    fn about_reads_the_release_targets() {
        let doc: toml::Table = std::fs::read_to_string(root().join("about.toml")).unwrap().parse().unwrap();
        let targets: BTreeSet<&str> = doc["targets"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        let release = std::fs::read_to_string(root().join(".github/workflows/release.yml")).unwrap();
        let released: BTreeSet<&str> =
            release.lines().filter_map(|l| l.split_once("{ target: ")?.1.split(',').next()).collect();
        assert!(!released.is_empty());
        assert_eq!(targets, released);
    }

    /// about.toml accepts what deny.toml allows: one list of licenses for both tools.
    #[test]
    fn about_accepts_the_licenses_deny_allows() {
        let list = |file: &str, table: Option<&str>, key: &str| -> BTreeSet<String> {
            let doc: toml::Table = std::fs::read_to_string(root().join(file)).unwrap().parse().unwrap();
            let t = table.map_or(&doc, |t| doc[t].as_table().unwrap());
            t[key].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect()
        };
        assert_eq!(list("about.toml", None, "accepted"), list("deny.toml", Some("licenses"), "allow"));
    }
}

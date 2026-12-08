//! `act [--job NAME]... [--rebuild]`: the workflow jobs a Linux runner runs, under `act` in
//! Docker (<https://github.com/nektos/act>), one at a time:
//!
//! - `lint`, `deps`, the Linux leg of `tests` and the Linux legs of `python`: ci.yml's, run when
//!   `--job` (`-j`) names none;
//! - `build`: release.yml's, only when named, its leg for the host's Linux target, after the
//!   jobs it needs (`verified` cannot query GitHub under act, so `ci` runs ci.yml's Linux jobs
//!   through `workflow_call`). It runs from a copy of release.yml in `target/act/` whose two
//!   manylinux containers are this crate's `act/manylinux.Dockerfile` build of them, tagged
//!   locally (`fs-inspect-act-manylinux_2_28_<arch>`): the upstream image with Node added.
//!
//! Never the macOS and Windows legs (`cargo xtask test --job tests` on those machines is the
//! same thing: every job only calls the xtask), nor a job that publishes.
//!
//! Nothing is fetched from GitHub but what act has not cached yet (`--action-offline-mode`: the
//! pinned actions are cloned once, into `~/.cache/act`). act copies this checkout into the
//! container as the workspace and skips the workflow's `actions/checkout` of it.
//!
//! The images are built from this crate's `act/` when missing (or with `--rebuild`).

use crate::support::{fail, parse, root, run, usage_error};
use std::process::{Command, Stdio};

/// The runner image's tag.
const IMAGE: &str = "fs-inspect-act-runner:latest";
/// The manylinux image release.yml's `build` names, without its `_<arch>`.
const MANYLINUX: &str = "quay.io/pypa/manylinux_2_28";
/// The local build of [`MANYLINUX`] act runs `build` in, without its `_<arch>`.
const LOCAL_MANYLINUX: &str = "fs-inspect-act-manylinux_2_28";
/// The architectures of release.yml's manylinux containers.
const MANYLINUX_ARCHS: [&str; 2] = ["x86_64", "aarch64"];

/// Each job `--job` can name and its workflow.
const JOBS: [(&str, &str); 5] =
    [("lint", "ci.yml"), ("deps", "ci.yml"), ("tests", "ci.yml"), ("python", "ci.yml"), ("build", "release.yml")];

/// The jobs run when `--job` names none: ci.yml's (`build` runs them again before its own).
const DEFAULT: [&str; 4] = ["lint", "deps", "tests", "python"];

pub fn run_act(args: &[String]) -> bool {
    let a = parse(args, &["--rebuild"], &["--job", "-j"], 0);
    let named = a.values(&["--job", "-j"]);
    if let Some(bad) = named.iter().find(|j| workflow_of(j).is_none()) {
        let all: Vec<&str> = JOBS.iter().map(|(j, _)| *j).collect();
        usage_error(format!("unknown job '{bad}' (one of {})", all.join(", ")));
    }
    for (tool, how) in [("docker", "Docker"), ("act", "act (https://github.com/nektos/act)")] {
        if !Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success()) {
            return fail(format!("{tool} not found; install {how}"));
        }
    }
    let jobs: Vec<&str> = if named.is_empty() { DEFAULT.to_vec() } else { named };
    let act_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/act");
    let rebuild = a.flag("--rebuild");
    if !image(IMAGE, &format!("{act_dir}/Dockerfile"), rebuild) {
        return false;
    }
    if jobs.contains(&"build") && !manylinux_image(std::env::consts::ARCH, rebuild) {
        return false;
    }
    let scratch = root().join("target/act");
    // release.yml with its manylinux containers the local builds.
    let release = scratch.join("release.yml");
    if jobs.contains(&"build") {
        let text = match std::fs::read_to_string(root().join(".github/workflows/release.yml")) {
            Ok(t) => t,
            Err(e) => return fail(format!(".github/workflows/release.yml: {e}")),
        };
        let local = match with_local_manylinux(&text) {
            Ok(t) => t,
            Err(e) => return fail(e),
        };
        if let Err(e) = std::fs::create_dir_all(&scratch).and_then(|()| std::fs::write(&release, local)) {
            return fail(format!("{}: {e}", release.display()));
        }
    }
    // An empty config home: the user's actrc may map ubuntu-latest to an image without Rust.
    let config = scratch.join("config");
    if let Err(e) = std::fs::create_dir_all(&config) {
        return fail(format!("{}: {e}", config.display()));
    }
    // As on GitHub, release.yml's run is a push of the version's tag (`github.ref`).
    let tag = format!("v{}", env!("CARGO_PKG_VERSION"));
    let event = scratch.join("tag-event.json");
    if let Err(e) = std::fs::write(&event, format!("{{\"ref\": \"refs/tags/{tag}\"}}\n")) {
        return fail(format!("{}: {e}", event.display()));
    }
    // A free port for act's artifact server: its default one may be another act's.
    let port = match std::net::TcpListener::bind(("0.0.0.0", 0)).and_then(|l| l.local_addr()) {
        Ok(addr) => addr.port().to_string(),
        Err(e) => return fail(format!("no free port for act's artifact server: {e}")),
    };
    let target = linux_target(std::env::consts::ARCH);
    for job in &jobs {
        let workflow = workflow_of(job).unwrap_or("ci.yml");
        let path = if *job == "build" { release.clone() } else { root().join(".github/workflows").join(workflow) };
        let mut c = Command::new("act");
        c.env("XDG_CONFIG_HOME", &config).arg("push").arg("-W").arg(&path).args(["-j", job]);
        if *job == "build" {
            c.arg("-e")
                .arg(&event)
                .args(["--matrix", &format!("target:{target}")])
                // The aarch64 leg runs on ubuntu-24.04-arm: a filter naming ubuntu-latest alone
                // would drop it.
                .args(["--matrix", "os:ubuntu-24.04-arm"]);
        }
        // `os` keeps ci.yml's matrices to Linux.
        c.args(["--matrix", "os:ubuntu-latest"])
            .args(["-P", &format!("ubuntu-latest={IMAGE}"), "-P", &format!("ubuntu-24.04-arm={IMAGE}")])
            .args(["--pull=false", "--rm", "--concurrent-jobs", "1"])
            .arg("--action-offline-mode")
            .arg("--artifact-server-path")
            .arg(scratch.join("artifacts"))
            .args(["--artifact-server-port", &port])
            .arg("-C")
            .arg(root());
        if !run(&format!("{workflow} job {job} (act)"), c) {
            return false;
        }
    }
    true
}

/// The workflow of a job `--job` can name.
fn workflow_of(job: &str) -> Option<&'static str> {
    JOBS.iter().find(|(j, _)| *j == job).map(|(_, w)| *w)
}

/// `text` (release.yml) with each manylinux container, `{MANYLINUX}_<arch>`, the local build
/// `{LOCAL_MANYLINUX}_<arch>`; an error unless each is named exactly once.
fn with_local_manylinux(text: &str) -> Result<String, String> {
    let mut out = text.to_string();
    for arch in MANYLINUX_ARCHS {
        let upstream = format!("container: {MANYLINUX}_{arch} ");
        let n = out.matches(&upstream).count();
        if n != 1 {
            return Err(format!("release.yml names `{upstream}` {n} times, not once"));
        }
        out = out.replace(&upstream, &format!("container: {LOCAL_MANYLINUX}_{arch} "));
    }
    Ok(out)
}

/// The local manylinux image of `arch` (`{LOCAL_MANYLINUX}_<arch>`), built from
/// `act/manylinux.Dockerfile` when missing or on `--rebuild`, from the upstream image pulled
/// first.
fn manylinux_image(arch: &str, rebuild: bool) -> bool {
    let tag = format!("{LOCAL_MANYLINUX}_{arch}");
    if !rebuild && has_image(&tag) {
        return true;
    }
    let upstream = format!("{MANYLINUX}_{arch}");
    let mut pull = Command::new("docker");
    pull.args(["pull", &upstream]);
    if !run(&format!("upstream image {upstream}"), pull) {
        return false;
    }
    let mut c = Command::new("docker");
    c.args(["build", "-t", &tag, "-f", concat!(env!("CARGO_MANIFEST_DIR"), "/act/manylinux.Dockerfile")])
        .args(["--build-arg", &format!("BASE={upstream}"), "--build-arg", &format!("RUNNER={IMAGE}")])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/act"));
    run(&format!("act image {tag}"), c)
}

/// Whether Docker has image `tag`.
fn has_image(tag: &str) -> bool {
    Command::new("docker")
        .args(["image", "inspect", tag])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Docker image `tag`, built from `dockerfile` when missing or on `--rebuild`.
fn image(tag: &str, dockerfile: &str, rebuild: bool) -> bool {
    if has_image(tag) && !rebuild {
        return true;
    }
    let mut c = Command::new("docker");
    c.args(["build", "-t", tag, "-f", dockerfile]);
    c.arg(concat!(env!("CARGO_MANIFEST_DIR"), "/act"));
    run(&format!("act image {tag}"), c)
}

/// release.yml's Linux target for a host CPU (`std::env::consts::ARCH`): Docker runs the
/// host's architecture.
fn linux_target(arch: &str) -> &'static str {
    if arch == "aarch64" { "aarch64-unknown-linux-gnu" } else { "x86_64-unknown-linux-gnu" }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_picks_its_linux_leg() {
        assert_eq!(linux_target("aarch64"), "aarch64-unknown-linux-gnu");
        assert_eq!(linux_target("x86_64"), "x86_64-unknown-linux-gnu");
    }

    /// Each job `--job` names is a job of its workflow; every job of ci.yml but the aggregating
    /// `test` and the Windows-only `i686` is one of them; the default ones are among them.
    #[test]
    fn the_jobs_are_the_workflows_linux_jobs() {
        let text = |workflow: &str| {
            std::fs::read_to_string(root().join(".github/workflows").join(workflow)).unwrap().replace("\r\n", "\n")
        };
        for (job, workflow) in JOBS {
            assert!(text(workflow).contains(&format!("\n  {job}:\n")), "{workflow} has no job {job}");
        }
        let ci = text("ci.yml");
        let ci_jobs = ci
            .lines()
            .skip_while(|l| *l != "jobs:")
            .filter_map(|l| l.strip_prefix("  ")?.strip_suffix(':'))
            .filter(|j| !j.starts_with(' ') && !j.contains(' '));
        for job in ci_jobs {
            assert!(
                ["test", "i686"].contains(&job) || JOBS.contains(&(job, "ci.yml")),
                "ci.yml's job {job} is not in JOBS"
            );
        }
        for job in DEFAULT {
            assert!(workflow_of(job).is_some(), "{job}");
        }
    }

    /// `build`'s Linux legs, which act runs, are the targets `linux_target` picks, each in the
    /// local build of the manylinux image of its architecture in act's copy of release.yml.
    #[test]
    fn act_builds_each_linux_target_in_its_local_manylinux_image() {
        let release = std::fs::read_to_string(root().join(".github/workflows/release.yml")).unwrap();
        let local = with_local_manylinux(&release).unwrap();
        for arch in MANYLINUX_ARCHS {
            let leg = format!("target: {}, ", linux_target(arch));
            let line = local.lines().find(|l| l.contains(&leg)).unwrap_or_else(|| panic!("no leg {leg}"));
            assert!(line.contains(&format!("container: {LOCAL_MANYLINUX}_{arch} ")), "{line}");
        }
        let changed = release.lines().zip(local.lines()).filter(|(a, b)| a != b).count();
        assert_eq!((changed, release.lines().count()), (2, local.lines().count()));
    }

    /// A container named twice, or not at all, is an error.
    #[test]
    fn a_manylinux_container_not_named_once_is_an_error() {
        let one = format!("container: {MANYLINUX}_x86_64 }}\ncontainer: {MANYLINUX}_aarch64 }}\n");
        assert!(with_local_manylinux(&one).is_ok());
        assert!(with_local_manylinux(&one.replace("aarch64", "x86_64")).is_err());
        assert!(with_local_manylinux("").is_err());
    }
}

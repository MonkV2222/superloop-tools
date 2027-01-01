//! Staged host protocol. The same dispatch owns the namespace and clearance record.

use super::super::launcher::{self, Client, Environment, HostView, Proof};
use lane_lifecycle::{Config, Prepared};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
enum Operation<'a> {
    Start,
    Resume(&'a str),
    Version,
    Status,
}

enum Route {
    Direct,
}

struct Plan<'a> {
    operation: Operation<'a>,
    route: Route,
    checkout: &'a Path,
    home: &'a Path,
    run: &'a Path,
}

fn isolated(command: &mut Environment<'_>, home: &Path, run: &Path) -> Result<(), String> {
    let descriptor = super::super::agy::open_run_dir(run).map_err(|_| "codex-view-run")?;
    for name in ["codex-runtime", "codex-tmp"] {
        let _dir = super::super::agy::ensure_subdir_0700(&descriptor, name)
            .map_err(|_| "codex-view-scratch")?;
    }
    command
        .env("HOME", home)
        .env("CODEX_HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .env("XDG_RUNTIME_DIR", run.join("codex-runtime"))
        .env("TMPDIR", run.join("codex-tmp"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    Ok(())
}

fn version_environment(command: &mut Environment<'_>, _: &Path, run: &Path) -> Result<(), String> {
    isolated(command, &run.join("codex-tmp"), run)
}

fn endpoint(path: &Path) -> Result<(), String> {
    let source = path.canonicalize().map_err(|_| "codex-view-path-missing")?;
    if source.as_os_str() != path.as_os_str() {
        return Err("codex-view-path-alias".into());
    }
    Ok(())
}

fn account_client(home: &Path) -> Result<PathBuf, String> {
    let owner = crate::caller_home().map_err(|_| "codex-view-account")?;
    let selected = home.canonicalize().map_err(|_| "codex-view-home")?;
    crate::signin_home::host_client_mode(&selected)?;
    let names = super::loop_places(&owner, None, &selected);
    let name = names.0.as_deref().ok_or("codex-view-registration")?;
    if selected != crate::signin_home::lane_home(&owner, name) {
        return Err("codex-view-client-mismatch".into());
    }
    Ok(selected)
}

fn standalone(work: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    let checked = launcher::physical(work).map_err(|_| "codex-view-checkout-link")?;
    endpoint(work)?;
    let git = work.join(".git");
    let store = launcher::physical(&git).map_err(|_| "codex-view-git-directory")?;
    if !store.metadata().is_ok_and(|meta| meta.is_dir()) {
        return Err("codex-view-linked-worktree: .git must be a directory".into());
    }
    for leaf in [
        "commondir",
        "objects/info/alternates",
        "objects/info/http-alternates",
    ] {
        match git.join(leaf).symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(format!("codex-view-shared-store: .git/{leaf}")),
        }
    }
    for leaf in ["objects", "refs"] {
        let child = launcher::physical(&git.join(leaf)).map_err(|_| "codex-view-git-link")?;
        if !child.metadata().is_ok_and(|meta| meta.is_dir()) {
            return Err("codex-view-git-type".into());
        }
    }
    let metadata = checked.metadata().map_err(|_| "codex-view-checkout-stat")?;
    if metadata.dev() != store.metadata().map_err(|_| "codex-view-git-stat")?.dev() {
        return Err("codex-view-git-device".into());
    }
    let mounts =
        std::fs::read_to_string("/proc/self/mountinfo").map_err(|_| "codex-view-mounts")?;
    for row in mounts.lines() {
        let field = row
            .split_ascii_whitespace()
            .nth(4)
            .ok_or("codex-view-mounts")?;
        let location = field
            .replace(r"\040", " ")
            .replace(r"\011", "\t")
            .replace(r"\012", "\n")
            .replace(r"\134", "\\");
        if Path::new(&location).starts_with(work) {
            return Err("codex-view-submount".into());
        }
    }
    Ok(())
}

fn writable_override(paths: &[PathBuf]) -> Result<String, String> {
    let value = toml::Value::try_from(paths).map_err(|_| "codex-view-roots")?;
    Ok(format!("sandbox_workspace_write.writable_roots={value}"))
}

impl Plan<'_> {
    fn roots(&self) -> Vec<PathBuf> {
        match self.operation {
            Operation::Version | Operation::Status => Vec::new(),
            Operation::Start | Operation::Resume(_) => vec![
                self.checkout.to_owned(),
                self.checkout.join(".git"),
                self.run.join("codex-runtime"),
                self.run.join("codex-tmp"),
            ],
        }
    }

    fn launch(&self, projection: Option<&[u8]>) -> Result<(Prepared, Proof), String> {
        let output = self.run.join("last-message.txt");
        let environment: fn(&mut Environment<'_>, &Path, &Path) -> Result<(), String> =
            match self.operation {
                Operation::Version => version_environment,
                _ => match self.route {
                    Route::Direct => isolated,
                },
            };
        let view = HostView {
            client: Client::Codex,
            projection,
            home: self.home,
            cwd: self.checkout,
            run: self.run,
            settings: match self.operation {
                Operation::Version => self.run,
                Operation::Status => self.home,
                _ => &output,
            },
            environment,
        };
        let (mut client, proof) = launcher::launch(&view).map_err(|error| named(&error))?;
        match self.operation {
            Operation::Version => {
                client.arg("--version");
            }
            Operation::Status => {
                client.args(["login", "status"]);
            }
            Operation::Start | Operation::Resume(_) => {
                let roots = writable_override(&self.roots())?;
                // Session preparation trusts lane paths in the shared client home.
                client.args(["-c", "projects={}"]);
                client.arg("-c").arg(roots);
            }
        }
        Ok((client, proof))
    }
}

fn named(error: &str) -> String {
    error.replacen("agy-view-unavailable", "codex-view-unavailable", 1)
}

pub(super) fn turn(
    config: &Config,
    run: &Path,
    home: &Path,
    projection: Option<&[u8]>,
) -> Result<(Prepared, Proof), String> {
    if !matches!(
        config.sandbox().to_str(),
        Some("workspace-write" | "read-only")
    ) {
        return Err("codex-view-sandbox: select workspace-write or read-only".into());
    }
    let checkout = std::path::absolute(config.workdir()).map_err(|_| "codex-view-workdir")?;
    standalone(&checkout)?;
    endpoint(run)?;
    let selected = account_client(home)?;
    let home = selected.as_path();
    let owner = crate::caller_home().map_err(|_| "codex-view-account")?;
    let runs = run.parent().ok_or("codex-view-runs")?;
    let places = super::loop_places(&owner, Some(runs), home);
    let name = places.0.as_deref().ok_or("codex-view-registration")?;
    if crate::signin_home::lane_home(&owner, name) != home {
        return Err("codex-view-client-mismatch".into());
    }
    super::classify(&owner, home, &places, &checkout)
        .map_err(|reason| reason.replace("bound-roots-config-", "codex-view-checkout-"))?;
    let operation = config.session().map_or(Operation::Start, Operation::Resume);
    let plan = Plan {
        operation,
        route: Route::Direct,
        checkout: &checkout,
        home,
        run,
    };
    // A same-step retry has no archive boundary to retire the previous output.
    let directory = super::super::agy::open_run_dir(run).map_err(|_| "codex-view-run")?;
    match nix::unistd::unlinkat(
        &directory,
        "last-message.txt",
        nix::unistd::UnlinkatFlags::NoRemoveDir,
    ) {
        Ok(()) | Err(nix::errno::Errno::ENOENT) => {}
        Err(_) => return Err("codex-view-retry-output".into()),
    }
    let (mut client, proof) = plan.launch(projection)?;
    super::record_bound_roots(config, run, home, Some(plan.roots()))?;
    client.args(["exec", "--json", "--skip-git-repo-check"]);
    if !config.client_offer() {
        client.args(["-c", "features.apps=false"]);
    }
    client
        .arg("-C")
        .arg(&checkout)
        .arg("-s")
        .arg(config.sandbox())
        .arg("-o")
        .arg(run.join("last-message.txt"));
    if let Some(model) = config.model() {
        client.arg("-m").arg(model);
    }
    if let Some(effort) = config.effort() {
        client.arg("--effort").arg(effort);
    }
    if let Operation::Resume(session) = operation {
        client.arg("resume").arg(session);
    }
    client.arg("-");
    Ok((client, proof))
}

pub(super) fn confirm(proof: Proof) -> Result<(), String> {
    proof.confirm().map_err(|error| named(&error))
}

pub(super) fn probe(status: bool) -> Result<(), String> {
    if cfg!(target_os = "macos") {
        return Err(
            "codex-view-unavailable: isolated host views require Linux namespace mounts".into(),
        );
    }
    let home = std::env::var_os("CODEX_HOME")
        .map(PathBuf::from)
        .ok_or("codex-view-home")?;
    let home = account_client(&home)?;
    let scratch = tempfile::Builder::new()
        .prefix("vendor-probe-")
        .tempdir()
        .map_err(|_| "codex-view-scratch")?;
    let cwd = scratch.path().join("probe");
    let run = scratch.path().join("run");
    for folder in [&cwd, &run] {
        std::fs::create_dir(folder).map_err(|_| "codex-view-scratch")?;
    }
    let plan = Plan {
        operation: if status {
            Operation::Status
        } else {
            Operation::Version
        },
        route: Route::Direct,
        checkout: &cwd,
        home: &home,
        run: &run,
    };
    let selector = launcher::codex()?;
    if !selector.view_only() {
        return Err("codex-view-selector".into());
    }
    let admission = if status {
        crate::credential::admit_host_access(&home, 0).map_err(|error| error.line())?
    } else {
        None
    };
    let projection = admission.as_ref().map(|item| item.projection.as_slice());
    let (command, proof) = plan.launch(projection)?;
    let mut child = launcher::silent_probe(command).map_err(|_| "codex-view-probe-spawn")?;
    let answer = confirm(proof);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while answer.is_ok() && std::time::Instant::now() < deadline {
        if let Ok(Some(exit)) = child.try_wait() {
            return if exit.success() {
                Ok(())
            } else {
                Err("codex-view-probe-exit".into())
            };
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let group = nix::unistd::Pid::from_raw(child.id().cast_signed());
    let _stopped = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
    let _kill = child.kill();
    let _wait = child.wait();
    answer?;
    Err("codex-view-probe-timeout".into())
}

#[cfg(test)]
mod tests {
    use std::fs;

    /// # Panics
    /// Panics if a probe acquires checkout grants or a continuation appends a project.
    /// ´test:unit:codex-view-operation-returns´
    #[test]
    fn codex_view_operation_returns() {
        use super::{Operation, Plan, Route};
        use std::path::Path;

        let mut plan = Plan {
            operation: Operation::Start,
            route: Route::Direct,
            checkout: Path::new("/work/selected"),
            home: Path::new("/home/example/client"),
            run: Path::new("/evidence/one"),
        };
        let dispatch = plan.roots();
        assert_eq!(dispatch.len(), 4);
        assert!(!dispatch.iter().any(|root| root.starts_with(plan.home)));
        plan.operation = Operation::Resume("fictional");
        assert_eq!(dispatch, plan.roots());
        for operation in [Operation::Version, Operation::Status] {
            plan.operation = operation;
            assert_eq!(plan.roots(), Vec::<std::path::PathBuf>::new());
        }
    }

    /// # Panics
    /// Panics if a linked checkout or shared Git store reaches the view.
    /// ´test:unit:codex-view-standalone-checkout´
    #[test]
    fn codex_view_standalone_checkout() {
        let temp = tempfile::tempdir().expect("private fixture");
        let work = temp.path().join("clone");
        let git = work.join(".git");
        fs::create_dir(&work).expect("checkout");
        fs::write(&git, "gitdir: ../shared").expect("linked worktree");
        assert!(
            super::standalone(&work)
                .expect_err("git file")
                .contains(".git")
        );
        fs::remove_file(&git).expect("release file");
        fs::create_dir_all(git.join("objects/info")).expect("objects");
        fs::create_dir(git.join("refs")).expect("refs");
        super::standalone(&work).expect("standalone checkout");
        let alias = temp.path().join("alias");
        std::os::unix::fs::symlink(&work, &alias).expect("symlink");
        assert!(super::standalone(&alias).is_err());
        fs::write(git.join("objects/info/alternates"), "../other").expect("alternate");
        assert!(
            super::standalone(&work)
                .expect_err("alternate")
                .contains("alternates")
        );
    }

    /// # Panics
    /// Panics if the vendor argument changes the number or text of roots.
    /// ´test:unit:codex-view-toml-grants-round-trip´
    #[test]
    fn codex_view_toml_grants_round_trip() {
        let roots = [std::path::PathBuf::from("/checkout/'a\"b\\c")];
        let word = super::writable_override(&roots).expect("override");
        let parsed: toml::Value = toml::from_str(&word).expect("vendor syntax");
        assert_eq!(
            parsed["sandbox_workspace_write"]["writable_roots"][0].as_str(),
            roots[0].to_str()
        );
    }
}

//! Both custody binaries must reject valid operations before opening their inputs.
use nix::sys::{signal::killpg, stat::Mode};
use nix::unistd::{Pid, mkfifo};
use std::io::{Read as _, Seek as _};
use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub fn check(command: &mut Command, program: &str, input_flag: &str) {
    let home = tempfile::tempdir().expect("private home");
    let root = home.path();
    let input = root.join("SENSITIVE_SENTINEL");
    // No writer. A blocking input open would hang until the parent intervenes.
    mkfifo(&input, Mode::S_IRUSR).expect("input FIFO");
    let stdout = tempfile::tempfile_in(root).expect("anonymous stdout");
    let mut stderr = tempfile::tempfile_in(root).expect("anonymous stderr");
    let mut child = command
        .arg(input_flag)
        .arg(&input)
        .env_clear()
        .env("HOME", root)
        .env("PATH", root)
        .env("TMPDIR", root)
        .current_dir(root)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(stdout.try_clone().unwrap())
        .stderr(stderr.try_clone().unwrap())
        .spawn()
        .expect("start isolated custody command");
    let group = Pid::from_raw(i32::try_from(child.id()).unwrap());
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll command") {
            break status;
        }
        if Instant::now() >= deadline {
            let _killed = child.kill();
            child.wait().expect("reap blocked command");
            panic!("custody command blocked before refusing input");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.code(), Some(1));
    assert_eq!(
        killpg(group, None),
        Err(nix::errno::Errno::ESRCH),
        "surviving peer"
    );
    assert_eq!(stdout.metadata().unwrap().len(), 0);
    assert!(stderr.metadata().unwrap().len() <= 4096);
    stderr.rewind().unwrap();
    let mut text = String::new();
    stderr.read_to_string(&mut text).unwrap();
    assert!(!text.contains("SENSITIVE_SENTINEL"));
    assert!(!text.contains(root.to_str().unwrap()));
    let record: serde_json::Value = serde_json::from_str(&text).expect("one diagnostic");
    assert_eq!(record["command"], program);
    assert_eq!(record["kind"], "diagnostic");
    assert!(
        record["message"]
            .as_str()
            .unwrap()
            .starts_with("unsupported-platform:")
    );
    let entries: Vec<_> = root
        .read_dir()
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(entries, [input], "no receipt or output may be published");
}

//! A real foreground terminal and disposable client per driver.
use std::process::{Command, Stdio};

/// # Panics
/// Panics on a setup fault, a missing failure report or a surviving client.
pub fn exercise(launch: &Command, action: &str) {
    let mut supervisor = Command::new("/usr/bin/python3");
    supervisor
        .env_clear()
        .current_dir(launch.get_current_dir().expect("work"));
    for (name, value) in launch.get_envs() {
        if let Some(value) = value {
            supervisor.env(name, value);
        }
    }
    let output = supervisor
        .args([
            "-I",
            "-c",
            r#"
import os, signal, sys, time
from pathlib import Path
action=sys.argv[1]
master, slave=os.openpty()
pid=os.fork()
if pid==0:
    os.login_tty(slave)
    signal.signal(signal.SIGQUIT,signal.SIG_DFL)
    signal.signal(signal.SIGHUP,signal.SIG_DFL)
    os.umask(0o077)
    os.close(os.open("/dev/tty", os.O_RDWR))
    if action=="nohup":
        signal.signal(signal.SIGHUP,signal.SIG_IGN)
        signal.signal(signal.SIGINT,signal.SIG_IGN)
    os.execv(sys.argv[2],sys.argv[2:])
os.close(slave)
def timeout(*_):
    raise TimeoutError(action)
signal.signal(signal.SIGALRM, timeout)
signal.alarm(35)
try:
    for _ in range(600):
        if Path("running").exists():
            break
        time.sleep(.025)
    else:
        raise RuntimeError("no client")
    assert not Path("attached").exists()
    if action=="hangup":
        os.close(master)
    elif action=="kill":
        os.kill(pid,signal.SIGKILL)
    else:
        os.kill(pid,signal.SIGHUP)
        os.kill(pid,signal.SIGINT)
        time.sleep(.6)
        assert os.waitpid(pid,os.WNOHANG)==(0,0)
        os.kill(pid,signal.SIGQUIT)
    status=os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
    pid=None
    time.sleep(5)
    assert not Path("leaked").exists(), action
    if action=="kill":
        assert status==-signal.SIGKILL
    else:
        assert status>0, status
        report,=Path(os.environ["LANE_RUNS_ROOT"]).glob("*/run-report.txt")
        evidence=report.read_text()
        assert "verdict=FAILED" in evidence
        assert ("SIGHUP" if action=="hangup" else "SIGQUIT") in evidence, evidence
finally:
    if pid:
        try:
            os.kill(pid,signal.SIGKILL)
        except ProcessLookupError:
            pass
"#,
        ])
        .arg(action)
        .arg(launch.get_program())
        .args(launch.get_args())
        .args(["-t60", "-nstop", "hello"])
        .stdin(Stdio::null())
        .output()
        .expect("terminal");
    assert!(output.status.success(), "{output:?}");
}

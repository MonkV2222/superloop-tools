//! Current host evidence for one named conversation step.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read as _, Seek as _, SeekFrom};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use loop_home::waits::{Place, Store, Wait};
use loop_home::{LoopRecord, mail::instant::Instant};

use crate::driver::status::{Verdict, classify_report};
use crate::error::LaneError;

const USAGE: &str = "waits LOOP | seen LOOP LANE [WORKER] STEP [--confirm-uncertain] | close LOOP LANE [WORKER] STEP";

#[derive(Debug)]
struct Evidence {
    word: String,
    wall: Option<u64>,
    reason: Option<String>,
    message: Option<PathBuf>,
    ended: bool,
}

impl Evidence {
    fn state(word: &str, ended: bool) -> Self {
        Self {
            word: word.to_owned(),
            wall: None,
            reason: None,
            message: None,
            ended,
        }
    }

    fn unknown() -> Self {
        Self::state("unknown", false)
    }
}

fn field<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    let mut values = line.split(' ').filter_map(|word| word.strip_prefix(prefix));
    let value = values.next()?;
    (!value.is_empty() && values.next().is_none()).then_some(value)
}

fn report(wait: &Wait, bytes: &[u8], early: bool) -> Option<Evidence> {
    let verdict = classify_report(bytes).ok()?;
    let line =
        std::str::from_utf8(bytes.strip_suffix(b"\n")?.rsplit(|b| *b == b'\n').next()?).ok()?;
    let name = field(line, "lane=")?;
    let dir = field(line, "dir=")?;
    let reason = field(line, "refusal=")
        .or_else(|| field(line, "cause="))
        .or_else(|| field(line, "reason="));
    if early {
        let own = name == wait.step && (dir == "unknown" || Path::new(dir) == wait.run);
        let anonymous = name == "unknown" && dir == "unknown" && wait.start_bytes == 0;
        if verdict != Verdict::Failed
            || !(own || anonymous)
            || !matches!(field(line, "exit=")?, "1" | "2")
        {
            return None;
        }
    } else if name != wait.step || Path::new(dir) != wait.run {
        return None;
    }
    let word = field(line, "verdict=")?;
    if word.chars().any(char::is_control)
        || reason.is_some_and(|text| text.chars().any(char::is_control))
    {
        return None;
    }
    let wall = field(line, "wall=")?.strip_suffix('s')?.parse().ok()?;
    let mut end = Evidence::state(word, true);
    end.wall = Some(wall);
    if early || field(line, "refusal=").is_some() {
        end.word = reason.map_or_else(
            || {
                format!(
                    "refused   driver exit {}",
                    field(line, "exit=").unwrap_or("?")
                )
            },
            |why| format!("refused   {why}"),
        );
        end.message = Some(wait.log.clone());
    } else if word == "CRASHED-HOST-EXIT" {
        "cut by a restart".clone_into(&mut end.word);
        end.wall = None;
    } else if let Some(why) = reason {
        end.reason = Some(why.to_owned());
    }
    Some(end)
}

fn bytes(path: &Path, offset: u64, cap: u64) -> io::Result<Vec<u8>> {
    let mut file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() < offset {
        return Err(io::Error::other("log is shorter than at launch"));
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut data = Vec::new();
    file.take(cap.saturating_add(1)).read_to_end(&mut data)?;
    if data.len() as u64 > cap {
        return Err(io::Error::other("evidence exceeds read limit"));
    }
    Ok(data)
}
fn optional(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match bytes(path, 0, 1_048_576) {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn marker(run: &Path) -> io::Result<Option<String>> {
    match bytes(&run.join(".step-name"), 0, 4096)
        .and_then(|b| String::from_utf8(b).map_err(io::Error::other))
    {
        Ok(value) => Ok(Some(value.trim_end_matches('\n').to_owned())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn valid_dir(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Ok(true),
        Ok(_) => Err(io::Error::other("expected an evidence directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

// Read only the matching append interval. If the file contains two terminal
// records we cannot know which writer owns either one.
fn refusal(wait: &Wait) -> io::Result<Option<Evidence>> {
    let bytes = bytes(&wait.log, wait.start_bytes, 65_537)
        .map_err(|error| io::Error::other(format!("log: {error}")))?;
    let mut lines = bytes
        .split_inclusive(|b| *b == b'\n')
        .filter(|line| line.starts_with(b"RUN-REPORT "));
    let Some(line) = lines.next() else {
        return Ok(None);
    };
    if lines.next().is_some() {
        return Err(io::Error::other("ambiguous driver log"));
    }
    report(wait, line, true)
        .map(Some)
        .ok_or_else(|| io::Error::other("unmatched driver evidence"))
}

const WRONG_VIEW: &str = "cannot see this step's driver from here, ask on the host";
fn foreign(wait: &Wait) -> bool {
    !loop_home::waits::pid_space().is_ok_and(|id| id == wait.pid_space)
}

fn prior_boot(wait: &Wait) -> bool {
    loop_home::waits::boot_id().is_ok_and(|boot| boot != wait.boot_id)
}

fn unsure(reason: &str) -> Evidence {
    Evidence::state(&format!("unknown   {reason}"), false)
}

fn missing_trace(wait: &Wait) -> Evidence {
    match refusal(wait) {
        Ok(Some(observed)) => observed,
        Ok(None)
            if prior_boot(wait)
                && fs::symlink_metadata(&wait.log).is_ok_and(|meta| meta.len() == 0) =>
        {
            Evidence::state("never started", true)
        }
        Ok(None) => Evidence::unknown(),
        Err(error) => unsure(&error.to_string()),
    }
}

fn observe(wait: &Wait) -> Option<Evidence> {
    if let Some(reason) = &wait.refusal {
        return Some(Evidence::state(
            &format!(
                "not started   {}",
                reason.trim_start_matches("could not execute ")
            ),
            true,
        ));
    }
    let run = &wait.run;
    let history = run.join("steps").join(&wait.step);
    let exists = valid_dir(run).ok()?;
    let archived = valid_dir(&run.join("steps")).ok()? && valid_dir(&history).ok()?;
    let current = marker(run).ok()?;
    let matches = current.as_deref() == Some(wait.step.as_str());
    let source = if archived { &history } else { run };
    let report_bytes = optional(&source.join("run-report.txt")).ok()?;
    let result = if (matches || archived) && report_bytes.is_some() {
        let mut end = report(wait, report_bytes.as_deref()?, false)?;
        let message = source.join("last-message.txt");
        if fs::symlink_metadata(&message).is_ok_and(|meta| meta.is_file()) {
            end.message = Some(message);
        }
        end
    } else if archived {
        unsure("archived report missing")
    } else if matches {
        if prior_boot(wait) {
            Evidence::state("cut by a restart", true)
        } else if foreign(wait) {
            Evidence::state(WRONG_VIEW, false)
        } else if let Some((alive, worker, expiry)) = crate::driver::follow::wait_sample(run) {
            if alive {
                expiry.map_or_else(
                    || Evidence::state("running", false),
                    |wall| Evidence::state(&format!("budget expired at {wall}s"), false),
                )
            } else if worker {
                Evidence::state("driver gone, its worker still runs", false)
            } else {
                unsure("no report and no driver seen")
            }
        } else {
            unsure("no report and no driver seen")
        }
    } else if run
        .join(format!("step-{}.txt", wait.step))
        .try_exists()
        .ok()?
    {
        unsure("report missing for recorded step")
    } else {
        missing_trace(wait)
    };
    let still_archived = valid_dir(&run.join("steps")).ok()? && valid_dir(&history).ok()?;
    if marker(run).ok()? != current || archived != still_archived || valid_dir(run).ok()? != exists
    {
        return None;
    }
    Some(result)
}

fn under_root(wait: &Wait, root: &Path) -> bool {
    wait.run.parent() == Some(root)
        && wait.run.file_name().is_some()
        && !wait
            .run
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
}

fn starting(wait: &Wait) -> bool {
    Instant::now()
        .is_ok_and(|now| wait.launch <= now && now.millis() - wait.launch.millis() < 60_000)
}

fn entry_live(wait: &Wait) -> bool {
    use superloop_cli_common::bound_roots::{ProcessObservation, pid_live_from_proc};
    wait.driver.is_some_and(|(pid,ticks)|matches!(pid_live_from_proc(pid), ProcessObservation::Alive{start_ticks} if start_ticks==ticks))
}

fn evidence(wait: &Wait, root: &Path) -> Evidence {
    if !under_root(wait, root) {
        return unsure("run outside registered root");
    }
    let result = observe(wait).unwrap_or_else(|| unsure("inconsistent run or report"));
    if !result.ended && foreign(wait) {
        return Evidence::state(WRONG_VIEW, false);
    }
    if !result.ended && !prior_boot(wait) && entry_live(wait) && result.word.starts_with("unknown")
    {
        return Evidence::state("running", false);
    }
    if !result.ended && starting(wait) && result.word.starts_with("unknown") {
        return Evidence::state("starting", false);
    }
    result
}

fn duration(seconds: u64) -> String {
    if seconds < 60 {
        return format!("{seconds} s");
    }
    let minutes = seconds / 60 + u64::from(seconds % 60 >= 30);
    if minutes < 60 {
        return format!("{minutes} min");
    }
    if minutes.is_multiple_of(60) {
        return format!("{} h", minutes / 60);
    }
    format!("{} h {} min", minutes / 60, minutes % 60)
}

fn host_listing(owner: &str) -> String {
    let binary = std::env::current_exe();
    let Some(path) = binary.as_deref().ok().and_then(Path::to_str) else {
        return "look on the host with the installed lane command".to_owned();
    };
    format!(
        "flatpak-spawn --host {} waits {owner}",
        crate::routes::shell_word(path)
    )
}

fn describe(wait: &Wait, place: Place, observation: &Evidence, now: &Instant) -> String {
    let mut text = format!(
        "{} {} {}   {}",
        wait.lane, wait.worker, wait.step, observation.word
    );
    let elapsed = now.millis().saturating_sub(wait.launch.millis()) / 1000;
    let budget = duration(wait.budget_seconds);
    if observation.word == WRONG_VIEW {
        let _hint = write!(text, "   {}", host_listing(&wait.loop_name));
    } else if observation.word.starts_with("driver gone") {
        let _hint = write!(
            text,
            "   no report will come; look at {}, then seen {} {} {} {} --confirm-uncertain",
            wait.log.display(),
            wait.loop_name,
            wait.lane,
            wait.worker,
            wait.step
        );
    } else if observation.word.starts_with("unknown") && place == Place::Open {
        let _written = write!(
            text,
            "   look at {}, then seen {} {} {} {} --confirm-uncertain",
            wait.log.display(),
            wait.loop_name,
            wait.lane,
            wait.worker,
            wait.step
        );
    } else if observation.word == "cut by a restart" {
        text.push_str("   time not known   work on a server may still run");
    } else if observation.word == "never started" {
        text.push_str("   empty log across restart");
    } else if let Some(wall) = observation.wall {
        if !observation.word.starts_with("refused") {
            let _written = write!(text, "   {} of {budget}", duration(wall));
        }
    } else if !observation.ended {
        let when = if wait.deadline <= *now {
            "overdue since"
        } else {
            "deadline"
        };
        let _written = write!(
            text,
            "   {} of {budget}   {when} {}",
            duration(elapsed),
            loop_home::waits::short_time(&wait.deadline)
        );
    }
    if let Some(reason) = &observation.reason {
        let _written = write!(text, "   {reason}");
    }
    if place == Place::Seen {
        text.push_str("   seen");
    }
    if let Some(message) = &observation.message {
        let _written = write!(text, "\n    {}", message.display());
    }
    text
}

fn problem(error: impl std::fmt::Display) -> LaneError {
    LaneError::operation("waits", error.to_string())
}

fn alert(wait: &Wait, result: &Evidence, now: &Instant) -> Option<&'static str> {
    if result.word == WRONG_VIEW {
        return None;
    }
    if result.ended {
        return Some("ended");
    }
    if wait.launch > *now {
        return Some("clock uncertain");
    }
    if wait.deadline <= *now {
        return Some("deadline passed");
    }
    if result.word != "running" && result.word != "starting" {
        return Some("inspect");
    }
    None
}

#[derive(Default)]
struct Look {
    due: Vec<String>,
    other: Vec<String>,
}

fn scan(record: &LoopRecord, root: &Path, listing: bool) -> Result<Look, LaneError> {
    let rows = Store::lock(record)
        .and_then(|store| store.active(&record.name))
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                problem(format!(
                    "{} has no waits folder; ask operations to provision the loop",
                    record.name
                ))
            } else {
                problem(e)
            }
        })?;
    let now = Instant::now().map_err(problem)?;
    let mut output = Vec::new();
    let mut complete = Vec::new();
    let mut look = Look::default();
    for row in rows {
        if !listing && row.place == Place::Seen {
            continue;
        }
        let Ok(wait) = row.value else {
            let key = row.name.to_string_lossy().to_string();
            if row.place == Place::Open {
                look.due.push(format!("{key}   unknown   unreadable record   inspect it, then seen {} {key} --confirm-uncertain",record.name));
            } else {
                output.push(format!("{key}   unknown   unreadable record   seen"));
            }

            continue;
        };
        let observed = evidence(&wait, root);

        let decision = alert(&wait, &observed, &now);
        if !listing && decision.is_none() {
            continue;
        }
        let mut line = describe(&wait, row.place, &observed, &now);
        if let Some(reason) = decision
            && matches!(reason, "clock uncertain" | "start uncertain")
            && row.place == Place::Open
        {
            let _out = write!(line, "   {reason}");
        }
        if row.place == Place::Open && decision.is_some() {
            if observed.word == "ok" {
                complete.push(line);
            } else {
                look.due.push(line);
            }
        } else {
            output.push(line);
        }
    }
    look.due.sort_unstable();
    complete.sort_unstable();
    look.due.extend(complete);
    output.sort_unstable();
    look.other = output;

    Ok(look)
}

fn list(record: &LoopRecord, root: &Path) -> Result<String, LaneError> {
    let look = scan(record, root, true)?;
    let mut text = String::new();
    for line in look.due.into_iter().chain(look.other) {
        let _written = writeln!(text, "{line}");
    }
    if text.is_empty() {
        let _out = writeln!(text, "{} awaits nothing.", record.name);
    }
    Ok(text)
}

/// Inspect or take a host wait without entering the loop's worker identity.
///
/// # Errors
/// Returns a diagnostic for bad arguments, unsafe storage or an unconfirmed transition.
pub fn run(args: &[String]) -> Result<(i32, String), LaneError> {
    let [command, owner, tail @ ..] = args else {
        return Err(LaneError::input("waits", USAGE));
    };
    let home = crate::caller_home()?;
    let registry = crate::read_plan_registry(&home)?;
    let record = registry
        .row(owner, &home)
        .map_err(|error| LaneError::input("waits", error.message()))?;
    let root = registry
        .runs_root(owner)
        .map_or_else(|| record.home.join("runs"), Path::to_owned);
    change(&record, &root, owner, command, tail).map(|text| (0, text))
}

fn change(
    record: &LoopRecord,
    root: &Path,
    owner: &str,
    command: &str,
    tail: &[String],
) -> Result<String, LaneError> {
    let (tail, confirm) = match tail {
        [words @ .., flag] if command == "seen" && flag == "--confirm-uncertain" => (words, true),
        _ => (tail, false),
    };
    let target = match (command, tail) {
        ("waits", []) => return list(record, root),
        ("seen", [_]) if confirm => Place::Seen,

        ("seen", [_, _, _] | [_, _]) => Place::Seen,
        ("close", [_, _, _] | [_, _] | [_]) => Place::Done,
        _ => return Err(LaneError::input("waits", USAGE)),
    };
    let identity = match tail {
        [lane, worker, step] => [lane.as_str(), worker.as_str(), step.as_str()],
        [lane, step] => [lane.as_str(), lane.as_str(), step.as_str()],
        [name] if confirm || target == Place::Done => return damaged(record, owner, name, target),
        _ => return Err(LaneError::input("waits", USAGE)),
    };
    let store = Store::lock(record).map_err(problem)?;
    let response = store
        .advance(
            owner,
            &loop_home::waits::key(identity[0], identity[1], identity[2]).map_err(problem)?,
            target,
            |read| receipt(read, root, identity, confirm),
        )
        .map_err(|error| LaneError::input("waits", error.to_string()))?;
    Ok(format!("{response}\n"))
}

fn damaged(
    record: &LoopRecord,
    owner: &str,
    name: &str,
    target: Place,
) -> Result<String, LaneError> {
    let answer = Store::lock(record)
        .map_err(problem)?
        .advance(owner, name, target, |read| {
            if target == Place::Seen && read.is_ok() {
                return Err(io::Error::other(
                    "use the complete identity for a readable step",
                ));
            }
            Ok(format!("Taken: {name}, unreadable record."))
        })
        .map_err(|e| LaneError::input("seen", e.to_string()))?;
    Ok(format!("{answer}\n"))
}

fn receipt(
    read: io::Result<Wait>,
    root: &Path,
    identity: [&str; 3],
    confirm: bool,
) -> io::Result<String> {
    let [lane, worker, step] = identity;
    let result = match read {
        Ok(wait) => {
            let current = evidence(&wait, root);
            if current.word == WRONG_VIEW {
                return Err(io::Error::other(format!(
                    "{WRONG_VIEW}; {}",
                    host_listing(&wait.loop_name)
                )));
            }
            if !current.ended && under_root(&wait, root) && !prior_boot(&wait) {
                if starting(&wait) {
                    return Err(io::Error::other(format!(
                        "{step} is starting; ask again in {} s",
                        60 - wait
                            .launch
                            .millis()
                            .abs_diff(Instant::now().map_err(io::Error::other)?.millis())
                            .min(59_999)
                            / 1000
                    )));
                }
                if entry_live(&wait)
                    || crate::driver::follow::wait_sample(&wait.run)
                        .is_some_and(|(active, _, _)| active)
                {
                    return Err(io::Error::other(format!("{step} is still running")));
                }
            }
            if !current.ended && !confirm {
                return Err(io::Error::other(format!(
                    "nobody has seen how {step} ended; look at {}, then use seen with --confirm-uncertain",
                    wait.log.display()
                )));
            }
            if let Some(reason) = current.reason {
                format!("{}   {reason}", current.word)
            } else {
                current.word
            }
        }
        Err(_) if confirm => "unknown, damaged record confirmed".into(),
        Err(error) => return Err(error),
    };
    Ok(format!("Taken: {lane} {worker} {step}, {result}."))
}

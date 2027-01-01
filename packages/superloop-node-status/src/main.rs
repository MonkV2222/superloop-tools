use std::os::unix::process::ExitStatusExt as _;
mod ssh;
mod storage;

use clap::{Parser, Subcommand};
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

#[derive(Parser)]
#[command(
    version,
    about = "Compare loads of NODES through the selected loop's SSH aliases"
)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,
    #[arg(long)]
    ssh_config: Option<PathBuf>,
    #[arg(long)]
    known_hosts: Option<PathBuf>,
    #[arg(value_name = "LOOP")]
    loop_name: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    Storage {
        #[command(subcommand)]
        command: StorageCommand,
    },
}

#[derive(Subcommand)]
enum StorageCommand {
    Sample {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        state_dir: PathBuf,
    },
    Export {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long, default_value_t = 0)]
        after_sequence: u64,
        #[arg(long, default_value_t = 16)]
        limit: usize,
    },
}

struct Load {
    cores: u32,
    values: [f64; 3],
    ratio: String,
}

// A single client can query both kinds of peer. Select the reader remotely.
const LOAD_COMMAND: &str = r#"if [ "$(uname -s)" = Darwin ]; then LC_ALL=C /usr/sbin/sysctl -n hw.logicalcpu vm.loadavg; else echo "$(nproc) $(cut -d" " -f1-3 /proc/loadavg)"; fi"#;

fn parse(bytes: &[u8]) -> Option<Load> {
    let text = std::str::from_utf8(bytes).ok()?;
    let fields: Vec<_> = text.split_whitespace().collect();
    let ([cores, one, five, fifteen] | [cores, "{", one, five, fifteen, "}"]) = fields.as_slice()
    else {
        return None;
    };
    let cores = cores.parse::<u32>().ok().filter(|count| *count > 0)?;
    let values = [
        one.parse::<f64>().ok()?,
        five.parse::<f64>().ok()?,
        fifteen.parse::<f64>().ok()?,
    ];
    if values.iter().any(|load| !load.is_finite() || *load < 0.0) {
        return None;
    }
    Some(Load {
        cores,
        values,
        ratio: format!("{:.3}", values[0] / f64::from(cores)),
    })
}

fn run(args: Args, out: &mut impl io::Write) -> io::Result<()> {
    let loop_name = args
        .loop_name
        .ok_or_else(|| io::Error::other("LOOP is required"))?;
    let known_hosts = args
        .known_hosts
        .ok_or_else(|| io::Error::other("--known-hosts is required"))?;
    if !ssh::name(&loop_name) {
        return Err(io::Error::other(format!(
            "configuration invalid loop {loop_name:?}"
        )));
    }
    let raw =
        std::env::var("NODES").map_err(|_| io::Error::other("configuration NODES is required"))?;
    let nodes: Vec<_> = raw.split_whitespace().collect();
    if nodes.is_empty() || nodes.iter().any(|node| !ssh::name(node)) {
        return Err(io::Error::other(format!(
            "configuration invalid NODES {raw:?}"
        )));
    }
    let aliases: Vec<_> = nodes
        .iter()
        .map(|node| format!("{node}-{loop_name}"))
        .collect();
    let transport = ssh::Transport::new(args.ssh_config, known_hosts, &aliases)?;
    let timeout = ssh::milliseconds("NODE_STATUS_TIMEOUT_MS", 8_000, true)
        .map_err(|error| io::Error::other(format!("configuration {error}")))?;
    let mut best: Option<(&str, f64)> = None;
    let mut failures = Vec::new();
    for (node, alias) in nodes.iter().zip(&aliases) {
        let result = transport
            .read(alias, LOAD_COMMAND, timeout)
            .map_err(|error| io::Error::other(format!("transport alias={alias} spawn: {error}")))?;
        let expired = || {
            format!(
                "transport alias={alias} deadline_ms={} expired",
                timeout.as_millis()
            )
        };
        let Some(result) = result else {
            let cause = expired();
            writeln!(out, "{node} unreachable {cause}")?;
            failures.push(cause);
            continue;
        };
        if !result.status.success() {
            let stderr = String::from_utf8_lossy(&result.stderr);
            let last = stderr.lines().last().unwrap_or("");
            let cause = match result.status.code() {
                Some(124 | 137) => expired(),
                Some(code @ 125..=127) => {
                    format!("transport alias={alias} wrapper_exit={code} stderr_last={last:?}")
                }
                Some(code) => {
                    format!("transport alias={alias} ssh_exit={code} stderr_last={last:?}")
                }
                None => format!(
                    "transport alias={alias} ssh_signal={} stderr_last={last:?}",
                    result.status.signal().unwrap_or_default()
                ),
            };
            writeln!(out, "{node} unreachable {cause}")?;
            failures.push(cause);
            continue;
        }
        let Some(load) = parse(&result.stdout) else {
            let cause = format!(
                "load alias={alias} unparsed={:?}",
                String::from_utf8_lossy(&result.stdout)
            );
            writeln!(out, "{node} invalid-load {cause}")?;
            failures.push(cause);
            continue;
        };
        writeln!(
            out,
            "{node} cores={} load={} {} {} ratio={}",
            load.cores, load.values[0], load.values[1], load.values[2], load.ratio
        )?;
        let ratio = load.ratio.parse::<f64>().map_err(io::Error::other)?;
        if best.is_none_or(|(_, previous)| ratio < previous) {
            best = Some((node, ratio));
        }
    }
    let (node, _) = best.ok_or_else(|| io::Error::other(failures.join("; ")))?;
    writeln!(out, "LIGHTER={node}")
}

fn main() -> ExitCode {
    superloop_machine_output::version_or_exit(
        env!("CARGO_BIN_NAME"),
        env!("CARGO_PKG_VERSION"),
        None,
    );
    let start = Instant::now();
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(error) => {
            let code = error.exit_code();
            let _printed = error.print();
            return ExitCode::from(u8::try_from(code).unwrap_or(2));
        }
    };
    if let Some(Command::Storage { command }) = &args.command {
        let result = match command {
            StorageCommand::Sample { config, state_dir } => storage::sample(config, state_dir)
                .and_then(|row| {
                    superloop_machine_output::encode_json(&row)
                        .map(String::into_bytes)
                        .map_err(io::Error::other)
                }),
            StorageCommand::Export {
                state_dir,
                after_sequence,
                limit,
            } => storage::export_page(state_dir, *after_sequence, *limit),
        };
        return match result.and_then(|bytes| {
            let mut out = io::stdout().lock();
            out.write_all(&bytes)?;
            out.write_all(b"\n")
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                let _printed = writeln!(io::stderr().lock(), "STORAGE-FAILED {error}");
                ExitCode::FAILURE
            }
        };
    }
    let result = run(args, &mut io::stdout().lock());
    let wall = writeln!(
        io::stdout().lock(),
        "NODE-STATUS-DURATION-MS {}",
        start.elapsed().as_millis()
    );
    if let Err(error) = result.and(wall) {
        let _printed = writeln!(io::stderr().lock(), "NODE-STATUS-FAILED {error}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// # Panics
/// Panics if native sysctl and proc load readings disagree or malformed readings pass.
/// ´test:unit:node-load-accepts-darwin-and-linux-readings´
#[test]
fn node_load_accepts_darwin_and_linux_readings() {
    for data in ["8\n{ 2.00 3.00 4.00 }\n", "8 2.00 3.00 4.00\n"] {
        let load = parse(data.as_bytes()).expect("valid load");
        assert_eq!(load.cores, 8);
        assert_eq!(load.ratio, "0.250");
        assert_eq!(
            load.values.map(f64::to_bits),
            [2.0, 3.0, 4.0].map(f64::to_bits)
        );
    }
    for data in [
        "0 { 1 2 3 }",
        "8 { 1 2 3",
        "8 { NaN 2 3 }",
        "8 { 1 2 -3 }",
        "8 { 1 2 3 } extra",
    ] {
        assert!(parse(data.as_bytes()).is_none());
    }
}

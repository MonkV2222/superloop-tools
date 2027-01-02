// The libtest options whose value follows as the next word or after `=` in the same word.
const VALUED_OPTIONS: [&str; 4] = ["--skip", "--format", "--color", "--test-threads"];

#[derive(Default)]
pub struct TestArguments {
    filters: Vec<String>,
    skips: Vec<String>,
    exact: bool,
    pub(crate) list: bool,
    ignored: bool,
}
impl TestArguments {
    pub(crate) fn parse(args: &[std::ffi::OsString]) -> Result<Self, String> {
        let mut result = Self::default();
        let mut words = args.iter();
        while let Some(word) = words.next() {
            let word = word.to_str().ok_or("non-UTF-8 test argument")?;
            let (option, attached) = word
                .split_once('=')
                .filter(|(option, _)| option.starts_with("--"))
                .map_or((word, None), |(option, value)| (option, Some(value)));
            let value = match (VALUED_OPTIONS.contains(&option), attached) {
                (true, Some(value)) => Some(value),
                (true, None) => words.next().and_then(|word| word.to_str()),
                (false, Some(_)) => return Err(format!("unsupported test argument {word}")),
                (false, None) => None,
            };
            match option {
                "--list" => result.list = true,
                "--exact" => result.exact = true,
                "--ignored" => result.ignored = true,
                "--quiet" | "-q" | "--nocapture" | "--show-output" | "--include-ignored" => {}
                "--skip" => {
                    let filter = value.ok_or("--skip requires a filter")?;
                    result.skips.push(filter.to_owned());
                }
                "--format" => {
                    if !matches!(value, Some("pretty" | "terse")) {
                        return Err("--format requires pretty or terse".into());
                    }
                }
                "--color" => {
                    if !matches!(value, Some("auto" | "always" | "never")) {
                        return Err("--color requires auto, always or never".into());
                    }
                }
                "--test-threads" => {
                    let count = value.and_then(|word| word.parse::<usize>().ok());
                    if count.is_none_or(|count| count == 0) {
                        return Err("--test-threads requires a positive count".into());
                    }
                }
                _ if word.starts_with('-') => {
                    return Err(format!("unsupported test argument {word}"));
                }
                _ => result.filters.push(word.to_owned()),
            }
        }
        Ok(result)
    }
    pub(crate) fn selected_for(&self, name: &str) -> bool {
        let matches = |filter: &String| {
            if self.exact {
                name == filter
            } else {
                name.contains(filter)
            }
        };
        !self.ignored
            && (self.filters.is_empty() || self.filters.iter().any(matches))
            && !self.skips.iter().any(matches)
    }
}

/// Run only the named host checks and report the same filters as the Linux fixtures.
#[cfg(target_os = "macos")]
pub fn run(cases: &[(&str, fn())]) -> std::process::ExitCode {
    use std::io::Write as _;
    use std::process::ExitCode;
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let selection = match TestArguments::parse(&args) {
        Ok(selection) => selection,
        Err(error) => {
            writeln!(std::io::stderr().lock(), "{error}").expect("argument refusal");
            return ExitCode::from(2);
        }
    };
    let mut passed = 0;
    let mut failed = 0;
    for &(name, test) in cases {
        if !selection.selected_for(name) {
            continue;
        }
        if selection.list {
            writeln!(std::io::stdout().lock(), "{name}: test").expect("list");
        } else if std::panic::catch_unwind(test).is_ok() {
            passed += 1;
            writeln!(std::io::stdout().lock(), "test {name} ... ok").expect("result");
        } else {
            failed += 1;
            writeln!(std::io::stdout().lock(), "test {name} ... FAILED").expect("result");
        }
    }
    if !selection.list {
        writeln!(
            std::io::stdout().lock(),
            "test result: {}. {passed} passed; {failed} failed; 0 ignored; {} filtered out",
            if failed == 0 { "ok" } else { "FAILED" },
            cases.len() - passed - failed
        )
        .expect("summary");
    }
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

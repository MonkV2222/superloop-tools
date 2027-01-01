//! Read release identity from the package or the generator.

use std::fs;
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

/// Identity supplied by the program generator.
pub struct Generated<'a> {
    pub owner: &'a str,
    pub group: &'a str,
    pub version: &'a str,
    pub name: &'a str,
}

/// Source and release inputs to a build record.
pub struct IdentityArgs<'a> {
    pub ledger: Option<&'a Path>,
    pub generated: Option<Generated<'a>>,
    pub root: &'a Path,
    pub repository: &'a str,
    pub source_commit: &'a str,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Identity {
    #[serde(skip)]
    pub package: String,
    pub installed_name: String,
    pub release_group: String,
    pub repository: String,
    pub source_commit: String,
    pub version: String,
}

fn text(row: &Value, key: &str) -> Result<String, String> {
    row[key]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("build identity lacks {key}"))
}

pub(crate) fn resolve(
    args: &IdentityArgs<'_>,
    output: &Path,
    package: Option<&str>,
) -> Result<Identity, String> {
    if args.repository.trim().is_empty()
        || ![40, 64].contains(&args.source_commit.len())
        || !args
            .source_commit
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(
            "build record requires a repository identity and full lowercase source commit".into(),
        );
    }
    if let Some(ledger) = args.ledger {
        return legacy(args, output, package, ledger);
    }
    let (owner, group, version, name) = if let Some(package) = package {
        if !superloop_publication_profile::safe_path(package) || package.contains('/') {
            return Err("invalid package name".into());
        }
        let document = manifest(args.root, &format!("packages/{package}/Cargo.toml"))?;
        if document["package"]["name"] != package {
            return Err("output package differs from manifest".into());
        }
        (
            package.to_owned(),
            text(
                &document["package"]["metadata"]["superloop"],
                "release-group",
            )?,
            manifest_version(args.root, &document)?
                .as_str()
                .ok_or("manifest version missing")?
                .to_owned(),
            output
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or("installed name missing")?,
        )
    } else {
        let script = args
            .generated
            .as_ref()
            .ok_or("generated identity missing")?;
        (
            script.owner.to_owned(),
            script.group.to_owned(),
            script.version.to_owned(),
            script.name,
        )
    };
    if !superloop_publication_profile::safe_path(&owner)
        || owner.contains('/')
        || group.trim().is_empty()
        || !superloop_publication_profile::safe_path(name)
        || name.contains('/')
        || !valid_version(&version)
    {
        return Err("invalid program identity".into());
    }
    Ok(Identity {
        package: owner,
        installed_name: name.to_owned(),
        release_group: group,
        repository: args.repository.to_owned(),
        source_commit: args.source_commit.to_owned(),
        version,
    })
}

fn valid_version(version: &str) -> bool {
    let parts: Vec<_> = version.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
        })
}

fn manifest(root: &Path, authority: &str) -> Result<Value, String> {
    toml::from_str(&fs::read_to_string(root.join(authority)).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())
}

pub(crate) fn manifest_version(root: &Path, document: &Value) -> Result<Value, String> {
    let version = &document["package"]["version"];
    if version.get("workspace").and_then(Value::as_bool) == Some(true) {
        Ok(manifest(root, "Cargo.toml")?["workspace"]["package"]["version"].clone())
    } else {
        Ok(version.clone())
    }
}

// Remove in the first release after the external generator switches to arguments.
fn legacy(
    args: &IdentityArgs<'_>,
    output: &Path,
    package: Option<&str>,
    ledger: &Path,
) -> Result<Identity, String> {
    let ledger = ledger
        .canonicalize()
        .map_err(|error| format!("build identity ledger: {error}"))?;
    let build = ledger
        .parent()
        .ok_or("build identity ledger has no parent")?;
    let output = std::path::absolute(output).map_err(|error| error.to_string())?;
    let parent = output
        .parent()
        .ok_or("build output has no parent")?
        .canonicalize()
        .map_err(|error| error.to_string())?;
    let output = parent.join(output.file_name().ok_or("build output has no filename")?);
    let relative = output
        .strip_prefix(build)
        .map_err(|_| "build output is outside its configured ledger directory")?;
    let source = fs::read_to_string(&ledger).map_err(|error| error.to_string())?;
    let rows: Vec<Value> = source
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()
        .map_err(|error| format!("build identity ledger: {error}"))?;
    let programs: Vec<_> = rows
        .iter()
        .filter(|row| {
            row["kind"] == "program" && row["output"].as_str().map(Path::new) == Some(relative)
        })
        .collect();
    if programs.len() != 1 {
        return Err(format!(
            "build output needs exactly one program identity: {}",
            relative.display()
        ));
    }
    let program = programs[0];
    if package.is_some_and(|package| program["package"] != package) {
        return Err("build output package differs from its program identity".into());
    }
    let meson =
        fs::read_to_string(args.root.join("meson.build")).map_err(|error| error.to_string())?;
    let mut findings = Vec::new();
    let program = versioned(args.root, &meson, program, &mut findings)?;
    if !findings.is_empty() {
        return Err(findings.join("; "));
    }
    Ok(Identity {
        package: text(&program, "package")?,
        installed_name: Path::new(&text(&program, "identity")?)
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("installed name missing")?
            .to_owned(),
        release_group: text(&program, "release_group")?,
        repository: args.repository.to_owned(),
        source_commit: args.source_commit.to_owned(),
        version: text(&program, "version")?,
    })
}

fn table(source: &str, name: &str, width: usize) -> Result<Vec<Vec<String>>, String> {
    let marker = format!("{name} = {{");
    let (_, body) = source
        .split_once(&marker)
        .ok_or_else(|| format!("missing {name}"))?;
    let (body, _) = body
        .split_once("\n}")
        .ok_or_else(|| format!("unterminated {name}"))?;
    body.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let fields: Vec<_> = line
                .split('\'')
                .enumerate()
                .filter(|(index, _)| index % 2 == 1)
                .map(|(_, field)| field.to_owned())
                .collect();
            if fields.len() == width {
                Ok(fields)
            } else {
                Err(format!(
                    "{name} must contain literal rows with {width} fields: {line}"
                ))
            }
        })
        .collect()
}

fn versioned(
    root: &Path,
    source: &str,
    row: &Value,
    findings: &mut Vec<String>,
) -> Result<Value, String> {
    let mut result = row.clone();
    let identity = row["identity"].as_str().ok_or("program identity missing")?;
    let authority = row["version_authority"]
        .as_str()
        .ok_or("program authority missing")?;
    if authority.ends_with("Cargo.toml") {
        let manifest = manifest(root, authority)?;
        result["version"] = manifest_version(root, &manifest)?;
        result["release_group"] =
            manifest["package"]["metadata"]["superloop"]["release-group"].clone();
        if manifest["package"]["name"] != row["package"] {
            findings.push(format!("wrong program version authority: {identity}"));
        }
    }
    if row["form"] == "shell" {
        let scripts = table(source, "script_version_roster", 4)?;
        if let Some(script) = scripts.iter().find(|script| script[0] == identity) {
            let expected_authority = if script[1].is_empty() {
                "meson.build:script_version_roster"
            } else {
                &script[1]
            };
            if authority != expected_authority || row["release_group"] != script[3] {
                findings.push(format!(
                    "script version authority differs from roster: {identity}"
                ));
            }
            if script[1].is_empty() {
                result["version"] = serde_json::json!(script[2]);
            }
        } else {
            findings.push(format!(
                "shell program absent from script roster: {identity}"
            ));
        }
    }

    for field in ["version", "release_group"] {
        if result[field].as_str().is_none_or(str::is_empty) {
            findings.push(format!("program {identity} lacks {field}"));
        }
    }
    if let Some(version) = result["version"].as_str()
        && !valid_version(version)
    {
        findings.push(format!(
            "program {identity} has an invalid release version: {version}"
        ));
    }
    Ok(result)
}

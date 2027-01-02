"""Build the locked workspace for one fixed Apple silicon staging prefix."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import stage


# Keep the compile-time settings in programs/meson.build.  These are installed
# basenames, including the three whose Cargo binary names are longer.
HELPERS = {
    "SUPERLOOP_ACCOUNT_BIN": "account",
    "SUPERLOOP_GATEWAY_SERVICE_BIN": "gateway-service",
    "SUPERLOOP_GATEWAY_REQUESTS_HELPER": "requests-helper",
    "SUPERLOOP_WORKER_RUN_BIN": "worker-run",
    "PERMISSION_TRIAGE_HOOK_BIN": "permission-triage-hook",
    "PERMISSION_TRIAGE_ADAPTER_BIN": "superloop-claude-hook",
    "RUN_WORKER_CLAUDE_HOOK_BIN": "superloop-claude-hook",
    "SUPERLOOP_LANE_REQUESTS_HELPER": "requests-helper",
    "SUPERLOOP_LANE_PROXY_BIN": "vendor-proxy",
    "SUPERLOOP_LANE_DOOR_STUB_BIN": "door-ssh",
    "SUPERLOOP_LANE_DOOR_SERVICE_BIN": "door-service",
}


def paths(destination):
    stage.check_destination(destination)
    programs = stage.layout()
    result = {}
    for key, name in HELPERS.items():
        path = Path("libexec/superloop")
        if name.endswith("-hook"):
            path /= "hooks"
        path /= name
        stage.require(str(path) in programs, f"missing installed helper {name}")
        result[key] = str(destination / path)
    result["SUPERLOOP_LANE_DATA_DIR"] = str(destination / stage.LANE_DIR)
    return result


def environment(settings):
    # Keep toolchain and resource controls. Never inherit registry overrides,
    # release identity, test binaries or a private triage instance.
    keep = {
        "HOME", "PATH", "TMPDIR", "USER", "LANG", "LC_ALL", "TERM",
        "DEVELOPER_DIR", "SDKROOT", "MACOSX_DEPLOYMENT_TARGET", "CC", "CXX", "AR",
        "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "RUSTC", "RUSTDOC", "CARGO_HOME",
        "CARGO_TARGET_DIR", "CARGO_BUILD_JOBS", "CARGO_INCREMENTAL",
        "CARGO_PROFILE_DEV_DEBUG", "CARGO_PROFILE_RELEASE_DEBUG",
    }
    return {k: v for k, v in os.environ.items() if k in keep} | settings | {
        "CARGO_NET_OFFLINE": "true",
    }


def source_state(env):
    if not (stage.ROOT / ".git").exists():
        return {"head": None, "dirty": None}

    def git(*args):
        return subprocess.check_output(
            ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", *args],
            cwd=stage.ROOT, env=env, stdin=subprocess.DEVNULL,
        )

    head = git("rev-parse", "--verify", "HEAD").decode("ascii").strip()
    changes = git("status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=all")
    return {"head": head, "dirty": bool(changes)}


def inputs():
    lock = stage.ROOT / "Cargo.lock"
    stage.require(lock.is_file() and not lock.is_symlink(), "provide a locked workspace first")
    return {
        "lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
        "runner_sha256": hashlib.sha256(stage.runner()).hexdigest(),
        "data_sha256": {
            path: hashlib.sha256(stage.lane_bytes(source)).hexdigest()
            for path, source in stage.lane_data().items()
        },
    }


def build_plan(metadata, profile, env):
    """Bind each installed Rust target to one package in this checkout."""
    stage.require(metadata["workspace_root"] == str(stage.ROOT), "unexpected Cargo workspace")
    target_dir = Path(metadata["target_directory"])
    stage.require(target_dir.is_absolute(), "expected an absolute Cargo target directory")
    if "CARGO_TARGET_DIR" in env:
        stage.require(target_dir == stage.ROOT / env["CARGO_TARGET_DIR"],
                      "Cargo target directory differs from CARGO_TARGET_DIR")
    required = {name for path, name in stage.layout().items() if path != stage.RUNNER}
    stage.require(len(required) == 28, "review the native program inventory")
    members = set(metadata["workspace_members"])
    owners = {}
    for package in metadata["packages"]:
        if package["id"] not in members:
            continue
        manifest = Path(package["manifest_path"])
        stage.require(manifest.is_relative_to(stage.ROOT) and manifest.name == "Cargo.toml"
                      and manifest.resolve(strict=True) == manifest, "foreign workspace manifest")
        for target in package["targets"]:
            name = target["name"]
            if target["kind"] == ["bin"]:
                stage.require(name not in owners, f"duplicate workspace binary {name}")
                owners[name] = (package["id"], str(manifest))
    missing = required - owners.keys()
    stage.require(not missing, f"missing workspace binaries {sorted(missing)}")
    return target_dir / profile, owners, required


def artifact_hashes(messages, directory, owners, required):
    """Accept Cargo's current executable events, including fresh cache hits."""
    stage.physical(directory)
    seen = set()
    finished = False
    for line in messages.splitlines():
        event = json.loads(line)
        stage.require(not finished, "unexpected Cargo output after build-finished")
        if event["reason"] == "build-finished":
            stage.require(event["success"] is True, "Cargo reported an unsuccessful build")
            finished = True
            continue
        if event["reason"] != "compiler-artifact" or event["target"]["kind"] != ["bin"]:
            continue
        name = event["target"]["name"]
        stage.require(name in owners and owners[name] == (event["package_id"], event["manifest_path"]),
                      f"unexpected package for Cargo binary {name}")
        stage.require(name not in seen, f"duplicate Cargo artifact {name}")
        stage.require(event["executable"] == str(directory / name),
                      f"unexpected Cargo executable path for {name}")
        seen.add(name)
    stage.require(finished, "missing successful Cargo build-finished event")
    missing = required - seen
    stage.require(not missing, f"missing Cargo artifacts {sorted(missing)}")

    # Do not infer success from stale siblings in the shared target directory.
    # Only open paths selected by the installed inventory and this Cargo run.
    hashes = {}
    for name in sorted(required):
        with stage.open_file(directory / name) as stream:
            hashes[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    return hashes


def build(cargo, destination, profile):
    stage.require(profile in stage.PROFILES, "unknown Cargo profile")
    stage.require(cargo.is_absolute() and cargo.is_file() and os.access(cargo, os.X_OK),
                  "expected an absolute executable Cargo or wrapper path")
    settings = paths(destination)
    env = environment(settings)
    before = inputs()
    source = source_state(env)
    tool = subprocess.check_output(
        [str(cargo), "--version", "--verbose"], cwd=stage.ROOT, env=env,
        stdin=subprocess.DEVNULL, text=True,
    )
    stage.require(re.search(r"^host: aarch64-apple-darwin$", tool, re.MULTILINE),
                  "use native Apple silicon Cargo")
    metadata = subprocess.check_output(
        [str(cargo), "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"],
        cwd=stage.ROOT, env=env, stdin=subprocess.DEVNULL,
    )
    directory, owners, required = build_plan(json.loads(metadata), profile, env)
    # Cargo renders compiler diagnostics on inherited stderr. Its stdout is
    # reserved for artifact events, separate from the final build record.
    command = [str(cargo), "build", "--locked", "--offline", "--workspace", "--bins",
               "--message-format=json-render-diagnostics"]
    if profile == "release":
        command.append("--release")
    result = subprocess.run(command, cwd=stage.ROOT, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, check=True)
    artifacts = artifact_hashes(result.stdout, directory, owners, required)
    stage.require(inputs() == before and source_state(env) == source,
                  "source state, lock, runner or lane data changed during build")
    stage.check_destination(destination)
    return dict(schema=1, workspace_version=stage.version(), profile=profile,
                destination=str(destination), source=source, tools_commit=None,
                artifact_dir=str(directory), artifacts=artifacts,
                cargo=tool.strip(), command=command, settings=settings, **before)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--cargo", type=Path, help="absolute Cargo or Cargo-compatible wrapper")
    parser.add_argument("--destination", required=True, type=Path)
    parser.add_argument("--profile", choices=stage.PROFILES, default="debug")
    parser.add_argument("--offline", action="store_true", help="explicitly request the offline default")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("this host build requires macOS")
    cargo = args.cargo or Path(shutil.which("cargo") or "")
    try:
        result = build(cargo, args.destination, args.profile)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"build failed: {error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()

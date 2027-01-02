# Install the Apple silicon host programs privately · `guide:macosstage:private-installation`

Choose a permanent private directory **before compiling**. Programs embed absolute paths to their helpers, hooks and lane data. Keep each installation at its original physical path, including any previous version you may want to use again.

## Build and verify · `sec:macosstage:build`

Use a private installation parent on local APFS for the installer checks. Use an ordinary account on Apple silicon, Python 3.11 or later, Xcode Command Line Tools, Git and native Rust. Follow the [host build notes](../MACOS.md) to prepare the toolchain and ``Cargo.lock``. If needed, run ``cargo fetch --locked`` with network access before starting. The launcher passes `--offline` to Cargo. Build scripts still run with your account’s permissions.

Run these commands from the workspace root in a fresh shell. Keep the checkout and Cargo target idle throughout. The example creates a new private directory under your home for each installation. Allow space for a separate copy of the binaries. Set `profile=release` for an optimized build.

```sh
set -eu
umask 077
profile=debug
slot="$(mktemp -d "$HOME/superloop-host.XXXXXXXX")"
slot="$(cd "$slot" && pwd -P)"
destination="$slot/tree"
export CARGO_TARGET_DIR="$(pwd -P)/target"
python3 -B -m unittest discover -s macos -v
rustc -Vv > "$slot/rustc.txt"
python3 -B macos/build.py --cargo "$(command -v cargo)" --offline \
  --destination "$destination" --profile "$profile" > "$slot/build.json"
source_dir="$(cd "$CARGO_TARGET_DIR/$profile" && pwd -P)"
digest="$(python3 -B macos/stage.py prepare --source "$source_dir" --destination "$destination" --build-record "$slot/build.json")"
python3 -B macos/stage.py verify --destination "$destination" --sha256 "$digest"
python3 -B macos/smoke.py --destination "$destination" --sha256 "$digest" > "$slot/smoke.json"
printf 'Verified directory %s\nManifest SHA-256 %s\n' "$destination" "$digest"
```

Save the printed directory and digest separately. Keep the compiler, build and smoke records private. The launcher sets the eleven [helper paths](../programs/meson.build) and `SUPERLOOP_LANE_DATA_DIR`, leaving `SUPERLOOP_TOOLS_COMMIT` unset. The build record retains hashes of the 28 selected executables, runner, lock and lane data, the physical output directory, Cargo identity and Git revision and dirty status when available. Record local patches separately.

Staging inspects and copies files without running them. Use absolute physical paths and an absent destination outside the build tree. The installer checks the build record against the source, destination, profile and all 36 files before publication. The destination parent must belong to you and deny group and other writes. Colons in a prefix would split a search path and are refused. Staging verifies the copy and publishes it with an exclusive rename that refuses collisions, even empty directories and dangling links.

The smoke suite checks all 29 program versions with a temporary home and verifies the manifest before and after the run. Each program also gets an invocation beyond its version, including deliberate usage failures. The suite exercises three helper routes, an installer dry run and local exports. In a disposable store it admits two generations, checks receipts and bytes, repeats the second admission and prunes the older generation. The runtime forwards host arguments and exit status, then refuses guest `create` and `exec` with status 125 before engine selection. A local SSH substitute captures the gateway request.

## Select a build and roll back · `sec:macosstage:rollback`

After a successful run, select a verified program by absolute path in a subshell. A clean environment prevents inherited helper overrides from selecting an earlier installation.

```sh
(
  python3 -B macos/stage.py verify --destination "$destination" --sha256 "$digest" || exit 1
  /usr/bin/env -i HOME="$HOME" PATH=/usr/bin:/bin "$destination/bin/superloop" --version
)
```

The parent shell keeps its search path. To select a previous private installation, set `destination` and `digest` to its saved values and repeat the block from its matching source checkout. If verification fails, leave that tree unused. This changes command selection only. It cannot undo writes to application data or switch running services.

## Contents · `sec:macosstage:contents`

[The program inventory](../programs/installed.txt) determines the paths. The [workspace build](../meson.build) supplies the three Cargo name changes.

| Destination | Contents |
|---|---|
| ``bin/`` | 14 public commands |
| ``libexec/superloop/`` | 11 compiled helpers and the versioned Bash script `gateway-runner` |
| ``libexec/superloop/hooks/`` | Three compiled hooks |
| ``share/superloop/lane/`` | Seven read-only [lane data files](../packages/superloop-lane/data/) |
| ``manifest.json`` | Schema 2, physical destination, workspace version, profile, target and 36 file records with relative path, source name, byte length and SHA-256 |

The Cargo outputs `superloop-lane-door-service`, `superloop-lane-door-ssh` and `superloop-lane-vendor-proxy` become `door-service`, `door-ssh` and `vendor-proxy`. The name `superloop-lane-node-exec` stays intact. The build-only programs `credential-fixture` and `superloop-run-report`, optional server kits, installed systemd units, Meson build records and documentation are excluded.

## Limits · `sec:macosstage:limits`

Verification checks file types, modes, hashes and thin arm64 Mach-O structure against the manifest and matching workspace inputs. Without `--sha256`, it checks internal consistency only. Keep the digest separate from the build record and candidate. The manifest binds the destination, so a relocated copy fails verification. This process depends on the trusted checkout and compiler. It does not authenticate a release signature, inspect inherited ACLs or exercise every compiled helper path.

The gateway script needs Bash, `basename` and an SSH client for live use. Its remote wrapper, Rust environment, lane roots, Git checkout and `timeout` command belong to a separately configured compute host.

Linux-specific custody, isolation, quotas and service controls retain the [host limitations](../MACOS.md). Inclusion in the manifest only records which files were staged. Keep this tree separate from operational tools until the required behavior is verified.

"""Run offline checks on a trusted macOS candidate pinned by manifest SHA-256.

This executes the selected build. Verification detects drift, not malicious code.
Keep the candidate and its parent private and unchanged throughout the run.
Argument and input refusals exercise host entry points only. They do not prove
remote transport, model classification, account provisioning or guest services.
"""

import argparse
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import selectors
import signal
import struct
import subprocess
import sys
import tempfile
import time

import stage


TIMEOUT = 10
OUTPUT_LIMIT = 256 * 1024
DISPATCH = (
    ("superloop", ["account", "--version"], "account", "SUPERLOOP_ACCOUNT_BIN"),
    ("superloop-lane", ["gateway", "--version"], "gateway-service",
     "SUPERLOOP_GATEWAY_SERVICE_BIN"),
    ("superloop-lane", ["launch", "--host"], "worker-run", "SUPERLOOP_WORKER_RUN_BIN"),
)


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def programs(root):
    paths = [root / name for name in stage.layout()
             if name.startswith(("bin/", "libexec/"))]
    table = {path.name: path for path in paths}
    require(len(table) == len(paths) == 29, "review the installed program inventory")
    return table


def environment(directory):
    env = {"LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
    for key in ("HOME", "TMPDIR", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CONFIG_HOME",
                "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "PATH"):
        path = directory / key
        path.mkdir(mode=0o700)
        env[key] = str(path)
    # gateway-runner uses /usr/bin/env bash. No general executable search
    # path is inherited, even for the local transport exercise.
    tools = Path(env["PATH"])
    (tools / "bash").symlink_to("/bin/bash")
    (tools / "basename").symlink_to("/usr/bin/basename")
    env["PWD"] = env["HOME"]
    return env


def stop_group(child):
    """Reap the owned leader and check a denied Darwin group signal."""
    if child.returncode is not None:
        return
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        # Darwin may reject signals to a group containing only zombies.
        # Require a waitable leader and then observe the group without
        # sending any further signals after the PID can be reused.
        try:
            child.wait(timeout=1)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=1)
            raise ValueError("could not stop the child group") from None
        try:
            os.killpg(child.pid, 0)
        except ProcessLookupError:
            return
        raise ValueError("child group still present after leader exit") from None
    child.wait(timeout=1)


def invoke(argv, cwd, env, timeout=TIMEOUT):
    """Bound wall time and both streams. Retain the leader until group cleanup."""
    deadline = time.monotonic() + timeout
    out, err = bytearray(), bytearray()
    child = subprocess.Popen(
        argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, start_new_session=True, umask=0o077,
    )
    # Popen.__exit__ uses an unbounded wait, so close the pipes separately.
    with child.stdout, child.stderr, selectors.DefaultSelector() as streams:
        try:
            streams.register(child.stdout, selectors.EVENT_READ, out)
            streams.register(child.stderr, selectors.EVENT_READ, err)
            while streams.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                for key, _ in streams.select(remaining):
                    chunk = os.read(key.fd, 16384)
                    if not chunk:
                        streams.unregister(key.fileobj)
                        continue
                    key.data.extend(chunk)
                    require(len(out) + len(err) <= OUTPUT_LIMIT, "output limit exceeded")
            child.wait(timeout=max(0, deadline - time.monotonic()))
        except BaseException:
            stop_group(child)
            raise
        return child.returncode, bytes(out), bytes(err)


def json_object(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON field")
        return result

    require(len(raw.splitlines()) == 1, "expected one JSON line")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(isinstance(value, dict), "expected a JSON object")
    return value


def record(raw):
    require(raw.endswith(b"\n"), "expected a terminated JSON line")
    value = json_object(raw)
    require(type(value.get("schema")) is int and value["schema"] == 1, "expected schema 1")
    return value


def check_version(name, stdout, stderr, version, commit=None):
    fields = {"type": "version", "version": f"{name} {version}"}
    if name == "superloop-lane" and commit is not None:
        fields["source_commit"] = commit
    expected = dict(schema=1, command=name, kind="version", message="version requested",
                    fields=fields)
    require(not stdout and record(stderr) == expected, f"{name} version mismatch")


class Suite:
    def __init__(self, root, work):
        self.paths = programs(root)
        self.env = environment(work)
        self.work = Path(self.env["HOME"])
        self.checks = []
        self.version = stage.version()

    def run(self, name, args, expected, category, **settings):
        label = f"{name} ({category})"
        try:
            code, out, err = invoke([self.paths[name], *args], self.work, self.env | settings)
        except subprocess.TimeoutExpired:
            raise ValueError(f"{label} timed out") from None
        except (OSError, ValueError) as error:
            raise ValueError(f"{label} could not complete: {error}") from None
        require(code == expected, f"{label} exited {code}, expected {expected}")
        shape = [str(arg).replace(str(self.work), "$FIXTURE") for arg in args]
        self.checks.append(dict(command=name, args=shape, category=category, exit=code,
                                stdout_bytes=len(out), stderr_bytes=len(err)))
        return out, err

    def versions(self, commit):
        # Check the helper programs before any front end can dispatch to them.
        for name in sorted(self.paths, key=lambda n: (self.paths[n].parent.name == "bin", n)):
            out, err = self.run(name, ["--version"], 0, "version")
            check_version(name, out, err, self.version, commit)

    def offline_entries(self):
        """Check parsers and closed stdin before any fixture state or SSH stub exists."""
        # A single ordinary word avoids workspace discovery. The 4096-byte
        # limit in stub_call_stream precedes the fixed worker socket connect.
        # Never pass ordinary short arguments or --help to door-ssh.
        for name, args, code, message in (
            ("door-ssh", ["x" * 4097], 125, "door-socket: door arguments exceed limit"),
            ("vendor-proxy", ["--socket", "relative"], 1,
             "proxy-fail: absolute --socket is required"),
            ("account", [], 2, "usage: account keygen|check|create|admit-key ARG…"),
            ("permission-triage-assemble", [], 2,
             "usage: permission-triage-assemble --verdict FILE --repo DIR --instance FILE "
             "--out DIR [--audit-evidence FILE] [--check]"),
            ("permission-triage-topology", ["--fixture-root", self.work / "probe"], 1,
             "PERMISSION_TRIAGE_HARNESS_BIN is unset"),
        ):
            out, err = self.run(name, args, code, "preflight-refusal")
            require(not out and err == (message + "\n").encode(), f"{name} preflight mismatch")

        out, err = self.run("gateway-service", ["--help"], 0, "help")
        item = record(err)
        fields = item.get("fields")
        require(not out and item.get("command") == "gateway-service" and item.get("kind") == "help"
                and isinstance(fields, dict) and isinstance(fields.get("text"), str)
                and "check-request LANE JSON_PATH" in fields["text"],
                "gateway help mismatch")
        out, err = self.run("requests-helper", [], 2, "missing-loop")
        expected = {"class": "requests-helper", "detail": "expected COMMAND --loop NAME"}
        require(not out and json_object(err) == expected, "request argument refusal mismatch")

        for name, args in (("superloop-correspondence", ["watch"]),
                           ("superloop-steward", ["transcript", "watch"])):
            out, err = self.run(name, args, 1, "missing-transport-arguments")
            require(not out and b"Usage:" in err and b"--known-hosts" in err
                    and b"DURATION" not in err, f"{name} argument refusal mismatch")

        # The two permission hooks deny malformed input. The scheduler
        # adapter deliberately allows an unrecognized event without effects.
        for name, arg, cause in (
            ("permission-triage-hook", "hook", "permission triage mode is missing or malformed"),
            ("superloop-claude-hook", "pre-tool-use", "hook-event-mismatch"),
        ):
            out, err = self.run(name, [arg], 2, "closed-stdin")
            reason = f"infrastructure-failure: {cause}; no policy judgment was made"
            denial = dict(hookEventName="PreToolUse", permissionDecision="deny",
                          permissionDecisionReason=reason, additionalContext=reason)
            require(json_object(out) == {"hookSpecificOutput": denial}
                    and err == (reason + "\n").encode(), f"{name} denial mismatch")
        out, err = self.run("superloop-antigravity-hook", ["pre-tool-use"], 0, "closed-stdin")
        require(not err and json_object(out) == {"decision": "allow"}, "scheduler reply mismatch")
        for key, path in self.env.items():
            if key in ("HOME", "TMPDIR") or key.startswith("XDG_"):
                require(not any(Path(path).iterdir()), f"offline checks wrote to {key}")

    def check_coverage(self):
        exercised = {row["command"] for row in self.checks if "--version" not in row["args"]}
        missing = sorted(self.paths.keys() - exercised)
        require(not missing, f"only version checks for {missing}")

    def dispatch(self):
        for caller, args, helper, variable in DISPATCH:
            path = self.paths[helper]
            # Reject a relocated or unconfigured build before trying its default
            # route. The literal is a consistency check on a trusted build.
            with self.paths[caller].open("rb") as binary, mmap.mmap(
                binary.fileno(), 0, access=mmap.ACCESS_READ
            ) as image:
                require(image.find(os.fsencode(path)) >= 0,
                        f"rebuild {caller} with {variable} set to the candidate helper")
            worker = helper == "worker-run"
            expected = 2 if worker else 0
            direct = self.run(helper, ["launch"] if worker else ["--version"], expected,
                              "helper")
            if worker:
                require(direct[1].startswith(b"REFUSED usage: worker-run ")
                        and worker_report(direct[0]), "worker usage refusal mismatch")
            else:
                check_version(helper, *direct, self.version)
            for mode, override in (("compiled", {}), ("relative", {variable: helper}),
                                   ("explicit", {variable: str(path)})):
                out, err = self.run(caller, args, 2 if mode == "relative" else expected,
                                    f"{helper}-{mode}", **override)
                if mode == "relative":
                    message = f"{variable} must name the configured absolute private {helper} helper"
                    if caller == "superloop":
                        message = "superloop: " + message
                    require(not out and err == (message + "\n").encode(),
                            f"{caller} did not reject relative {variable}")
                else:
                    require(err == direct[1] and (worker_report(out) if worker else out == direct[0]),
                            f"{caller} {mode} dispatch differs from {helper}")

    def control(self):
        out, err = self.run("superloop", ["driver-launch", "--interface-version"], 0, "interface")
        require(not err and out == f"superloop-driver-entry {self.version} 5\n".encode(),
                "unexpected driver entry interface")
        for subject, state in (("heartbeat", b"OFF"), ("orchestrator", b"ON")):
            out, err = self.run("superloop", [subject, "status", "--all"], 0, "session")
            require(not err and state + b" [claude]" in out and state + b" [antigravity]" in out
                    and not (self.work / ".local").exists(),
                    f"{subject} status changed absent state or reported a toggle")
        runtime = "superloop-runtime"
        for args, code, kind in ((["--help"], 0, "help"), (["invalid"], 2, "usage_error")):
            out, err = self.run(runtime, args, code, kind)
            item = record(err)
            require(not out and item.get("command") == runtime and item.get("kind") == kind,
                    f"runtime {kind} record mismatch")
        out, err = self.run(runtime, ["run-host", "--", "-c",
                                     'printf "%s" "$1"; exit 19', "sh", "two words"],
                            19, "host-exec", CODEX_REAL_BIN="/bin/sh",
                            SUPERLOOP_RUNTIME_CONTAINER_MARKER=str(self.work / "absent"))
        require(out == b"two words" and not err, "host agent arguments or streams changed")

        # No engine command is available in this fixture. Refuse before
        # opening the engine configuration or resolving a guest agent.
        for verb in ("create", "exec"):
            out, err = self.run(runtime, [verb], 125, "namespace-refusal",
                                SUPERLOOP_RUNTIME_ENGINE_ARGV="invalid JSON")
            item = record(err)
            require(not out and item.get("kind") == "diagnostic"
                    and "shared Linux PID namespace" in item.get("message", ""),
                    f"runtime {verb} reached engine selection")

        for name, args, diagnostic in (
            ("door-service", [], b"door-service-usage: LOOP\n"),
            ("superloop-lane-node-exec", ["extra"], b"node-exec-usage: no arguments\n"),
            ("superloop-mail", ["_mail-worker-state"],
             b"unsafe-storage: mail requires Linux POSIX ACL enforcement\n"),
        ):
            out, err = self.run(name, args, 2, "refusal")
            require(not out and err == diagnostic, f"{name} refusal mismatch")
        custody = "superloop-credential-custody"
        out, err = self.run(custody, ["completion", "--parameters", self.work / "absent",
                                      "--case", "fixture"], 1, "guest-refusal")
        item = record(err)
        require(not out and item.get("command") == custody and item.get("kind") == "diagnostic"
                and str(item.get("message")).startswith("unsupported-platform:")
                and b"fixture" not in err and os.fsencode(self.work) not in err,
                "custody refusal changed or echoed inputs")

    def files(self):
        store = self.work / "store"
        out, err = self.run("superloop-capture-admit",
                            ["admit", "--store", store, "--manifest", self.work / "manifest",
                             "--source", self.work / "source", "--name", ".."], 2, "invalid-name")
        require(b"RUN-REPORT exit=2 " in out and b"usage-error: invalid-name" in err
                and not store.exists(), "capture name refusal mismatch")

        self.capture(store)
        desktop = self.work / "desktop"
        sessions = desktop / "application/claude-code-sessions"
        sessions.mkdir(parents=True)
        out, err = self.run("superloop-claude-desktop",
                            ["--fixture-root", desktop, "merge-sessions", "--check"],
                            0, "empty-session-store")
        require(not err and b"CCD_SESSIONS_IN_SYNC stores=0 pending=0" in out
                and not any(sessions.iterdir()), "desktop session check changed empty store")

        stamp = self.work / "probe"
        for payload, code in ((b"invalid", 1), (b"", 0)):
            stamp.write_bytes(payload)
            out, err = self.run("build-sync", ["--probe", stamp], code, "stamp")
            require(not out and not err and stamp.read_bytes() == payload, "stamp probe changed")
        out, err = self.run("superloop-pack", ["--help"], 0, "help")
        require(not err and b"stage-verify" in out and out.endswith(b"verdict=ok\n"),
                "pack help mismatch")
        out, err = self.run("superloop-gate-submit", [], 2, "missing-profile")
        require(not err and b"usage_error:" in out and b"exit=2 " in out, "gate refusal mismatch")
        install = self.work / "output"
        install.mkdir()
        plan = self.work / "map.toml"
        plan.write_text('root = "~/example"\n[[targets]]\nkind = "copy"\nsource = "source.md"\n'
                        'destination = "target.md"\nmode = "0644"\n', encoding="utf-8")
        (self.work / "source.md").write_bytes(b"fixture\n")
        out, err = self.run("superloop-install",
                            ["--map", plan, "--root", self.work / "root",
                             "--destdir", install, "--dry-run"], 0, "dry-run")
        require(not err and b"dry_run=yes" in out and out.endswith(b"verdict=ok\n")
                and not any(install.iterdir()) and not (self.work / "root").exists(),
                "installer dry run changed destination or report")

    def capture(self, store):
        store.mkdir()
        store.chmod(0o750)
        source = self.work / "source"
        source.mkdir()
        data = b"capture bytes"
        (source / "record").write_bytes(data)
        manifest = self.work / "manifest"
        payload = f"format=fictional\n{hashlib.sha256(data).hexdigest()} {len(data)} record\n"
        manifest.write_bytes(payload.encode())
        client = "superloop-capture-admit"
        admit = ["admit", "--store", "store", "--manifest", "manifest",
                 "--source", "source", "--name"]
        for name in ("old", "new"):
            self.run(client, [*admit, name], 0, "capture-admit")
            receipt = (store / "receipts" / (name + ".receipt")).read_bytes()
            digest = hashlib.sha256(payload.encode()).hexdigest()
            require(receipt == (f"format=fictional\nname={name}\ndigest={digest}\n"
                                f"files=1\nbytes={len(data)}\n").encode()
                    and (store / "current/record").read_bytes() == data,
                    "capture receipt or selected bytes differ")
        out, _ = self.run(client, [*admit, "new"], 0, "capture-repeat")
        require(out.startswith(b"already-sealed\n"), "capture duplicate was not recognized")
        self.run(client, ["prune", "--store", "store"], 0, "capture-prune")
        require(not (store / "generations/old").exists()
                and os.readlink(store / "current") == "generations/new"
                and (store / "current/record").read_bytes() == data,
                "prune did not preserve the current capture")

    def export(self):
        state = self.work / "storage"
        (state / "attempts").mkdir(parents=True)
        (state / "samples").mkdir()
        nonce = "00000000-0000-4000-8000-000000000001"
        (state / "state-nonce").write_text(nonce, encoding="ascii")
        attempt = dict(sequence=1, scheduled_date="2025-01-01")
        sample = dict(schema=1, node_id="fixture", incarnation_id=nonce, state_nonce=nonce,
                      **attempt, interval=dict(started_utc_ns=1, finished_utc_ns=2,
                                              boot_id=nonce, elapsed_ns=1),
                      configuration_revision="one", status="ok", errors=[], volumes=[], accounts=[])
        (state / "attempts/2025-01-01.json").write_text(json.dumps(attempt), encoding="utf-8")
        (state / "samples/00000000000000000001.json").write_text(json.dumps(sample),
                                                                 encoding="utf-8")
        out, err = self.run("superloop-node-status", ["storage", "export", "--state-dir", state],
                            0, "storage-export")
        require(not err and record(out) == dict(schema=1, state_nonce=nonce, after_sequence=0,
                next_after_sequence=1, has_more=False, samples=[sample], unfinished_attempts=[]),
                "node storage export mismatch")

        registry, projects, chats = (self.work / name for name in ("registry", "projects", "chats"))
        registry.mkdir()
        (registry / "delta.env").write_bytes(b"LOOP_NAME=delta\nLOOP_CWD=/home/alpha/dev/delta\n")
        project = projects / "-home-alpha-dev-delta"
        project.mkdir(parents=True)
        row = dict(type="user", uuid=nonce, parentUuid=None, message={"content": "Synthetic prompt"},
                   timestamp="2025-01-01T00:00:00Z")
        (project / "SESSION-ID.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
        self.run("superloop-chat-export", ["--registry", registry, "--projects", projects,
                 "--chats", chats, "--loop", "delta"], 0, "chat-export")
        require(b"Synthetic prompt" in (chats / "delta/p0001.html").read_bytes(),
                "chat export lost synthetic input")

    def gateway(self):
        # PATH contains only the two local shell tools and this capture script.
        ssh = Path(self.env["PATH"]) / "ssh"
        ssh.write_bytes(b'#!/bin/sh\nprintf "remote=%s\\n" "$7"\n/bin/cat\n')
        ssh.chmod(0o700)
        out, err = self.run("gateway-runner", ["/checkouts/example", "printf", "two words"],
                            0, "mock-transport", GATEWAY_RUNNER_SSH="example",
                            GATEWAY_RUNNER_REMOTE_WRAPPER="/wrapper", GATEWAY_RUNNER_RUST_ENV="/env",
                            GATEWAY_RUNNER_LANES="/lanes", GATEWAY_RUNNER_REMOTE_PATH="/bin",
                            LANE_GATEWAY_WALL_BUDGET_SECONDS="30", LANE_GATEWAY_MIRROR_COMMIT="a"*40)
        require(not err and out.startswith(b"remote=example\n") and b"/lanes/example.git" in out
                and b"timeout 30 printf two\\ words" in out, "mock transport capture mismatch")


def worker_report(data):
    return re.fullmatch(rb"RUN-REPORT exit=2 wall=[0-9]+\.[0-9]{3}s verdict=usage\n", data)


def smoke(root, digest, commit=None):
    require(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest),
            "supply the independently retained manifest SHA-256")
    require(commit is None or re.fullmatch("[0-9a-f]{40}", commit), "expected a full source commit")
    stage.verify(root, digest)
    try:
        with tempfile.TemporaryDirectory(prefix=".host-check-", dir=root.parent) as tmp:
            suite = Suite(root, Path(tmp))
            suite.versions(commit)
            suite.offline_entries()
            suite.control()
            suite.files()
            suite.export()
            suite.gateway()
            suite.dispatch()
            suite.check_coverage()
    finally:
        stage.verify(root, digest)
    return dict(schema=1, manifest_sha256=digest, workspace_version=suite.version,
                lane_commit=commit, programs=len(suite.paths), checks=suite.checks)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--commit", help="expected lane source commit if embedded at build time")
    args = parser.parse_args()
    if sys.platform != "darwin" or os.geteuid() == 0:
        parser.error("use an ordinary macOS account")
    os.umask(0o077)
    try:
        result = smoke(args.destination, args.sha256, args.commit)
    except (OSError, ValueError, struct.error) as error:
        parser.exit(1, f"smoke failed: {error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()

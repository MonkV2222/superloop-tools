"""Check host build configuration without launching Cargo or any output."""

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock

import build
import stage


def messages(events):
    return b"".join(json.dumps(event).encode() + b"\n" for event in events)


class BuildTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.destination = self.base / "test prefix"
        self.cargo = self.base / "cargo wrapper"
        self.cargo.touch(mode=0o700)

    def cargo_output(self, profile):
        root = self.base / "cache"
        directory = root / profile
        directory.mkdir(parents=True)
        names = [name for path, name in stage.layout().items() if path != stage.RUNNER]
        targets = [dict(kind=["bin"], name=name) for name in [*names, "credential-fixture"]]
        manifest = str(stage.ROOT / "packages/superloop-lane/Cargo.toml")
        package = dict(id="fixture", manifest_path=manifest, targets=targets)
        metadata = dict(workspace_root=str(stage.ROOT), target_directory=str(root),
                        workspace_members=["fixture"], packages=[package])
        events = []
        for target in targets:
            path = directory / target["name"]
            path.write_bytes(path.name.encode())
            path.chmod(0o700)
            events.append(dict(reason="compiler-artifact", target=target, package_id="fixture",
                               manifest_path=manifest, executable=str(path), fresh=True))
        events.append(dict(reason="compiler-artifact", target=dict(kind=["lib"], name=names[0]),
                           executable=None))
        events.append(dict(reason="build-finished", success=True))
        return metadata, events

    def test_helper_settings_and_data_match_meson(self):
        meson = (stage.ROOT / "programs/meson.build").read_text(encoding="utf-8")
        block = re.search(r"^program_paths = (\{.*?^\})", meson, re.DOTALL | re.MULTILINE)
        self.assertIsNotNone(block)
        self.assertEqual(build.HELPERS, ast.literal_eval(block.group(1)))
        self.assertIn("workspace_environment.set('SUPERLOOP_LANE_DATA_DIR', "
                      "get_option('prefix') / get_option('datadir') / 'superloop' / 'lane')", meson)
        lane = (stage.ROOT / "packages/superloop-lane/meson.build").read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r"'data/([^']+)'", lane)), set(stage.LANE_INPUTS))
        settings = build.paths(self.destination)
        self.assertEqual(len(settings), 12)
        installed = {Path(path).name: str(self.destination / path) for path in stage.layout()}
        for variable, name in build.HELPERS.items():
            self.assertEqual(settings[variable], installed[name])
        self.assertEqual(settings["SUPERLOOP_LANE_DATA_DIR"],
                         str(self.destination / "share/superloop/lane"))

    def test_locked_build_does_not_inherit_tool_or_identity_overrides(self):
        inherited = dict(CARGO_NET_OFFLINE="false", CARGO_TARGET_DIR=str(self.base / "cache"),
                         SUPERLOOP_ACCOUNT_BIN="/wrong", SUPERLOOP_TOOLS_COMMIT="old",
                         SUPERLOOP_LANE_DATA_DIR="/old", PERMISSION_TRIAGE_INSTANCE="personal",
                         ENTER_LOOP_REGISTRY="/private", RUN_WORKER_CLAUDE_HOOK_BIN="/wrong")
        for profile in stage.PROFILES:
            metadata, events = self.cargo_output(profile)
            runner = hashlib.sha256(stage.runner()).hexdigest()
            with self.subTest(profile=profile), mock.patch.dict(os.environ, inherited), \
                    mock.patch.object(build, "source_state", return_value={"dirty": True}), \
                    mock.patch.object(build, "inputs", return_value={
                        "lock_sha256": "a" * 64, "runner_sha256": runner}), \
                    mock.patch.object(subprocess, "check_output", side_effect=[
                        "cargo fixture\nhost: aarch64-apple-darwin\n", json.dumps(metadata)]) as query, \
                    mock.patch.object(subprocess, "run") as run:
                run.return_value.stdout = messages(events)
                record = build.build(self.cargo, self.destination, profile)
                self.assertEqual(query.call_args.args[0], [
                    str(self.cargo), "metadata", "--locked", "--offline", "--no-deps",
                    "--format-version", "1"])
                command = [str(self.cargo), "build", "--locked", "--offline", "--workspace", "--bins",
                           "--message-format=json-render-diagnostics"]
                if profile == "release":
                    command.append("--release")
                run.assert_called_once()
                self.assertEqual(run.call_args.args[0], command)
                kwargs = run.call_args.kwargs
                self.assertEqual(kwargs["cwd"], stage.ROOT)
                self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
                self.assertEqual(kwargs["stdout"], subprocess.PIPE)
                self.assertNotIn("stderr", kwargs)
                self.assertTrue(kwargs["check"])
                env = kwargs["env"]
                self.assertFalse({"PERMISSION_TRIAGE_INSTANCE", "SUPERLOOP_TOOLS_COMMIT",
                                  "ENTER_LOOP_REGISTRY"}.intersection(env))
                self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
                self.assertEqual(env["CARGO_TARGET_DIR"], inherited["CARGO_TARGET_DIR"])
                self.assertEqual(record["settings"], build.paths(self.destination))
                for key, path in record["settings"].items():
                    self.assertEqual(env[key], path)
                self.assertIsNone(record["tools_commit"])
                self.assertEqual(record["artifact_dir"], str(self.base / "cache" / profile))
                self.assertEqual(record["runner_sha256"], runner)
                self.assertEqual(record["artifacts"], {
                    name: hashlib.sha256(name.encode()).hexdigest()
                    for path, name in stage.layout().items() if path != stage.RUNNER
                })
                self.assertEqual(len(record["artifacts"]), 28)
                self.assertFalse(self.destination.exists())

    def test_artifacts_require_current_complete_workspace_events(self):
        metadata, events = self.cargo_output("debug")
        plan = build.build_plan(metadata, "debug", {})
        first = events[0]
        for reason, changed in (
            ("missing Cargo artifacts", events[1:]),
            ("duplicate Cargo artifact", [first, *events]),
            ("unexpected package", [dict(first, package_id="foreign"), *events[1:]]),
            ("unexpected package", [dict(first, manifest_path="/other/Cargo.toml"), *events[1:]]),
            ("executable path", [dict(first, executable=None), *events[1:]]),
            ("executable path", [dict(first, executable=str(self.base / "release" / "superloop")),
                                 *events[1:]]),
            ("missing successful", events[:-1]),
            ("unsuccessful build", [*events[:-1], dict(events[-1], success=False)]),
            ("after build-finished", [*events, first]),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                build.artifact_hashes(messages(changed), *plan)
        binary = Path(first["executable"])
        binary.unlink()
        binary.symlink_to(self.cargo)
        with self.assertRaisesRegex(ValueError, "regular file"):
            build.artifact_hashes(messages(events), *plan)

    def test_workspace_ownership_and_physical_artifact_directory(self):
        metadata, events = self.cargo_output("debug")
        with self.assertRaisesRegex(ValueError, "missing workspace binaries"):
            build.build_plan(dict(metadata, workspace_members=[]), "debug", {})
        with self.assertRaisesRegex(ValueError, "duplicate workspace binary"):
            build.build_plan(dict(metadata, packages=metadata["packages"] * 2), "debug", {})
        with self.assertRaisesRegex(ValueError, "CARGO_TARGET_DIR"):
            build.build_plan(metadata, "debug", {"CARGO_TARGET_DIR": str(self.base / "other")})
        alias = self.base / "alias"
        alias.symlink_to(self.base / "cache")
        plan = build.build_plan(dict(metadata, target_directory=str(alias)), "debug", {})
        with self.assertRaisesRegex(ValueError, "physical directory"):
            build.artifact_hashes(messages(events), *plan)

    def test_refuses_untrusted_locations_before_invoking_cargo(self):
        alias = self.base / "alias"
        alias.symlink_to(self.base)
        with mock.patch.object(subprocess, "check_output") as run:
            for cargo, destination in [(Path("cargo"), self.destination), (self.cargo, alias / "new"),
                                       (self.cargo, self.base), (self.cargo, self.base / "bad\nname")]:
                with self.subTest(destination=destination), self.assertRaises(ValueError):
                    build.build(cargo, destination, "debug")
            run.assert_not_called()

    def test_wrong_host_and_changed_lock_do_not_produce_build_evidence(self):
        metadata, events = self.cargo_output("debug")
        with mock.patch.dict(os.environ, CARGO_TARGET_DIR=metadata["target_directory"]), \
                mock.patch.object(build, "source_state", return_value={}), \
                mock.patch.object(build, "inputs", side_effect=[{}, {}, {"lock_sha256": "changed"}]), \
                mock.patch.object(subprocess, "check_output", side_effect=[
                    "host: x86_64-apple-darwin", "host: aarch64-apple-darwin", json.dumps(metadata)]), \
                mock.patch.object(subprocess, "run") as run:
            run.return_value.stdout = messages(events)
            with self.assertRaisesRegex(ValueError, "native Apple silicon"):
                build.build(self.cargo, self.destination, "debug")
            run.assert_not_called()
            with self.assertRaisesRegex(ValueError, "changed during build"):
                build.build(self.cargo, self.destination, "debug")
            run.assert_called_once()


if __name__ == "__main__":
    unittest.main()

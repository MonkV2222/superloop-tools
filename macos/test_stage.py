"""Use disposable Mach-O metadata fixtures. Only the shell runner is executed."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import stage


def image():
    header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 2, 96, 0, 0)
    text = struct.pack("<II16s4Q4I", 0x19, 72, b"__TEXT", 0, 132, 0, 132, 7, 5, 0, 0)
    main = struct.pack("<IIQQ", 0x80000028, 24, 128, 0)
    return header + text + main + bytes(4)


@unittest.skipUnless(sys.platform == "darwin", "requires Darwin exclusive publication")
class StageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.src = self.base / "debug"
        self.src.mkdir(mode=0o700)
        self.dest = self.base / "new candidate"
        for path, name in stage.layout().items():
            if path != stage.RUNNER:
                file = self.src / name
                file.write_bytes(image() + name.encode())
                file.chmod(0o700)
        self.record = self.base / "build.json"
        self.evidence = {
            "schema": 1, "profile": "debug", "workspace_version": stage.version(),
            "artifact_dir": str(self.src), "destination": str(self.dest),
            "artifacts": {file.name: hashlib.sha256(file.read_bytes()).hexdigest()
                          for file in self.src.iterdir()},
            "runner_sha256": hashlib.sha256(stage.runner()).hexdigest(),
            "data_sha256": {
                path: hashlib.sha256((stage.ROOT / source).read_bytes()).hexdigest()
                for path, source in stage.lane_data().items()
            },
        }
        self.write_record()

    def write_record(self, **changes):
        self.record.write_text(json.dumps(self.evidence | changes), encoding="utf-8")
        self.record.chmod(0o600)

    def prepare(self):
        return stage.prepare(self.src, self.dest, self.record)

    def test_inventory_and_hashes(self):
        for name in ("credential-fixture", "superloop-run-report", "target-clean"):
            (self.src / name).touch()
        digest = self.prepare()
        self.assertEqual(digest, stage.verify(self.dest, digest))
        with self.assertRaises(ValueError):
            stage.verify(self.dest, "0" * 64)
        manifest = json.loads((self.dest / "manifest.json").read_bytes())
        self.assertEqual(manifest["profile"], "debug")
        self.assertEqual(manifest["schema"], 2)
        self.assertEqual(manifest["destination"], str(self.dest))
        files = manifest["files"]
        self.assertEqual(len(files), 36)
        self.assertEqual(set(files), set(stage.layout()) | set(stage.lane_data()))
        for path, item in files.items():
            self.assertEqual(item["sha256"],
                             hashlib.sha256((self.dest / path).read_bytes()).hexdigest())
        self.assertEqual(len(stage.lane_data()), 7)
        for path, source in stage.lane_data().items():
            target = self.dest / path
            self.assertEqual(files[path]["source"], source)
            self.assertEqual(target.read_bytes(), (stage.ROOT / source).read_bytes())
            self.assertEqual(target.stat().st_mode & 0o777, 0o400)
            self.assertFalse(target.samefile(stage.ROOT / source))
        self.assertEqual(sum(p.startswith("bin/") for p in files), 14)
        self.assertIn("libexec/superloop/hooks/permission-triage-hook", files)
        self.assertIn("libexec/superloop/superloop-lane-node-exec", files)
        for name in ("door-ssh", "door-service", "vendor-proxy"):
            path = "libexec/superloop/" + name
            self.assertEqual((self.dest / path).read_bytes(),
                             (self.src / ("superloop-lane-" + name)).read_bytes())
        self.assertTrue(set(files).isdisjoint(
            {"bin/credential-fixture", "bin/superloop-run-report", "libexec/superloop/target-clean"}))
        self.assertFalse(os.path.samefile(self.src / "superloop", self.dest / "bin/superloop"))
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(digest, stage.verify(self.dest))

    def test_data_rejects_replacement_even_without_retained_digest(self):
        self.prepare()
        path, source = next(iter(stage.lane_data().items()))
        target = self.dest / path
        target.chmod(0o500)
        with self.assertRaises(ValueError):
            stage.verify(self.dest)
        target.chmod(0o600)
        target.write_bytes(b"other template\n")
        target.chmod(0o400)
        with self.assertRaisesRegex(ValueError, "source mismatch"):
            stage.verify(self.dest)
        target.unlink()
        target.symlink_to(stage.ROOT / source)
        with self.assertRaises(ValueError):
            stage.verify(self.dest)

    def test_lane_data_must_match_regular_workspace_inputs(self):
        checkout = self.base / "fixture checkout"
        for path in ["Cargo.toml", "programs/installed.txt", stage.TEMPLATE,
                     *stage.lane_data().values()]:
            (checkout / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(stage.ROOT / path, checkout / path)
        data = checkout / stage.LANE_SOURCE / "box-init"
        with mock.patch.object(stage, "ROOT", checkout):
            original = data.read_bytes()
            data.unlink()
            with self.assertRaises(FileNotFoundError):
                self.prepare()
            data.symlink_to("Containerfile")
            with self.assertRaises(ValueError):
                self.prepare()
            data.unlink()
            for content in [b"", b"x" * 65537, b"changed after build"]:
                data.write_bytes(content)
                with self.assertRaises(ValueError):
                    self.prepare()
                self.assertFalse(self.dest.exists())
            data.write_bytes(original)
            digest = self.prepare()
            data.write_bytes(b"workspace changed\n")
            with self.assertRaises(ValueError):
                stage.verify(self.dest, digest)

    def test_release_digest_binds_the_final_prefix(self):
        release = self.src.rename(self.base / "release")
        other = self.base / "other"
        self.write_record(artifact_dir=str(release), profile="release")
        first = stage.prepare(release, self.dest, self.record)
        self.write_record(artifact_dir=str(release), profile="release", destination=str(other))
        second = stage.prepare(release, other, self.record)
        self.assertNotEqual(first, second)
        self.assertEqual(stage.verify(self.dest, first), first)
        self.assertEqual(stage.verify(other, second), second)
        manifest = json.loads((self.dest / "manifest.json").read_bytes())
        self.assertEqual(manifest["profile"], "release")
        self.assertEqual(manifest | {"destination": str(other)},
                         json.loads((other / "manifest.json").read_bytes()))
        moved = other.rename(self.base / "moved")
        for pin in (None, second):
            with self.assertRaisesRegex(ValueError, "manifest does not match"):
                stage.verify(moved, pin)

    def test_prepare_requires_a_regular_unambiguous_build_record(self):
        self.record.unlink()
        with self.assertRaises(FileNotFoundError):
            self.prepare()
        self.write_record()
        alias = self.base / "linked build.json"
        alias.symlink_to(self.record)
        with self.assertRaises(ValueError):
            stage.prepare(self.src, self.dest, alias)
        raw = self.record.read_text(encoding="utf-8")
        for value in ("[]", "{}", "{", raw.replace('"schema": 1', '"schema": true'),
                      raw.replace('"schema": 1', '"schema": 1, "schema": 1'),
                      raw.replace('"schema": 1', '"schema": 1, "extra": NaN'),
                      raw.replace('"artifacts": {', '"artifacts": {"worker-run": null,'),
                      raw + " " * 262144):
            self.record.write_text(value, encoding="utf-8")
            with self.assertRaises(ValueError):
                self.prepare()
        self.assertFalse(self.dest.exists())

    def test_record_binds_source_destination_profile_and_version(self):
        other = self.base / "other target" / "debug"
        shutil.copytree(self.src, other)
        for field, value in (("artifact_dir", str(other)), ("artifact_dir", "debug"),
                             ("destination", str(self.base / "different")),
                             ("destination", str(self.dest) + "/"),
                             ("profile", "release"), ("workspace_version", "other")):
            with self.subTest(field=field, value=value):
                self.write_record(**{field: value})
                with self.assertRaisesRegex(ValueError, field):
                    self.prepare()
                self.assertFalse(self.dest.exists())

    def test_record_requires_the_complete_artifact_and_data_sets(self):
        for key in ("artifacts", "data_sha256"):
            original = self.evidence[key]
            name = next(iter(original))
            shortened = original.copy()
            del shortened[name]
            for value in (None, list(original), shortened, original | {"extra": "a" * 64},
                          original | {name: "g" * 64}, original | {name: 0}):
                with self.subTest(field=key, kind=type(value).__name__):
                    self.write_record(**{key: value})
                    with self.assertRaises(ValueError):
                        self.prepare()
        self.assertFalse(self.dest.exists())

    def test_drift_never_publishes_any_file(self):
        with mock.patch.object(stage, "publish") as publish:
            # Use two valid but different Mach-O images and a renamed Cargo target.
            binary = self.src / "superloop-lane-vendor-proxy"
            original = binary.read_bytes()
            binary.write_bytes((self.src / "worker-run").read_bytes())
            with self.assertRaisesRegex(ValueError, "build digest mismatch at .*vendor-proxy"):
                self.prepare()
            binary.write_bytes(original)
            self.write_record(runner_sha256="0" * 64)
            with self.assertRaisesRegex(ValueError, "build digest mismatch at .*gateway-runner"):
                self.prepare()
            key = next(iter(self.evidence["data_sha256"]))
            self.write_record(data_sha256=self.evidence["data_sha256"] | {key: "0" * 64})
            with self.assertRaisesRegex(ValueError, "build digest mismatch at " + key):
                self.prepare()
            publish.assert_not_called()
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.base.glob(".macos-stage-*")), [])

    def test_check_temporary_copy_against_original_manifest_before_publish(self):
        verify_copy = stage._verify

        def substitute(root, destination, pin):
            manifest = root / "manifest.json"
            manifest.chmod(0o600)
            manifest.write_bytes(manifest.read_bytes().replace(b'"debug"', b'"release"'))
            manifest.chmod(0o400)
            return verify_copy(root, destination, pin)

        with mock.patch.object(stage, "_verify", side_effect=substitute):
            with self.assertRaisesRegex(ValueError, "manifest SHA-256 mismatch"):
                self.prepare()
        self.assertFalse(self.dest.exists())

    def test_exclude_build_ancestors_even_with_different_case(self):
        nested = self.src / "nested"
        nested.mkdir(mode=0o700)
        for parent in (nested, self.base / "DEBUG" / "nested"):
            if not parent.exists():
                # On a case-sensitive filesystem only the first spelling exists.
                continue
            target = parent / "candidate"
            self.write_record(destination=str(target))
            with self.assertRaisesRegex(ValueError, "separate from the build outputs"):
                stage.prepare(self.src, target, self.record)
            self.assertFalse(target.exists())

    def test_prefix_rejects_path_separator_and_newly_writable_parent(self):
        target = self.base / "two:entries"
        self.write_record(destination=str(target))
        with self.assertRaisesRegex(ValueError, "colons"):
            stage.prepare(self.src, target, self.record)
        self.write_record()
        digest = self.prepare()
        self.base.chmod(0o720)
        try:
            with self.assertRaisesRegex(ValueError, "destination parent"):
                stage.verify(self.dest, digest)
        finally:
            self.base.chmod(0o700)
        self.assertEqual(stage.verify(self.dest, digest), digest)

    def test_existing_or_linked_destination_is_never_replaced(self):
        self.dest.mkdir()
        with self.assertRaises(ValueError):
            self.prepare()
        with self.assertRaises(FileExistsError):
            stage.publish(self.src, self.dest)
        self.assertEqual(os.listdir(self.dest), [])
        alias = self.base / "linked"
        alias.symlink_to(self.dest)
        for target in (alias, alias / "new", self.src / "nested"):
            self.write_record(destination=str(target))
            with self.assertRaises(ValueError):
                stage.prepare(self.src, target, self.record)
        self.assertEqual(os.listdir(self.dest), [])

    def test_incomplete_or_wrong_architecture_input_leaves_no_candidate(self):
        binary = self.src / "worker-run"
        for data in (b"#!/bin/sh\n", image()[:32], image()[:-1],
                     image()[:4] + struct.pack("<I", 0x01000007) + image()[8:]):
            binary.write_bytes(data)
            with self.assertRaises(ValueError):
                self.prepare()
            self.assertFalse(self.dest.exists())
        binary.unlink()
        with self.assertRaises(FileNotFoundError):
            self.prepare()
        binary.symlink_to(self.src / "superloop")
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.dest.exists())

    def test_verify_rejects_file_and_manifest_drift(self):
        self.prepare()
        extra = self.dest / "bin/extra"
        extra.touch()
        with self.assertRaises(ValueError):
            stage.verify(self.dest)
        extra.unlink()
        manifest = self.dest / "manifest.json"
        original = manifest.read_bytes()
        for value in (original.replace(b'"schema": 2', b'"schema": 1'),
                      original.replace(b'"schema": 2', b'"schema": 2, "schema": 2'),
                      original + b"\n"):
            manifest.chmod(0o600)
            manifest.write_bytes(value)
            manifest.chmod(0o400)
            with self.assertRaises(ValueError):
                stage.verify(self.dest)
        manifest.chmod(0o600)
        manifest.write_bytes(original)
        manifest.chmod(0o400)
        binary = self.dest / "bin/superloop"
        binary.chmod(0o700)
        with self.assertRaises(ValueError):
            stage.verify(self.dest)
        binary.write_bytes(binary.read_bytes()[:-1] + b"!")
        binary.chmod(0o500)
        with self.assertRaises(ValueError):
            stage.verify(self.dest)
        binary.unlink()
        binary.symlink_to(self.src / "superloop")
        with self.assertRaises(ValueError):
            stage.verify(self.dest)

    def test_runner_version_and_local_transport(self):
        self.prepare()
        runner = self.dest / stage.RUNNER
        ssh = self.base / "ssh"
        ssh.write_text('#!/bin/sh\nprintf "remote=%s\\n" "$7"\n/bin/cat\n', encoding="utf-8")
        ssh.chmod(0o700)
        (self.base / "basename").symlink_to("/usr/bin/basename")
        env = dict(HOME=str(self.base), PATH=str(self.base),
                   GATEWAY_RUNNER_SSH="example", GATEWAY_RUNNER_REMOTE_WRAPPER="/wrapper",
                   GATEWAY_RUNNER_RUST_ENV="/env", GATEWAY_RUNNER_LANES="/lanes",
                   GATEWAY_RUNNER_REMOTE_PATH="/bin", LANE_GATEWAY_WALL_BUDGET_SECONDS="30",
                   LANE_GATEWAY_MIRROR_COMMIT="a" * 40)
        def run(*args):
            return subprocess.run(["/bin/bash", runner, *args], env=env, cwd=self.base,
                                  check=True, capture_output=True, timeout=10, text=True)
        response = json.loads(run("--version").stderr)
        self.assertEqual(response["fields"]["version"], "gateway-runner " + stage.version())
        result = run("/checkouts/example", "printf", "two words")
        self.assertIn("remote=example", result.stdout)
        self.assertIn("/lanes/example.git", result.stdout)
        self.assertIn(r"timeout 30 printf two\ words", result.stdout)


if __name__ == "__main__":
    unittest.main()

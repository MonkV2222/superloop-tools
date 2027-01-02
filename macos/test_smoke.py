"""Offline smoke driver contracts using disposable programs and synthetic output."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import smoke


PIN = "1" * 64
COMMIT = "2" * 40


def version_record(name, version, commit=None):
    fields = {"type": "version", "version": f"{name} {version}"}
    if commit:
        fields["source_commit"] = commit
    return json.dumps(dict(schema=1, command=name, kind="version", message="version requested",
                           fields=fields)).encode() + b"\n"


class SmokeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()
        self.root = self.work / "private candidate"
        self.root.mkdir()

    def test_digest_required_and_verified_before_any_launch(self):
        with patch.object(smoke, "invoke") as launch:
            for digest in (None, "", "a" * 63, "Z" * 64):
                with self.assertRaises(ValueError):
                    smoke.smoke(self.root, digest)
            with patch.object(smoke.stage, "verify", side_effect=ValueError("drift")) as verify:
                with self.assertRaisesRegex(ValueError, "drift"):
                    smoke.smoke(self.root, PIN)
                verify.assert_called_once_with(self.root, PIN)
            launch.assert_not_called()

    def test_failure_rechecks_candidate_and_removes_only_the_fixture(self):
        with patch.object(smoke.stage, "verify") as verify, patch.object(
            smoke, "invoke", return_value=(0, b"", b"{}\n")
        ):
            with self.assertRaises(ValueError):
                smoke.smoke(self.root, PIN)
            self.assertEqual(verify.call_args_list, [call(self.root, PIN)] * 2)
        self.assertEqual(list(self.work.iterdir()), [self.root])

    def test_all_installed_commands_and_only_installed_commands(self):
        suite = smoke.Suite(self.root, self.work)
        commands = []

        def capture(argv, cwd, env):
            path, flag = argv
            self.assertTrue(path.is_relative_to(self.root))
            self.assertEqual(flag, "--version")
            self.assertEqual(cwd, Path(env["HOME"]))
            self.assertTrue(Path(env["TMPDIR"]).is_dir())
            self.assertNotIn("SSH_AUTH_SOCK", env)
            self.assertNotIn("SUPERLOOP_ACCOUNT_BIN", env)
            self.assertNotIn("BASH_ENV", env)
            self.assertEqual(env["PATH"], str(self.work / "PATH"))
            commands.append(path.name)
            commit = COMMIT if path.name == "superloop-lane" else None
            return 0, b"", version_record(path.name, suite.version, commit)

        with patch.object(smoke, "invoke", side_effect=capture):
            suite.versions(COMMIT)
        self.assertEqual(len(commands), 29)
        self.assertEqual(len(set(commands)), 29)
        self.assertLess(commands.index("account"), commands.index("superloop"))
        self.assertIn("gateway-runner", commands)
        self.assertIn("door-service", commands)
        self.assertNotIn("superloop-lane-door-service", commands)
        self.assertNotIn("credential-fixture", commands)
        self.assertNotIn("Containerfile", commands)

    def test_version_contract_rejects_ambiguous_or_mismatched_identity(self):
        raw = version_record("account", "1.2.3")
        smoke.check_version("account", b"", raw, "1.2.3")
        for bad in (raw.rstrip(), raw + raw, raw.replace(b'"schema": 1', b'"schema": true'),
                    raw.replace(b'"schema": 1', b'"schema": 1, "schema": 1'),
                    version_record("account", "1.2.4"), version_record("other", "1.2.3"),
                    version_record("account", "1.2.3", COMMIT)):
            with self.assertRaises(ValueError):
                smoke.check_version("account", b"", bad, "1.2.3")
        with self.assertRaises(ValueError):
            smoke.check_version("account", b"unexpected", raw, "1.2.3")
        lane = version_record("superloop-lane", "1.2.3", COMMIT)
        with self.assertRaises(ValueError):
            smoke.check_version("superloop-lane", b"", lane, "1.2.3", "3" * 40)

    def test_offline_entries_stop_before_service_and_transport(self):
        suite = smoke.Suite(self.root, self.work)
        usage = b"Usage: watch --known-hosts FILE\n"
        cases = {
            "door-ssh": (["x" * 4097], 125, b"", b"door-socket: door arguments exceed limit\n"),
            "vendor-proxy": (["--socket", "relative"], 1, b"",
                             b"proxy-fail: absolute --socket is required\n"),
            "account": ([], 2, b"", "usage: account keygen|check|create|admit-key ARG…\n".encode()),
            "permission-triage-assemble": ([], 2, b"",
                b"usage: permission-triage-assemble --verdict FILE --repo DIR --instance FILE "
                b"--out DIR [--audit-evidence FILE] [--check]\n"),
            "permission-triage-topology": (["--fixture-root", suite.work / "probe"], 1, b"",
                                           b"PERMISSION_TRIAGE_HARNESS_BIN is unset\n"),
            "gateway-service": (["--help"], 0, b"",
                b'{"schema":1,"command":"gateway-service","kind":"help",'
                b'"fields":{"text":"check-request LANE JSON_PATH"}}\n'),
            "requests-helper": ([], 2, b"",
                b'{"class":"requests-helper","detail":"expected COMMAND --loop NAME"}\n'),
            "superloop-correspondence": (["watch"], 1, b"", usage),
            "superloop-steward": (["transcript", "watch"], 1, b"", usage),
            "superloop-antigravity-hook": (["pre-tool-use"], 0, b'{"decision":"allow"}\n', b""),
        }
        for name, arg, cause, end in (
            ("permission-triage-hook", "hook", "permission triage mode is missing or malformed", b""),
            ("superloop-claude-hook", "pre-tool-use", "hook-event-mismatch", b"\n"),
        ):
            reason = f"infrastructure-failure: {cause}; no policy judgment was made"
            body = dict(hookEventName="PreToolUse", permissionDecision="deny",
                        permissionDecisionReason=reason, additionalContext=reason)
            cases[name] = ([arg], 2, json.dumps({"hookSpecificOutput": body}).encode() + end,
                           (reason + "\n").encode())

        def capture(argv, cwd, env):
            program, *args = argv
            expected, status, out, err = cases[program.name]
            self.assertEqual(program, suite.paths[program.name])
            self.assertEqual(args, expected)
            self.assertEqual(cwd, suite.work)
            self.assertNotIn("PERMISSION_TRIAGE_HARNESS_BIN", env)
            self.assertNotIn("PERMISSION_TRIAGE_MODE", env)
            self.assertFalse((Path(env["PATH"]) / "ssh").exists())
            return status, out, err

        with patch.object(smoke, "invoke", side_effect=capture):
            suite.offline_entries()
            self.assertCountEqual([row["command"] for row in suite.checks], cases.keys())
            (suite.work / "unexpected").touch()
            with self.assertRaisesRegex(ValueError, "wrote to HOME"):
                suite.offline_entries()
            cases["door-ssh"] = (["x" * 4097], 125, b"", b"door-socket: connection failed\n")
            with self.assertRaisesRegex(ValueError, "door-ssh preflight mismatch"):
                suite.offline_entries()

    def test_coverage_requires_more_than_helper_version_dispatch(self):
        suite = smoke.Suite(self.root, self.work)
        suite.checks = [dict(command=name, args=[]) for name in suite.paths if name != "account"]
        suite.checks.append(dict(command="account", args=["--version"], category="helper"))
        with self.assertRaisesRegex(ValueError, "account"):
            suite.check_coverage()
        suite.checks.append(dict(command="account", args=[]))
        suite.check_coverage()

    def test_dispatch_compiled_explicit_and_relative(self):
        suite = smoke.Suite(self.root, self.work)
        for caller, _, helper, _ in smoke.DISPATCH:
            path = suite.paths[caller]
            path.parent.mkdir(exist_ok=True)
            with path.open("ab") as image:
                image.write(os.fsencode(suite.paths[helper]) + b"\0")

        def dispatch(argv, cwd, env):
            program, *args = argv
            for caller, words, helper, variable in smoke.DISPATCH:
                if program == suite.paths[caller] and args == words:
                    value = env.get(variable)
                    if value == helper:
                        prefix = "superloop: " if caller == "superloop" else ""
                        return 2, b"", (f"{prefix}{variable} must name the configured "
                                        f"absolute private {helper} helper\n").encode()
                    self.assertIn(value, [None, str(suite.paths[helper])])
                elif program != suite.paths[helper]:
                    continue
                if helper == "worker-run":
                    wall = b"0.001" if program == suite.paths[helper] else b"0.002"
                    return (2, b"RUN-REPORT exit=2 wall=" + wall + b"s verdict=usage\n",
                            b"REFUSED usage: worker-run fixture\n")
                return 0, b"", version_record(helper, suite.version)
            self.fail(f"unexpected call {argv}")

        with patch.object(smoke, "invoke", side_effect=dispatch):
            suite.dispatch()
        self.assertEqual(len(suite.checks), 12)
        suite.paths["superloop"].write_bytes(b"other-prefix")
        with patch.object(smoke, "invoke") as launch:
            with self.assertRaisesRegex(ValueError, "SUPERLOOP_ACCOUNT_BIN"):
                suite.dispatch()
            launch.assert_not_called()

    def test_child_environment_deadline_and_output_bound(self):
        with patch.dict(os.environ, {"SSH_AUTH_SOCK": "absent", "BASH_ENV": "forbidden"}):
            env = smoke.environment(self.work)
        self.assertNotIn("SSH_AUTH_SOCK", env)
        self.assertNotIn("BASH_ENV", env)
        cmd = ["/bin/sh", "-c"]
        self.assertEqual(smoke.invoke([*cmd, 'read -r word || printf "no stdin"'], self.work, env),
                         (0, b"no stdin", b""))
        with self.assertRaises(subprocess.TimeoutExpired):
            smoke.invoke([*cmd, "exec /bin/sleep 10"], self.work, env, timeout=0.1)
        with patch.object(smoke, "OUTPUT_LIMIT", 4), self.assertRaisesRegex(ValueError, "limit"):
            smoke.invoke([*cmd, "printf 123; printf 456 >&2"], self.work, env)

    def test_denied_group_signal_requires_a_reaped_leader_and_absent_group(self):
        child = Mock(pid=42, returncode=None)
        with patch("os.killpg", side_effect=[PermissionError(), ProcessLookupError()]) as signal:
            smoke.stop_group(child)
            child.wait.assert_called_once_with(timeout=1)
            self.assertEqual(signal.call_args_list, [call(42, smoke.signal.SIGKILL), call(42, 0)])
            child.kill.assert_not_called()
        with patch("os.killpg", side_effect=[PermissionError(), None]):
            with self.assertRaisesRegex(ValueError, "still present"):
                smoke.stop_group(child)
        child.returncode = 0
        with patch("os.killpg") as signal:
            smoke.stop_group(child)
            signal.assert_not_called()

    def test_transport_capture_has_no_system_search_path(self):
        suite = smoke.Suite(self.root, self.work)
        script = suite.paths["gateway-runner"]
        script.parent.mkdir(parents=True)
        script.write_bytes(smoke.stage.runner())
        script.chmod(0o700)
        suite.gateway()
        self.assertEqual([row["category"] for row in suite.checks], ["mock-transport"])
        self.assertEqual({p.name for p in Path(suite.env["PATH"]).iterdir()},
                         {"bash", "basename", "ssh"})


if __name__ == "__main__":
    unittest.main()

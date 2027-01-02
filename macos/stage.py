"""Assemble or verify an offline Apple silicon host tree without running its programs."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import sys
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[1]
PROFILES = ("debug", "release")
RUNNER = "libexec/superloop/gateway-runner"
TEMPLATE = "packages/lane-gateway/gateway-runner"
LANE_DIR = "share/superloop/lane"
LANE_SOURCE = "packages/superloop-lane/data"
LANE_INPUTS = (
    "Containerfile", "box-init", "claude-settings.json", "codex-config.toml",
    "vendor-proxy.service.in", "worker-AGENTS.md", "worker.service.in",
)
RENAMES = {
    "door-service": "superloop-lane-door-service",
    "door-ssh": "superloop-lane-door-ssh",
    "vendor-proxy": "superloop-lane-vendor-proxy",
}


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def layout():
    """Derive installed paths from the unconditional program inventory."""
    files = {}
    for row in (ROOT / "programs/installed.txt").read_text(encoding="utf-8").splitlines():
        if row.startswith(("@datadir@/", "server_kits ")):
            continue
        path = row.replace("@bindir@/", "bin/", 1).replace("@libexecdir@/", "libexec/", 1)
        require(re.fullmatch(r"(bin|libexec/superloop(?:/hooks)?)/[a-z][a-z0-9-]*", path),
                f"unrecognized program path {row!r}")
        require(path not in files, f"duplicate program {path}")
        name = path.split("/")[-1]
        files[path] = TEMPLATE if path == RUNNER else RENAMES.get(name, name)
    require(len(files) == len(set(files.values())) == 29 and RUNNER in files
            and sum(path.startswith("bin/") for path in files) == 14
            and all(files.get(f"libexec/superloop/{k}") == v for k, v in RENAMES.items()),
            "program inventory changed, review host mappings")
    return files


def lane_data():
    """Keep the seven build inputs separate from the executable inventory."""
    prefix = "@datadir@/superloop/lane/"
    rows = (ROOT / "programs/installed.txt").read_text(encoding="utf-8").splitlines()
    names = [row[len(prefix):] for row in rows if row.startswith(prefix)]
    require(sorted(names) == sorted(LANE_INPUTS), "review the lane data inventory")
    return {f"{LANE_DIR}/{name}": f"{LANE_SOURCE}/{name}" for name in LANE_INPUTS}


def version():
    with (ROOT / "Cargo.toml").open("rb") as f:
        value = tomllib.load(f)["workspace"]["package"]["version"]
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?", value),
            "unexpected workspace version")
    return value


def runner():
    data = (ROOT / TEMPLATE).read_bytes()
    require(data.count(b"@VERSION@") == 1, "review gateway-runner template")
    return data.replace(b"@VERSION@", version().encode("ascii"))


def physical(path):
    require(path.is_absolute() and path.resolve(strict=True) == path and path.is_dir(),
            f"expected an absolute physical directory at {path}")


def private(path, mode):
    info = path.lstat()
    require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == mode,
            f"unexpected owner or permissions at {path}")
    return info


def open_file(path, *, staged_mode=None, data_input=False):
    info = path.lstat() if staged_mode is None else private(path, staged_mode)
    require(stat.S_ISREG(info.st_mode), f"expected regular file at {path}")
    if data_input:
        require(info.st_uid == os.geteuid() and info.st_nlink == 1
                and not info.st_mode & 0o6022, f"unsafe data input at {path}")
    elif staged_mode is None:
        # Cargo can hard-link its debug outputs into the build cache.
        require(info.st_uid == os.geteuid() and info.st_mode & 0o100
                and not info.st_mode & 0o6022, f"unsafe build output at {path}")
    else:
        require(info.st_nlink == 1, f"linked staged file at {path}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(os.path.samestat(info, os.fstat(fd)), f"file changed at {path}")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def lane_bytes(source):
    path = ROOT / source
    physical(path.parent)
    with open_file(path, data_input=True) as f:
        data = f.read(65537)
    require(0 < len(data) <= 65536, f"invalid lane input size at {path}")
    return data


def check_image(stream, length):
    """Check thin arm64 MH_EXECUTE and the bounds of its load commands."""
    header = stream.read(32)
    require(len(header) == 32, "truncated Mach-O header")
    magic, cpu, subtype, kind, count, size, _, reserved = struct.unpack("<8I", header)
    require((magic, cpu, subtype, kind, reserved) == (0xFEEDFACF, 0x0100000C, 0, 2, 0),
            "expected a thin arm64 Mach-O executable")
    end = 32 + size
    require(2 <= count <= size // 8 and end <= length, "invalid Mach-O command table")
    entry = text_end = None
    for _ in range(count):
        start = stream.tell()
        require(start + 8 <= end, "truncated load command")
        command, width = struct.unpack("<II", stream.read(8))
        require(width >= 8 and width % 8 == 0 and start + width <= end, "invalid command size")
        if command == 0x80000028:  # LC_MAIN
            require(width == 24 and entry is None, "invalid entry command")
            entry = int.from_bytes(stream.read(8), "little")
        elif command == 0x19:  # LC_SEGMENT_64
            require(width >= 72, "truncated segment")
            name, _, _, offset, extent, _, protection, sections, _ = struct.unpack(
                "<16s4Q4I", stream.read(64))
            require(width == 72 + 80 * sections and offset + extent <= length,
                    "invalid segment bounds")
            if name.rstrip(b"\x00") == b"__TEXT":
                require(text_end is None and offset == 0 and protection & 4,
                        "invalid executable segment")
                text_end = extent
        stream.seek(start + width)
    require(stream.tell() == end and entry is not None and text_end is not None
            and end <= entry < text_end, "missing or invalid executable entry")
    stream.seek(0)


def inventory(root):
    data = lane_data()
    files = layout() | data
    directories = {root}
    for name in files:
        directories.update(root / p for p in Path(name).parents)
    for directory in sorted(directories, key=lambda p: len(p.parts)):
        require(stat.S_ISDIR(private(directory, 0o700).st_mode), f"unsafe folder {directory}")
        expected = {p.name for p in directories if p.parent == directory}
        expected.update(Path(k).name for k in files if (root / k).parent == directory)
        if directory == root:
            expected.add("manifest.json")
        require(set(os.listdir(directory)) == expected, f"inventory mismatch at {directory}")
    records = {}
    for path, source in files.items():
        with open_file(root / path, staged_mode=0o400 if path in data else 0o500) as f:
            length = os.fstat(f.fileno()).st_size
            if path == RUNNER or path in data:
                expected = runner() if path == RUNNER else lane_bytes(source)
                require(length == len(expected) and f.read() == expected, f"source mismatch at {path}")
                f.seek(0)
            else:
                check_image(f, length)
            records[path] = dict(source=source, size=length,
                                 sha256=hashlib.file_digest(f, "sha256").hexdigest())
    return records


def encode(files, profile, destination):
    data = dict(schema=2, target="aarch64-apple-darwin", workspace_version=version(),
                destination=str(destination), profile=profile, files=files)
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()


def _verify(root, destination, expected_sha256=None):
    """The temporary copy is checked against its intended final prefix."""
    physical(root)
    files = inventory(root)
    with open_file(root / "manifest.json", staged_mode=0o400) as f:
        encoded = f.read(65537)
    # Exact canonical comparison also rejects duplicate or unknown JSON fields.
    require(any(encoded == encode(files, profile, destination) for profile in PROFILES),
            "manifest does not match the candidate")
    digest = hashlib.sha256(encoded).hexdigest()
    require(expected_sha256 in (None, digest), "manifest SHA-256 mismatch")
    return digest


def verify(root, expected_sha256=None):
    check_prefix(root)
    return _verify(root, root, expected_sha256)


def publish(staging, destination):
    # Darwin RENAME_EXCL refuses an existing file, symlink or even empty directory.
    rename = ctypes.CDLL(None, use_errno=True).renamex_np
    rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(os.fsencode(staging), os.fsencode(destination), 0x4):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), str(destination))


def check_prefix(destination):
    physical(destination.parent)
    require(destination.name not in ("", ".", "..") and ":" not in str(destination)
            and not any(ord(ch) < 32 or ord(ch) == 127 for ch in str(destination)),
            "expected an absolute destination without colons or control characters")
    parent = destination.parent.stat()
    require(parent.st_uid == os.geteuid() and not parent.st_mode & 0o022,
            "destination parent must be owned by you and protected from other writers")


def check_destination(destination):
    check_prefix(destination)
    require(not os.path.lexists(destination), f"destination exists at {destination}")


def build_digests(path, source, destination, programs, data):
    """Read the staging evidence from the separately retained build record."""
    def unique(pairs):
        fields = dict(pairs)
        require(len(fields) == len(pairs), "duplicate build record field")
        return fields

    def invalid_number(token):
        raise ValueError(f"invalid build record number {token}")

    # The launcher emits one small JSON object with paths, hashes and tool metadata.
    with open_file(path, data_input=True) as f:
        raw = f.read(262145)
    require(len(raw) <= 262144, "oversized build record")
    try:
        record = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                            parse_constant=invalid_number)
    except RecursionError:
        raise ValueError("excessive build record nesting") from None
    require(isinstance(record, dict) and type(record.get("schema")) is int
            and record["schema"] == 1, "expected build record schema 1")
    for key, value in (("workspace_version", version()), ("profile", source.name),
                       ("artifact_dir", str(source)), ("destination", str(destination))):
        require(record.get(key) == value, f"build record {key} mismatch")
    artifacts = record.get("artifacts")
    inputs = record.get("data_sha256")
    binaries = {name for installed, name in programs.items() if installed != RUNNER}
    require(isinstance(artifacts, dict) and set(artifacts) == binaries,
            "build record artifact inventory mismatch")
    require(isinstance(inputs, dict) and inputs.keys() == data.keys(),
            "build record data inventory mismatch")
    expected = {installed: artifacts[name] for installed, name in programs.items()
                if installed != RUNNER}
    expected[RUNNER] = record.get("runner_sha256")
    expected.update(inputs)
    for installed, digest in expected.items():
        require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest),
                f"invalid build digest for {installed}")
    return expected


def prepare(source, destination, build_record):
    physical(source)
    check_destination(destination)
    require(source.name in PROFILES, "source must be the Cargo debug or release directory")
    # A different spelling of the source may denote the same directory on APFS.
    identity = source.stat()
    require(not any(os.path.samestat(identity, parent.stat()) for parent in destination.parents),
            "destination must be separate from the build outputs")
    programs = layout()
    data = lane_data()
    expected = build_digests(build_record, source, destination, programs, data)
    with tempfile.TemporaryDirectory(prefix=".macos-stage-", dir=destination.parent) as tmp:
        root = Path(tmp) / "tree"
        root.mkdir(mode=0o700)
        records = {}
        for path, name in (programs | data).items():
            target = root / path
            for folder in reversed(Path(path).parents):
                (root / folder).mkdir(exist_ok=True, mode=0o700)
            with target.open("xb") as out:
                if path == RUNNER or path in data:
                    content = runner() if path == RUNNER else lane_bytes(name)
                    out.write(content)
                    size = len(content)
                    digest = hashlib.sha256(content).hexdigest()
                else:
                    with open_file(source / name) as f:
                        size = os.fstat(f.fileno()).st_size
                        check_image(f, size)
                        digest = hashlib.file_digest(f, "sha256").hexdigest()
                        f.seek(0)
                        shutil.copyfileobj(f, out)
                require(digest == expected[path], f"build digest mismatch at {path}")
                os.fchmod(out.fileno(), 0o400 if path in data else 0o500)
            records[path] = dict(source=name, size=size, sha256=digest)
        encoded = encode(records, source.name, destination)
        with (root / "manifest.json").open("xb") as out:
            out.write(encoded)
            os.fchmod(out.fileno(), 0o400)
        digest = _verify(root, destination, hashlib.sha256(encoded).hexdigest())
        check_destination(destination)
        publish(root, destination)
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("prepare", allow_abbrev=False)
    build.add_argument("--source", required=True, type=Path)
    build.add_argument("--build-record", required=True, type=Path,
                       help="trusted JSON record written by macos/build.py")
    check = commands.add_parser("verify", allow_abbrev=False)
    check.add_argument("--sha256", help="expected manifest SHA-256 from a separate record")
    for command in (build, check):
        command.add_argument("--destination", required=True, type=Path)
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("this host staging tool requires macOS")
    os.umask(0o077)
    try:
        if args.command == "prepare":
            digest = prepare(args.source, args.destination, args.build_record)
        else:
            digest = verify(args.destination, args.sha256)
    except (OSError, ValueError, struct.error) as error:
        parser.exit(1, f"stage failed: {error}\n")
    print(digest)


if __name__ == "__main__":
    main()

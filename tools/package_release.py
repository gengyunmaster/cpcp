#!/usr/bin/env python3

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform as host_platform
import subprocess
import tarfile
import time
import zipfile


def command_output(command):
    result = subprocess.run(command, check=True, capture_output=True, text=True)
    return result.stdout.strip()


def compiler_from_cache(build_dir):
    for line in (build_dir / "CMakeCache.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith("CMAKE_CXX_COMPILER:FILEPATH="):
            return line.split("=", 1)[1]
    raise ValueError("CMAKE_CXX_COMPILER is missing from CMakeCache.txt")


def resolved_dependencies(vcpkg_root, build_dir, triplet):
    executable = vcpkg_root / ("vcpkg.exe" if os.name == "nt" else "vcpkg")
    install_root = build_dir / "vcpkg_installed"
    output = command_output([
        str(executable),
        "list",
        f"--x-install-root={install_root}",
    ])
    return sorted(line for line in output.splitlines() if line.strip())


def archive_entries(source_dir, binary, build_info, prefix):
    files = {
        "cpcp" + binary.suffix: binary,
        "README.md": source_dir / "README.md",
        "LICENSE": source_dir / "LICENSE",
        "SECURITY.md": source_dir / "SECURITY.md",
    }
    for directory, pattern in (("docs", "*.md"), ("licenses", "*.txt")):
        for path in (source_dir / directory).glob(pattern):
            files[path.relative_to(source_dir).as_posix()] = path
    recoverer = source_dir / "tools" / "reference-recoverer"
    files["tools/reference-recoverer/README.md"] = recoverer / "README.md"
    files["tools/reference-recoverer/cpcp_recover.py"] = recoverer / "cpcp_recover.py"
    files["tools/requirements.txt"] = source_dir / "tools" / "requirements.txt"
    entries = [(f"{prefix}/{name}", path.read_bytes(), 0o755 if name.startswith("cpcp") else 0o644)
               for name, path in files.items()]
    entries.append((f"{prefix}/build-info.json",
                    (json.dumps(build_info, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                    0o644))
    return sorted(entries, key=lambda entry: entry[0])


def write_tar_gz(output, entries, epoch):
    with output.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=epoch) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                for name, contents, mode in entries:
                    info = tarfile.TarInfo(name)
                    info.size = len(contents)
                    info.mtime = epoch
                    info.mode = mode
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    archive.addfile(info, io.BytesIO(contents))


def write_zip(output, entries, epoch):
    timestamp = time.gmtime(max(epoch, 315532800))[:6]
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, contents, mode in entries:
            info = zipfile.ZipInfo(name, timestamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 0
            info.external_attr = mode << 16
            archive.writestr(info, contents)


def main():
    parser = argparse.ArgumentParser(description="Package a deterministic cpcp release archive")
    parser.add_argument("--source-dir", required=True, type=Path)
    parser.add_argument("--build-dir", required=True, type=Path)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--platform", required=True, choices=("linux", "macos", "windows"))
    parser.add_argument("--architecture", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--triplet", required=True)
    args = parser.parse_args()

    epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    machine = host_platform.machine()
    expected_machines = {
        "x64": {"x86_64", "AMD64"},
        "arm64": {"arm64", "aarch64"},
    }
    if machine not in expected_machines[args.architecture]:
        raise ValueError(f"host architecture {machine!r} does not match {args.architecture}")
    vcpkg_root = Path(os.environ["VCPKG_ROOT"])
    compiler = compiler_from_cache(args.build_dir)
    manifest = json.loads((args.source_dir / "vcpkg.json").read_text(encoding="utf-8"))
    build_info = {
        "schema": "cpcp.build-info.v1",
        "version": args.version,
        "commit": args.commit,
        "source_date_epoch": epoch,
        "platform": args.platform,
        "architecture": args.architecture,
        "machine": machine,
        "vcpkg_triplet": args.triplet,
        "vcpkg_builtin_baseline": manifest["builtin-baseline"],
        "compiler": compiler,
        "compiler_version": command_output([compiler, "--version"]).splitlines()[0],
        "cmake_version": command_output(["cmake", "--version"]).splitlines()[0],
        "resolved_dependencies": resolved_dependencies(vcpkg_root, args.build_dir, args.triplet),
        "binary_sha256": hashlib.sha256(args.binary.read_bytes()).hexdigest(),
        "runner_os": os.environ.get("RUNNER_OS", "unknown"),
        "runner_image_version": os.environ.get("RUNNER_IMAGE_VERSION", "unknown"),
    }
    prefix = f"cpcp-{args.version}-{args.platform}-{args.architecture}"
    entries = archive_entries(args.source_dir, args.binary, build_info, prefix)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    archive = args.output_dir / (prefix + (".zip" if args.platform == "windows" else ".tar.gz"))
    temporary = archive.with_suffix(archive.suffix + ".part")
    if args.platform == "windows":
        write_zip(temporary, entries, epoch)
    else:
        write_tar_gz(temporary, entries, epoch)
    temporary.replace(archive)
    print(f"{archive.name}  {hashlib.sha256(archive.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    main()

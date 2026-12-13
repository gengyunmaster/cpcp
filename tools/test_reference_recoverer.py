#!/usr/bin/env python3

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


class RecovererTest:
    def __init__(self, cpcp):
        self.cpcp = Path(cpcp).resolve()
        self.script = Path(__file__).parent / "reference-recoverer" / "cpcp_recover.py"
        self.temp = tempfile.TemporaryDirectory(prefix="cpcp-reference-")
        self.root = Path(self.temp.name).resolve()
        self.repo = self.root / "repo"
        self.source = self.root / "source"
        self.password = self.root / "password.txt"
        self.password.write_text("test password\n", encoding="utf-8")
        os.chmod(self.password, 0o600)
        (self.source / "sub").mkdir(parents=True)
        (self.source / "empty.txt").write_bytes(b"")
        (self.source / "a.txt").write_bytes(b"hello")
        (self.source / "duplicate.txt").write_bytes(b"hello")
        (self.source / "sub" / "b.txt").write_bytes(b"world")
        pattern = bytes(range(256))
        (self.source / "many-chunks.bin").write_bytes(pattern * (17 * 1024 * 1024 // len(pattern)))
        if hasattr(os, "setxattr"):
            try:
                os.setxattr(self.source / "a.txt", "user.cpcp.reference", b"reference")
            except OSError:
                pass
        os.symlink("a.txt", self.source / "link.txt")
        self.run(self.cpcp, "repo", "init", str(self.repo),
                 "--password-file", str(self.password),
                 "--kdf-memory", "8MiB", "--kdf-iterations", "1",
                 "--chunk-size", "1MiB")
        self.run(self.cpcp, "backup", "add", str(self.source),
                 "--repo", str(self.repo), "--password-file", str(self.password))

    def run(self, *args, expected=0):
        result = subprocess.run(args, capture_output=True, text=True)
        if result.returncode != expected:
            raise AssertionError(
                f"command returned {result.returncode}, expected {expected}: "
                f"{' '.join(map(str, args))}\n{result.stderr}"
            )
        return result

    def recover(self, destination, password=None, expected=0):
        return self.run(
            sys.executable,
            str(self.script),
            "--repo", str(self.repo),
            "--to", str(destination),
            "--password-file", str(password or self.password),
            expected=expected,
        )

    def close(self):
        self.temp.cleanup()


def repository_digest(repository):
    digest = hashlib.sha256()
    for path in sorted(Path(repository).rglob("*")):
        if path.is_file():
            digest.update(path.relative_to(repository).as_posix().encode("utf-8"))
            digest.update(path.read_bytes())
    return digest.digest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cpcp", required=True)
    args = parser.parse_args()
    test = RecovererTest(args.cpcp)
    try:
        for _ in range(8):
            test.run(test.cpcp, "backup", "add", str(test.source),
                     "--repo", str(test.repo), "--password-file", str(test.password))
        (test.source / "generation.txt").write_bytes(b"snapshot-10")
        test.run(test.cpcp, "backup", "add", str(test.source),
                 "--repo", str(test.repo), "--password-file", str(test.password))
        restored = test.root / "restored"
        repository_before = repository_digest(test.repo)
        test.recover(restored)
        assert repository_digest(test.repo) == repository_before
        for relative in ("a.txt", "duplicate.txt", "empty.txt", "sub/b.txt", "many-chunks.bin"):
            assert (restored / "source" / relative).read_bytes() == (test.source / relative).read_bytes(), relative
        assert os.readlink(restored / "source" / "link.txt") == "a.txt"
        assert (restored / "source" / "generation.txt").read_bytes() == b"snapshot-10"

        recovery_result = test.run(
            test.cpcp, "repo", "key", "add-recovery-key",
            "--repo", str(test.repo), "--password-file", str(test.password),
            "--show-key", "--json"
        )
        recovery = test.root / "recovery.txt"
        recovery.write_text(json.loads(recovery_result.stdout)["recovery_key"] + "\n", encoding="utf-8")
        os.chmod(recovery, 0o600)
        test.run(
            test.cpcp, "repo", "rotate-epoch",
            "--repo", str(test.repo), "--password-file", str(test.password)
        )
        multi_slot = test.root / "multi-slot-restored"
        test.recover(multi_slot, recovery)
        assert (multi_slot / "source" / "a.txt").read_bytes() == b"hello"

        other_repo = test.root / "other-repo"
        test.run(test.cpcp, "repo", "init", str(other_repo),
                 "--password-file", str(test.password),
                 "--kdf-memory", "8MiB", "--kdf-iterations", "1",
                 "--chunk-size", "1MiB")
        backup_config = test.repo / "cpcp.config.backup.json"
        original_config = backup_config.read_bytes()
        backup_config.write_bytes((other_repo / "cpcp.config.json").read_bytes())
        test.recover(test.root / "divergent-config", expected=4)
        backup_config.write_bytes(original_config)

        wrong = test.root / "wrong-password.txt"
        wrong.write_text("wrong password\n", encoding="utf-8")
        os.chmod(wrong, 0o600)
        test.recover(test.root / "wrong", wrong, expected=5)

        for chunk in (test.repo / "chunks").glob("*/*/*"):
            with chunk.open("r+b") as stream:
                stream.seek(-1, os.SEEK_END)
                value = stream.read(1)
                stream.seek(-1, os.SEEK_END)
                stream.write(bytes([value[0] ^ 1]))
        tampered = test.root / "tampered"
        test.recover(tampered, expected=4)
        assert not (tampered / "source" / "a.txt").exists()
        print("Independent reference recoverer tests passed")
    finally:
        test.close()


if __name__ == "__main__":
    main()

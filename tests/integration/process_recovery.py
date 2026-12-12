#!/usr/bin/env python3

import argparse
import json
import os
import random
import subprocess
import tempfile
import time
from pathlib import Path


class ProcessRecoveryTest:
    def __init__(self, cpcp):
        self.cpcp = Path(cpcp).resolve()
        self.temp = tempfile.TemporaryDirectory(prefix="cpcp-process-recovery-")
        self.root = Path(self.temp.name).resolve()
        self.repository = self.root / "repo"
        self.source = self.root / "source"
        self.restored = self.root / "restored"
        self.source.mkdir()
        self.password = self.root / "password.txt"
        self.password.write_text("test password\n", encoding="utf-8")
        os.chmod(self.password, 0o600)
        self.payload = random.Random(9173).randbytes(16 * 1024 * 1024)
        (self.source / "large.bin").write_bytes(self.payload)

    def run(self, *args):
        result = subprocess.run(args, capture_output=True, text=True)
        if result.returncode != 0:
            raise AssertionError(
                f"command returned {result.returncode}: {' '.join(map(str, args))}\n"
                f"{result.stdout}\n{result.stderr}"
            )
        return result.stdout

    def cpcp_command(self, *args):
        return self.run(
            str(self.cpcp),
            *args,
            "--repo",
            str(self.repository),
            "--password-file",
            str(self.password),
        )

    def execute(self):
        self.run(
            str(self.cpcp),
            "repo",
            "init",
            str(self.repository),
            "--password-file",
            str(self.password),
            "--kdf-memory",
            "8MiB",
            "--kdf-iterations",
            "1",
            "--chunk-size",
            "1MiB",
        )
        process = subprocess.Popen(
            [
                str(self.cpcp),
                "backup",
                "add",
                str(self.source),
                "--repo",
                str(self.repository),
                "--password-file",
                str(self.password),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 60
            while True:
                if process.poll() is not None:
                    stdout, stderr = process.communicate()
                    raise AssertionError(
                        f"backup exited before forced termination: {process.returncode}\n"
                        f"{stdout}\n{stderr}"
                    )
                chunks = any(
                    path.is_file()
                    for path in self.repository.glob("chunks/*/*/*")
                )
                sessions = any(self.repository.glob("sessions/*.journal"))
                if chunks and sessions:
                    break
                if time.monotonic() >= deadline:
                    raise AssertionError("backup did not reach a persisted chunk checkpoint")
                time.sleep(0.005)
            process.kill()
            returncode = process.wait(timeout=10)
            if returncode == 0:
                raise AssertionError("backup unexpectedly completed during forced termination")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
            process.communicate()

        snapshots = json.loads(self.cpcp_command("snapshot", "list", "--json"))
        if snapshots["snapshots"]:
            raise AssertionError("forced termination published an incomplete snapshot")
        sessions = json.loads(self.cpcp_command("backup", "status", "--json"))["sessions"]
        if len(sessions) != 1:
            raise AssertionError("forced termination did not leave one resumable session")

        self.cpcp_command("backup", "resume", sessions[0]["session"], "--json")
        remaining = json.loads(self.cpcp_command("backup", "status", "--json"))["sessions"]
        if remaining:
            raise AssertionError("successful resume retained an active session")
        self.cpcp_command("repo", "verify", "--deep", "--json")
        self.cpcp_command(
            "snapshot",
            "restore",
            "latest-complete",
            "--to",
            str(self.restored),
            "--json",
        )
        restored = (self.restored / "source" / "large.bin").read_bytes()
        if restored != self.payload:
            raise AssertionError("restored content differs after forced process termination")

    def close(self):
        self.temp.cleanup()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cpcp", required=True)
    args = parser.parse_args()
    test = ProcessRecoveryTest(args.cpcp)
    try:
        test.execute()
    finally:
        test.close()
    print("Forced process termination, resume, verification, and restoration passed")


if __name__ == "__main__":
    main()

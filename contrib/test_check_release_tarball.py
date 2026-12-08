import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("check_release_tarball.py")
MEMBER = "release/coincube-mcp"


class ReleaseTarballTests(unittest.TestCase):
    def run_check(self, contents=None):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "release.tar.gz"
            marker = Path(directory) / "adapter-ran"
            with tarfile.open(archive, "w:gz") as tar:
                if contents is not None:
                    data = contents.replace("MARKER", str(marker)).encode()
                    info = tarfile.TarInfo(MEMBER)
                    info.mode = 0o755
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            result = subprocess.run(
                [sys.executable, str(SCRIPT), str(archive), MEMBER],
                capture_output=True, text=True, timeout=25,
            )
            return result, marker.exists()

    def test_missing_member_is_named(self):
        result, _ = self.run_check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(MEMBER, result.stdout + result.stderr)

    def test_failing_adapter_fails_check(self):
        result, ran = self.run_check("#!/bin/sh\ntouch 'MARKER'\nexit 1\n")
        self.assertTrue(ran, "the extracted adapter did not run")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("check failed", result.stdout + result.stderr)

    def test_adapter_stderr_credential_is_not_printed(self):
        secret = "made-up-credential-12345"
        result, ran = self.run_check(f"#!/bin/sh\ntouch 'MARKER'\necho {secret} >&2\nexit 1\n")
        self.assertTrue(ran, "the extracted adapter did not run")
        self.assertNotEqual(result.returncode, 0)
        output = result.stdout + result.stderr
        self.assertIn("check failed", output)
        # The stub exits immediately, so send() may raise BrokenPipeError or
        # receive() may raise RuntimeError. Either traceback is the diagnosis.
        self.assertIn("Traceback (most recent call last):", output)
        self.assertTrue(
            "BrokenPipeError" in output
            or "RuntimeError: invalid adapter protocol frame" in output,
            output,
        )
        self.assertNotIn(secret, output)


if __name__ == "__main__":
    unittest.main()

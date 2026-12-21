import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
import check_release_key_file as checker  # noqa: E402

SCRIPT = Path(__file__).with_name("check_release_key_file.py")
STAGE = "coincube-desktop-1.2.0-x86_64-unknown-linux-gnu"
KEY = "made-up-breez-key-0123456789"


def build(directory, members):
    path = Path(directory) / "release.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(f"{STAGE}/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


class KeyFileTests(unittest.TestCase):
    def problems(self, members, key=KEY):
        with tempfile.TemporaryDirectory() as d:
            return checker.check(build(d, members), STAGE, key)

    def test_good_tarball_passes(self):
        self.assertEqual(self.problems({"coincube": b"\x7fELF...", "breez-api-key": (KEY + "\n").encode()}), [])

    def test_missing_file_fails(self):
        problems = self.problems({"coincube": b"\x7fELF..."})
        self.assertIn("missing", problems[0])

    def test_empty_or_wrong_file_fails(self):
        self.assertIn("is empty", self.problems({"breez-api-key": b"\n"})[0])
        self.assertIn("does not hold", self.problems({"breez-api-key": b"other"})[0])

    def test_key_inside_a_binary_fails(self):
        binary = b"\x00" * 3 + KEY.encode() + b"\x00"
        problems = self.problems({"coincube": binary, "breez-api-key": KEY.encode()})
        self.assertEqual(problems, [f"{STAGE}/coincube contains the Breez API key"])

    def test_key_across_a_chunk_boundary_is_found(self):
        needle = KEY.encode()
        data = b"x" * (checker.CHUNK - 5) + needle + b"y"
        self.assertTrue(checker.contains(io.BytesIO(data), needle))
        self.assertFalse(checker.contains(io.BytesIO(b"x" * (checker.CHUNK * 2)), needle))

    def test_empty_expected_key_fails(self):
        self.assertIn("empty", self.problems({"breez-api-key": KEY.encode()}, key="")[0])

    def test_placeholder_key_fails(self):
        placeholder = checker.PLACEHOLDER
        problems = self.problems({"breez-api-key": placeholder.encode()}, key=placeholder)
        self.assertIn("placeholder", problems[0])

    def test_byte_order_mark_is_ignored(self):
        self.assertEqual(self.problems({"breez-api-key": ("\ufeff" + KEY + "\r\n").encode()}), [])

    def test_cli_never_prints_the_key(self):
        with tempfile.TemporaryDirectory() as d:
            tarball = build(d, {"coincube": KEY.encode(), "breez-api-key": KEY.encode()})
            result = subprocess.run([sys.executable, str(SCRIPT), str(tarball), STAGE],
                                    env=dict(os.environ, BREEZ_API_KEY=KEY), capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("contains the Breez API key", result.stderr)
            self.assertNotIn(KEY, result.stdout + result.stderr)


def tree(directory, files):
    root = Path(directory) / "COINCUBE.app"
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return root


BUNDLE_KEY = "Contents/Resources/breez-api-key"


class DirectoryTests(unittest.TestCase):
    def problems(self, files, key=KEY, key_path=BUNDLE_KEY):
        with tempfile.TemporaryDirectory() as d:
            return checker.check_dir(tree(d, files), key_path, key)

    def test_good_bundle_passes(self):
        files = {"Contents/MacOS/Coincube": b"\xcf\xfa\xed\xfe...", BUNDLE_KEY: (KEY + "\n").encode()}
        self.assertEqual(self.problems(files), [])

    def test_missing_empty_or_wrong_file_fails(self):
        self.assertIn("missing", self.problems({"Contents/MacOS/Coincube": b"x"})[0])
        self.assertIn("is empty", self.problems({BUNDLE_KEY: b"\n"})[0])
        self.assertIn("does not hold", self.problems({BUNDLE_KEY: b"other"})[0])

    def test_key_file_in_the_wrong_place_fails(self):
        problems = self.problems({"Contents/MacOS/breez-api-key": KEY.encode()})
        self.assertIn("missing", problems[0])
        self.assertIn("Contents/MacOS/breez-api-key contains the Breez API key", problems)

    def test_key_inside_a_binary_fails(self):
        files = {"Contents/MacOS/Coincube": b"\0" + KEY.encode(), BUNDLE_KEY: KEY.encode()}
        self.assertEqual(self.problems(files), ["Contents/MacOS/Coincube contains the Breez API key"])

    def test_key_path_outside_the_package_fails(self):
        files = {BUNDLE_KEY: KEY.encode()}
        self.assertIn("is outside", self.problems(files, key_path="../outside")[0])
        self.assertIn("is outside", self.problems(files, key_path="/etc/hosts")[0])

    def test_missing_package_fails(self):
        with tempfile.TemporaryDirectory() as d:
            problems = checker.check_dir(Path(d) / "absent", BUNDLE_KEY, KEY)
            self.assertIn("is not a directory", problems[0])

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_key_file_behind_a_symlinked_directory_fails(self):
        with tempfile.TemporaryDirectory() as d:
            outside = Path(d) / "outside"
            outside.mkdir()
            (outside / "breez-api-key").write_bytes(KEY.encode())
            root = tree(d, {"Contents/MacOS/Coincube": b"x"})
            (root / "Contents/Resources").symlink_to(outside)
            self.assertIn("is outside", checker.check_dir(root, BUNDLE_KEY, KEY)[0])

    @unittest.skipIf(os.name == "nt" or os.geteuid() == 0, "needs POSIX permissions, not root")
    def test_unreadable_directory_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = tree(d, {BUNDLE_KEY: KEY.encode(), "Contents/Frameworks/x": b"x"})
            locked = root / "Contents/Frameworks"
            locked.chmod(0)
            try:
                with self.assertRaises(PermissionError):
                    checker.check_dir(root, BUNDLE_KEY, KEY)
            finally:
                locked.chmod(0o755)

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_symlinked_key_file_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            # A symlink inside the package, so only the regular-file rule refuses it.
            root = tree(d, {"Contents/MacOS/Coincube": b"x"})
            real = root / "Contents/real-key"
            real.write_bytes(KEY.encode())
            (root / BUNDLE_KEY).parent.mkdir(parents=True)
            (root / BUNDLE_KEY).symlink_to(real)
            self.assertIn("not a regular file", checker.check_dir(root, BUNDLE_KEY, KEY)[0])

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_file_symlink_holding_key_fails(self):
        with tempfile.TemporaryDirectory() as d:
            outside = Path(d) / "outside-key"
            outside.write_bytes(KEY.encode())
            root = tree(d, {"Contents/MacOS/Coincube": b"x", BUNDLE_KEY: KEY.encode()})
            (root / "Contents/MacOS/leaked-outside").symlink_to(outside)
            (root / "Contents/MacOS/leaked-alias").symlink_to(Path("../Resources/breez-api-key"))
            problems = checker.check_dir(root, BUNDLE_KEY, KEY)
            self.assertIn("Contents/MacOS/leaked-outside contains the Breez API key", problems)
            self.assertIn("Contents/MacOS/leaked-alias contains the Breez API key", problems)

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_directory_symlink_holding_key_fails(self):
        with tempfile.TemporaryDirectory() as d:
            outside_dir = Path(d) / "outside"
            outside_dir.mkdir()
            (outside_dir / "secret").write_bytes(KEY.encode())
            root = tree(d, {"Contents/MacOS/Coincube": b"x", BUNDLE_KEY: KEY.encode()})
            (root / "Contents/Extra").symlink_to(outside_dir)
            self.assertEqual(
                checker.check_dir(root, BUNDLE_KEY, KEY),
                ["Contents/Extra/secret contains the Breez API key"],
            )

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_symlink_cycle_and_broken_symlink_do_not_crash(self):
        with tempfile.TemporaryDirectory() as d:
            root = tree(d, {"Contents/MacOS/Coincube": b"x", BUNDLE_KEY: KEY.encode()})
            (root / "Contents/loop").symlink_to("..")
            (root / "Contents/self-loop").symlink_to("self-loop")
            (root / "Contents/MacOS/broken").symlink_to("/nonexistent/coincube-test-target")
            (root / "Contents/MacOS/not-dir").symlink_to("Coincube/child")
            self.assertEqual(checker.check_dir(root, BUNDLE_KEY, KEY), [])

    def test_windows_layout(self):
        files = {"bin/coincube.exe": b"MZ...", "bin/breez-api-key": KEY.encode()}
        self.assertEqual(self.problems(files, key_path="bin/breez-api-key"), [])

    def test_placeholder_and_empty_key_fail(self):
        self.assertIn("placeholder", self.problems({BUNDLE_KEY: b"x"}, key=checker.PLACEHOLDER)[0])
        self.assertIn("empty", self.problems({BUNDLE_KEY: b"x"}, key=" ")[0])

    def test_check_env_cli(self):
        ok = subprocess.run([sys.executable, str(SCRIPT), "--check-env"],
                            env=dict(os.environ, BREEZ_API_KEY=KEY), capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0)
        self.assertNotIn(KEY, ok.stdout + ok.stderr)

        empty = subprocess.run([sys.executable, str(SCRIPT), "--check-env"],
                               env=dict(os.environ, BREEZ_API_KEY="  \n"), capture_output=True, text=True)
        self.assertEqual(empty.returncode, 1)
        self.assertIn("empty", empty.stderr)

        placeholder = subprocess.run([sys.executable, str(SCRIPT), "--check-env"],
                                     env=dict(os.environ, BREEZ_API_KEY=checker.PLACEHOLDER), capture_output=True, text=True)
        self.assertEqual(placeholder.returncode, 1)
        self.assertIn("placeholder", placeholder.stderr)

        usage = subprocess.run([sys.executable, str(SCRIPT), "--check-env", "extra"],
                               env=dict(os.environ, BREEZ_API_KEY=KEY), capture_output=True, text=True)
        self.assertEqual(usage.returncode, 2)

    def test_cli_never_prints_the_key(self):
        with tempfile.TemporaryDirectory() as d:
            root = tree(d, {"Contents/MacOS/Coincube": KEY.encode(), BUNDLE_KEY: KEY.encode()})
            result = subprocess.run([sys.executable, str(SCRIPT), "--dir", str(root), BUNDLE_KEY],
                                    env=dict(os.environ, BREEZ_API_KEY=KEY), capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(KEY, result.stdout + result.stderr)
            ok = subprocess.run([sys.executable, str(SCRIPT), "--dir", str(root), "Contents/MacOS/Coincube"],
                                env=dict(os.environ, BREEZ_API_KEY=KEY), capture_output=True, text=True)
            self.assertEqual(ok.returncode, 1)  # the other file still holds the key
            usage = subprocess.run([sys.executable, str(SCRIPT), "--dir", str(root)], capture_output=True, text=True)
            self.assertEqual(usage.returncode, 2)


if __name__ == "__main__":
    unittest.main()

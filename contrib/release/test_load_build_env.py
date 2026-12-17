import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
import load_build_env  # noqa: E402

SCRIPT = Path(__file__).with_name("load_build_env.py")
GOOD = (
    "# comment\n\n"
    "COINCUBE_API_URL=https://api.coincube.io\n"
    "COINCUBE_ENABLE_PASSKEY=1\n"
    "COINCUBE_PASSKEY_RP_ID=coincube.io\n"
)


def with_line(key, value):
    lines = [l for l in GOOD.splitlines() if not l.startswith(key + "=")]
    return "\n".join(lines + [f"{key}={value}"]) + "\n"


class ParseTests(unittest.TestCase):
    def test_tracked_file_is_valid(self):
        settings = load_build_env.parse(load_build_env.DEFAULT_FILE.read_text())
        self.assertEqual(set(settings), set(load_build_env.KEYS))

    def test_good_file(self):
        self.assertEqual(load_build_env.parse(GOOD)["COINCUBE_PASSKEY_RP_ID"], "coincube.io")

    def rejects(self, text, fragment):
        with self.assertRaises(load_build_env.BuildEnvError) as ctx:
            load_build_env.parse(text)
        self.assertIn(fragment, str(ctx.exception))

    def test_api_url_must_be_plain_https(self):
        self.rejects(with_line("COINCUBE_API_URL", "http://api.coincube.io"), "https://")
        self.rejects(with_line("COINCUBE_API_URL", "https://user:tok@api.coincube.io"), "credentials")
        self.rejects(with_line("COINCUBE_API_URL", "https://tok@api.coincube.io"), "credentials")
        self.rejects(with_line("COINCUBE_API_URL", "https://api.coincube.io/?token=x"), "query")
        self.rejects(with_line("COINCUBE_API_URL", "https://api.coincube.io/#x"), "query")
        self.rejects(with_line("COINCUBE_API_URL", "https://[::1"), "not a valid URL")
        self.rejects(with_line("COINCUBE_API_URL", "https://api.coincube.io:port"), "not a valid URL")

    def test_unknown_duplicate_missing_and_quoted(self):
        self.rejects(GOOD + "BREEZ_API_KEY=abc\n", "unknown key")
        self.rejects(GOOD + "COINCUBE_ENABLE_PASSKEY=1\n", "set twice")
        self.rejects("COINCUBE_ENABLE_PASSKEY=1\n", "missing")
        self.rejects(with_line("COINCUBE_PASSKEY_RP_ID", '"coincube.io"'), "quotes")
        self.rejects(with_line("COINCUBE_PASSKEY_RP_ID", "$(id)"), "quotes")
        self.rejects(GOOD + "garbage\n", "KEY=VALUE")

    def test_flag_and_rp_id(self):
        self.rejects(with_line("COINCUBE_ENABLE_PASSKEY", "true"), "0 or 1")
        self.rejects(with_line("COINCUBE_PASSKEY_RP_ID", "https://coincube.io"), "bare")


class CliTests(unittest.TestCase):
    def test_github_env_appends_every_key(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "build.env"
            src.write_text(GOOD)
            out = Path(d) / "github_env"
            out.write_text("EXISTING=1\n")
            env = dict(os.environ, GITHUB_ENV=str(out))
            subprocess.run([sys.executable, str(SCRIPT), "--file", str(src), "--github-env"], check=True, env=env,
                           capture_output=True)
            self.assertEqual(out.read_text().splitlines(), [
                "EXISTING=1",
                "COINCUBE_API_URL=https://api.coincube.io",
                "COINCUBE_ENABLE_PASSKEY=1",
                "COINCUBE_PASSKEY_RP_ID=coincube.io",
            ])

    def test_invalid_file_fails_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "build.env"
            src.write_text(with_line("COINCUBE_API_URL", "http://x"))
            out = Path(d) / "github_env"
            out.write_text("")
            env = dict(os.environ, GITHUB_ENV=str(out))
            result = subprocess.run([sys.executable, str(SCRIPT), "--file", str(src), "--github-env"], env=env,
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(out.read_text(), "")

    def test_shell_output_is_sourceable(self):
        result = subprocess.run(
            ["bash", "-c", f'eval "$({sys.executable} {SCRIPT} --shell)" && echo "$COINCUBE_API_URL"'],
            check=True, capture_output=True, text=True)
        self.assertEqual(result.stdout.strip(), "https://api.coincube.io")


if __name__ == "__main__":
    unittest.main()

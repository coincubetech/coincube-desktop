import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, str(Path(__file__).parent))
import load_build_env  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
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


class WorkflowLoaderTests(unittest.TestCase):
    def test_lan_signature_verifier_fetches_loader_from_workflow_revision(self):
        workflow = (REPO_ROOT / ".github/workflows/lan-signature-verifier.yml").read_text()
        self.assertNotIn("uses: ./.github/actions/load-build-env", workflow)
        verify_idx = workflow.index("name: Verify exact checked-out revision")
        fetch_idx = workflow.index("ref: ${{ github.workflow_sha }}")
        path_idx = workflow.index("path: .ci-build-env")
        load_idx = workflow.index("uses: ./.ci-build-env/.github/actions/load-build-env")
        tests_idx = workflow.index("phone_signer::signature_tests")
        self.assertLess(verify_idx, fetch_idx)
        self.assertLess(fetch_idx, path_idx)
        self.assertLess(path_idx, load_idx)
        self.assertLess(load_idx, tests_idx)

    def test_action_falls_back_when_checked_out_root_predates_build_env(self):
        action_src = REPO_ROOT / ".github/actions/load-build-env/action.yml"
        lines = action_src.read_text().splitlines()
        run_idx = lines.index("      run: |")
        script = textwrap.dedent("\n".join(lines[run_idx + 1:])) + "\n"

        with tempfile.TemporaryDirectory() as d:
            workspace = Path(d)
            loader_root = workspace / ".ci-build-env"
            action_dir = loader_root / ".github/actions/load-build-env"
            release_dir = loader_root / "contrib/release"
            action_dir.mkdir(parents=True)
            release_dir.mkdir(parents=True)
            shutil.copy2(action_src, action_dir / "action.yml")
            shutil.copy2(REPO_ROOT / "contrib/release/build.env", release_dir / "build.env")
            shutil.copy2(SCRIPT, release_dir / "load_build_env.py")

            github_env = workspace / "github_env"
            github_env.write_text("")
            env = dict(
                os.environ,
                GITHUB_ACTION_PATH=str(action_dir),
                GITHUB_ENV=str(github_env),
                ROOT=".",
            )
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", script],
                cwd=workspace,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("::warning::", result.stdout)
            expected = load_build_env.parse((REPO_ROOT / "contrib/release/build.env").read_text())
            self.assertEqual(
                github_env.read_text().splitlines(),
                [f"{k}={v}" for k, v in expected.items()],
            )


if __name__ == "__main__":
    unittest.main()

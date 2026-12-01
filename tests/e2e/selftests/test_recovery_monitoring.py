"""Keep synthetic monitoring participants away from public services."""
import pytest

from harness.recovery_monitoring import local_url


@pytest.mark.parametrize("url", [
    "https://api.coincube.com", "http://localhost:8080", "http://127.0.0.1",
    "http://127.0.0.1:8080/api", "http://user:secret@127.0.0.1:8080",
    "http://127.0.0.1:8080?token=value", "http://127.0.0.1:8080#fragment",
    "http://127.0.0.1:8080//external.example",
])
def test_local_fixture_refuses_nonlocal_or_ambiguous_origins(url):
    with pytest.raises(ValueError):
        local_url(url)


def test_local_fixture_accepts_its_bare_ephemeral_origin():
    assert local_url("http://127.0.0.1:49876") == "http://127.0.0.1:49876"


def test_fixture_keeps_distinct_attempt_logs_under_retained_root(tmp_path, monkeypatch):
    import importlib.util
    from pathlib import Path
    from types import SimpleNamespace
    import harness.recovery_monitoring as monitoring

    spec = importlib.util.spec_from_file_location("retention_conftest", Path(__file__).parents[1] / "conftest.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    paths = []

    class Participant:
        def __init__(self, receipt, directory):
            assert receipt == "source-bound-receipt"
            paths.append(directory)
            (directory / "api.log").write_text("retained evidence")

        def close(self):
            pass

    monkeypatch.setattr(monitoring, "LocalMonitoring", Participant)
    options = {"--qa-recovery-local": True, "--qa-recovery-binaries": "source-bound-receipt",
               "--qa-recovery-run-dir": str(tmp_path)}
    request = SimpleNamespace(config=SimpleNamespace(getoption=options.__getitem__))
    for _ in range(2):
        fixture = module.local_monitoring.__wrapped__(request)
        next(fixture)
        with pytest.raises(StopIteration):
            next(fixture)
    assert paths[0] != paths[1]
    for path in paths:
        assert path.parent == tmp_path / "cases"
        assert path.stat().st_mode & 0o077 == 0
        assert (path / "api.log").read_text() == "retained evidence"


def test_retained_case_root_refuses_symlinked_case_storage(tmp_path):
    from harness.recovery_monitoring import retained_case_directory
    external = tmp_path / "external"
    external.mkdir()
    (tmp_path / "cases").symlink_to(external, target_is_directory=True)
    with pytest.raises(ValueError, match="not a symlink"):
        retained_case_directory(tmp_path)
    assert list(external.iterdir()) == []


@pytest.mark.parametrize("repository", ["coincube", "coincube-desktop"])
@pytest.mark.parametrize("transport", ["ssh", "https"])
def test_build_accepts_verified_desktop_origins(tmp_path, monkeypatch, repository, transport):
    import harness.recovery_monitoring as monitoring
    desktop, api = tmp_path / "desktop", tmp_path / "api"
    def git(root, *args):
        if args[0] == "remote":
            name = repository if root == desktop else "coincube-api"
            return (f"git@github.com:coincubetech/{name}.git" if transport == "ssh"
                    else f"https://github.com/coincubetech/{name}.git")
        return "source-sha" if args[0] == "rev-parse" else ""
    monkeypatch.setattr(monitoring, "_git", git)
    class BuildReached(Exception):
        pass
    def build(*args, **kwargs):
        raise BuildReached
    monkeypatch.setattr(monitoring.subprocess, "run", build)
    with pytest.raises(BuildReached):
        monitoring.build_local(desktop, api, tmp_path / "run")


@pytest.mark.parametrize("origin", [
    "git@github.com:other/coincube.git", "https://github.com/coincubetech/coincube-api.git",
    "https://github.com/coincubetech/coincube-desktop.git.evil",
])
def test_build_refuses_unrelated_desktop_origins(tmp_path, monkeypatch, origin):
    import harness.recovery_monitoring as monitoring
    monkeypatch.setattr(monitoring, "_git", lambda *args: origin)
    with pytest.raises(ValueError, match="wrong repository origin"):
        monitoring.build_local(tmp_path / "desktop", tmp_path / "api", tmp_path / "run")


def test_close_force_stops_and_reaps_unresponsive_fixture(tmp_path, monkeypatch):
    import io
    import signal
    import subprocess
    from types import SimpleNamespace
    from unittest.mock import Mock
    import harness.recovery_monitoring as monitoring
    participant = monitoring.LocalMonitoring.__new__(monitoring.LocalMonitoring)
    process = SimpleNamespace(pid=12345, returncode=None, stdout=io.BytesIO())
    def reap(timeout=None):
        if timeout is not None:
            raise subprocess.TimeoutExpired("fixture", timeout)
        process.returncode = -signal.SIGKILL
    process.wait = Mock(side_effect=reap)
    process.poll = lambda: process.returncode
    participant.process, participant.log = process, io.BytesIO()
    signals = []
    monkeypatch.setattr(monitoring.os, "getpgid", lambda pid: pid)
    monkeypatch.setattr(monitoring.os, "killpg", lambda pid, sig: signals.append((pid, sig)))
    with pytest.raises(AssertionError, match="fixture failed"):
        participant.close()
    assert signals == [(12345, signal.SIGTERM), (12345, signal.SIGKILL)]
    assert process.returncode == -signal.SIGKILL
    assert process.stdout.closed
    assert participant.log.closed


def test_local_launcher_retains_each_invocations_build_and_results(tmp_path, monkeypatch):
    import ast
    from pathlib import Path
    from types import SimpleNamespace
    import harness.recovery_monitoring as monitoring
    script = Path(__file__).parents[1] / "run"
    tree = ast.parse(script.read_text())
    block = next(node for node in tree.body if isinstance(node, ast.If)
                 and isinstance(node.test, ast.Compare) and isinstance(node.test.left, ast.Constant)
                 and node.test.left.value == "--qa-recovery-local")
    code = compile(ast.Module(body=[block], type_ignores=[]), str(script), "exec")
    built, commands = [], []
    def build(desktop, api, directory):
        directory.mkdir(mode=0o700, exist_ok=True)
        built.append(directory)
        for name in ("build.json", "desktop-build.log", "api-build.log"):
            (directory / name).write_text(str(len(built)))
        return directory / "build.json"
    class Executed(Exception):
        pass
    def replace(python, command):
        commands.append(command)
        Path(next(arg.split("=", 1)[1] for arg in command if arg.startswith("--junitxml="))).write_text(str(len(commands)))
        raise Executed
    monkeypatch.setattr(monitoring, "build_local", build)
    for _ in range(2):
        args = ["--qa-recovery-local", "--qa-api-checkout", "/api", "--qa-recovery-run-dir", str(tmp_path)]
        namespace = {"args": args, "root": script.parent, "python": Path("/python"), "Path": Path,
                     "sys": SimpleNamespace(path=[]), "subprocess": monitoring.subprocess,
                     "os": SimpleNamespace(execv=replace, umask=lambda mode: None, environ={})}
        with pytest.raises(Executed):
            exec(code, namespace)
    assert built[0] != built[1]
    for index, (directory, command) in enumerate(zip(built, commands), 1):
        assert directory.parent == tmp_path / "invocations"
        assert directory.stat().st_mode & 0o077 == 0
        assert command[command.index("--qa-recovery-run-dir") + 1] == str(directory)
        for name in ("build.json", "desktop-build.log", "api-build.log", "results.xml"):
            assert (directory / name).read_text() == str(index)


def test_invocation_creates_a_fresh_nested_run_root(tmp_path):
    from harness.recovery_monitoring import retained_invocation_directory
    root = tmp_path / "new-parent" / "run"
    directory = retained_invocation_directory(root)
    assert directory.parent == root / "invocations"
    assert root.stat().st_mode & 0o077 == 0
    assert directory.stat().st_mode & 0o077 == 0

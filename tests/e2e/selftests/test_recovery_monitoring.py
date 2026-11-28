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

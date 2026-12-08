"""Exercise wrapper argument routing without bootstrap or live acceptance."""
import ast
from pathlib import Path
import stat
import sys
from types import SimpleNamespace

import pytest


class ExecIntercept(Exception):
    def __init__(self, argv):
        self.argv = argv


@pytest.fixture
def launcher():
    script = Path(__file__).resolve().parents[1] / "run"
    tree = ast.parse(script.read_text(), filename=str(script))
    # Exclude interpreter/venv/pip bootstrap; run the actual argument dispatcher.
    start = next(index for index, node in enumerate(tree.body)
                 if isinstance(node, ast.Assign)
                 and any(isinstance(target, ast.Name) and target.id == "args"
                         for target in node.targets))
    code = compile(ast.Module(body=tree.body[start:], type_ignores=[]), str(script), "exec")
    events = []

    def invoke(args, gui_status=0):
        def run(argv, **kwargs):
            events.append(("gui", argv))
            if kwargs:
                events.append(("inherited", kwargs["pass_fds"]))
            return SimpleNamespace(returncode=gui_status)

        def replace(executable, argv):
            events.append(("exec", argv))
            raise ExecIntercept(argv)

        namespace = {"__file__": str(script), "Path": Path,
                     "root": script.parent, "python": Path("/offline/python"),
                     "sys": SimpleNamespace(argv=[str(script), *args], stderr=sys.stderr),
                     "subprocess": SimpleNamespace(run=run),
                     "os": SimpleNamespace(execv=replace, umask=lambda mode: None, environ={},
                                           fstat=lambda fd: SimpleNamespace(st_mode=stat.S_IFIFO if fd == 3 else stat.S_IFSOCK),
                                           close=lambda fd: events.append(("closed", fd)))}
        with pytest.raises(ExecIntercept) as replaced:
            exec(code, namespace)
        return replaced.value.argv

    return invoke, events, script


@pytest.mark.parametrize("fresh_flags", [[], ["--qa-fresh"], ["--qa-fresh", "--qa-fresh"]])
def test_flow_refuses_to_sign_a_fresh_vault_after_gui_recovery(launcher, tmp_path, fresh_flags, capsys):
    invoke, events, script = launcher
    gui_options = ["--qa-gui-config", "gui.json", "--qa-gui-run-dir", str(tmp_path / "gui")]
    mobile_options = ["--qa-config", "mobile.json", "--qa-run-dir", str(tmp_path / "mobile"),
                      "--qa-confirm", "--qa-deadline", "60"]
    with pytest.raises(SystemExit) as stopped:
        invoke(["--qa-flow", *fresh_flags, *gui_options, *mobile_options])
    assert stopped.value.code == 2
    assert "GUI_RECOVERY_HANDOFF_UNAVAILABLE" in capsys.readouterr().err
    assert events == [("gui", ["/offline/python", str(script), "--qa-gui-recovery", *gui_options])]
    assert not (tmp_path / "mobile").exists()


def test_direct_fresh_flow_still_selects_the_strict_mobile_suite(launcher, tmp_path):
    invoke, events, script = launcher
    mobile_options = ["--qa-config", "mobile.json", "--qa-run-dir", str(tmp_path / "mobile"),
                      "--qa-confirm", "--qa-deadline", "60"]
    child = invoke(["--qa-fresh", *mobile_options])
    assert events == [("exec", child)]
    assert child[:4] == ["/offline/python", "-m", "pytest", str(script.parent / "test_full_flow.py")]
    assert "--qa-fresh" not in child


@pytest.mark.parametrize("gui_status", [1, 2])
def test_flow_gui_failure_or_block_never_starts_mobile(launcher, tmp_path, gui_status):
    invoke, events, _ = launcher
    with pytest.raises(SystemExit) as stopped:
        invoke(["--qa-flow", "--qa-fresh", "--qa-gui-config", "gui.json",
                "--qa-gui-run-dir", str(tmp_path / "gui"), "--qa-config", "mobile.json",
                "--qa-run-dir", str(tmp_path / "mobile")], gui_status=gui_status)
    assert stopped.value.code == gui_status
    assert [kind for kind, _ in events] == ["gui"]
    assert not (tmp_path / "mobile").exists()


@pytest.mark.parametrize("mode", ["--qa-compatibility", "--qa-preflight", "--self-test"])
def test_flow_rejects_substitutes_before_gui_or_mobile(launcher, mode):
    invoke, events, _ = launcher
    with pytest.raises(SystemExit, match="full strict acceptance"):
        invoke(["--qa-flow", "--qa-fresh", mode])
    assert events == []



@pytest.mark.parametrize("gui_status", [0, 1, 2])
def test_recovered_flow_reserves_descriptors_and_runs_only_after_gui(launcher, tmp_path, monkeypatch, capsys, gui_status):
    from harness import recovered_handoff

    invoke, events, _ = launcher
    gui, mobile = tmp_path / "gui", tmp_path / "mobile"
    monkeypatch.setattr(recovered_handoff, "settings", lambda *args: args)
    device = "c" * 64

    def admit(settings):
        events.append(("pixel_admission", settings))
        return device

    monkeypatch.setattr(recovered_handoff, "admit_pixel", admit)

    def handoff(settings, gui_dir, mobile_dir, deadline, *, admitted_device):
        assert admitted_device == device
        events.append(("handoff", (settings, gui_dir, mobile_dir, deadline)))
        return [{"chain": "testnet4", "txid": "a" * 64}]

    monkeypatch.setattr(recovered_handoff, "run", handoff)
    with pytest.raises(SystemExit) as stopped:
        invoke(["--qa-flow", "--qa-gui-config", "gui.json", "--qa-gui-run-dir", str(gui),
                "--qa-config", "mobile.json", "--qa-run-dir", str(mobile), "--qa-confirm",
                "--qa-recovered-nodes", "nodes.json", "--qa-deadline", "51"], gui_status=gui_status)
    assert stopped.value.code == gui_status
    assert [kind for kind, _ in events[:5]] == ["pixel_admission", "gui", "inherited", "closed", "closed"]
    assert events[1][1][-2:] == ["--qa-gui-pixel-target", device]
    assert events[2:5] == [("inherited", (3, 4)), ("closed", 3), ("closed", 4)]
    if gui_status:
        assert len(events) == 5
    else:
        assert events[5] == ("handoff", (("gui.json", "mobile.json", "nodes.json"), gui, mobile, 51))
        assert "a" * 64 in capsys.readouterr().out


def test_recovered_flow_blocks_before_desktop_without_the_pixel(launcher, tmp_path, monkeypatch, capsys):
    from harness import recovered_handoff
    from harness.state import Blocked

    invoke, events, _ = launcher
    monkeypatch.setattr(recovered_handoff, "settings", lambda *args: args)

    def blocked(_):
        raise Blocked("ANDROID_USB_COUNT", "No authorized wired Pixel.")

    monkeypatch.setattr(recovered_handoff, "admit_pixel", blocked)
    with pytest.raises(SystemExit) as stopped:
        invoke(["--qa-flow", "--qa-gui-config", "gui.json", "--qa-gui-run-dir", str(tmp_path / "gui"),
                "--qa-config", "mobile.json", "--qa-run-dir", str(tmp_path / "mobile"), "--qa-confirm",
                "--qa-recovered-nodes", "nodes.json"])
    assert stopped.value.code == 2
    assert events == [("closed", 3), ("closed", 4)]
    assert "ANDROID_USB_COUNT" in capsys.readouterr().err


def test_aggregate_rejects_a_directory_alias_before_gui(launcher, tmp_path):
    invoke, events, _ = launcher
    gui, alias = tmp_path / "gui", tmp_path / "alias"
    gui.mkdir()
    alias.symlink_to(gui, target_is_directory=True)
    with pytest.raises(SystemExit, match="canonical"):
        invoke(["--qa-flow", "--qa-gui-config", "gui.json", "--qa-gui-run-dir", str(gui),
                "--qa-config", "mobile.json", "--qa-run-dir", str(alias)])
    assert not events


def test_recovered_readback_does_not_start_gui_or_need_descriptors(launcher, tmp_path, monkeypatch, capsys):
    from harness import recovered_handoff

    invoke, events, _ = launcher
    gui, mobile = tmp_path / "gui", tmp_path / "mobile"
    monkeypatch.setattr(recovered_handoff, "settings", lambda *args: args)

    def handoff(settings, gui_dir, mobile_dir, deadline, *, readback_only):
        assert (settings, gui_dir, mobile_dir, deadline) == (("gui.json", "mobile.json", "nodes.json"), gui, mobile, 90)
        assert readback_only
        return [{"chain": "testnet4", "txid": "b" * 64}]

    monkeypatch.setattr(recovered_handoff, "run", handoff)
    with pytest.raises(SystemExit) as stopped:
        invoke(["--qa-recovered-readback", "--qa-gui-config", "gui.json", "--qa-gui-run-dir", str(gui),
                "--qa-config", "mobile.json", "--qa-run-dir", str(mobile), "--qa-recovered-nodes", "nodes.json"])
    assert stopped.value.code == 0
    assert not events
    assert "b" * 64 in capsys.readouterr().out

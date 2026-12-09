import os
from pathlib import Path
from subprocess import CompletedProcess
from types import SimpleNamespace
from xml.etree.ElementTree import Element

import pytest

from harness import android_phone, android_usb
from harness.state import Blocked


def test_transport_requires_one_authorized_wired_device(monkeypatch):
    monkeypatch.setattr(android_usb, "_run", lambda *_: b"""List of devices attached
192.0.2.1:5555 device product:remote transport_id:1
wired device usb:3-1 product:pixel transport_id:5
""")
    assert android_usb.wired_transport("adb") == "5"


def test_recovered_attach_refuses_other_pixel_before_binding(monkeypatch, tmp_path):
    isolated_lock = tmp_path / "fixture.lock"
    monkeypatch.setattr(android_phone, "os", SimpleNamespace(
        O_CREAT=os.O_CREAT, O_RDWR=os.O_RDWR, O_NOFOLLOW=os.O_NOFOLLOW,
        open=lambda _path, flags, mode: os.open(isolated_lock, flags, mode),
        close=os.close, fstat=os.fstat, getuid=os.getuid,
    ))
    monkeypatch.setattr(android_phone, "_require_local_usb", lambda config: None)
    ui = SimpleNamespace(identity=lambda: ("fixture-window", b"1234"))
    monkeypatch.setattr(android_phone, "_approved_usb", lambda config: ({"build": 52}, ui))
    monkeypatch.setattr(android_phone, "require_foreground_build", lambda *args: None)
    monkeypatch.setattr(android_phone, "_usb_identity", lambda _: ("DIFFERENTPIXEL", "0"))
    strict = SimpleNamespace(
        pin=lambda *args: pytest.fail("A different Pixel must not pin the QA build."),
        bind_phone=lambda *args: pytest.fail("A different Pixel must not pin the signing process."),
    )
    config = {"apk": "/fixture/app.apk", "sdk": "/fixture/sdk"}
    attachment = android_phone.attach_android(config, strict, expected_device="a" * 64)
    reached_signing_body = False
    with pytest.raises(Blocked) as error:
        with attachment:
            reached_signing_body = True
    assert not reached_signing_body, "A different Pixel must not reach the recovered signing body."
    assert error.value.code == "ANDROID_USB_CHANGED"


@pytest.mark.parametrize(("devices", "code"), [
    ("wireless device product:remote transport_id:1", "ANDROID_USB_COUNT"),
    ("first device usb:1-1 transport_id:1\nsecond device usb:1-2 transport_id:2", "ANDROID_USB_COUNT"),
    ("wired unauthorized usb:1-1 transport_id:2", "ANDROID_USB_AUTH"),
    ("wired offline usb:1-1 transport_id:2", "ANDROID_USB_AUTH"),
])
def test_transport_rejects_ambiguous_and_unavailable_devices(monkeypatch, devices, code):
    monkeypatch.setattr(android_usb, "_run", lambda *_: devices.encode())
    with pytest.raises(Blocked) as error:
        android_usb.wired_transport("adb")
    assert error.value.code == code


def test_preflight_refuses_incompatible_update_without_touching_apps(monkeypatch, tmp_path):
    commands = []
    apk = tmp_path / "reviewed.apk"
    apk.write_bytes(b"reviewed apk")

    def run(args, **kwargs):
        command = list(map(str, args))
        commands.append(command)
        if command[1:] == ["devices", "-l"]:
            output = b"wire device usb:1-1 transport_id:6\n"
        elif command[1:3] == ["dump", "badging"]:
            output = b"package: name='io.coincube.keychainApp' versionCode='52' versionName='1.1.1'\n"
        elif command[1:3] == ["verify", "--print-certs"]:
            digest = "a" * 64 if Path(command[-1]).name == "candidate.apk" else "b" * 64
            output = f"Signer #1 certificate SHA-256 digest: {digest}\n".encode()
        elif command[1:] == ["-t", "6", "shell", "am", "get-current-user"]:
            output = b"0\n"
        elif command[1:] == ["-t", "6", "shell", "pm", "list", "packages", "--user", "0", "io.coincube.keychainApp"]:
            output = b"package:io.coincube.keychainApp\n"
        elif command[1:] == ["-t", "6", "shell", "pm", "path", "--user", "0", "io.coincube.keychainApp"]:
            output = b"package:/data/app/coincube/base.apk\n"
        elif command[1:4] == ["-t", "6", "pull"]:
            assert command[4] == "/data/app/coincube/base.apk"
            Path(command[5]).write_bytes(b"installed apk")
            output = b""
        else:
            pytest.fail("Unexpected device operation")
        return CompletedProcess(command, 0, output)

    monkeypatch.setattr(android_usb.subprocess, "run", run)
    with pytest.raises(Blocked) as error:
        android_usb.preflight(apk, tmp_path / "sdk")
    assert error.value.code == "ANDROID_SIGNER_MISMATCH"
    assert all(not {"install", "uninstall", "clear"} & set(command) for command in commands)


def test_smoke_requires_byte_identical_installed_qa_app(monkeypatch):
    monkeypatch.setattr(android_usb, "_preflight", lambda *_: ({
        "package": android_usb.QA_PACKAGE, "installed_matches_candidate": False,
    }, ("adb", "-t", "5")))
    with pytest.raises(Blocked) as error:
        android_usb.public_smoke("fixture.apk", "/sdk")
    assert error.value.code == "ANDROID_SMOKE_BUILD"


def test_smoke_taps_one_enabled_v3_button_without_entering_email(monkeypatch):
    monkeypatch.setattr(android_usb, "_preflight", lambda *_: ({
        "package": android_usb.QA_PACKAGE, "installed_matches_candidate": True,
    }, ("adb", "-t", "5")))
    monkeypatch.setattr(android_usb.AndroidUI, "identity", lambda _: ("f01", b"42"))
    welcome = [
        Element("node", {"content-desc": "Get started"}),
        Element("node", {"content-desc": "I have an account", "class": "android.widget.Button", "package": android_usb.QA_PACKAGE,
                         "enabled": "true", "clickable": "true", "bounds": "[10,20][50,80]"}),
    ]
    email = [
        Element("node", {"text": "What's your email?"}),
        Element("node", {"text": "Continue"}),
        Element("node", {"class": "android.widget.EditText"}),
    ]
    screens = iter((welcome, welcome, email))
    monkeypatch.setattr(android_usb.AndroidUI, "snapshot", lambda *_, **kwargs: next(screens))
    commands = []
    monkeypatch.setattr(android_usb, "_run", lambda *args: commands.append(args))

    assert android_usb.public_smoke("fixture.apk", "/sdk")["status"] == "public_v3_smoke_passed"
    assert commands == [("adb", "-t", "5", "shell", "input", "touchscreen", "tap", "30", "50")]


def test_tap_refuses_duplicate_controls(monkeypatch):
    control = Element("node", {"content-desc": "I have an account", "class": "android.widget.Button", "package": android_usb.QA_PACKAGE,
                               "enabled": "true", "clickable": "true", "bounds": "[10,20][50,80]"})
    monkeypatch.setattr(android_usb, "_run", lambda *_: pytest.fail("Duplicate controls must not dispatch input."))
    ui = android_usb.AndroidUI(("adb", "-t", "5"))
    with pytest.raises(Blocked) as error:
        ui.tap_button([control, control], "I have an account", ("f01", b"42"))
    assert error.value.code == "ANDROID_CONTROL"


def test_candidate_verification_uses_one_private_snapshot(monkeypatch, tmp_path):
    apk = tmp_path / "input.apk"
    apk.write_bytes(b"before rebuild")

    def inspect(candidate, sdk):
        assert sdk == tmp_path / "sdk"
        assert candidate != apk
        assert candidate.parent.stat().st_mode & 0o077 == 0
        apk.write_bytes(b"after rebuild")
        assert candidate.read_bytes() == b"before rebuild"
        return {"status": "preflight_only"}, ("adb", "-t", "5")

    monkeypatch.setattr(android_usb, "_check_candidate", inspect)
    assert android_usb.preflight(apk, tmp_path / "sdk") == {"status": "preflight_only"}


def test_installed_split_packages_are_not_bound_by_the_base_digest(monkeypatch):
    def run(*command):
        if "list" in command:
            return b"package:io.coincube.keychainApp.qa\n"
        if "path" in command:
            return b"package:/data/app/fixture/base.apk\npackage:/data/app/fixture/split_config.arm64.apk\n"
        pytest.fail("Split APKs must be refused before pulling or hashing the base.")

    monkeypatch.setattr(android_usb, "_run", run)
    with pytest.raises(Blocked) as error:
        android_usb._installed_apk(("adb", "-t", "5"), "0", android_usb.QA_PACKAGE, "apksigner")
    assert error.value.code == "ANDROID_INSTALLED_SPLIT"


@pytest.mark.parametrize("changed_at", [2, 3])
def test_smoke_rechecks_installed_bytes_in_the_original_process(monkeypatch, changed_at):
    expected = {"package": android_usb.QA_PACKAGE, "installed_matches_candidate": True, "apk_sha256": "a" * 64}
    calls = []

    def preflight(*_):
        calls.append("build")
        observed = dict(expected)
        if len(calls) == changed_at:
            observed["apk_sha256"] = "b" * 64
        return observed, ("adb", "-t", "5")

    monkeypatch.setattr(android_usb, "_preflight", preflight)
    monkeypatch.setattr(android_usb.AndroidUI, "identity", lambda _: ("f01", b"42"))
    welcome = [Element("node", {"text": "Get started\nI have an account"})]
    email = [Element("node", {"text": "What's your email?\nContinue", "class": "android.widget.EditText"})]
    screens = iter((welcome, email))
    monkeypatch.setattr(android_usb.AndroidUI, "snapshot", lambda *_, **kwargs: next(screens))
    taps = []
    monkeypatch.setattr(android_usb.AndroidUI, "tap_button", lambda *_: taps.append(True))

    with pytest.raises(Blocked, match="installed QA app or foreground process changed"):
        android_usb.public_smoke("fixture.apk", "/sdk")
    assert taps == ([] if changed_at == 2 else [True])

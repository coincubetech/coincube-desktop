"""Wired Android V3 build admission and public UI checks."""
from hashlib import file_digest
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
import time
from xml.etree import ElementTree
from zipfile import BadZipFile, ZipFile

from .qa_build import BUNDLE
from .state import Blocked

QA_PACKAGE = BUNDLE + ".qa"
V3_BUILDS = frozenset({51, 52})


def _run(*args, deadline=None):
    timeout = 45 if deadline is None else min(45, deadline - time.monotonic())
    if timeout <= 0:
        raise Blocked("ANDROID_TIMEOUT", "The Android USB observation deadline expired.")
    try:
        return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=timeout, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        raise Blocked("ANDROID_TOOL", "An Android SDK or USB command failed.") from None


def wired_transport(adb):
    wired = []
    for line in _run(adb, "devices", "-l").decode(errors="replace").splitlines():
        match = re.fullmatch(r"\S+\s+(\S+)\s+(.*)", line)
        if match and any(field.startswith("usb:") and len(field) > 4
                         for field in match[2].split()):
            wired.append((match[1], match[2]))
    if len(wired) != 1:
        raise Blocked("ANDROID_USB_COUNT", "Connect exactly one Android phone by USB.")
    status, details = wired[0]
    transport = re.search(r"(?:^|\s)transport_id:([1-9][0-9]*)(?:\s|$)", details)
    if status != "device" or not transport:
        raise Blocked("ANDROID_USB_AUTH", "The wired Android device is offline or unauthorized.")
    return transport[1]


def _certificate(apksigner, apk):
    verified = _run(apksigner, "verify", "--print-certs", apk).decode(errors="replace")
    fingerprints = re.findall(r"(?m)^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-f]{64})$", verified)
    if len(fingerprints) != 1:
        raise Blocked("ANDROID_APK_SIGNER", "QA needs an APK with one verifiable signer.")
    return fingerprints[0]


def _apk_identity(aapt, apk):
    metadata = _run(aapt, "dump", "badging", apk).decode(errors="replace")
    package = re.search(r"(?m)^package: name='([^']+)' versionCode='([0-9]{1,10})' ", metadata)
    if not package or package[1] not in (BUNDLE, QA_PACKAGE) or "application-debuggable" in metadata:
        raise Blocked("ANDROID_APK_IDENTITY", "Use a release APK for COINCUBE Mobile or its isolated QA package.")
    build = int(package[2])
    if build not in V3_BUILDS:
        raise Blocked("ANDROID_APK_BUILD", "Android QA needs a reviewed V3 build.")
    return package[1], build


def _apk_sha256(apk):
    with apk.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def _installed_apk(device, user, package, apksigner):
    packages = _run(*device, "shell", "pm", "list", "packages", "--user", user, package)
    if ("package:" + package).encode() not in packages.splitlines():
        return None
    paths = _run(*device, "shell", "pm", "path", "--user", user, package).decode(errors="replace").splitlines()
    if len(paths) > 1:
        raise Blocked("ANDROID_INSTALLED_SPLIT", "Android admission requires a standalone installed APK.")
    if not paths or not re.fullmatch(r"package:/data/app/(?:[A-Za-z0-9_.~+=-]+/)+base\.apk", paths[0]):
        raise Blocked("ANDROID_INSTALLED_APK", "The installed package's base APK could not be verified.")
    base = paths[0].removeprefix("package:")
    with TemporaryDirectory(prefix="coincube-qa-apk-") as directory:
        local = Path(directory) / "installed.apk"
        _run(*device, "pull", base, local)
        return _certificate(apksigner, local), _apk_sha256(local)


def _validate_contract(apk, abi):
    if abi not in {"arm64-v8a", "armeabi-v7a", "x86_64"}:
        raise Blocked("ANDROID_ABI", "The USB device's Android ABI is unsupported.")
    try:
        with ZipFile(apk) as archive:
            env = dict(line.split("=", 1) for line in archive.read("assets/flutter_assets/.env").decode().splitlines()
                       if "=" in line)
            binary = archive.read("lib/" + abi + "/libapp.so")
    except (BadZipFile, OSError, ValueError, KeyError):
        raise Blocked("ANDROID_APK_CONTENT", "The QA APK is missing the production configuration or device-specific Flutter code.") from None
    expected = {"API_URL": "https://api.coincube.io/api/v1/", "GRPC_HOST": "grpc.coincube.io",
                "GRPC_PORT": "443", "GRPC_TLS": "true"}
    if any(env.get(key) != value for key, value in expected.items()):
        raise Blocked("ANDROID_APK_ENDPOINTS", "Android strict QA needs production REST and TLS gRPC settings.")
    if b"qa-home-refresh-trigger" not in binary:
        raise Blocked("ANDROID_APK_HOOK", "The APK lacks the compiled QA Home-refresh contract.")


def _preflight(apk, sdk):
    apk, sdk = Path(apk), Path(sdk)
    if not apk.is_absolute() or not sdk.is_absolute() or not apk.is_file():
        raise Blocked("ANDROID_APK_CONFIG", "Use absolute paths to the candidate APK and Android SDK.")
    with TemporaryDirectory(prefix="coincube-qa-candidate-") as directory:
        candidate = Path(directory) / "candidate.apk"
        try:
            shutil.copyfile(apk, candidate)
        except OSError:
            raise Blocked("ANDROID_APK_CONFIG", "The candidate APK could not be copied for verification.") from None
        return _check_candidate(candidate, sdk)


def _check_candidate(apk, sdk):
    adb = sdk / "platform-tools/adb"
    tools = sdk / "build-tools/36.0.0"
    transport = wired_transport(adb)
    device = (adb, "-t", transport)
    package, build = _apk_identity(tools / "aapt2", apk)
    candidate_signer = _certificate(tools / "apksigner", apk)
    user = _run(*device, "shell", "am", "get-current-user").decode(errors="replace").strip()
    if not re.fullmatch(r"0|[1-9][0-9]{0,8}", user):
        raise Blocked("ANDROID_USER", "The active Android user could not be established.")
    installed = _installed_apk(device, user, package, tools / "apksigner")
    if installed and installed[0] != candidate_signer:
        raise Blocked("ANDROID_SIGNER_MISMATCH", "The APK cannot replace this install with the verified signer. App data was untouched.")
    abi = _run(*device, "shell", "getprop", "ro.product.cpu.abi").decode(errors="replace").strip()
    _validate_contract(apk, abi)
    if wired_transport(adb) != transport:
        raise Blocked("ANDROID_USB_CHANGED", "The USB transport changed during admission.")
    fingerprint = _apk_sha256(apk)
    return {
        "status": "preflight_only", "package": package, "build": build, "apk_sha256": fingerprint,
        "installed": installed is not None,
        "installed_matches_candidate": installed == (candidate_signer, fingerprint),
    }, device


def preflight(apk, sdk):
    """Verify USB transport and candidate APK compatibility without installing it."""
    receipt, _ = _preflight(apk, sdk)
    return receipt


class AndroidUI:
    """Observe a single foreground QA process and tap exact public controls."""

    def __init__(self, device):
        self.device = device

    def command(self, *args, deadline=None):
        if deadline is None:
            return _run(*self.device, *args)
        return _run(*self.device, *args, deadline=deadline)

    def identity(self, *, deadline=None):
        windows = self.command("shell", "dumpsys", "window", "displays", deadline=deadline).decode(errors="replace")
        focus = re.findall(r"(?m)^\s*mCurrentFocus=Window\{([0-9a-f]+) u[0-9]+ ([^/]+)/[^}\s]+\}\s*$",
                           windows)
        if len(focus) != 1 or focus[0][1] != QA_PACKAGE:
            raise Blocked("ANDROID_FOREGROUND", "The isolated QA app must hold Android's window focus.")
        pid = self.command("shell", "pidof", QA_PACKAGE, deadline=deadline).strip()
        if not re.fullmatch(rb"[1-9][0-9]*", pid):
            raise Blocked("ANDROID_PROCESS", "The QA app must have one foreground process.")
        return focus[0][0], pid

    def snapshot(self, identity, *, deadline=None):
        observe = self.identity if deadline is None else lambda: self.identity(deadline=deadline)
        if observe() != identity:
            raise Blocked("ANDROID_PROCESS", "The foreground QA app changed.")
        data = self.command("exec-out", "uiautomator", "dump", "/dev/tty", deadline=deadline)
        match = re.search(rb"<hierarchy\b.*?</hierarchy>", data, re.S)
        if not match:
            raise Blocked("ANDROID_ACCESSIBILITY", "Android UI Automator did not expose an accessibility tree.")
        try:
            root = ElementTree.fromstring(match[0])
        except ElementTree.ParseError:
            raise Blocked("ANDROID_ACCESSIBILITY", "Android UI Automator returned incomplete accessibility data.") from None
        nodes = [node for node in root.iter("node") if node.get("package") == QA_PACKAGE]
        if not nodes or observe() != identity:
            raise Blocked("ANDROID_ACCESSIBILITY", "A stable QA accessibility tree could not be observed.")
        return nodes

    @staticmethod
    def values(node):
        return {s.strip() for field in ("text", "content-desc") for s in node.get(field, "").splitlines() if s.strip()}

    def tap_button(self, nodes, title, identity):
        controls = [n for n in nodes if n.get("package") == QA_PACKAGE and title in self.values(n)
                    and n.get("class") == "android.widget.Button" and n.get("enabled") == n.get("clickable") == "true"]
        if len(controls) != 1:
            raise Blocked("ANDROID_CONTROL", "The exact enabled V3 public button is missing or ambiguous.")
        self.tap(controls[0], identity)

    def tap(self, node, identity, *, deadline=None):
        left, top, right, bottom = bounds(node)
        process = self.identity() if deadline is None else self.identity(deadline=deadline)
        if node.get("package") != QA_PACKAGE or process != identity:
            raise Blocked("ANDROID_CONTROL", "The target bounds or the foreground QA app changed.")
        self.command("shell", "input", "touchscreen", "tap", str((left + right) // 2),
                     str((top + bottom) // 2), deadline=deadline)

    def require_secure(self, identity, *, deadline=None):
        windows = self.command("shell", "dumpsys", "window", "windows", deadline=deadline).decode(errors="replace")
        matches = [block for block in re.split(r"(?m)^\s*Window #\d+ ", windows)
                   if block.startswith(f"Window{{{identity[0]} ") and QA_PACKAGE + "/" in block.splitlines()[0]]
        observe = self.identity if deadline is None else lambda: self.identity(deadline=deadline)
        if (len(matches) != 1 or not re.search(r"(?m)^\s*fl=[^\n]*\bSECURE\b", matches[0])
                or observe() != identity):
            raise Blocked("ANDROID_SECURE_WINDOW", "The exact foreground QA window must have screenshot protection enabled.")


def bounds(node):
    match = re.fullmatch(r"\[([0-9]{1,5}),([0-9]{1,5})\]\[([0-9]{1,5}),([0-9]{1,5})\]",
                         node.get("bounds", ""))
    if match:
        left, top, right, bottom = map(int, match.groups())
        if left < right and top < bottom:
            return left, top, right, bottom
    raise Blocked("ANDROID_CONTROL", "Android did not report usable accessibility bounds.")


def require_foreground_build(apk, sdk, ui, identity, expected):
    if ui.identity() != identity:
        raise Blocked("ANDROID_PROCESS", "The QA app changed during installed-build verification.")
    observed, device = _preflight(apk, sdk)
    if (device != ui.device or observed != expected or not observed["installed_matches_candidate"]
            or ui.identity() != identity):
        raise Blocked("ANDROID_APK_CHANGED", "The installed QA app or foreground process changed.")


def public_smoke(apk, sdk):
    """Exercise one real V3 navigation transition without entering credentials."""
    receipt, device = _preflight(apk, sdk)
    if receipt["package"] != QA_PACKAGE or not receipt["installed_matches_candidate"]:
        raise Blocked("ANDROID_SMOKE_BUILD", "The installed isolated QA app must match the candidate APK bytes.")
    ui = AndroidUI(device)
    identity = ui.identity()
    require_foreground_build(apk, sdk, ui, identity, receipt)
    welcome = ui.snapshot(identity)
    labels = set().union(*(ui.values(n) for n in welcome))
    if not {"Get started", "I have an account"} <= labels:
        raise Blocked("ANDROID_SMOKE_WELCOME", "V3 onboarding must start on its public Welcome screen.")
    ui.tap_button(welcome, "I have an account", identity)
    until = time.monotonic() + 15
    while time.monotonic() < until:
        email = ui.snapshot(identity, deadline=until)
        labels = set().union(*(ui.values(n) for n in email))
        if ({"What's your email?", "Continue"} <= labels
                and any(n.get("class") == "android.widget.EditText" for n in email)):
            require_foreground_build(apk, sdk, ui, identity, receipt)
            return {**receipt, "status": "public_v3_smoke_passed"}
        time.sleep(.25)
    raise Blocked("ANDROID_SMOKE_EMAIL", "V3 did not navigate to the public email entry screen.")

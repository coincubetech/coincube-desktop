"""Run only public Desktop navigation through a private, trusted Mac2 server."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import tempfile
import time
import urllib.request
import uuid


CHAINS = ("testnet4", "bitcoin-blake2b-testnet4")
SIGNING_REQUIREMENT = (
    '=anchor apple generic and identifier "io.coincube.desktop" '
    'and certificate leaf[subject.OU] = "8UVR249AD5"'
)
W3C_ELEMENT_ID = "element-6066-11e4-a52e-4f735466cecf"
RECEIPT = "qa-public-recovery-controls.json"


class Blocked(RuntimeError):
    pass


class CleanupUncertain(Blocked):
    pass


def verify_bundle(bundle):
    if bundle != bundle.resolve(strict=True) or bundle.suffix != ".app":
        raise Blocked("Use the canonical path to a signed QA bundle.")
    subprocess.run(
        ["/usr/bin/codesign", "--verify", "--strict", "-R", SIGNING_REQUIREMENT, str(bundle)],
        check=True, timeout=10, capture_output=True,
    )
    executable = bundle / "Contents/MacOS/coincube"
    if not executable.is_file() or executable.resolve() != executable:
        raise Blocked("The signed QA bundle has no canonical executable.")
    return executable


def read_observation(profile):
    try:
        handle = os.open(profile / RECEIPT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(handle, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not (
            stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink <= 1
            and 0 < info.st_size <= 4096
        ):
            raise Blocked("The control observation file is not private.")
        # A new receipt can atomically replace the open file during either stat.
        if info.st_nlink == 0:
            return None
        raw = stream.read(4097)
        links = os.fstat(stream.fileno()).st_nlink
        if links == 0:
            return None
        if links != 1:
            raise Blocked("The control observation file is not private.")
    if len(raw) != info.st_size:
        raise Blocked("The control observation changed while being read.")
    receipt = json.loads(raw)
    if receipt["version"] != 1 or not isinstance(receipt["layout"], dict):
        raise Blocked("Unrecognized QA control observation.")
    return receipt


def observation_ready(receipt, sequence, captured_after_ms, now_ms):
    if receipt is None:
        return False
    return (
        receipt["sequence"] > sequence
        and receipt["owns_foreground"] is True
        and receipt["layout"]["ambiguous"] is False
        and captured_after_ms < receipt["captured_unix_ms"] <= receipt["written_unix_ms"] <= now_ms
        and now_ms - receipt["captured_unix_ms"] <= 2000
    )


class PublicDriver:
    def __init__(self, base, bundle, executable, profile):
        self.base = base
        self.bundle = bundle
        self.profile = profile
        self.session = None
        self.binding = None
        self.last_receipt = None
        self.element = None
        self.title = "COINCUBE QA Recovery " + hashlib.sha256(os.fsencode(profile)).hexdigest()[:16]
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.expected_command = f"{executable} --datadir {profile} --testnet4"

    def request(self, route, method="GET", body=None, *, timeout=10):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(
            self.base + route, data=data, method=method, headers={"Content-Type": "application/json"},
        )
        with self.http.open(req, timeout=timeout) as response:
            raw = response.read(262145)
        if len(raw) > 262144:
            raise Blocked("Mac2 response exceeded the public observation limit.")
        return json.loads(raw)["value"]

    def execute(self, name, args, *, timeout=12):
        return self.request(
            f"/session/{self.session}/execute/sync", "POST",
            {"script": f"macos: {name}", "args": [args]}, timeout=timeout,
        )

    def verify_window(self):
        windows = self.execute("listWindows", {})
        if len(windows) != 1 or windows[0].get("title") != self.title:
            raise Blocked("The bound QA window is unavailable or ambiguous.")

    def process_birth(self, pid):
        if type(pid) is not int or pid <= 1:
            raise Blocked("Invalid QA process ID.")
        fields = subprocess.check_output(
            ["/bin/ps", "-ww", "-p", str(pid), "-o", "lstart=", "-o", "command="], text=True, timeout=3,
        ).split(maxsplit=5)
        if len(fields) != 6 or fields[5].strip() != self.expected_command:
            raise Blocked("The process does not identify the launched QA fixture.")
        return tuple(fields[:5])

    def verify_process(self, receipt):
        pid = receipt["pid"]
        identity = (pid, receipt["boot_id"], self.process_birth(pid))
        if self.binding is not None and identity != self.binding:
            raise Blocked("The bound QA process changed.")
        return identity

    def observe(self, sequence=-1, *, captured_after_ms=0, dispatch=False):
        deadline = time.monotonic() + 12
        reactivate_at = time.monotonic() + 2
        activations = 0
        while time.monotonic() < deadline:
            receipt = read_observation(self.profile)
            if receipt is not None:
                if self.binding is not None and (receipt["pid"], receipt["boot_id"]) != self.binding[:2]:
                    raise Blocked("The bound QA process changed.")
                self.last_receipt = receipt
                now_ms = time.time() * 1000
                if observation_ready(receipt, sequence, captured_after_ms, now_ms):
                    if not dispatch or now_ms - receipt["captured_unix_ms"] <= 160:
                        return receipt
            if self.last_receipt is not None and activations < 2 and time.monotonic() >= reactivate_at:
                self.verify_process(self.last_receipt)
                self.verify_window()
                self.execute("activateApp", {"path": str(self.bundle)})
                # Re-check the window after activation, then require a newer native observation.
                self.verify_window()
                captured_after_ms = time.time() * 1000
                reactivate_at = time.monotonic() + 2
                activations += 1
            time.sleep(0.05)
        raise Blocked("No fresh foreground receipt from the bound QA window.")

    def launch(self, wda_port):
        caps = {
            "platformName": "mac", "appium:automationName": "mac2",
            "appium:appPath": str(self.bundle),
            "appium:arguments": ["--datadir", str(self.profile), "--testnet4"],
            "appium:environment": {"COINCUBE_QA_PUBLIC_CONTROLS": "1"},
            "appium:systemHost": "127.0.0.1", "appium:systemPort": wda_port,
            "appium:serverStartupTimeout": 90000, "appium:newCommandTimeout": 45,
            "appium:skipAppKill": True,
        }
        value = self.request("/session", "POST", {
            "capabilities": {"alwaysMatch": caps, "firstMatch": [{}]},
        }, timeout=100)
        self.session = value["sessionId"]
        if str(uuid.UUID(self.session)) != self.session:
            self.session = None
            raise Blocked("Mac2 did not return a canonical session ID.")
        self.verify_window()
        receipt = self.observe()
        self.binding = self.verify_process(receipt)
        element = self.request(f"/session/{self.session}/element", "POST", {
            "using": "class name", "value": "XCUIElementTypeWindow",
        })[W3C_ELEMENT_ID]
        self.element = element

    def public_action(self, role, stage, result, predicate=lambda _: True):
        for _ in range(24):
            self.verify_process(self.last_receipt)
            self.verify_window()
            current = self.observe(captured_after_ms=time.time() * 1000, dispatch=True)
            layout = current["layout"]
            if layout["stage"] != stage:
                raise Blocked(f"Unexpected screen for public action {role}.")
            control = layout["controls"].get(role)
            if control is None and role == "acknowledge_advisory":
                root, viewport = layout["bounds"], layout["advisory_viewport"]
                if not viewport or not (
                    root["x"] <= viewport["x"] < viewport["x"] + viewport["width"] <= root["x"] + root["width"]
                    and root["y"] <= viewport["y"] < viewport["y"] + viewport["height"] <= root["y"] + root["height"]
                ):
                    raise Blocked("The advisory cannot be scrolled within the bound window.")
                self.execute("scroll", {
                    "elementId": self.element, "x": viewport["x"] - root["x"] + viewport["width"] / 2,
                    "y": viewport["y"] - root["y"] + viewport["height"] / 2, "deltaX": 0, "deltaY": -470,
                }, timeout=18)
            elif not control or type(control["focused"]) is not bool:
                raise Blocked(f"Public control {role} is unavailable.")
            elif control["focused"]:
                self.execute("keys", {"keys": ["XCUIKeyboardKeyReturn"]})
                action_finished = time.time() * 1000
                for _ in range(12):
                    current = self.observe(current["sequence"], captured_after_ms=action_finished)
                    layout = current["layout"]
                    if layout["stage"] in result and predicate(layout):
                        return layout["stage"]
                break
            else:
                self.execute("keys", {"keys": ["XCUIKeyboardKeyTab"]})
            current = self.observe(current["sequence"], captured_after_ms=time.time() * 1000)
        raise Blocked(f"The result of public action {role} was not observed.")

    def owned_pids(self):
        listing = subprocess.check_output(
            ["/bin/ps", "-ww", "-axo", "pid=,uid=,command="], text=True, timeout=3,
        )
        owned = []
        for line in listing.splitlines():
            fields = line.split(maxsplit=2)
            if len(fields) == 3 and fields[1] == str(os.getuid()) and fields[2] == self.expected_command:
                owned.append(int(fields[0]))
        return owned

    def close(self):
        try:
            if self.session is not None:
                self.request(f"/session/{self.session}", "DELETE", timeout=4)
        finally:
            owned = self.owned_pids()
            if len(owned) > 1:
                raise Blocked("Multiple processes match this fixture. Retain its run directory.")
            if owned:
                pid = owned[0]
                try:
                    birth = self.process_birth(pid)
                    if self.binding is not None and (pid, birth) != (self.binding[0], self.binding[2]):
                        raise CleanupUncertain("The fixture process identity changed before teardown.")
                    if self.process_birth(pid) != birth:
                        raise CleanupUncertain("The fixture process changed during teardown.")
                    os.kill(pid, signal.SIGTERM)
                except (ProcessLookupError, subprocess.CalledProcessError):
                    pass
            deadline = time.monotonic() + 5
            while self.owned_pids():
                if time.monotonic() >= deadline:
                    raise CleanupUncertain("The disposable QA app did not exit.")
                time.sleep(0.1)


def restore_entry(driver, chain):
    actions = (
        ("acknowledge_advisory", "coldcard_advisory", ("bitbox_advisory",)),
        ("acknowledge_advisory", "bitbox_advisory", ("choose_testnet",)),
        ("open_preferences", "choose_testnet", ("preferences",)),
        ("developer_section", "preferences", ("preferences",), lambda x: "developer_mode" in x["controls"]),
        ("developer_mode", "preferences", ("preferences",), lambda x: x["developer_mode"] is True),
    )
    if chain == "bitcoin-blake2b-testnet4":
        actions += (("blake2b_beta", "preferences", ("preferences",), lambda x: x["blake2b_beta"] is True),)
    chain_code = chain.replace("-", "_")
    select = "select_testnet4" if chain == "testnet4" else "select_blake2b_testnet4"
    actions += (
        ("close_preferences", "preferences", ("choose_testnet",)),
        ("open_network_menu", "choose_testnet", ("network_menu",)),
        (select, "network_menu", ("launcher",), lambda x: x["chain"] == chain_code),
        ("create_cube", "launcher", ("create_form",), lambda x: x["chain"] == chain_code),
        ("close_create", "create_form", ("launcher",), lambda x: x["chain"] == chain_code),
        ("open_restore", "launcher", ("restore_hub",)),
    )
    if chain == "testnet4":
        actions += (("restore_kit_file", "restore_hub", ("restore_kit_file",)),)
    else:
        actions += (("restore_kit_connect", "restore_hub", ("restore_connect_sign_in", "restore_connect_kit")),)
    for action in actions:
        reached = driver.public_action(*action)
        print(f"{chain} {action[0]} {reached}", flush=True)


def wait_for_appium(driver, server, port):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if server.poll() is not None:
            raise Blocked("The isolated Appium process exited early.")
        listener = subprocess.run(
            ["/usr/sbin/lsof", "-nP", "-a", "-p", str(server.pid), f"-iTCP:{port}", "-sTCP:LISTEN", "-t"],
            text=True, capture_output=True, timeout=3, check=False,
        )
        try:
            if listener.stdout.strip() == str(server.pid) and driver.request("/status", timeout=1)["ready"]:
                return
        except OSError:
            pass
        time.sleep(0.2)
    raise Blocked("The isolated Appium process did not become ready.")


def wait_for_closed_listeners(*ports):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        refused = []
        for port in ports:
            with socket.socket() as check:
                check.settimeout(1)
                refused.append(check.connect_ex(("127.0.0.1", port)) == errno.ECONNREFUSED)
        if all(refused):
            return
        time.sleep(0.2)
    raise CleanupUncertain("The Appium or WebDriverAgent listener did not close.")


def launch_case(bundle, executable, appium, appium_home, run_root, chain):
    profile = Path(tempfile.mkdtemp(prefix=chain + ".", dir=run_root))
    with socket.socket() as appium_socket, socket.socket() as wda_socket:
        appium_socket.bind(("127.0.0.1", 0))
        wda_socket.bind(("127.0.0.1", 0))
        port, wda_port = appium_socket.getsockname()[1], wda_socket.getsockname()[1]
    driver = PublicDriver(f"http://127.0.0.1:{port}", bundle, executable, profile)
    with (run_root / (profile.name + ".log")).open("x") as log:
        server = subprocess.Popen(
            [str(appium), "--address", "127.0.0.1", "--port", str(port), "--log-level", "error"],
            env=dict(os.environ, APPIUM_HOME=str(appium_home),
                     ENABLE_AUTOMATIC_SCREENSHOTS="0", ENABLE_AUTOMATIC_SCREEN_RECORDINGS="0"),
            stdout=log, stderr=log, start_new_session=True,
        )
        try:
            wait_for_appium(driver, server, port)
            driver.launch(wda_port)
            restore_entry(driver, chain)
        finally:
            try:
                try:
                    driver.close()
                finally:
                    if server.poll() is None:
                        os.killpg(server.pid, signal.SIGTERM)
                        server.wait(timeout=10)
                wait_for_closed_listeners(port, wda_port)
            except (Blocked, OSError, ValueError, subprocess.SubprocessError) as error:
                raise CleanupUncertain("Could not verify disposal of the previous Mac2 fixture.") from error


def main(argv):
    parser = argparse.ArgumentParser(prog="tests/e2e/run --qa-gui-mac2-preflight")
    for flag in ("bundle", "appium", "appium-home", "run-root"):
        parser.add_argument(f"--{flag}", required=True, type=Path)
    args = parser.parse_args(argv)
    if not args.run_root.is_absolute() or args.run_root.parent != args.run_root.parent.resolve(strict=True):
        parser.error("Use a canonical absolute run directory in an existing private parent.")
    parent = args.run_root.parent.stat()
    if parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) != 0o700:
        parser.error("The run directory parent must be private to the current user.")
    if not args.appium.is_absolute() or not args.appium.is_file() or not os.access(args.appium, os.X_OK):
        parser.error("Use the absolute path to the local Appium executable.")
    if args.appium_home != args.appium_home.resolve(strict=True) or not args.appium_home.is_dir():
        parser.error("Use the canonical Appium home directory.")
    executable = verify_bundle(args.bundle)
    os.umask(0o077)
    args.run_root.mkdir(mode=0o700)
    if args.run_root != args.run_root.resolve(strict=True):
        raise Blocked("Use a canonical private run directory.")
    if subprocess.check_output([
        "/usr/bin/swift", "-e",
        'import AppKit; print(NSWorkspace.shared.runningApplications.filter { '
        '($0.bundleIdentifier ?? "").hasPrefix("io.coincube.") }.count)',
    ], text=True, timeout=15).strip() != "0":
        raise Blocked("Another COINCUBE GUI process is running.")
    failures = []
    for chain in CHAINS:
        try:
            launch_case(args.bundle, executable, args.appium, args.appium_home, args.run_root, chain)
            print(f"{chain} public_restore_entry_passed", flush=True)
        except (Blocked, OSError, ValueError, subprocess.SubprocessError) as error:
            failures.append(chain)
            print(f"{chain} blocked {type(error).__name__}", flush=True)
            if isinstance(error, Blocked):
                print(str(error), flush=True)
            if isinstance(error, CleanupUncertain):
                break
    print("scope public_restore_entry")
    return 2 if failures else 0

"""Appium/XCUITest over a USB-only WDA tunnel. No screenshots or raw UI logs."""
from contextlib import contextmanager
from copy import deepcopy
import json
import re
import hashlib
import fcntl
import os
from pathlib import Path
import select
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import tempfile
import time
from xml.etree import ElementTree

from .clients import http
from .state import Blocked, Failed, private_read
from .qa_build import prepare as prepare_qa_build

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "diagnostics"))
import ios_usb_wda as usb

BUNDLE = "io.coincube.keychainApp"
INCOMING_TRANSACTION = frozenset({"Incoming transaction", "Review the details before approving", "View transaction", "Not now"})


def device_query(*args, timeout=15):
    try:
        result = subprocess.run(["xcrun", "devicectl", *args, "--timeout", str(timeout), "--json-output", "-"],
                                capture_output=True, timeout=timeout + 5, check=True)
        return json.loads(result.stdout)["result"]
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        raise Blocked("IOS_DEVICE", "Xcode could not complete the wired iPhone command. Check pairing, unlock and Developer Mode.") from None


def wired_device(minimum_build):
    device = single_wired_device()
    return device, installed_build(device, minimum_build)


def single_wired_device():
    devices = device_query("list", "devices")["devices"]
    wired = [d for d in devices if d.get("connectionProperties", {}).get("transportType") == "wired"]
    if len(wired) != 1:
        raise Blocked("IOS_DEVICE_COUNT", "Exactly one wired iPhone is required.")
    return wired[0]


def installed_build(device, minimum_build):
    apps = device_query("device", "info", "apps", "--device", device["identifier"],
                        "--bundle-id", BUNDLE, "--include-removable-apps", "--include-default-apps")["apps"]
    if len(apps) != 1 or not str(apps[0].get("bundleVersion", "")).isdigit():
        raise Blocked("KEYCHAIN_INSTALL", "A versioned Keychain build must be installed on the iPhone.")
    build = int(apps[0]["bundleVersion"])
    if build < minimum_build:
        raise Blocked("KEYCHAIN_BUILD", "Installed Keychain is older than the configured minimum build.")
    return build


class USBProxy(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, device):
        self.device = device
        super().__init__(("127.0.0.1", 0), USBHandler)


class USBHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with usb.mux_socket() as wire:
                reply = usb.mux_request(wire, {"MessageType": "Connect", "DeviceID": self.server.device,
                                             "PortNumber": socket.htons(8100)})
                if reply.get("Number") != 0:
                    return
                sockets = (self.request, wire)
                while True:
                    readable, _, _ = select.select(sockets, [], [], 60)
                    if not readable:
                        return
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        destination = wire if source is self.request else self.request
                        destination.sendall(data)
        except (OSError, ValueError):
            return


def stop_owned(process):
    if process is not None and process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)


@contextmanager
def attach(config, *, strict=None):
    from appium import webdriver
    from appium.options.ios import XCUITestOptions
    from appium.webdriver.client_config import AppiumClientConfig

    runner = server = driver = proxy = None
    lease = os.open(Path(tempfile.gettempdir()) / ("coincube-testnet4-ios-" + str(os.getuid()) + ".lock"),
                    os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        if os.fstat(lease).st_uid != os.getuid() or os.fstat(lease).st_mode & 0o077:
            raise Blocked("PHONE_LOCK", "The USB automation lease file has unsafe ownership or permissions.")
        try:
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Blocked("PHONE_BUSY", "Another integration run owns the iPhone automation lease.") from None
        executable = config.get("appium", "appium")
        version = subprocess.run([executable, "--version"], capture_output=True, timeout=10, check=True).stdout.decode().strip()
        if version != "3.9.0":
            raise Blocked("APPIUM_VERSION", "This suite is pinned to Appium 3.9.0; install the documented tool versions.")
        drivers = json.loads(subprocess.run([executable, "driver", "list", "--installed", "--json"],
                                           capture_output=True, timeout=20, check=True).stdout)
        if drivers.get("xcuitest", {}).get("version") != "12.22.8":
            raise Blocked("XCUITEST_VERSION", "This suite is pinned to the Appium XCUITest driver 12.22.8.")
        if "qa_build" in config:
            if strict is None:
                raise Failed("QA_BUILD_CONFIG", "Automatic QA installation requires strict acceptance.")
            device = single_wired_device()
            prepare_qa_build(config["qa_build"], strict, device, config["minimum_build"], device_query)
            build = installed_build(device, config["minimum_build"])
        else:
            device, build = wired_device(config["minimum_build"])
        usb_device = usb.wired_phone()
        try:
            ready = usb.wda_get(usb_device, "/status").get("ready") is True
        except (OSError, ValueError):
            ready = False
        if not ready and config.get("xctestrun"):
            runner = subprocess.Popen(["xcodebuild", "test-without-building", "-xctestrun", config["xctestrun"],
                                       "-destination", "id=" + device["hardwareProperties"]["udid"], "-quiet"],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            until = time.monotonic() + 60
            while time.monotonic() < until and runner.poll() is None:
                try:
                    ready = usb.wda_get(usb_device, "/status").get("ready") is True
                    if ready:
                        break
                except (OSError, ValueError):
                    pass
                time.sleep(1)
        if not ready:
            raise Blocked("WDA_START", "Signed WebDriverAgent is not ready over USB. Supply its xctestrun or start the existing runner.")
        proxy = USBProxy(usb_device)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        wda_url = "http://127.0.0.1:" + str(proxy.server_address[1])
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        server = subprocess.Popen([executable, "--address", "127.0.0.1", "--port", str(port), "--log-level", "error"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        url = "http://127.0.0.1:" + str(port)
        until = time.monotonic() + 25
        while True:
            try:
                if json.loads(http(url + "/status", timeout=1))["value"]["ready"]:
                    break
            except (Blocked, ValueError, KeyError):
                pass
            if time.monotonic() > until or server.poll() is not None:
                raise Blocked("APPIUM_START", "Appium did not become ready.")
            time.sleep(.25)
        options = XCUITestOptions().load_capabilities({
            "platformName": "iOS", "appium:automationName": "XCUITest",
            "appium:udid": device["hardwareProperties"]["udid"], "appium:bundleId": BUNDLE,
            "appium:webDriverAgentUrl": wda_url, "appium:noReset": True,
            "appium:autoLaunch": False, "appium:forceAppLaunch": False,
            "appium:shouldTerminateApp": False, "appium:skipLogCapture": True,
            # Funding/confirmation and native provisioning can leave the UI
            # idle longer than a delivery timeout while this run owns USB.
            "appium:showXcodeLog": False, "appium:newCommandTimeout": 7200,
        })
        client_config = AppiumClientConfig(remote_server_addr=url, timeout=30)
        driver = webdriver.Remote(options=options, client_config=client_config)
        phone = Phone(driver, build)
        phone.device_digest = hashlib.sha256(device["hardwareProperties"]["udid"].encode()).hexdigest()
        if strict:
            # WDA's automatic active-app selection can report SpringBoard even
            # while Keychain is foreground. Select its observation target only;
            # this setting does not activate, launch or restart the application.
            driver.update_settings({"defaultActiveApplication": BUNDLE})
            strict.bind_phone(phone)
        else:
            driver.activate_app(BUNDLE)
        yield phone
    except Blocked:
        raise
    except Exception:
        raise Blocked("APPIUM_USB", "Appium USB session failed; no raw device or authentication output was saved.") from None
    finally:
        if driver is not None:
            try:
                driver.quit()
            except Exception:
                pass
        stop_owned(server)
        if proxy is not None:
            proxy.shutdown()
            proxy.server_close()
        stop_owned(runner)
        os.close(lease)


class Phone:
    network = "Testnet4"

    def __init__(self, driver, build):
        self.driver, self.build = driver, build
        self.strict = None

    @property
    def v3(self):
        # Reviewed V3 Mobile builds 51 (470cd9f2) and 52 (0f540c34).
        # A build number selects UI navigation; source, account, process and
        # signing readiness still require their independent strict checks.
        return self.build in (51, 52)

    def public_home(self, labels):
        if not self.v3:
            return {"Home", "Cubes", "Settings"} <= labels
        controls = self.matching_buttons("More")
        # More's own page has a heading with this text, but also Back. Never
        # convert that heading, a modal or an authentication route into Home.
        return (len(controls) == 1 and "More" in labels
                and not any(v == "Back" or v.startswith("Back, ") for v in labels)
                and not labels & {"Enter PIN", "Enter your PIN", "Approve this payment?", "Account", "Advanced",
                                  "Incoming transaction", "Create key", "Key added", "Approve", "Reject"})

    def go_home(self):
        self.restore_navigation()
        if not self.v3:
            self.click("Home")

    def check_account(self, email):
        self.go_home()
        if self.v3:
            self.click("More")
            self.click("Account")
        else:
            self.click("Settings")
        if email.casefold() not in {v.casefold() for v in self.labels()}:
            raise Failed("PHONE_ACCOUNT", "Mobile and Desktop must show the same QA account.")
        self.go_home()

    def select_v3_cube(self, cube_label, timeout=15):
        """Select only the captioned Cube, with its actual spoken network.

        Home's caption is rendered for the current Cube only. Neighbouring
        artwork can also be visible: its label alone is not selection proof.
        """
        self.go_home()
        self.ensure_v3_testnet_visibility()
        labels = self.labels()
        # Android may expose the current Cube without a scrollable Home node.
        if self.public_home(labels) and self.current_v3_cube(cube_label, labels):
            return
        self.refresh()
        until = time.monotonic() + timeout
        for direction in ("Next Cube", "Previous Cube"):
            for _ in range(32):
                labels = self.labels()
                if not self.public_home(labels):
                    raise Blocked("PHONE_HOME", "Cube discovery left genuine V3 Home.")
                if self.current_v3_cube(cube_label, labels):
                    return
                if time.monotonic() >= until:
                    raise Blocked("PHONE_CUBE", "The intended Cube was not visible within the bounded search.")
                controls = self.matching_controls(direction)
                if not controls:
                    break
                if len(controls) != 1:
                    raise Blocked("PHONE_CUBE", "The Cube navigation control is ambiguous.")
                controls[0].click()
                time.sleep(.25)
        raise Blocked("PHONE_CUBE", "The intended Cube was not found; no other Cube was selected.")

    def matching_testnet_switches(self):
        from appium.webdriver.common.appiumby import AppiumBy
        return self.driver.find_elements(AppiumBy.IOS_PREDICATE,
            'visible == true AND enabled == true AND type == "XCUIElementTypeSwitch" '
            'AND (label == "Test network Cubes" OR name == "Test network Cubes")')

    def ensure_v3_testnet_visibility(self):
        self.click("More")
        self.click("Advanced")
        until = time.monotonic() + 15
        dispatched = False
        while True:
            self.labels()
            controls = self.matching_testnet_switches()
            if len(controls) > 1:
                raise Blocked("PHONE_VISIBILITY", "The exact test-network visibility switch is ambiguous.")
            if len(controls) == 1:
                value = controls[0].get_attribute("value")
                if value == "1":
                    self.go_home()
                    return  # Visibility only. Cube UI/API network checks still follow.
                if value != "0":
                    raise Blocked("PHONE_VISIBILITY", "The visibility switch state is unknown.")
                if not dispatched:
                    dispatched = True
                    controls[0].click()  # Once, only a positively observed off switch.
            if time.monotonic() >= until:
                raise Blocked("PHONE_VISIBILITY", "Test-network visibility was not established; no toggle is repeated.")
            time.sleep(.25)

    def current_v3_cube(self, cube_label, labels):
        from appium.webdriver.common.appiumby import AppiumBy
        if not isinstance(cube_label, str) or not cube_label or "\n" in cube_label:
            raise Failed("PHONE_CUBE", "Cube observation requires the exact run-bound name.")
        caption = self.driver.find_elements(AppiumBy.IOS_PREDICATE,
            'visible == true AND type == "XCUIElementTypeStaticText" AND '
            f'(label == {json.dumps(cube_label)} OR name == {json.dumps(cube_label)})')
        if len(caption) > 1:
            raise Blocked("PHONE_CUBE", "The current Cube caption is ambiguous.")
        if len(caption) == 1 and f"{cube_label}, {self.network}" not in labels:
            raise Failed("PHONE_NETWORK", "The intended V3 Cube must visibly identify the expected Testnet4 chain.")
        return len(caption) == 1

    def open_v3_queue(self, request_id, session_id, journal, timeout, *, before_queue):
        if timeout <= 0:
            raise Blocked("REQUEST_DELIVERY", "The original request-discovery deadline is exhausted.")
        until = time.monotonic() + min(timeout, 15)
        if not self.strict:
            raise Blocked("STRICT_DELIVERY", "V3 queue entry requires strict passive delivery evidence.")
        self.strict.require_delivery(request_id, session_id)
        artifacts = journal.data["artifacts"]
        if "v3_queue_entry" in artifacts:
            raise Blocked("REQUEST_QUEUE_UNCERTAIN", "The V3 queue-entry path was already dispatched and cannot replay.")
        validation = artifacts.get("phone_validation", {})
        if (validation != artifacts.get("strict_request", {}).get("binding", {}).get("phone_validation")
                or not callable(before_queue) or not before_queue()):
            raise Blocked("REQUEST_QUEUE_CONTEXT", "The exact request must still be delivered/viewed with zero submissions.")
        process = self.process_identity()
        labels = self.labels()
        if (validation.get("source") != "v3_cube_ui_api" or validation.get("process") != process
                or validation.get("cube_name") != artifacts.get("cube_name")
                or validation.get("cube_uuid") != artifacts.get("cube_uuid")
                or validation.get("cube_id") != artifacts.get("cube_id")
                or not self.public_home(labels) or not self.current_v3_cube(artifacts["cube_name"], labels)):
            raise Blocked("REQUEST_QUEUE_CONTEXT", "Queue entry requires the same process and intended Testnet4 Cube.")
        # The alert only turns the Cube. Only the actual Review button opens
        # /signing; label-set cardinality is not control/route identity.
        receipt = {"request_id": request_id, "session_id": session_id, "process": process,
                   "cube_uuid": artifacts["cube_uuid"]}
        reviews = self.matching_buttons("Review")
        if len(reviews) > 1:
            raise Blocked("REQUEST_QUEUE_CONTEXT", "The current-Cube Review control is ambiguous; no tap was sent.")
        if not reviews:
            if "This Cube needs your approval" not in labels:
                raise Blocked("REQUEST_QUEUE_CONTEXT", "Exactly one source-backed current-Cube review entry is required.")
            if time.monotonic() >= until:
                raise Blocked("REQUEST_DELIVERY", "Queue prechecks consumed the original discovery interval.")
            journal.artifact("v3_queue_entry", {**receipt, "phase": "face_turn_dispatched"})
            self.click("This Cube needs your approval", deadline=until)
            while True:
                labels = self.labels()
                if (self.process_identity() != process or not self.public_home(labels)
                        or not self.current_v3_cube(artifacts["cube_name"], labels)):
                    raise Blocked("REQUEST_QUEUE_CONTEXT", "Turning the Cube left Home, the process or the intended Cube.")
                reviews = self.matching_buttons("Review")
                if len(reviews) > 1:
                    raise Blocked("REQUEST_QUEUE_CONTEXT", "The turned Cube has ambiguous Review controls.")
                if len(reviews) == 1:
                    break
                if time.monotonic() >= until:
                    raise Blocked("REQUEST_QUEUE_UNCERTAIN", "The approval face did not appear; no turn is repeated.")
                time.sleep(.25)
        if time.monotonic() >= until:
            raise Blocked("REQUEST_DELIVERY", "Queue prechecks consumed the original discovery interval.")
        receipt["phase"] = "review_dispatched"
        journal.artifact("v3_queue_entry", dict(receipt))
        self.click("Review", deadline=until, button=True)
        while True:
            labels = self.labels()
            if self.process_identity() != process or labels & {"Enter PIN", "Enter your PIN"}:
                raise Blocked("REQUEST_QUEUE_CONTEXT", "Candidate review changed process or unexpectedly requested a credential.")
            if "Approve this payment?" in labels:
                break
            if time.monotonic() >= until:
                raise Blocked("REQUEST_QUEUE_UNCERTAIN", "The candidate review route was not established; no dispatch is repeated.")
            time.sleep(.25)
        # /signing owns this review. Back only pops it to the authenticated
        # queue; it never approves/rejects. This is NOT IncomingSheet.onView.
        if len(self.matching_buttons("Back")) != 1:
            raise Blocked("REQUEST_QUEUE_UNCERTAIN", "Candidate review needs one exact Back control before correlation.")
        receipt["phase"] = "back_dispatched"
        if time.monotonic() >= until:
            raise Blocked("REQUEST_DELIVERY", "Candidate review consumed the original discovery interval.")
        journal.artifact("v3_queue_entry", dict(receipt))
        self.click("Back", deadline=until, button=True)
        while True:
            labels = self.labels()
            if self.process_identity() != process or labels & {"Approve this payment?", "Enter PIN", "Enter your PIN"}:
                raise Blocked("REQUEST_QUEUE_UNCERTAIN", "The candidate Back did not safely return to the queue.")
            if "Pending Requests" in labels:
                receipt["phase"] = "completed"
                journal.artifact("v3_queue_entry", receipt)
                return
            if time.monotonic() >= until:
                raise Blocked("REQUEST_QUEUE_UNCERTAIN", "The authenticated queue was not established; no Back is repeated.")
            time.sleep(.25)

    def labels(self):
        if self.strict:
            self.strict.observe()
        if self.driver.execute_script("mobile: activeAppInfo").get("bundleId") != BUNDLE:
            raise Blocked("PHONE_AUTH", "Keychain yielded to an OS authentication prompt; unattended signing cannot proceed.")
        root = ElementTree.fromstring(self.driver.page_source)
        labels = {value.strip() for n in root.iter() if n.get("visible") == "true"
                  for key in ("label", "name", "value") for value in n.get(key, "").splitlines()}
        if "Key limit reached" in labels:
            raise Blocked("SIGNER_LIMIT", "The QA account has reached Keychain's signer-key limit; creation requires available account capacity.")
        return labels

    def matching_controls(self, label):
        from appium.webdriver.common.appiumby import AppiumBy
        # Values are JSON-quoted rather than interpolated into predicate syntax.
        predicate = "visible == true AND enabled == true AND (label == %s OR name == %s)" % (json.dumps(label), json.dumps(label))
        return self.driver.find_elements(AppiumBy.IOS_PREDICATE, predicate)

    def matching_buttons(self, label):
        from appium.webdriver.common.appiumby import AppiumBy
        predicate = ('visible == true AND enabled == true AND type == "XCUIElementTypeButton" '
                     'AND (label == %s OR name == %s)' % (json.dumps(label), json.dumps(label)))
        return self.driver.find_elements(AppiumBy.IOS_PREDICATE, predicate)

    def click(self, label, timeout=15, *, deadline=None, button=False, before_dispatch=None):
        # Flutter may publish the next screen's heading before its action is
        # enabled. Wait only for absence; never choose among duplicates or
        # retry a dispatched click whose response may have been lost.
        until = time.monotonic() + timeout if deadline is None else deadline
        phase = ({"More": "more", "Account": "account", "Advanced": "advanced",
                  "Back": "back", "Back, More": "back_more"}.get(label) if self.v3 else None)
        context = " [public_v3=" + phase + "]" if phase else ""
        while True:
            self.labels()  # Preserve foreground/auth/capacity guards while waiting.
            elements = self.matching_buttons(label) if button or phase else self.matching_controls(label)
            if len(elements) == 1:
                if time.monotonic() >= until:
                    raise Blocked("PHONE_SELECTOR", "The control lookup consumed the original dispatch interval; no tap was sent." + context)
                if before_dispatch is not None:
                    before_dispatch()
                    if time.monotonic() >= until:
                        raise Blocked("PHONE_SELECTOR", "The final dispatch check consumed the original interval; no tap was sent." + context)
                self.dispatch(elements[0], until)
                return
            if len(elements) > 1 or time.monotonic() >= until:
                raise Blocked("PHONE_SELECTOR", "Expected one visible, enabled Keychain control; the UI needs a selector update." + context)
            time.sleep(.25)

    def dispatch(self, control, until):
        control.click()

    def refresh(self):
        if self.strict:
            self.strict.before_refresh()
        self.swipe("down")

    def swipe(self, direction):
        self.driver.execute_script("mobile: swipe", {"direction": direction})

    def review_xml(self):
        return self.driver.page_source

    def prepare_v3_approval(self, outputs, payment_rows):
        process = payment_rows[("process", 0)]

        def same_review_process():
            if self.process_identity() != process:
                raise Failed("PHONE_PROCESS", "Mobile changed during approval control lookup.")

        return lambda: self.click("Approve", before_dispatch=same_review_process)

    def enter_signing_digit(self, digit, session_id, index):
        self.click(digit)

    def matching_cards(self, title, *, container=False):
        """A known card title may be the first line of a merged AX label."""
        from appium.webdriver.common.appiumby import AppiumBy
        if not title or title.isdigit() or "\n" in title:
            raise Failed("PHONE_CARD_TITLE", "Card selection requires one nonnumeric title line.")
        exact, prefix = json.dumps(title), json.dumps(title + "\n")
        types = ('type == "XCUIElementTypeOther"' if container else
                 '(type == "XCUIElementTypeStaticText" OR type == "XCUIElementTypeButton")')
        predicate = ('visible == true AND enabled == true AND '
                     f'{types} AND '
                     f'(label == {exact} OR name == {exact} OR label BEGINSWITH {prefix} OR name BEGINSWITH {prefix})')
        return self.driver.find_elements(AppiumBy.IOS_PREDICATE, predicate)

    def card_control(self, title, timeout=15, *, container=False):
        until = time.monotonic() + timeout
        while True:
            elements = self.matching_cards(title, container=container)
            if len(elements) == 1:
                return elements[0]
            # The chooser can expose its title before hardware capability
            # checks enable the card. Wait only for absence, never ambiguity,
            # and never retry a click whose result could be uncertain.
            if len(elements) > 1 or time.monotonic() >= until:
                raise Blocked("PHONE_SELECTOR", "Expected exactly one visible, enabled card with the intended title line.")
            time.sleep(.25)

    def home_key_card(self, title, timeout=15):
        """Refresh Home's key list and reveal its exact horizontal PageView card."""
        if self.strict:
            self.strict.before_navigation()
        from appium.webdriver.common.appiumby import AppiumBy
        until = time.monotonic() + timeout

        def find():
            labels = self.labels()  # Foreground/auth and public-route guard.
            if not {"Home", "Cubes", "Settings"} <= labels:
                raise Blocked("PHONE_HOME", "Signer-card discovery must remain on the public Home route.")
            candidates = self.matching_cards(title, container=True)
            if len(candidates) > 1:
                raise Blocked("PHONE_SELECTOR", "The exact signer title identifies multiple cards; no swipe or tap was sent.")
            return (candidates[0] if candidates else None), labels

        control, labels = find()
        if control is not None:
            return control
        # home.dart nests the horizontal key PageView in a vertical ListView.
        # The source-backed header proves we have reached its refresh boundary.
        for _ in range(4):
            if "Add signer key" in labels:
                break
            if time.monotonic() >= until:
                raise Blocked("PHONE_CARD_MISSING", "The exact signer card was not revealed within the bounded Home search.")
            self.driver.execute_script("mobile: swipe", {"direction": "down"})
            time.sleep(.25)
            control, labels = find()
            if control is not None:
                return control
        if "Add signer key" not in labels:
            raise Blocked("PHONE_HOME", "The Home refresh header could not be established without guessing.")
        self.refresh()  # onRefresh dispatches GetUserKeysEvent in build 38.
        time.sleep(.5)
        # A retained PageController may start at a nonzero page. Sweep both
        # directions with a hard gesture cap; never substitute another title.
        for direction in ["left"] * 8 + ["right"] * 16:
            control, labels = find()
            if control is not None:
                return control
            if "Add signer key" not in labels:
                raise Blocked("PHONE_HOME", "The public Home header disappeared during signer-card discovery.")
            if time.monotonic() >= until:
                break
            # The observed QA cards expose one merged Other container. Scope
            # a horizontal gesture to it when unique; otherwise use the public
            # Home gesture surface, guarded above, without selecting any card.
            cards = self.driver.find_elements(AppiumBy.IOS_PREDICATE,
                'visible == true AND enabled == true AND type == "XCUIElementTypeOther" AND '
                '(label BEGINSWITH "QA " OR name BEGINSWITH "QA ")')
            if len(cards) > 1:
                raise Blocked("PHONE_CAROUSEL", "The visible signer gesture container is ambiguous; no swipe was sent.")
            gesture = {"direction": direction}
            if cards:
                gesture["elementId"] = cards[0].id
            self.driver.execute_script("mobile: swipe", gesture)
            time.sleep(.25)
        control, _ = find()
        if control is not None:
            return control
        raise Blocked("PHONE_CARD_MISSING", "The exact signer card is absent after a bounded refresh and carousel search.")

    def click_card(self, title, timeout=15, *, container=False):
        self.card_control(title, timeout, container=container).click()

    def click_line(self, line):
        """Select one leaf control containing a complete merged label line."""
        from appium.webdriver.common.appiumby import AppiumBy
        if not line or line.isdigit() or "\n" in line:
            raise Failed("PHONE_LINE", "A request control requires one complete nonnumeric label line.")
        terms = []
        for attribute in ("label", "name"):
            terms.extend((f'{attribute} == {json.dumps(line)}',
                          f'{attribute} BEGINSWITH {json.dumps(line + chr(10))}',
                          f'{attribute} ENDSWITH {json.dumps(chr(10) + line)}',
                          f'{attribute} CONTAINS {json.dumps(chr(10) + line + chr(10))}'))
        predicate = ('visible == true AND enabled == true AND '
                     '(type == "XCUIElementTypeStaticText" OR type == "XCUIElementTypeButton" OR type == "XCUIElementTypeOther") AND ('
                     + ' OR '.join(terms) + ')')
        candidates = self.driver.find_elements(AppiumBy.IOS_PREDICATE, predicate)
        identifiers = {element.id for element in candidates}
        leaves = [element for element in candidates if not any(child.id in identifiers
                  for child in element.find_elements(AppiumBy.XPATH, 'descendant::*'))]
        if len(leaves) != 1:
            raise Blocked("PHONE_SELECTOR", "The exact request label line must identify one leaf control; no tap was sent.")
        leaves[0].click()

    def dismiss_incoming(self, labels):
        if INCOMING_TRANSACTION <= labels:
            # The app's onDismiss only pops this notification sheet. It does
            # not reject the session. Select the exact run note from the
            # authenticated queue instead of assuming this modal is our request.
            self.click("Not now")
            return True
        return False

    def restore_navigation(self):
        if self.strict:
            self.strict.before_navigation()
        # noReset preserves the route left by a previous attempt. Only dismiss
        # completed results or navigate back; never approve, reject, retry, or
        # enter credentials while reconciling an interrupted run.
        restarted = False
        for _ in range(16):
            labels = self.labels()
            if self.dismiss_incoming(labels):
                pass
            elif {"Create new signer key", "Create Key", "Cancel"} <= labels:
                self.click("Cancel")
            elif self.public_home(labels):
                return
            elif "Done" in labels and labels & {"Signature Submitted", "Transaction approved"}:
                self.click("Done")
            elif {"Signer key created", "Back to home"} <= labels:
                self.click("Back to home")
            elif self.v3 and {"Key added", "Done"} <= labels:
                self.click("Done")
            elif "Go to home" in labels:
                self.click("Go to home")
            elif "Pending Requests" in labels:
                # QA build 39 exposes this Back tooltip. Earlier builds have
                # no supported control: never relaunch to escape this route.
                controls = self.matching_buttons("Back")
                if len(controls) != 1:
                    raise Blocked("REQUEST_DISCOVERY_NAVIGATION_UNSUPPORTED", "Pending Requests needs one accessible Back button; this route cannot be recovered by restarting.")
                controls[0].click()
            elif {"Signer key", "Back"} <= labels and not self.matching_controls("Back") and not restarted:
                # Key details exposes its decorative Back child as disabled
                # through XCTest. This persisted route has no pending ceremony;
                # relaunch without reset instead of guessing a parent tap.
                if self.strict:
                    self.strict.reject_restart()
                self.driver.terminate_app(BUNDLE)
                self.driver.activate_app(BUNDLE)
                restarted = True
            elif self.v3 and len(backs := {v for v in labels if v.startswith("Back, ")}) == 1:
                label = next(iter(backs))
                self.click(label)
                if label == "Back, More":
                    self.wait_v3_public_route(home=False)
            elif "Back" in labels:
                self.click("Back")
                if self.v3 and "More" in labels:
                    self.wait_v3_public_route(home=True)
            time.sleep(.5)
        raise Blocked("PHONE_NAVIGATION", "Keychain could not safely return to its main navigation; no approval or PIN was retried.")

    def wait_v3_public_route(self, *, home):
        until = time.monotonic() + 15
        while True:
            labels = self.labels()
            if home:
                ready = self.public_home(labels)
            else:
                ready = ("More" in labels and "Back, More" not in labels
                         and len(self.matching_buttons("Back")) == 1)
            if time.monotonic() >= until:
                raise Blocked("PHONE_NAVIGATION", "The acknowledged public Back transition was not established; no Back is repeated.")
            if ready:
                return
            time.sleep(.25)

    def check_fixture(self, cube_label, timeout=0):
        if self.v3:
            self.select_v3_cube(cube_label, timeout=max(timeout, 15))
            return {"build": self.build, "network": self.network.casefold().replace(" ", "-"), "cube_visible": True}
        self.restore_navigation()
        self.click("Settings")
        if not any(v.casefold() == "testnet4" for v in self.labels()):
            raise Failed("PHONE_NETWORK", "Keychain Settings must show Testnet4 before running the scenario.")
        self.click("Cubes")
        until = time.monotonic() + timeout
        while cube_label not in self.labels():
            if time.monotonic() >= until:
                raise Blocked("PHONE_CUBE", "The run's Cube is not visible on the phone through Connect.")
            self.refresh()
            time.sleep(1)
        self.click("Home")
        return {"build": self.build, "network": "testnet4", "cube_visible": True}

    def reject_system_alert(self):
        # WDA's alert endpoint checks system Alert/Sheet surfaces independently
        # of defaultActiveApplication. Never accept, dismiss or retain the text.
        from selenium.common.exceptions import NoAlertPresentException
        try:
            self.driver.switch_to.alert.text
        except NoAlertPresentException:
            return
        except Exception:
            raise Blocked("PHONE_AUTH", "System-alert absence could not be verified; no input is allowed.") from None
        raise Blocked("PHONE_AUTH", "A system alert is present; unattended input cannot proceed.")

    def process_identity(self):
        # Preferred active-app selection is not evidence of foreground state.
        # Check independently on both sides of the identity observation.
        if int(self.driver.query_app_state(BUNDLE)) != 4:
            raise Blocked("PHONE_PROCESS", "Keychain is not running in the foreground.")
        info = self.driver.execute_script("mobile: activeAppInfo")
        pid = info.get("pid")
        if (int(self.driver.query_app_state(BUNDLE)) != 4
                or info.get("bundleId") != BUNDLE or type(pid) is not int or pid <= 0):
            raise Blocked("PHONE_PROCESS", "The foreground Keychain process cannot be verified.")
        if self.strict:
            self.reject_system_alert()
        return {"pid": pid, "bundle_id": BUNDLE}

    def observe_key_limit(self):
        before = self.process_identity()
        if self.build != 38:
            raise Blocked("KEY_RECOVERY_BUILD", "This recovery observation requires the reviewed Keychain build 38.")
        try:
            self.labels()
        except Blocked as error:
            if error.code != "SIGNER_LIMIT":
                raise
        else:
            raise Blocked("KEY_RECOVERY_SCREEN", "The expected capacity-refusal screen is not visible.")
        if self.process_identity() != before:
            raise Blocked("KEY_GENERATION_PROCESS", "Keychain restarted during the refusal observation.")
        return {"build": self.build, "code": "SIGNER_LIMIT", "process": before,
                "observation": "visible_capacity_modal"}

    def restart_for_key_generation(self, journal, receipt):
        if self.strict:
            self.strict.reject_restart()
        if (self.build != 38 or receipt.get("creation_started") or receipt.get("pin_entered")
                or receipt.get("phase") not in {"planned", "process_stopped", "ready_for_reconciliation", "reserved"}):
            raise Blocked("KEY_GENERATION_UNCERTAIN", "The one-time key generation process boundary cannot be replayed after dispatch.")
        self.driver.terminate_app(BUNDLE)
        if int(self.driver.query_app_state(BUNDLE)) != 1:
            raise Blocked("PHONE_PROCESS", "The old Keychain process did not conclusively stop.")
        receipt["phase"] = "process_stopped"
        journal.artifact("key_generation_recovery", deepcopy(receipt))
        self.driver.activate_app(BUNDLE)
        until = time.monotonic() + 15
        while int(self.driver.query_app_state(BUNDLE)) != 4:
            if time.monotonic() >= until:
                raise Blocked("PHONE_PROCESS", "Keychain did not return to the foreground after the verified stop.")
            time.sleep(.25)
        receipt["current_process"] = self.process_identity()
        receipt["phase"] = "ready_for_reconciliation"
        journal.artifact("key_generation_recovery", deepcopy(receipt))

    def restart_for_request_discovery(self, journal, receipt, *, before_restart):
        if self.strict:
            self.strict.reject_restart()
        if "request_discovery_no_restart" in journal.data["artifacts"]:
            raise Blocked("REQUEST_DISCOVERY_DISABLED", "This request permanently disabled discovery restart; no queue navigation is allowed here.")
        if "request_discovery_restart" in journal.data["artifacts"]:
            raise Blocked("REQUEST_DISCOVERY_UNCERTAIN", "The run's single discovery restart was already attempted.")
        from appium.webdriver.common.appiumby import AppiumBy
        def surface():
            labels = self.labels()
            self.reject_pin_error(labels)
            forbidden = {"Incoming transaction", "View transaction", "Not now", "Enter PIN", "Enter your PIN",
                         "Approve transaction", "Create new signer key", "Name your signer key", "Set up your keychain",
                         "Pick a cube on the testnet4 network."}
            modals = self.driver.find_elements(AppiumBy.IOS_PREDICATE,
                'visible == true AND (type == "XCUIElementTypeAlert" OR type == "XCUIElementTypeSheet")')
            if (INCOMING_TRANSACTION <= labels and not labels & (forbidden - INCOMING_TRANSACTION)
                    and not modals and len(self.matching_controls("Not now")) == 1):
                # This existing notification contract has an ordinary, exact
                # queue-review path. Do not dismiss it or consume a restart here.
                raise Blocked("REQUEST_DISCOVERY_INCOMING", "The known incoming-transaction notification is ready for ordinary request discovery.")
            if labels & forbidden or modals:
                raise Blocked("REQUEST_DISCOVERY_HOME", "Discovery restart requires public Home with no modal or authentication challenge.")
            if "Pending Requests" in labels:
                if labels & {"Home", "Cubes", "Settings", "Add signer key", "Approve", "Reject", "Cancel", "Done"}:
                    raise Blocked("REQUEST_DISCOVERY_HOME", "The pending queue has conflicting navigation or approval controls.")
                request_id = receipt.get("binding", {}).get("approval_binding", {}).get("request_id")
                if request_id and "Testnet4 QA " + request_id in labels:
                    raise Blocked("REQUEST_DISCOVERY_READY", "The exact request is visible for ordinary guarded review; no Back or restart is needed.")
                return "pending"
            if not {"Home", "Cubes", "Settings", "Add signer key"} <= labels:
                raise Blocked("REQUEST_DISCOVERY_HOME", "Discovery restart requires public Home with no modal or authentication challenge.")
            return "home"

        def require_home():
            if surface() != "home":
                raise Blocked("REQUEST_DISCOVERY_HOME", "The pending queue has not returned to genuine public Home.")

        current = surface()
        before = self.process_identity()
        if current == "pending":
            if "request_discovery_back" in journal.data["artifacts"]:
                raise Blocked("REQUEST_DISCOVERY_BACK_UNCERTAIN", "The run's single queue Back was already attempted and cannot repeat.")
            def back_control():
                candidates = self.driver.find_elements(AppiumBy.IOS_PREDICATE,
                    'visible == true AND enabled == true AND type == "XCUIElementTypeButton" AND (label == "Back" OR name == "Back")')
                if len(candidates) != 1:
                    raise Blocked("REQUEST_DISCOVERY_NAVIGATION_UNSUPPORTED", "This Pending Requests route lacks one eligible Back button; build 38 does not support this recovery.")
                return candidates[0]
            back_control()  # Do not touch native state for an unsupported route.
            if receipt.get("binding", {}).get("build") != self.build:
                raise Failed("REQUEST_DISCOVERY_BINDING", "The phone build changed before queue navigation.")
            if not before_restart():
                return False
            if surface() != "pending":
                raise Blocked("REQUEST_DISCOVERY_HOME", "The queue route changed during its remote guard; no Back was sent.")
            control = back_control()
            if self.process_identity() != before:
                raise Blocked("REQUEST_DISCOVERY_PROCESS", "The app process changed before queue navigation.")
            back = {"binding": deepcopy(receipt["binding"]), "timeout_sha256": receipt.get("timeout_sha256"),
                    "process": deepcopy(before), "phase": "attempted"}
            journal.artifact("request_discovery_back", deepcopy(back))
            try:
                control.click()  # Exactly one dispatch; never generic restore_navigation.
            except Exception:
                raise Blocked("REQUEST_DISCOVERY_BACK_UNCERTAIN", "The queue Back response is uncertain; it will not be repeated.") from None
            # A returned click is not proof of navigation. Only the genuine
            # public Home surface in the original process completes this receipt.
            until = time.monotonic() + 3
            while True:
                if self.process_identity() != before:
                    raise Blocked("REQUEST_DISCOVERY_PROCESS", "The app process changed after queue navigation.")
                if surface() == "home":
                    break
                if time.monotonic() >= until:
                    raise Blocked("REQUEST_DISCOVERY_BACK_UNCERTAIN", "The Back click did not establish public Home; it will not be repeated.")
                time.sleep(.1)
            back["phase"] = "completed"
            journal.artifact("request_discovery_back", deepcopy(back))
        saved_back = journal.data["artifacts"].get("request_discovery_back")
        if "request_discovery_back" in journal.data["artifacts"] and (not isinstance(saved_back, dict) or saved_back.get("phase") != "completed"
                or saved_back.get("binding") != receipt.get("binding")
                or saved_back.get("timeout_sha256") != receipt.get("timeout_sha256") or saved_back.get("process") != before):
            raise Blocked("REQUEST_DISCOVERY_BACK_UNCERTAIN", "The saved queue navigation does not belong to this original process and request.")
        if receipt.get("binding", {}).get("build") != self.build:
            raise Failed("REQUEST_DISCOVERY_BINDING", "The phone build changed before discovery restart.")
        if not before_restart():
            return False
        require_home()  # A modal may arrive while the remote state is checked.
        if self.process_identity() != before:
            raise Blocked("REQUEST_DISCOVERY_PROCESS", "The original process changed before discovery restart.")
        receipt.update(phase="attempted", before_process=before)
        journal.artifact("request_discovery_restart", deepcopy(receipt))
        # Even a lost terminate/activate response consumes the allowance. Never
        # retry this boundary: a surviving ceremony must remain untouched.
        try:
            self.driver.terminate_app(BUNDLE)
            if int(self.driver.query_app_state(BUNDLE)) != 1:
                raise Blocked("REQUEST_DISCOVERY_UNCERTAIN", "The old app process was not conclusively stopped.")
            self.driver.activate_app(BUNDLE)
            until = time.monotonic() + 15
            while int(self.driver.query_app_state(BUNDLE)) != 4:
                if time.monotonic() >= until:
                    raise Blocked("REQUEST_DISCOVERY_UNCERTAIN", "The new app process did not reach the foreground.")
                time.sleep(.25)
            after = self.process_identity()
            if after["pid"] == before["pid"]:
                raise Blocked("REQUEST_DISCOVERY_UNCERTAIN", "A new foreground app process was not verified.")
        except Exception:
            raise Blocked("REQUEST_DISCOVERY_UNCERTAIN", "The attempted discovery restart has an uncertain outcome and cannot repeat.") from None
        receipt.update(phase="completed", after_process=after, stopped_verified=True)
        journal.artifact("request_discovery_restart", deepcopy(receipt))
        return True

    def restart_for_upgrade(self, journal, receipt):
        if self.strict:
            self.strict.reject_restart()
        if (self.build < 38 or self.build <= receipt["original_build"]
                or receipt["current_build"] != self.build
                or receipt["phase"] not in {"planned", "process_stopped", "ready_for_review"}):
            raise Blocked("APPROVAL_RECOVERY", "The signing upgrade recovery boundary is invalid.")
        # Repeat termination if interrupted before review. This is not another
        # approval generation; dispatch permanently consumes the receipt.
        self.driver.terminate_app(BUNDLE)
        if int(self.driver.query_app_state(BUNDLE)) != 1:  # NOT_RUNNING
            raise Blocked("PHONE_PROCESS", "Keychain termination was not verified; no approval may follow.")
        receipt["phase"] = "process_stopped"
        journal.artifact("approval_upgrade_recovery", deepcopy(receipt))
        self.driver.activate_app(BUNDLE)
        until = time.monotonic() + 15
        while int(self.driver.query_app_state(BUNDLE)) != 4:  # RUNNING_IN_FOREGROUND
            if time.monotonic() >= until:
                raise Blocked("PHONE_PROCESS", "Keychain did not return to the foreground after the verified stop.")
            time.sleep(.25)
        receipt["current_process"] = self.process_identity()
        receipt["phase"] = "ready_for_review"
        journal.artifact("approval_upgrade_recovery", deepcopy(receipt))

    @staticmethod
    def intent_digest(intent):
        return hashlib.sha256(json.dumps(intent, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def approval_context(self, request_id, session_id, intent, fee_sats, journal):
        binding = journal.data["artifacts"].get("approval_binding")
        if not session_id or not isinstance(binding, dict) or not binding or self.build < 38:
            raise Blocked("SIGNING_SEMANTICS", "Fresh signing requires build 38 session-bound PIN accessibility and saved approval bindings.")
        return {"binding": deepcopy(binding), "request_id": request_id, "session_id": session_id,
                "intent_sha256": self.intent_digest(intent), "fee_sats": fee_sats,
                "build": self.build, "device": self.device_digest, "process": self.process_identity()}

    @staticmethod
    def reject_pin_error(labels):
        if any(any(term in value.casefold() for term in
                   ("incorrect pin", "attempts remaining", "too many attempts", "locked out")) for value in labels):
            raise Failed("PIN_REJECTED", "Keychain rejected the configured signing PIN. It will not be retried.")

    def require_empty_pin(self, session_id):
        labels = self.labels()
        self.reject_pin_error(labels)
        sessions = {v for v in labels if v.startswith("signing-pin-session:")}
        entries = {v for v in labels if v.startswith("signing-pin-entry:")}
        if ("Enter PIN" not in labels or sessions != {"signing-pin-session:" + session_id}
                or entries != {"signing-pin-entry:empty"}
                or any(len(self.matching_controls(str(digit))) != 1 for digit in range(10))):
            raise Blocked("PIN_SESSION", "The empty PIN challenge is not uniquely bound to the saved signing session.")

    def require_v3_empty_key_pin(self, *, entered=0):
        labels = self.labels()
        self.reject_pin_error(labels)
        counts = {v for v in labels if re.fullmatch(r"[0-9]+ of [0-9]+ digits entered", v)}
        if ("Enter your PIN" not in labels or "Create a key on this phone" not in labels
                or counts != {f"{entered} of 6 digits entered"}
                or any(len(self.matching_controls(str(digit))) != 1 for digit in range(10))):
            raise Blocked("KEY_PIN_UNCERTAIN", "The V3 key-creation PIN must be visibly empty with one exact keypad.")

    @staticmethod
    def v3_review_values(labels):
        # Mobile's groupAddress and en-US bitcoin formatter insert grouping
        # whitespace/commas. Preserve every digit/unit/address character.
        return {re.sub(r"[ \u2009\u202f\u00a0]", "", value).casefold() for value in labels}

    @staticmethod
    def v3_amount_values(sats):
        btc = f"{sats // 100000000}.{sats % 100000000:08d}".rstrip("0").rstrip(".")
        unit = "sat" if sats == 1 else "sats"
        return {str(sats) + unit, f"{sats:,}" + unit, btc + "btc"}

    @staticmethod
    def v3_review_rows(xml, outputs):
        """Read minimal AX rows, not a union of unrelated payment fields.

        Mobile470 MergeSemantics defines each output and Network fee row.
        Proven change hides its address in the main row; Details supplies the
        same source-documented one-based output position, never another row.
        """
        try:
            root = ElementTree.fromstring(xml)
        except ElementTree.ParseError:
            raise Blocked("PHONE_REVIEW", "The review hierarchy could not be verified.") from None
        expected_addresses = {o["address"].casefold() for o in outputs}

        def amounts(values):
            result = set()
            for v in values:
                if re.fullmatch(r"(?:[0-9]+|[1-9][0-9]{0,2}(?:,[0-9]{3})+)sats?", v):
                    result.add(int(re.sub(r"sats?$", "", v).replace(",", "")))
                elif m := re.fullmatch(r"([0-9]+)(?:\.([0-9]{1,8}))?btc", v):
                    result.add(int(m[1]) * 100000000 + int((m[2] or "").ljust(8, "0")))
            return result

        def semantics(node):
            return Phone.v3_review_values({v.strip() for k in ("label", "name", "value")
                                          for v in node.get(k, "").splitlines() if v.strip()})

        def payment_facts(node):
            values = semantics(node)
            facts = {("amount", n) for n in amounts(values)}
            for v in values:
                if (v in expected_addresses or re.fullmatch(r"tb1[a-z0-9]+", v)
                        or re.fullmatch(r"output[1-9][0-9]*(?:goesbacktothisvaultat)?", v)
                        or v in {"backtothisvault", "networkfee", "network", "testnet4", "testnet",
                                 "signet", "regtest", "bitcoin(mainnet)", "bitcoinblake2btestnet4"}):
                    facts.add(("semantic", v))
            # A network-only row's value is itself payment evidence, including
            # an unknown value; it cannot disappear behind a valid child row.
            if "network" in values and not amounts(values) and not any(
                    re.fullmatch(r"output[1-9][0-9]*(?:goesbacktothisvaultat)?", v)
                    or v in expected_addresses or re.fullmatch(r"tb1[a-z0-9]+", v) for v in values):
                facts.update(("network_value", v) for v in values - {"network"})
            return facts

        def classify(node):
            if node.get("visible") != "true":
                return None
            # Mobile explicitly merges each row. Only this node's own
            # semantics may pair fields; a common ancestor is not a row.
            values = semantics(node)
            main = {int(m[1]) for v in values if (m := re.fullmatch(r"output([1-9][0-9]*)", v))}
            details = {int(m[1]) for v in values if (m := re.fullmatch(r"output([1-9][0-9]*)goesbacktothisvaultat", v))}
            sats = amounts(values)
            addresses = {v for v in values if v in expected_addresses or re.fullmatch(r"tb1[a-z0-9]+", v)}
            if len(main) == 1 and not details and "networkfee" not in values and len(sats) == 1:
                return ("main", next(iter(main))), (next(iter(sats)), frozenset(addresses), "backtothisvault" in values)
            if len(details) == 1 and not main and "networkfee" not in values and len(addresses) == 1 and not sats:
                return ("detail", next(iter(details))), frozenset(addresses)
            if "networkfee" in values and "network" not in values and not main and not details and len(sats) == 1 and not addresses:
                return ("fee", 0), next(iter(sats))
            if "network" in values and "networkfee" not in values and not main and not details and not sats and not addresses:
                networks = values & {"testnet4", "testnet", "signet", "regtest", "bitcoin(mainnet)", "bitcoinblake2btestnet4"}
                if len(networks) == 1 and values <= {"network"} | networks:
                    return ("network", 0), frozenset(networks)
            if len(outputs) == 1 and not main and not details and "networkfee" not in values and len(sats) == 1 and len(addresses) == 1:
                return ("main", 1), (next(iter(sats)), frozenset(addresses), False)
            recognized = ({("main", i) for i in main} | {("detail", i) for i in details}
                          | ({("fee", 0)} if "networkfee" in values else set())
                          | ({("network", 0)} if "network" in values else set()))
            if len(outputs) == 1 and addresses and not recognized:
                recognized = {("main", 1)}
            if recognized:
                return ("malformed", frozenset(recognized)), len(values) == 1
            return None

        candidates = [(n, value) for n in root.iter() if (value := classify(n)) is not None]
        rows = {}
        for node, (key, value) in candidates:
            if key[0] == "malformed":
                # Aggregate AX ancestors may repeat many valid child rows;
                # standalone headings inside a merged row are not extra rows.
                children = [(child, other) for child, other in candidates
                            if child is not node and child in node.iter() and other[0] in key[1]]
                child_keys = {other[0] for _, other in children}
                explained = set().union(*(payment_facts(child) for child, _ in children))
                if key[1] <= child_keys and payment_facts(node) <= explained:
                    continue
                if value and any(other[0] in key[1] and node is not parent and node in parent.iter()
                                 and payment_facts(node) <= payment_facts(parent)
                                 for parent, other in candidates if other[0][0] != "malformed"):
                    continue
                raise Failed("PHONE_REVIEW", "A recognized payment row is malformed or contradictory.")
            # A container above a complete row is not a second observation.
            same_rows = [child for child, other in candidates
                         if child is not node and child in node.iter() and other[0] == key]
            if same_rows:
                if not payment_facts(node) <= set().union(*(payment_facts(child) for child in same_rows)):
                    raise Failed("PHONE_REVIEW", "An ancestor contradicts its merged payment row.")
                continue
            if key in rows:
                raise Failed("PHONE_REVIEW", "Duplicate payment rows are ambiguous.")
            rows[key] = value
        return rows

    def v3_network_value(self):
        return next(iter(self.v3_review_values({self.network})))

    def read_v3_review(self, outputs, fee_sats, observed):
        process = self.process_identity()
        if observed.get(("process", 0), process) != process:
            raise Failed("PHONE_PROCESS", "Review observations cannot span Mobile processes.")
        observed[("process", 0)] = process
        rows = self.v3_review_rows(self.review_xml(), outputs)
        if self.process_identity() != process:
            raise Failed("PHONE_PROCESS", "Mobile restarted while payment rows were read.")
        for key, value in rows.items():
            if key in observed and observed[key] != value:
                raise Failed("PHONE_REVIEW", "Payment rows changed across review observations.")
            if key[0] in ("main", "detail") and not 1 <= key[1] <= len(outputs):
                raise Failed("PHONE_REVIEW", "The review contains an unexpected output position.")
            observed[key] = value
        if observed.get(("fee", 0)) not in (None, fee_sats) or observed.get(("network", 0)) not in (None, frozenset({self.v3_network_value()})):
            raise Failed("PHONE_REVIEW", "The fee or network row differs from the intended payment.")
        ready = observed.get(("fee", 0)) == fee_sats and observed.get(("network", 0)) == frozenset({self.v3_network_value()})
        for index, output in enumerate(outputs, 1):
            main = observed.get(("main", index))
            if main is None:
                ready = False
                continue
            amount, addresses, change = main
            if amount != output["sats"]:
                raise Failed("PHONE_REVIEW", "An output row shows the wrong amount.")
            expected = frozenset({output["address"].casefold()})
            if change:
                address = observed.get(("detail", index))
                if address is not None and address != expected:
                    raise Failed("PHONE_REVIEW", "The change address position differs from the intended output.")
                ready = ready and address == expected and not addresses
            else:
                if ("detail", index) in observed:
                    raise Failed("PHONE_REVIEW", "A change-detail position contradicts the ordinary output row.")
                if addresses and addresses != expected:
                    raise Failed("PHONE_REVIEW", "An output address and amount are paired incorrectly.")
                ready = ready and addresses == expected
        return ready

    def enter_first_pin(self, request_id, session_id, intent, fee_sats, journal, pin_provider, before_pin):
        artifacts = journal.data["artifacts"]
        if "pin_resume_probe" in artifacts or "pin_dispatch_started" in artifacts:
            raise Blocked("PIN_ATTEMPT_UNCERTAIN", "A prior PIN lifecycle or input attempt cannot be replayed.")
        expected = self.approval_context(request_id, session_id, intent, fee_sats, journal)
        if artifacts.get("approval_context") != expected:
            raise Blocked("PIN_PROCESS", "The pending PIN challenge does not have the original process and transaction bindings.")
        self.require_empty_pin(session_id)
        if not before_pin():
            return False
        if self.strict:
            self.strict.probe(request_id, session_id, timeout=30)
        else:
            self.verify_pin_resume(journal, session_id=session_id)
        if self.approval_context(request_id, session_id, intent, fee_sats, journal) != expected:
            raise Blocked("PIN_PROCESS", "The Keychain process changed across the PIN lifecycle probe.")
        self.require_empty_pin(session_id)
        if not before_pin():
            return False
        dispatch = {"context": deepcopy(expected)}
        if self.strict:
            dispatch["strict_scope"] = self.strict.assert_live_probe(request_id, session_id)
        journal.artifact("pin_dispatch_started", dispatch)
        # The provider persists the encrypted credential's pending-purpose
        # marker before returning the PIN. Any later exception is unretryable.
        pin = pin_provider()
        if len(pin) != 6 or not pin.isascii() or not pin.isdigit():
            raise Blocked("SIGNER_PIN", "The private signing PIN must contain six digits.")
        if self.strict:
            self.strict.assert_live_probe(request_id, session_id)
        for index, digit in enumerate(pin):
            if self.strict:
                self.strict.assert_live_probe(request_id, session_id, empty=index == 0)
            self.enter_signing_digit(digit, session_id, index)
        if self.strict:
            self.strict.observe()
            journal.artifact("strict_pin_input", {"context": deepcopy(expected), "scope": dispatch["strict_scope"], "completed": True})
        return True

    def wait_signed(self, timeout):
        until = time.monotonic() + timeout
        while time.monotonic() < until:
            labels = self.labels()
            self.reject_pin_error(labels)
            if "Signature Submitted" in labels or "Transaction approved" in labels:
                return
            time.sleep(1)
        raise Blocked("SIGNING_TIMEOUT", "Keychain approval did not complete within the signing deadline.")

    def resume_first_pin(self, request_id, session_id, intent, fee_sats, journal, timeout, *, pin_provider, before_pin):
        # No route restoration, navigation, or Approve dispatch on this path.
        if self.enter_first_pin(request_id, session_id, intent, fee_sats, journal, pin_provider, before_pin):
            self.wait_signed(timeout)

    def verify_pin_resume(self, journal, *, session_id=None):
        if self.strict:
            self.strict.reject_restart()
        # Observe lifecycle survival only. Resume reconnects the stream, but
        # does not prove Home's FetchPendingSessionsEvent actually ran.
        journal.artifact("pin_resume_probe", {"status": "started", "trigger": "background_resume"})
        self.driver.execute_script("mobile: backgroundApp", {"seconds": 1})
        self.driver.activate_app(BUNDLE)
        until = time.monotonic() + 3
        while True:
            if "Enter PIN" not in self.labels():
                journal.artifact("pin_resume_probe", {"status": "failed", "trigger": "background_resume"})
                raise Failed("PIN_CHALLENGE_DISMISSED", "The PIN challenge disappeared across app resume before any credential was entered.")
            if session_id:
                self.require_empty_pin(session_id)
            if time.monotonic() >= until:
                break
            time.sleep(.25)
        journal.artifact("pin_resume_probe", {"status": "passed", "trigger": "background_resume",
                                               "observation_seconds": 3, "home_refresh_proven": False})

    def approve(self, request_id, intent, fee_sats, pin_file, journal, timeout, *, pin_provider=None, probe_pin_resume=False,
                session_id=None, before_approve=None, before_pin=None, reapproval=False, before_queue=None):
        artifacts = journal.data["artifacts"]
        if self.strict and (reapproval or not session_id):
            self.strict.reject_restart()
        receipt = artifacts.get("approval_upgrade_recovery", {})
        if reapproval and (not session_id or receipt.get("phase") != "ready_for_review"
                           or receipt.get("binding") != artifacts.get("approval_binding")
                           or receipt.get("current_build") != self.build
                           or self.build <= receipt.get("original_build", self.build)
                           or receipt.get("current_process") != self.process_identity()
                           or "pin_resume_probe" in artifacts or "pin_dispatch_started" in artifacts):
            raise Blocked("APPROVAL_RECOVERY", "The one-time approval recovery receipt is not valid for this process.")
        if session_id and (not callable(before_approve) or not callable(before_pin) or not callable(pin_provider)):
            raise Blocked("APPROVAL_BINDING", "Session-bound signing requires remote-state and private-credential guards.")
        if artifacts.get("approval_started") and not reapproval:
            raise Blocked("APPROVAL_UNCERTAIN", "An earlier approval attempt must be reconciled before any phone navigation.")
        note = f"{self.network} QA {request_id}"
        until = time.monotonic() + timeout
        if self.strict:
            self.strict.require_delivery(request_id, session_id)
        else:
            self.restore_navigation()
            self.click("Home")
            self.refresh()
        while True:
            labels = self.labels()
            if self.dismiss_incoming(labels):
                if time.monotonic() >= until:
                    raise Blocked("REQUEST_DELIVERY", "Incoming notifications prevented selection of the exact request before the deadline.")
                time.sleep(.25)
                continue
            if note in labels:
                self.click_line(note)
                break
            if self.v3 and self.public_home(labels):
                self.open_v3_queue(request_id, session_id, journal, max(0, until - time.monotonic()), before_queue=before_queue)
                continue
            # The Home banner opens the authenticated pending list.
            candidates = [v for v in labels if v.endswith("signing request waiting") or v.endswith("signing requests waiting")]
            if len(candidates) == 1:
                self.click_line(candidates[0])
            if time.monotonic() >= until:
                raise Blocked("REQUEST_DELIVERY", "The exact request did not appear in Keychain before the delivery deadline.")
            time.sleep(1)
        required = {"Approve transaction", "testnet4", f"{fee_sats} sats"}
        required.update(out["address"] for out in intent["outputs"])
        required.update(f'{out["sats"]} sats' for out in intent["outputs"])
        seen = set()
        details_opened = False
        payment_rows = {}
        for _ in range(8):
            seen.update(self.labels())
            if self.v3:
                ready = self.read_v3_review(intent["outputs"], fee_sats, payment_rows)
                ready = ready and "Approve this payment?" in seen
                if not ready and not details_opened and len(self.matching_controls("Details")) == 1:
                    self.click("Details")  # Reveals change addresses; never approve a hidden output.
                    details_opened = True
                    continue
            else:
                ready = {v.casefold() for v in required} <= {v.casefold() for v in seen}
            if ready:
                break
            self.swipe("up")
            time.sleep(.3)
        else:
            raise Failed("PHONE_REVIEW", "The phone did not display the expected network, destinations, amounts and fee.")
        dispatch_approval = (self.prepare_v3_approval(intent["outputs"], payment_rows)
                             if self.v3 else lambda: self.click("Approve"))
        # One attempted PIN entry per run, including across crashes. Never
        # guess or retry a credential: repeated failures can wipe a signer.
        if artifacts.get("approval_started") and not reapproval:
            raise Blocked("APPROVAL_UNCERTAIN", "An earlier approval attempt has an uncertain outcome; reconcile the session before trying again.")
        if session_id:
            if not before_approve():
                return
            if self.v3 and self.process_identity() != payment_rows[("process", 0)]:
                raise Failed("PHONE_PROCESS", "Mobile changed after the verified payment review.")
            context = self.approval_context(request_id, session_id, intent, fee_sats, journal)
            if self.v3 and context["process"] != payment_rows[("process", 0)]:
                raise Failed("PHONE_PROCESS", "Approval context does not belong to the reviewed Mobile process.")
            if reapproval:
                if context["process"] != receipt["current_process"]:
                    raise Blocked("APPROVAL_RECOVERY", "Keychain restarted during the recovered transaction review.")
                receipt["phase"] = "approval_dispatched"
                journal.artifact("approval_upgrade_recovery", deepcopy(receipt))
            journal.artifact("approval_context", context)
        journal.artifact("approval_started", True)
        if self.v3 and self.process_identity() != payment_rows[("process", 0)]:
            raise Failed("PHONE_PROCESS", "Mobile changed before approval dispatch.")
        dispatch_approval()
        until = time.monotonic() + timeout
        pin_entered = False
        while time.monotonic() < until:
            labels = self.labels()
            if "Signature Submitted" in labels or "Transaction approved" in labels:
                return
            self.reject_pin_error(labels)
            if "Enter PIN" in labels and not pin_entered:
                if session_id:
                    if not self.enter_first_pin(request_id, session_id, intent, fee_sats, journal, pin_provider, before_pin):
                        return
                    pin_entered = True
                    continue
                if probe_pin_resume:
                    self.verify_pin_resume(journal)
                if not pin_file and pin_provider is None:
                    raise Blocked("SIGNER_PIN", "This fixture needs its existing disposable signing PIN file for unattended approval.")
                pin = pin_provider() if pin_provider else private_read(pin_file).decode().strip()
                if len(pin) != 6 or not pin.isascii() or not pin.isdigit():
                    raise Blocked("SIGNER_PIN", "The private fixture signing PIN must contain six digits.")
                for digit in pin:
                    self.click(digit)
                pin_entered = True
            if any("incorrect pin" in v.casefold() or "attempts remaining" in v.casefold() or "too many attempts" in v.casefold() for v in labels):
                raise Failed("PIN_REJECTED", "Keychain rejected the configured signing PIN. It will not be retried.")
            time.sleep(1)
        raise Blocked("SIGNING_TIMEOUT", "Keychain approval did not complete within the signing deadline.")

"""Local cross-product recovery monitoring; real native/HTTP paths, no live data."""
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request

from .state import atomic_write, private_read


NATIVE_TEST = "app::recovery_monitoring_e2e::posts_after_sync"
API_TEST = "^TestRecoveryMonitoringE2EFixture$"


def _retained_directory(directory, collection, prefix):
    """Allocate private evidence without replacing any previous attempt."""
    root = Path(directory).absolute()
    for path in (root, root / collection):
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = path.stat()
        if path.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("recovery evidence directory must be owned, private and not a symlink")
    return Path(tempfile.mkdtemp(prefix=prefix, dir=root / collection))


def retained_case_directory(directory):
    return _retained_directory(directory, "cases", "case-")


def retained_invocation_directory(directory):
    return _retained_directory(directory, "invocations", "run-")


def _git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def build_local(desktop, api, directory):
    """Build each participant from its own checkout and record exact provenance."""
    desktop, api, directory = map(lambda p: Path(p).resolve(), (desktop, api, directory))
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.stat().st_mode & 0o077:
        raise ValueError("recovery run directory must be private (mode 700)")
    sources = {}
    for name, root in (("coincube-desktop", desktop), ("coincube-api", api)):
        origin = _git(root, "remote", "get-url", "origin")
        # Accept the current Desktop repository and its legacy checkout origin.
        repositories = ("coincube-desktop", "coincube") if name == "coincube-desktop" else (name,)
        if origin not in {prefix + repository + ".git"
                          for repository in repositories
                          for prefix in ("git@github.com:coincubetech/", "https://github.com/coincubetech/")}:
            raise ValueError("recovery participant has the wrong repository origin")
        sources[name] = {"sha": _git(root, "rev-parse", "HEAD"),
                         "dirty": bool(_git(root, "status", "--porcelain"))}
    env = dict(os.environ, CARGO_TARGET_DIR=str(desktop / "target"),
               BREEZ_API_KEY="DUMMY_BREEZ_API_KEY", COINCUBE_ENABLE_PASSKEY="1",
               COINCUBE_PASSKEY_RP_ID="coincube.io")
    rustup = Path("/opt/homebrew/opt/rustup/bin")
    if rustup.exists():
        env["PATH"] = str(rustup) + os.pathsep + env["PATH"]
    cargo_output = directory / "cargo-artifacts.jsonl"
    with cargo_output.open("wb") as output, (directory / "desktop-build.log").open("wb") as errors:
        subprocess.run(["cargo", "test", "--locked", "-p", "coincube-gui", "--lib", "--no-run",
                        "--message-format=json"], cwd=desktop, env=env, stdout=output,
                       stderr=errors, check=True, timeout=1800)
    native = set()
    for line in cargo_output.read_text().splitlines():
        item = json.loads(line)
        if (item.get("reason") == "compiler-artifact" and item.get("executable")
                and item["target"]["name"] == "coincube_gui" and item["profile"]["test"]):
            native.add(item["executable"])
    if len(native) != 1:
        raise ValueError("exactly one native GUI test artifact is required")
    go_version = next(line.split()[1] for line in (api / "go.mod").read_text().splitlines()
                      if line.startswith("go "))
    server = directory / "connect-recovery-fixture"
    with (directory / "api-build.log").open("wb") as output:
        subprocess.run(["go", "test", "-c", "-o", str(server), "./services/connect/vault/monitoring"],
                       cwd=api, env=dict(os.environ, GOTOOLCHAIN="go" + go_version),
                       stdout=output, stderr=subprocess.STDOUT, check=True, timeout=300)
    binaries = {"native": native.pop(), "api": str(server)}
    receipt = {"version": 1, "scope": "local native/HTTP integration, not live Testnet4",
               "sources": sources, "binaries": binaries,
               "sha256": {name: hashlib.sha256(Path(path).read_bytes()).hexdigest()
                          for name, path in binaries.items()}}
    path = directory / "build.json"
    atomic_write(path, json.dumps(receipt).encode())
    return path


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def local_url(value):
    url = urlsplit(value)
    if (url.scheme != "http" or url.hostname != "127.0.0.1" or not url.port
            or url.username or url.password or url.query or url.fragment or url.path):
        raise ValueError("local recovery participant must bind a bare loopback URL")
    return value


class LocalMonitoring:
    def __init__(self, receipt, directory):
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        saved = json.loads(private_read(receipt))
        self.sources = saved["sources"]
        self.binaries = saved["binaries"]
        for name, path in self.binaries.items():
            if hashlib.sha256(Path(path).read_bytes()).hexdigest() != saved["sha256"][name]:
                raise ValueError("recovery participant changed after build")
        self.http = build_opener(ProxyHandler({}), NoRedirect())
        self.log = (self.directory / "api.log").open("wb")
        self.process = subprocess.Popen([self.binaries["api"], "-test.run=" + API_TEST],
                                        env=dict(os.environ, COINCUBE_RECOVERY_E2E_FIXTURE="1"),
                                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=self.log, start_new_session=True)
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(self.process.stdout, selectors.EVENT_READ)
                if not selector.select(30):
                    raise RuntimeError("local Connect fixture did not become ready")
                self.fixture = json.loads(self.process.stdout.readline(65536))
            self.api = local_url(self.fixture["api"])
            self.control = local_url(self.fixture["control"])
        except BaseException:
            self.close()
            raise

    def request(self, method, path, *, body=None, actor=0, status=200, control=False):
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("expected a relative recovery path")
        base = self.control if control else self.api + "/api/v1"
        headers = {"Content-Type": "application/json"}
        if actor is not None and not control:
            headers["Authorization"] = "Bearer " + self.fixture["tokens"][actor]
        data = None if body is None else json.dumps(body).encode()
        try:
            response = self.http.open(Request(base + path, data=data, method=method, headers=headers), timeout=20)
        except HTTPError as error:
            response = error
        with response:
            payload = response.read(1 << 20)
            if response.code != status:
                raise AssertionError(f"{method} {path}: status {response.code}, expected {status}; see private api.log")
            return json.loads(payload) if payload else None

    def snapshot(self, cube):
        return self.request("GET", f"/state/{cube}", control=True)

    def sweep(self, **tips):
        if tips:
            self.request("POST", "/tip", body=tips, control=True, status=204)
        self.request("POST", "/sweep", control=True, status=204)

    def heartbeat(self, cube, vault, cube_uuid):
        path = self.directory / "native-input.json"
        atomic_write(path, json.dumps({"api": self.api, "owner_token": self.fixture["tokens"][0],
                                      "owner_id": self.fixture["owner_id"], "cube_id": cube,
                                      "cube_uuid": cube_uuid, "vault_id": vault}).encode())
        with (self.directory / "desktop.log").open("wb") as output:
            process = subprocess.Popen([self.binaries["native"], "--exact", NATIVE_TEST, "--ignored"],
                                       env=dict(os.environ, COINCUBE_RECOVERY_E2E_INPUT=str(path), RUST_BACKTRACE="0"),
                                       stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                code = process.wait(timeout=30)
            finally:
                if process.poll() is None and os.getpgid(process.pid) == process.pid:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)
        if code:
            raise AssertionError("native Desktop heartbeat failed; see private desktop.log")
        # wait has confirmed exit: there is no owner App left to send
        # another report while Connect is swept or the heir polls discovery.
        return code

    def _signal_fixture(self, sig):
        if self.process.poll() is None:
            try:
                if os.getpgid(self.process.pid) == self.process.pid:
                    os.killpg(self.process.pid, sig)
                else:
                    self.process.send_signal(sig)
            except ProcessLookupError:
                pass  # The child exited between poll and signal.

    def close(self):
        try:
            if self.process.poll() is None:
                try:
                    if hasattr(self, "control"):
                        self.request("POST", "/stop", control=True, status=204)
                    self.process.wait(timeout=5)
                except Exception:
                    self._signal_fixture(signal.SIGTERM)
                    try:
                        self.process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self._signal_fixture(signal.SIGKILL)
                        self.process.wait()
            code = self.process.returncode
        finally:
            self.process.stdout.close()
            self.log.close()
        if code:
            raise AssertionError("isolated Connect fixture failed; see private api.log")

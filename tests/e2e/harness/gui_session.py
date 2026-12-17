"""Fixed live CUA transport. No command/receipt-driver override and no UI substitute."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import selectors
import socket
import stat
import time

from .state import Blocked

MAX_FRAME = 65536
ACTIONS = ('create', 'mode_parity', 'backup', 'exit_original', 'exclude_original_cache',
           'restore', 'restart', 'wrong_pin', 'unlock', 'funding', 'sign_export', 'retain')
CHAINS = ('testnet4', 'bitcoin-blake2b-testnet4')
PREFLIGHT_REFUSALS = {
    'GUI_RECOVERY_AX_MAPPINGS_UNAVAILABLE': 'This checkout has no reviewed live CUA stage mappings.',
    'GUI_RECOVERY_SIGNATURE_UNAVAILABLE': 'The CUA runtime cannot verify macOS code signatures.',
}



def require(value):
    if not value:
        raise ValueError('session_protocol')


def canonical(value):
    # Match JavaScript's exact integer domain in both frame directions.
    def check(item):
        if type(item) is int:
            require(abs(item) <= 2**53 - 1)
        elif isinstance(item, (list, dict)):
            for child in item if isinstance(item, list) else item.values():
                check(child)
        else:
            require(item is None or type(item) in (bool, str))

    check(value)
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('ascii')
    require(len(raw) < MAX_FRAME)
    return raw


def encode(key, sequence, operation, payload):
    body = {'version': 1, 'sequence': sequence, 'operation': operation, 'payload': payload}
    body['mac'] = hmac.new(key, canonical(body), hashlib.sha256).hexdigest()
    return canonical(body) + b'\n'


def decode(key, raw, sequence, operation):
    require(0 < len(raw) < MAX_FRAME and raw.isascii())

    def unique(rows):
        result = {}
        for name, value in rows:
            require(name not in result)
            result[name] = value
        return result
    value = json.loads(raw, object_pairs_hook=unique)
    require(type(value) is dict and set(value) == {'version', 'sequence', 'operation', 'payload', 'mac'})
    require(canonical(value) == raw)
    require(type(value['version']) is int and value['version'] == 1
            and type(value['sequence']) is int and value['sequence'] == sequence
            and value['operation'] == operation and type(value['mac']) is str)
    actual = value.pop('mac')
    require(hmac.compare_digest(actual, hmac.new(key, canonical(value), hashlib.sha256).hexdigest()))
    return value['payload']


def bootstrap_key():
    """Only the reviewed CUA parent supplies this private pipe. Never read env/argv/files."""
    meta = os.fstat(3)
    require((stat.S_ISFIFO(meta.st_mode) or stat.S_ISSOCK(meta.st_mode)) and meta.st_uid == os.getuid())
    result = bytearray()
    try:
        with selectors.DefaultSelector() as ready:
            ready.register(3, selectors.EVENT_READ)
            end = time.clock_gettime(time.CLOCK_MONOTONIC) + 3
            while len(result) <= 32:
                left = end - time.clock_gettime(time.CLOCK_MONOTONIC)
                require(left > 0 and ready.select(left))
                data = os.read(3, 33 - len(result))
                if not data:
                    break
                result.extend(data)
    finally:
        os.close(3)
    require(len(result) == 32)
    return result


def inherited_channel(fd=4):
    """Take ownership of the CUA parent's private, unnamed stream."""
    meta = os.fstat(fd)
    require(stat.S_ISSOCK(meta.st_mode) and meta.st_uid == os.getuid())
    stream = socket.socket(fileno=fd)
    try:
        require(stream.family == socket.AF_UNIX and stream.type == socket.SOCK_STREAM
                and not stream.getsockname() and not stream.getpeername())
    except Exception:
        stream.close()
        raise
    return stream


def read_frame(stream, deadline):
    raw = bytearray()
    while b'\n' not in raw:
        remaining = deadline - time.clock_gettime(time.CLOCK_MONOTONIC)
        require(remaining > 0)
        stream.settimeout(remaining)
        data = stream.recv(min(4096, MAX_FRAME + 1 - len(raw)))
        require(data)
        raw.extend(data)
        require(len(raw) <= MAX_FRAME)
    require(raw.endswith(b'\n') and raw.count(b'\n') == 1)
    return raw[:-1]


class CuaWorker:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.key = None
        self.stream = None
        self.sequence = 0
        self.session = None
        self.scope = None
        self.failed = False
        self.preflight_refusal = None
        self.end_wall = None
        self.end_mono = None
        self.order = {chain: 0 for chain in CHAINS}

    def close(self):
        if isinstance(self.key, bytearray):
            self.key[:] = b'\0' * len(self.key)
        self.key = None
        if self.stream is not None:
            self.stream.close()
            self.stream = None
        self.failed = True

    def exchange(self, operation, payload, seconds):
        if self.failed:
            raise Blocked('GUI_RECOVERY_SESSION_UNCERTAIN', 'Retain the GUI session; no action was replayed.')
        self.sequence += 1
        try:
            deadline = time.clock_gettime(time.CLOCK_MONOTONIC) + seconds
            if self.end_wall is None:
                metadata = decode(self.key, read_frame(self.stream, deadline), 0, 'session')
                require(type(metadata) is dict
                        and set(metadata) == {'run_directory', 'end_wall_ms', 'end_CLOCK_MONOTONIC_ms'}
                        and metadata['run_directory'] == str(self.directory.resolve())
                        and type(metadata['end_wall_ms']) is int and type(metadata['end_CLOCK_MONOTONIC_ms']) is int)
                self.end_wall = metadata['end_wall_ms'] / 1000
                self.end_mono = metadata['end_CLOCK_MONOTONIC_ms'] / 1000
            now = time.clock_gettime(time.CLOCK_MONOTONIC)
            deadline = min(deadline, self.end_mono, now + self.end_wall - time.time())
            require(deadline > now)
            self.stream.settimeout(deadline - now)
            self.stream.sendall(encode(self.key, self.sequence, operation, payload))
            raw = read_frame(self.stream, deadline)
            require(time.time() < self.end_wall and time.clock_gettime(time.CLOCK_MONOTONIC) < deadline)
            reply = decode(self.key, raw, self.sequence, operation)
            require(type(reply) is dict and set(reply) in ({'ok', 'result'}, {'ok', 'code'}))
            code = 'GUI_RECOVERY_AX_MAPPINGS_UNAVAILABLE'
            if reply['ok'] is False:
                code = reply.get('code')
                require(operation == 'connect' and code in PREFLIGHT_REFUSALS)
                self.preflight_refusal = code
            else:
                require(reply['ok'] is True and type(reply.get('result')) is dict)
            # Valid frames establish integrity, while the reviewed actor gate
            # remains mandatory for any live stage.
            self.close()
            raise Blocked(code, PREFLIGHT_REFUSALS[code])
        except Blocked:
            raise
        except Exception:
            self.close()
            raise Blocked('GUI_RECOVERY_SESSION_UNCERTAIN', 'The authenticated GUI transport did not complete; retain pending intent, no retry.') from None

    def connect(self, challenge):
        # Both chains share a parent session. Relay its authenticated negative
        # admission once per case without reopening the closed transport.
        if self.preflight_refusal is not None:
            raise Blocked(self.preflight_refusal, PREFLIGHT_REFUSALS[self.preflight_refusal])
        fields = {'version', 'scope', 'nonce', 'revision', 'driver', 'chains', 'broadcast'}
        if self.failed or self.key is not None or set(challenge) != fields:
            self.failed = True
            raise Blocked('GUI_RECOVERY_SESSION_UNCERTAIN', 'A fresh original CUA session is required.')
        try:
            self.key = bootstrap_key()
            self.stream = inherited_channel()
        except Exception:
            self.close()
            raise Blocked('GUI_RECOVERY_CUA_UNAVAILABLE', 'No original CUA parent private pipe is attached.') from None
        self.scope = challenge['scope']
        return self.exchange('connect', challenge, 10)

    def perform(self, request):
        try:
            require(self.session and request['scope'] == self.scope and request['session'] == self.session
                    and request['broadcast'] is False and request['chain'] in self.order)
            index = self.order[request['chain']]
            require(index < len(ACTIONS) and request['stage'] == ACTIONS[index])
            # Consume before side effects. Any failure latches; no replay.
            self.order[request['chain']] += 1
        except Exception:
            self.failed = True
            raise Blocked('GUI_RECOVERY_SESSION_UNCERTAIN', 'Invalid GUI stage order or session; no action attempted.') from None
        return self.exchange('perform', request, 1800 if request['stage'] == 'exclude_original_cache' else 600)

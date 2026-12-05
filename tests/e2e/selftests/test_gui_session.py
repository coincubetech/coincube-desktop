"""Offline session transport tests. No CUA app/helper/Keychain operation."""
import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
from unittest.mock import patch

import pytest
from harness import gui_session as S
from harness.state import Blocked

KEY = b'unit-test-only-authentication-key!'


def test_authenticated_roundtrip_and_wrong_key():
    frame = S.encode(KEY, 1, 'connect', {'nonce': 'public'})[:-1]
    assert S.decode(KEY, frame, 1, 'connect') == {'nonce': 'public'}
    with pytest.raises(ValueError):
        S.decode(b'other', frame, 1, 'connect')


@pytest.mark.parametrize('sequence,operation', [(2, 'connect'), (1, 'perform')])
def test_cross_sequence_or_operation_refuses(sequence, operation):
    with pytest.raises(ValueError):
        S.decode(KEY, S.encode(KEY, 1, 'connect', {})[:-1], sequence, operation)


def test_duplicate_unknown_fields_and_oversize_refuse():
    for raw in (b'{"version":1,"version":1}', b'{}'):
        with pytest.raises((ValueError, KeyError)):
            S.decode(KEY, raw, 1, 'connect')
    with pytest.raises(ValueError):
        S.encode(KEY, 1, 'connect', {'x': 'a' * S.MAX_FRAME})


def test_non_ascii_or_inexact_payload_refuses():
    for value in ({'x': '\u2603'}, {'x': float('nan')}, {'x': 1.5}, {'x': 2**53}):
        with pytest.raises((ValueError, UnicodeError)):
            S.canonical(value)


def test_socket_path_is_fixed_root_bound():
    p = S.socket_directory('/private/tmp/fixture-only')
    assert p.parent == Path('/private/tmp')
    assert p.name == 'ccgui-' + str(os.getuid()) + '-' + hashlib.sha256(b'/private/tmp/fixture-only').hexdigest()[:16]
    with pytest.raises(ValueError):
        S.socket_directory('relative')


def test_no_parent_pipe_is_blocked_without_socket_contact():
    worker = S.CuaWorker('/private/tmp/fixture-only')
    challenge = {'version': 1, 'scope': 'scope', 'nonce': 'a' * 32, 'revision': 'b' * 40,
                 'driver': 'cua_repl', 'chains': list(S.CHAINS), 'broadcast': False}
    with patch.object(S, 'bootstrap_key', side_effect=ValueError()), patch.object(S.socket, 'socket') as connect:
        with pytest.raises(Blocked, match='private pipe'):
            worker.connect(challenge)
        connect.assert_not_called()
    assert worker.failed


def test_bad_stage_latches_without_exchange():
    worker = S.CuaWorker('/private/tmp/fixture-only')
    worker.session = 'session'; worker.scope = 'scope'
    with patch.object(worker, 'exchange') as exchange:
        with pytest.raises(Blocked):
            worker.perform({'scope': 'scope', 'session': 'session', 'broadcast': False,
                            'chain': 'testnet4', 'stage': 'funding'})
        exchange.assert_not_called()
    assert worker.failed


def test_consumption_precedes_uncertain_exchange():
    worker = S.CuaWorker('/private/tmp/fixture-only')
    worker.session = 'session'; worker.scope = 'scope'
    def failure(*args):
        assert worker.order['testnet4'] == 1
        worker.failed = True
        raise Blocked('GUI_RECOVERY_SESSION_UNCERTAIN', 'unit-only')
    with patch.object(worker, 'exchange', side_effect=failure):
        with pytest.raises(Blocked):
            worker.perform({'scope': 'scope', 'session': 'session', 'broadcast': False,
                            'chain': 'testnet4', 'stage': 'create'})
    assert worker.failed


@pytest.mark.parametrize('reply', [
    {'ok': False, 'code': 'GUI_RECOVERY_AX_MAPPINGS_UNAVAILABLE'},
    {'ok': True, 'result': {'session': 'synthetic', 'real_gui': True}},
], ids=['official-refusal', 'synthetic-success'])
def test_private_socket_refuses_even_authenticated_success_without_live_mapping(reply):
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp).resolve(); os.chmod(directory, 0o700)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(directory / 's')); os.chmod(directory / 's', 0o600); server.listen(1)
        server.settimeout(5)
        (directory / 'session.json').write_bytes(S.encode(KEY, 0, 'session', {'run_directory': str(directory),
            'end_wall_ms': int((time.time() + 10) * 1000),
            'end_CLOCK_MONOTONIC_ms': int((time.clock_gettime(time.CLOCK_MONOTONIC) + 10) * 1000)}))
        os.chmod(directory / 'session.json', 0o600)
        errors = []
        def serve():
            try:
                with server.accept()[0] as connection:
                    connection.settimeout(5)
                    with connection.makefile('rb') as stream:
                        raw = stream.readline(S.MAX_FRAME + 1)
                    assert raw.endswith(b'\n') and len(raw) <= S.MAX_FRAME
                    assert S.decode(KEY, raw[:-1], 1, 'connect') == {'unit': True}
                    connection.sendall(S.encode(KEY, 1, 'connect', reply))
            except Exception as error:
                errors.append(error)
            finally:
                server.close()
        thread = threading.Thread(target=serve); thread.start()
        worker = S.CuaWorker(directory); worker.key = KEY
        try:
            with patch.object(S, 'socket_directory', return_value=directory):
                with pytest.raises(Blocked) as unavailable:
                    worker.exchange('connect', {'unit': True}, 5)
                assert unavailable.value.code == 'GUI_RECOVERY_AX_MAPPINGS_UNAVAILABLE'
                with pytest.raises(Blocked, match='no action was replayed'):
                    worker.exchange('connect', {'unit': True}, 5)
        finally:
            thread.join(11)
            server.close()
        assert not thread.is_alive() and not errors


def test_reviewed_node_protocol_offline():
    import shutil
    import subprocess
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node is unavailable for the CUA protocol tests')
    subprocess.run([node, '--test', str(Path(__file__).parents[1] / 'cua/session.test.mjs')],
                   check=True, capture_output=True, timeout=20)


@pytest.mark.parametrize('raw,accepted', [(b'a'*32, True),(b'a'*31,False),(b'a'*33,False)])
def test_bootstrap_exact_pipe_bytes_no_files(raw,accepted):
    from types import SimpleNamespace
    class Selector:
        def __enter__(self): return self
        def __exit__(self,*args): pass
        def register(self,*args): pass
        def select(self,*args): return [True]
    pieces = [raw,b'']
    with patch.object(S.os,'fstat',return_value=SimpleNamespace(st_mode=0o010600,st_uid=os.getuid())), \
         patch.object(S.os,'read',side_effect=lambda *args:pieces.pop(0)), \
         patch.object(S.os,'close') as close,patch.object(S.selectors,'DefaultSelector',Selector):
        if accepted: assert S.bootstrap_key()==bytearray(raw)
        else:
            with pytest.raises(ValueError): S.bootstrap_key()
        close.assert_called_once_with(3)


def test_expired_original_clock_refuses_before_socket_connection():
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp).resolve();os.chmod(root,0o700)
        server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        try:
            server.bind(str(root/'s'));os.chmod(root/'s',0o600)
            (root/'session.json').write_bytes(S.encode(KEY,0,'session',{'run_directory':str(root),
                'end_wall_ms':int((time.time()+100)*1000),'end_CLOCK_MONOTONIC_ms':0}))
            os.chmod(root/'session.json',0o600)
            worker=S.CuaWorker(root);worker.key=KEY
            with patch.object(S,'socket_directory',return_value=root),patch.object(S.socket,'socket') as connect:
                with pytest.raises(Blocked):worker.exchange('connect',{},10)
                connect.assert_not_called()
            assert worker.failed
        finally:server.close()

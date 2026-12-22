# Copyright 2021-2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# -----------------------------------------------------------------------------
# Imports
# -----------------------------------------------------------------------------
import asyncio
import errno
from collections.abc import Callable
from unittest import mock

import pytest

from bumble.transport import hci_socket


# -----------------------------------------------------------------------------
class FakeSocket:
    def __init__(self, error: OSError) -> None:
        self.error = error

    def fileno(self) -> int:
        return 42

    def recv(self, _size: int) -> bytes:
        raise self.error

    def close(self) -> None:
        pass


# -----------------------------------------------------------------------------
async def open_fake_transport(monkeypatch, error: OSError):
    # HCI sockets only exist on Linux: stand in for the socket, libc and the
    # event loop's reader registration so the source can be driven directly.
    for name, value in (
        ('AF_BLUETOOTH', 31),
        ('SOCK_RAW', 3),
        ('SOCK_NONBLOCK', 2048),
        ('BTPROTO_HCI', 1),
    ):
        monkeypatch.setattr(hci_socket.socket, name, value, raising=False)
    fake_socket = FakeSocket(error)
    monkeypatch.setattr(hci_socket.socket, 'socket', lambda *_args: fake_socket)
    libc = mock.MagicMock()
    libc.bind.return_value = 0
    monkeypatch.setattr(hci_socket.ctypes.cdll, 'LoadLibrary', mock.MagicMock())
    monkeypatch.setattr(hci_socket.ctypes, 'CDLL', lambda *_args, **_kwargs: libc)

    loop = asyncio.get_running_loop()
    readers: dict[int, Callable[[], None]] = {}
    monkeypatch.setattr(
        loop, 'add_reader', lambda fd, callback: readers.__setitem__(fd, callback)
    )
    monkeypatch.setattr(loop, 'remove_reader', lambda fd: readers.pop(fd, None))

    transport = await hci_socket.open_hci_socket_transport('0')
    return transport, readers


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize(
    'error',
    [BrokenPipeError(errno.EPIPE, 'Broken pipe'), OSError(errno.ENODEV, 'No device')],
)
async def test_read_error_reports_transport_lost(monkeypatch, error):
    transport, readers = await open_fake_transport(monkeypatch, error)
    assert not transport.source.terminated.done()

    readers[42]()

    assert transport.source.terminated.done()
    assert 42 not in readers


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_would_block_keeps_reading(monkeypatch):
    transport, readers = await open_fake_transport(monkeypatch, BlockingIOError())

    readers[42]()

    assert not transport.source.terminated.done()
    assert 42 in readers

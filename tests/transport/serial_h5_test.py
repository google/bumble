# Copyright 2027 Google LLC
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
import os
import sys

import pytest

from bumble import hci
from bumble.transport import common, h5, open_transport, serial

if sys.platform == 'win32':
    pytest.skip('needs a pty', allow_module_level=True)

import tty


# -----------------------------------------------------------------------------
class Sink:
    def __init__(self):
        self.packets = asyncio.Queue()

    def on_packet(self, packet):
        self.packets.put_nowait(packet)


@pytest.fixture(name='pty_pair')
def pty_pair_fixture():
    primary, replica = os.openpty()
    tty.setraw(replica)
    yield primary, os.ttyname(replica)
    os.close(primary)
    os.close(replica)


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_exchange_over_pty(pty_pair):
    primary, path = pty_pair
    received = asyncio.Queue()
    link = h5.H5Link(
        lambda data: os.write(primary, data), received.put_nowait, lambda: None
    )
    loop = asyncio.get_running_loop()
    loop.add_reader(primary, lambda: link.data_received(os.read(primary, 4096)))
    try:
        link.start()
        async with asyncio.timeout(5):
            async with await open_transport(f'serial:{path},h5') as transport:
                sink = Sink()
                transport.source.set_packet_sink(sink)

                command = bytes(hci.HCI_Reset_Command())
                transport.sink.on_packet(command)
                assert await received.get() == command

                event = bytes.fromhex('040e0401030c00')
                link.send(event)
                assert await sink.packets.get() == event
    finally:
        loop.remove_reader(primary)
        link.close()


@pytest.mark.asyncio
async def test_no_answer(pty_pair, monkeypatch):
    monkeypatch.setattr(serial, 'H5_ESTABLISHMENT_TIMEOUT', 0.1)
    _, path = pty_pair
    with pytest.raises(common.TransportInitError):
        await open_transport(f'serial:{path},h5')


@pytest.mark.asyncio
async def test_h5_with_resync():
    with pytest.raises(common.TransportSpecError):
        await open_transport('serial:/dev/null,h5,resync')

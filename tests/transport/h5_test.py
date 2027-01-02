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
import random

import pytest

from bumble.transport import h5


# -----------------------------------------------------------------------------
def test_slip_round_trip():
    data = bytes(range(256))
    encoded = h5.slip_encode(data)
    assert encoded.count(0xC0) == 2
    assert h5.SlipDecoder().feed(encoded) == [data]


def test_slip_byte_by_byte():
    decoder = h5.SlipDecoder()
    encoded = h5.slip_encode(b'\x01\xc0\xdb') + h5.slip_encode(b'\x02')
    frames = []
    for byte in encoded:
        frames += decoder.feed(bytes([byte]))
    assert frames == [b'\x01\xc0\xdb', b'\x02']


def test_slip_flow_control_escapes():
    assert h5.SlipDecoder().feed(b'\xc0\xdb\xde\xdb\xdf\xc0') == [b'\x11\x13']


@pytest.mark.parametrize(
    'garbage',
    [b'\x01\x02', b'\xc0\x01\xdb\x00\x02', b'\xc0\x01\xdb'],
)
def test_slip_drops_bad_frames(garbage):
    decoder = h5.SlipDecoder()
    assert decoder.feed(garbage + h5.slip_encode(b'\x05')) == [b'\x05']


def test_slip_drops_oversized_frame():
    decoder = h5.SlipDecoder()
    assert decoder.feed(h5.slip_encode(bytes(h5.MAX_FRAME_SIZE + 1))) == []
    assert decoder.feed(h5.slip_encode(b'\x05')) == [b'\x05']


# -----------------------------------------------------------------------------
def test_sync_message():
    packet = h5.H5Packet(h5.LINK_CONTROL_PACKET, b'\x01\x7e')
    assert h5.slip_encode(bytes(packet)) == bytes.fromhex('c0002f00d0017ec0')


@pytest.mark.parametrize('length', [0, 1, 15, 16, 255, 4095])
def test_packet_round_trip(length):
    packet = h5.H5Packet(2, bytes(length), seq=5, ack=7, reliable=True)
    assert h5.H5Packet.from_bytes(bytes(packet)) == packet


def test_packet_payload_too_long():
    with pytest.raises(ValueError):
        bytes(h5.H5Packet(2, bytes(4096)))


@pytest.mark.parametrize(
    'data',
    [
        '002f00',
        '002f00d1017e',
        '002f00d001',
        '002f00d0017e00',
        '402f0090017e0000',
    ],
)
def test_invalid_packet(data):
    assert h5.H5Packet.from_bytes(bytes.fromhex(data)) is None


# -----------------------------------------------------------------------------
class End:
    def __init__(self, **kwargs):
        self.peer = None
        self.drop = lambda: False
        self.sent = []
        self.received = []
        self.lost = False
        self.link = h5.H5Link(self.write, self.received.append, self.on_lost, **kwargs)

    def write(self, data):
        self.sent.append(data)
        if not self.drop():
            asyncio.get_running_loop().call_soon(self.peer.link.data_received, data)

    def on_lost(self):
        self.lost = True


def make_pair(**kwargs):
    a, b = End(**kwargs), End()
    a.peer, b.peer = b, a
    return a, b


async def wait_for(condition):
    async with asyncio.timeout(5):
        while not condition():
            await asyncio.sleep(0.001)


def acl(index):
    return bytes([2, index % 256, index // 256])


@pytest.fixture(autouse=True)
def fast_timers(monkeypatch):
    monkeypatch.setattr(h5, 'ESTABLISHMENT_PERIOD', 0.005)
    monkeypatch.setattr(h5, 'RETRANSMIT_TIMEOUT', 0.005)


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_establishment_negotiates_smallest_window():
    a, b = make_pair(window_size=2)
    a.link.start()
    b.link.start()
    await wait_for(lambda: a.link.active.is_set() and b.link.active.is_set())
    assert a.link.window_size == b.link.window_size == 2


@pytest.mark.asyncio
async def test_establishment_when_peer_starts_late():
    a, b = make_pair()
    a.drop = lambda: True
    a.link.start()
    await asyncio.sleep(0.02)
    a.drop = lambda: False
    b.link.start()
    await wait_for(lambda: a.link.active.is_set() and b.link.active.is_set())


@pytest.mark.asyncio
async def test_packets_sent_before_active_are_delivered():
    a, b = make_pair()
    a.link.send(b'\x01\x03\x0c\x00')
    a.link.start()
    b.link.start()
    await wait_for(lambda: b.received)
    assert b.received == [b'\x01\x03\x0c\x00']


@pytest.mark.asyncio
@pytest.mark.parametrize('seed', [1, 2, 3])
async def test_delivery_over_lossy_link(seed):
    a, b = make_pair()
    a.link.start()
    b.link.start()
    await wait_for(lambda: a.link.active.is_set() and b.link.active.is_set())

    rng = random.Random(seed)
    a.drop = b.drop = lambda: rng.random() < 0.2
    packets = [acl(i) for i in range(100)]
    for packet in packets:
        a.link.send(packet)
        b.link.send(packet)

    await wait_for(lambda: len(a.received) >= 100 and len(b.received) >= 100)
    await asyncio.sleep(0.02)
    assert a.received == packets
    assert b.received == packets
    assert not a.lost and not b.lost


@pytest.mark.asyncio
async def test_unreliable_packets_are_not_retransmitted():
    a, b = make_pair()
    a.link.start()
    b.link.start()
    await wait_for(lambda: a.link.active.is_set() and b.link.active.is_set())

    a.drop = lambda: True
    a.link.send(b'\x03lost')
    a.drop = lambda: False
    a.link.send(b'\x05iso')
    await wait_for(lambda: b.received)
    await asyncio.sleep(0.02)
    assert b.received == [b'\x05iso']


@pytest.mark.asyncio
async def test_link_is_lost_without_acknowledgements(monkeypatch):
    monkeypatch.setattr(h5, 'MAX_RETRANSMITS', 2)
    a, b = make_pair()
    a.link.start()
    b.link.start()
    await wait_for(lambda: a.link.active.is_set() and b.link.active.is_set())

    a.drop = lambda: True
    a.link.send(acl(0))
    await wait_for(lambda: a.lost)


@pytest.mark.asyncio
async def test_peer_reset_loses_link():
    a, b = make_pair()
    a.link.start()
    b.link.start()
    await wait_for(lambda: a.link.active.is_set() and b.link.active.is_set())
    b.link.send(acl(0))
    await wait_for(lambda: a.received)

    sync = h5.H5Packet(h5.LINK_CONTROL_PACKET, h5.SYNC_MESSAGE)
    a.link.data_received(h5.slip_encode(bytes(sync)))
    assert a.lost


@pytest.mark.asyncio
async def test_window_size_when_response_has_no_configuration():
    link = h5.H5Link(lambda data: None, lambda packet: None, lambda: None)
    link.start()
    for message in (
        h5.SYNC_RESPONSE_MESSAGE,
        h5.CONFIG_MESSAGE + b'\x03',
        h5.CONFIG_RESPONSE_MESSAGE,
    ):
        packet = h5.H5Packet(h5.LINK_CONTROL_PACKET, message)
        link.data_received(h5.slip_encode(bytes(packet)))
    assert link.active.is_set()
    assert link.window_size == 3
    link.close()


@pytest.mark.asyncio
@pytest.mark.parametrize('packet_type', [h5.ACL_DATA_PACKET, h5.SCO_DATA_PACKET])
async def test_too_long_packet_does_not_break_link(packet_type):
    a, b = make_pair()
    a.link.start()
    b.link.start()
    await wait_for(lambda: a.link.active.is_set() and b.link.active.is_set())

    with pytest.raises(ValueError):
        a.link.send(bytes([packet_type]) + bytes(h5.MAX_PAYLOAD_SIZE + 1))
    a.link.send(acl(1))
    await wait_for(lambda: b.received)
    assert b.received == [acl(1)]


@pytest.mark.asyncio
@pytest.mark.parametrize('speed,size', [(115200, 4095), (115200, 1021), (9600, 251)])
async def test_no_retransmissions_on_slow_line(monkeypatch, speed, size):
    monkeypatch.setattr(h5, 'RETRANSMIT_TIMEOUT', 0.25)
    loop = asyncio.get_running_loop()
    free_at = {}
    frames = []
    received = {'a': [], 'b': []}
    lost = []
    links = {}

    def make_link(name, peer):
        def write(data):
            frames.append(data)
            start = max(loop.time(), free_at.get(name, 0))
            free_at[name] = start + len(data) * 10 / speed
            loop.call_at(free_at[name], lambda: links[peer].data_received(data))

        return h5.H5Link(
            write,
            received[name].append,
            lambda: lost.append(name),
            speed=speed,
        )

    links['a'] = make_link('a', 'b')
    links['b'] = make_link('b', 'a')
    for link in links.values():
        link.start()
    await wait_for(lambda: all(link.active.is_set() for link in links.values()))

    packet = bytes([h5.ACL_DATA_PACKET]) + bytes(size)
    for _ in range(4):
        for link in links.values():
            link.send(packet)
    await wait_for(lambda: len(received['a']) + len(received['b']) == 8 or lost)
    for link in links.values():
        link.close()

    assert not lost
    assert len([frame for frame in frames if len(frame) > len(packet)]) == 8


@pytest.mark.asyncio
async def test_late_sync_during_establishment_is_not_a_reset():
    sent = []
    lost = []
    link = h5.H5Link(sent.append, lambda packet: None, lambda: lost.append(True))
    link.start()

    def receive(message):
        packet = h5.H5Packet(h5.LINK_CONTROL_PACKET, message)
        link.data_received(h5.slip_encode(bytes(packet)))

    receive(h5.SYNC_RESPONSE_MESSAGE)
    receive(h5.CONFIG_RESPONSE_MESSAGE)
    sent.clear()
    receive(h5.SYNC_MESSAGE)
    assert not lost
    response = h5.H5Packet(h5.LINK_CONTROL_PACKET, h5.SYNC_RESPONSE_MESSAGE)
    assert sent == [h5.slip_encode(bytes(response))]
    link.close()

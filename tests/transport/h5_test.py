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

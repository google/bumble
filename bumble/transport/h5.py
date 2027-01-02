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
'''
Three-wire UART (H5) HCI transport protocol.

See Bluetooth Core Specification, Vol 4, Part D.
'''

# -----------------------------------------------------------------------------
# Imports
# -----------------------------------------------------------------------------
from __future__ import annotations

import asyncio
import collections
import enum
import logging
from collections.abc import Callable
from dataclasses import dataclass

# -----------------------------------------------------------------------------
# Logging
# -----------------------------------------------------------------------------
logger = logging.getLogger(__name__)


# -----------------------------------------------------------------------------
# Constants
# -----------------------------------------------------------------------------
SLIP_DELIMITER = 0xC0
SLIP_ESCAPE = 0xDB
SLIP_ESCAPES = {0xDC: 0xC0, 0xDD: 0xDB, 0xDE: 0x11, 0xDF: 0x13}

HEADER_SIZE = 4
MAX_PAYLOAD_SIZE = 0x0FFF
CRC_SIZE = 2
MAX_FRAME_SIZE = HEADER_SIZE + MAX_PAYLOAD_SIZE + CRC_SIZE

ACK_PACKET = 0x00
ACL_DATA_PACKET = 0x02
COMMAND_PACKET = 0x01
EVENT_PACKET = 0x04
SCO_DATA_PACKET = 0x03
ISO_DATA_PACKET = 0x05
LINK_CONTROL_PACKET = 0x0F

RELIABLE_PACKETS = (COMMAND_PACKET, ACL_DATA_PACKET, EVENT_PACKET)
UNRELIABLE_PACKETS = (SCO_DATA_PACKET, ISO_DATA_PACKET)

SYNC_MESSAGE = b'\x01\x7e'
SYNC_RESPONSE_MESSAGE = b'\x02\x7d'
CONFIG_MESSAGE = b'\x03\xfc'
CONFIG_RESPONSE_MESSAGE = b'\x04\x7b'
WAKEUP_MESSAGE = b'\x05\xfa'
WOKEN_MESSAGE = b'\x06\xf9'

DEFAULT_WINDOW_SIZE = 4
ESTABLISHMENT_PERIOD = 0.25
RETRANSMIT_TIMEOUT = 0.25
MAX_RETRANSMITS = 20


# -----------------------------------------------------------------------------
# Classes and Functions
# -----------------------------------------------------------------------------
def slip_encode(data: bytes) -> bytes:
    escaped = data.replace(b'\xdb', b'\xdb\xdd').replace(b'\xc0', b'\xdb\xdc')
    return b'\xc0' + escaped + b'\xc0'


# -----------------------------------------------------------------------------
class SlipDecoder:
    def __init__(self) -> None:
        self._frame = bytearray()
        self._escaped = False
        self._discard = True

    def feed(self, data: bytes) -> list[bytes]:
        frames = []
        for byte in data:
            if byte == SLIP_DELIMITER:
                if self._frame and not self._discard and not self._escaped:
                    frames.append(bytes(self._frame))
                self._frame.clear()
                self._escaped = False
                self._discard = False
            elif self._discard:
                continue
            elif self._escaped:
                self._escaped = False
                if (unescaped := SLIP_ESCAPES.get(byte)) is None:
                    self._discard = True
                else:
                    self._frame.append(unescaped)
            elif byte == SLIP_ESCAPE:
                self._escaped = True
            else:
                self._frame.append(byte)

            if len(self._frame) > MAX_FRAME_SIZE:
                self._frame.clear()
                self._discard = True

        return frames


# -----------------------------------------------------------------------------
@dataclass
class H5Packet:
    packet_type: int
    payload: bytes = b''
    seq: int = 0
    ack: int = 0
    reliable: bool = False

    def __bytes__(self) -> bytes:
        length = len(self.payload)
        if length > MAX_PAYLOAD_SIZE:
            raise ValueError('payload too long')
        header = bytes(
            [
                self.seq | (self.ack << 3) | (0x80 if self.reliable else 0),
                self.packet_type | ((length & 0x0F) << 4),
                length >> 4,
            ]
        )
        checksum = (0xFF - sum(header)) & 0xFF
        return header + bytes([checksum]) + self.payload

    @classmethod
    def from_bytes(cls, data: bytes) -> H5Packet | None:
        '''Parse an unframed packet, returning None if it is not valid.'''
        if len(data) < HEADER_SIZE or sum(data[:HEADER_SIZE]) & 0xFF != 0xFF:
            return None
        if data[0] & 0x40:
            return None
        length = (data[1] >> 4) | (data[2] << 4)
        if len(data) != HEADER_SIZE + length:
            return None
        return cls(
            packet_type=data[1] & 0x0F,
            payload=data[HEADER_SIZE:],
            seq=data[0] & 0x07,
            ack=(data[0] >> 3) & 0x07,
            reliable=bool(data[0] & 0x80),
        )


# -----------------------------------------------------------------------------
class H5Link:
    '''
    One end of a three-wire UART link. Both ends behave the same way, so this can be
    used for the host as well as for the controller.

    HCI packets are passed in and out with their H:4 indicator as the first byte.
    No data integrity check, out of frame flow control or low power mode is used.
    '''

    class State(enum.Enum):
        UNINITIALIZED = enum.auto()
        INITIALIZED = enum.auto()
        ACTIVE = enum.auto()
        CLOSED = enum.auto()

    def __init__(
        self,
        write: Callable[[bytes], None],
        on_packet: Callable[[bytes], None],
        on_lost: Callable[[], None],
        window_size: int = DEFAULT_WINDOW_SIZE,
        speed: int | None = None,
    ) -> None:
        if not 1 <= window_size <= 7:
            raise ValueError('window size must be between 1 and 7')
        self.write = write
        self.on_packet = on_packet
        self.on_lost = on_lost
        self.state = self.State.UNINITIALIZED
        self.window_size = window_size
        self.speed = speed
        self._largest_frame = 0
        self._peer_has_sent_data = False
        self.active = asyncio.Event()
        self._local_window_size = window_size
        self._peer_config = b''
        self._decoder = SlipDecoder()
        self._tx_seq = 0
        self._rx_seq = 0
        self._queue: collections.deque[H5Packet] = collections.deque()
        self._unacked: collections.deque[H5Packet] = collections.deque()
        self._retransmits = 0
        self._timer: asyncio.TimerHandle | None = None

    def start(self) -> None:
        self._establish()

    def close(self) -> None:
        self.state = self.State.CLOSED
        self._stop_timer()
        self._queue.clear()
        self._unacked.clear()

    def send(self, packet: bytes) -> None:
        '''Send an HCI packet, once the link is active.'''
        if self.state == self.State.CLOSED:
            return
        packet_type, payload = packet[0], packet[1:]
        if len(payload) > MAX_PAYLOAD_SIZE:
            raise ValueError('payload too long')
        if packet_type in RELIABLE_PACKETS:
            self._queue.append(H5Packet(packet_type, payload, reliable=True))
            self._send_queued()
        elif packet_type in UNRELIABLE_PACKETS:
            if self.state == self.State.ACTIVE:
                self._transmit(H5Packet(packet_type, payload))
        else:
            logger.warning(f'cannot send packet of type {packet_type}')

    def data_received(self, data: bytes) -> None:
        for frame in self._decoder.feed(data):
            self._largest_frame = max(self._largest_frame, len(frame))
            if self.state == self.State.CLOSED:
                return
            if (packet := H5Packet.from_bytes(frame)) is None:
                logger.warning('invalid packet, ignoring')
            elif packet.packet_type == LINK_CONTROL_PACKET:
                self._on_link_control(packet.payload)
            elif self.state == self.State.ACTIVE:
                self._on_transport_packet(packet)

    def _transmit(self, packet: H5Packet) -> None:
        packet.ack = self._rx_seq
        frame = slip_encode(bytes(packet))
        self._largest_frame = max(self._largest_frame, len(frame))
        self.write(frame)

    def _send_message(self, message: bytes) -> None:
        self.write(slip_encode(bytes(H5Packet(LINK_CONTROL_PACKET, message))))

    def _start_timer(self, delay: float, callback: Callable[[], None]) -> None:
        self._stop_timer()
        self._timer = asyncio.get_running_loop().call_later(delay, callback)

    def _start_retransmit_timer(self) -> None:
        '''
        On a serial line of known speed, also allow for the time the acknowledgement
        may spend behind a window of the largest frames in each direction.
        '''
        delay = RETRANSMIT_TIMEOUT
        if self.speed:
            frames = self.window_size + 2
            delay += frames * self._largest_frame * 10 / self.speed
        self._start_timer(delay, self._retransmit)

    def _stop_timer(self) -> None:
        if self._timer:
            self._timer.cancel()
            self._timer = None

    def _establish(self) -> None:
        if self.state == self.State.UNINITIALIZED:
            self._send_message(SYNC_MESSAGE)
        else:
            self._send_message(CONFIG_MESSAGE + bytes([self._local_window_size]))
        self._start_timer(ESTABLISHMENT_PERIOD, self._establish)

    def _on_link_control(self, message: bytes) -> None:
        header, body = message[:2], message[2:]
        if header == SYNC_MESSAGE:
            if self._peer_has_sent_data:
                logger.warning('the peer has reset the link')
                self.close()
                self.on_lost()
            else:
                self._send_message(SYNC_RESPONSE_MESSAGE)
        elif header == SYNC_RESPONSE_MESSAGE:
            if self.state == self.State.UNINITIALIZED:
                self.state = self.State.INITIALIZED
                self._establish()
        elif header == CONFIG_MESSAGE:
            self._peer_config = body or self._peer_config
            if self.state != self.State.UNINITIALIZED:
                window_size = self._window_size_from(body)
                self._send_message(CONFIG_RESPONSE_MESSAGE + bytes([window_size]))
        elif header == CONFIG_RESPONSE_MESSAGE:
            if self.state == self.State.INITIALIZED:
                self.window_size = self._window_size_from(body or self._peer_config)
                self.state = self.State.ACTIVE
                self._stop_timer()
                self.active.set()
                logger.debug(f'link active, window size {self.window_size}')
                self._send_queued()
        elif header == WAKEUP_MESSAGE:
            self._send_message(WOKEN_MESSAGE)

    def _window_size_from(self, config: bytes) -> int:
        peer_window_size = config[0] & 0x07 if config else 1
        return max(1, min(self._local_window_size, peer_window_size))

    def _on_transport_packet(self, packet: H5Packet) -> None:
        self._peer_has_sent_data = True
        self._on_ack(packet.ack)

        if packet.reliable:
            in_order = packet.seq == self._rx_seq
            if in_order:
                self._rx_seq = (self._rx_seq + 1) % 8
            else:
                logger.debug(f'out of order packet {packet.seq}')
            self._transmit(H5Packet(ACK_PACKET))
            if not in_order:
                return

        if packet.packet_type in RELIABLE_PACKETS + UNRELIABLE_PACKETS:
            self.on_packet(bytes([packet.packet_type]) + packet.payload)

    def _on_ack(self, ack: int) -> None:
        if not self._unacked:
            return
        count = (ack - self._unacked[0].seq) % 8
        if not 0 < count <= len(self._unacked):
            return
        for _ in range(count):
            self._unacked.popleft()
        self._retransmits = 0
        if self._unacked:
            self._start_retransmit_timer()
        else:
            self._stop_timer()
        self._send_queued()

    def _send_queued(self) -> None:
        if self.state != self.State.ACTIVE:
            return
        while self._queue and len(self._unacked) < self.window_size:
            packet = self._queue.popleft()
            packet.seq = self._tx_seq
            self._tx_seq = (self._tx_seq + 1) % 8
            self._unacked.append(packet)
            self._transmit(packet)
            if len(self._unacked) == 1:
                self._start_retransmit_timer()

    def _retransmit(self) -> None:
        self._retransmits += 1
        if self._retransmits > MAX_RETRANSMITS:
            logger.warning('the peer does not acknowledge packets')
            self.close()
            self.on_lost()
            return
        self._start_retransmit_timer()
        for packet in list(self._unacked):
            self._transmit(packet)

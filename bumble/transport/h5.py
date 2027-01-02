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

import logging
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
LINK_CONTROL_PACKET = 0x0F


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

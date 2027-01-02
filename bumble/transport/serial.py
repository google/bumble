# Copyright 2021-2022 Google LLC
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
import logging
import re

import serial_asyncio

from bumble import core, hci
from bumble.transport.common import (
    StreamPacketSink,
    StreamPacketSource,
    Transport,
    TransportInitError,
    TransportSink,
    TransportSpecError,
)
from bumble.transport.h5 import H5Link

# -----------------------------------------------------------------------------
# Logging
# -----------------------------------------------------------------------------
logger = logging.getLogger(__name__)


# -----------------------------------------------------------------------------
# Constants
# -----------------------------------------------------------------------------
DEFAULT_POST_OPEN_DELAY = 0.5  # in seconds

# Enough to complete a command or SCO packet the controller is still reading: a 3-byte
# header and up to 255 bytes of payload. ACL and ISO packets have 16-bit lengths and
# are not covered. Zero is not a valid H:4 packet type.
RESYNC_PADDING_SIZE = 3 + 255
# Through a J-Link OB virtual COM port, larger writes left the controller hung
RESYNC_WRITE_SIZE = 64
RESYNC_MAX_TIME = 2.0  # in seconds
H5_ESTABLISHMENT_TIMEOUT = 30.0

# -----------------------------------------------------------------------------
# Classes and Functions
# -----------------------------------------------------------------------------


# -----------------------------------------------------------------------------
class SerialPacketSource(StreamPacketSource):
    def __init__(self) -> None:
        super().__init__()
        self._ready = asyncio.Event()
        self._awaited: re.Pattern[bytes] | None = None
        self._discarded = bytearray()
        self._answered = asyncio.Event()

    async def wait_until_ready(self) -> None:
        await self._ready.wait()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        logger.debug('connection made')
        self._ready.set()

    def connection_lost(self, exc: Exception | None) -> None:
        logger.debug('connection lost')
        self.on_transport_lost()

    def data_received(self, data: bytes) -> None:
        if self._awaited is None:
            super().data_received(data)
            return
        self._discarded += data
        if self._awaited.search(self._discarded):
            self._answered.set()

    async def resync(self, transport: asyncio.WriteTransport, max_time: float) -> None:
        '''
        Send zero padding and an HCI_Reset command, then, once a reset is complete, an
        HCI_Read_Local_Version_Information command, discarding everything received until
        that command is complete. If that takes more than `max_time` seconds, closes
        the port and raises TransportInitError.
        '''

        async def write(data: bytes) -> None:
            for offset in range(0, len(data), RESYNC_WRITE_SIZE):
                transport.write(data[offset : offset + RESYNC_WRITE_SIZE])
                while transport.get_write_buffer_size():
                    await asyncio.sleep(0)

        async def exchange(
            command: hci.HCI_Command, return_parameters_size: int, padding: bytes = b''
        ) -> None:
            # A completion received before the command is sent is not an answer to it
            self._discarded.clear()
            self._answered.clear()
            self._awaited = re.compile(
                re.escape(bytes([0x04, 0x0E, 3 + return_parameters_size]))
                + b'.'
                + re.escape(command.op_code.to_bytes(2, 'little'))
                + b'.{%d}' % return_parameters_size,
                re.DOTALL,
            )
            await write(padding + bytes(command))
            await self._answered.wait()

        async def run() -> None:
            await exchange(hci.HCI_Reset_Command(), 1, bytes(RESYNC_PADDING_SIZE))
            # That completion can be for an earlier reset. Anything still pending arrives
            # before the completion of the next command.
            await exchange(hci.HCI_Read_Local_Version_Information_Command(), 9)

        try:
            await asyncio.wait_for(run(), max_time)
        except TimeoutError:
            transport.close()
            raise TransportInitError(
                'the controller did not answer the commands sent to resynchronize'
            ) from None
        finally:
            self._awaited = None
            self.parser.reset()


# -----------------------------------------------------------------------------
class SerialH5PacketSource(SerialPacketSource):
    link: H5Link

    def __init__(self) -> None:
        super().__init__()
        self._pending: list[bytes] = []

    def set_packet_sink(self, sink: TransportSink) -> None:
        super().set_packet_sink(sink)
        if self._pending:
            asyncio.get_running_loop().call_soon(self._deliver_pending)

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.WriteTransport)
        self.link = H5Link(transport.write, self.on_h5_packet, self.on_transport_lost)
        super().connection_made(transport)

    def connection_lost(self, exc: Exception | None) -> None:
        self.link.close()
        super().connection_lost(exc)

    def data_received(self, data: bytes) -> None:
        self.link.data_received(data)

    def on_h5_packet(self, packet: bytes) -> None:
        '''
        Deliver a packet to the sink. It has already been acknowledged, so it is kept
        until there is a sink, rather than lost.
        '''
        if self.sink is None or self._pending:
            self._pending.append(packet)
        else:
            self._deliver(packet)

    def _deliver_pending(self) -> None:
        pending, self._pending = self._pending, []
        for packet in pending:
            self._deliver(packet)

    def _deliver(self, packet: bytes) -> None:
        self.parser.reset()
        try:
            self.parser.feed_data(packet)
        except core.InvalidPacketError:
            logger.warning('invalid packet, ignoring data')


# -----------------------------------------------------------------------------
class SerialH5PacketSink:
    def __init__(self, transport: asyncio.WriteTransport, link: H5Link) -> None:
        self.transport = transport
        self.link = link

    def on_packet(self, packet: bytes) -> None:
        self.link.send(packet)

    def close(self) -> None:
        self.link.close()
        self.transport.close()


# -----------------------------------------------------------------------------
async def open_serial_transport(spec: str) -> Transport:
    '''
    Open a serial port transport.
    The parameter string has this syntax:
    <device-path>[,<speed>][,rtscts][,dsrdtr][,delay][,resync][,h5][,even-parity]
    When <speed> is omitted, the default value of 1000000 is used
    When "rtscts" is specified, RTS/CTS hardware flow control is enabled
    When "dsrdtr" is specified, DSR/DTR hardware flow control is enabled
    When "delay" is specified, a short delay is added after opening the port
    When "resync" is specified, zero padding followed by an HCI_Reset command is sent
    after opening the port, then, once a reset is complete, an
    HCI_Read_Local_Version_Information command, and everything received is discarded
    until that command is complete. This recovers a controller left sending data or
    waiting for the rest of a command or SCO packet, but not of an ACL or ISO packet.
    If the commands are not answered within 2 seconds, the port is closed and a
    TransportInitError is raised
    When "h5" is specified, the three-wire UART (H5) protocol is used instead of H:4.
    If the link is not established within 30 seconds, the port is closed and a
    TransportInitError is raised. "h5" cannot be combined with "resync"
    When "even-parity" is specified, even parity is used instead of no parity

    Examples:
    /dev/tty.usbmodem0006839912172
    /dev/tty.usbmodem0006839912172,1000000
    /dev/tty.usbmodem0006839912172,rtscts
    /dev/tty.usbmodem0006839912172,rtscts,delay
    /dev/tty.usbmodem0006839912172,resync
    /dev/tty.usbmodem0006839912172,115200,h5
    /dev/tty.usbmodem0006839912172,115200,h5,even-parity
    '''

    speed = 1000000
    rtscts = False
    dsrdtr = False
    delay = 0.0
    resync = False
    use_h5 = False
    even_parity = False
    if ',' in spec:
        parts = spec.split(',')
        device = parts[0]
        for part in parts[1:]:
            if part == 'rtscts':
                rtscts = True
            elif part == 'dsrdtr':
                dsrdtr = True
            elif part == 'delay':
                delay = DEFAULT_POST_OPEN_DELAY
            elif part == 'resync':
                resync = True
            elif part == 'h5':
                use_h5 = True
            elif part == 'even-parity':
                even_parity = True
            elif part.isnumeric():
                speed = int(part)
    else:
        device = spec

    if use_h5 and resync:
        raise TransportSpecError('resync cannot be used with h5')

    serial_transport, packet_source = await serial_asyncio.create_serial_connection(
        asyncio.get_running_loop(),
        SerialH5PacketSource if use_h5 else SerialPacketSource,
        device,
        baudrate=speed,
        rtscts=rtscts,
        dsrdtr=dsrdtr,
        parity='E' if even_parity else 'N',
    )

    logger.debug('waiting for the port to be ready')
    await packet_source.wait_until_ready()
    logger.debug('port is ready')

    # Try to assert DTR
    assert serial_transport.serial is not None
    try:
        serial_transport.serial.dtr = True
        logger.debug(
            f"DSR={serial_transport.serial.dsr}, DTR={serial_transport.serial.dtr}"
        )
    except Exception as e:
        logger.warning(f'could not assert DTR: {e}')

    # Wait a bit after opening the port, if requested
    if delay > 0.0:
        logger.debug(f'waiting {delay} seconds after opening the port')
        try:
            await asyncio.sleep(delay)
        except asyncio.CancelledError:
            serial_transport.close()
            raise

    if resync:
        logger.debug('resynchronizing with the controller')
        await packet_source.resync(serial_transport, RESYNC_MAX_TIME)

    if isinstance(packet_source, SerialH5PacketSource):
        logger.debug('establishing the h5 link')
        link = packet_source.link
        link.speed = speed * 10 // 11 if even_parity else speed
        link.start()
        try:
            await asyncio.wait_for(link.active.wait(), H5_ESTABLISHMENT_TIMEOUT)
        except BaseException as error:
            link.close()
            serial_transport.close()
            if isinstance(error, TimeoutError):
                raise TransportInitError(
                    'the h5 link could not be established'
                ) from None
            raise
        return Transport(packet_source, SerialH5PacketSink(serial_transport, link))

    return Transport(packet_source, StreamPacketSink(serial_transport))

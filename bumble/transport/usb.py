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
from __future__ import annotations

import asyncio
import ctypes
import dataclasses
import logging
import math
import platform
import threading
from collections import deque
from collections.abc import Callable, Iterable
from typing import Any

import usb1

from bumble import hci
from bumble.colors import color
from bumble.transport.common import BaseSource, Transport, TransportInitError

# -----------------------------------------------------------------------------
# Logging
# -----------------------------------------------------------------------------
logger = logging.getLogger(__name__)


# -----------------------------------------------------------------------------
def _safe_call_soon(loop: asyncio.AbstractEventLoop, callback, *args) -> None:
    """Schedule `callback` on `loop` from the libusb event thread, tolerating the
    case where the loop has already been closed during process/transport
    teardown. Without this guard, a libusb transfer callback that fires after the
    asyncio loop is closed raises 'Event loop is closed' on the C callback
    thread, which can escalate to a libusb mutex assertion and crash the process
    (SIGABRT). This makes an unclean shutdown a no-op instead of a core dump."""
    try:
        loop.call_soon_threadsafe(callback, *args)
    except RuntimeError:
        pass  # loop already closed; nothing left to schedule


# -----------------------------------------------------------------------------
# Constants
# -----------------------------------------------------------------------------
# pylint: disable=invalid-name
USB_RECIPIENT_DEVICE = 0x00
USB_RECIPIENT_INTERFACE = 0x01
USB_REQUEST_TYPE_CLASS = 0x01 << 5
USB_DEVICE_CLASS_DEVICE = 0x00
USB_DEVICE_CLASS_MISCELLANEOUS = 0xEF
USB_DEVICE_CLASS_WIRELESS_CONTROLLER = 0xE0
USB_DEVICE_SUBCLASS_RF_CONTROLLER = 0x01
USB_DEVICE_PROTOCOL_BLUETOOTH_PRIMARY_CONTROLLER = 0x01
USB_ENDPOINT_TRANSFER_TYPE_ISOCHRONOUS = 0x01
USB_ENDPOINT_TRANSFER_TYPE_BULK = 0x02
USB_ENDPOINT_TRANSFER_TYPE_INTERRUPT = 0x03
USB_ENDPOINT_IN = 0x80

USB_BT_HCI_CLASS_TUPLE = (
    USB_DEVICE_CLASS_WIRELESS_CONTROLLER,
    USB_DEVICE_SUBCLASS_RF_CONTROLLER,
    USB_DEVICE_PROTOCOL_BLUETOOTH_PRIMARY_CONTROLLER,
)

# Number of isochronous packets per SCO IN transfer and transfers kept in flight.
# At 1 ms per USB frame, 16 packets limits receive buffering to ~16 ms (while staying
# a multiple of 8 for WinUSB high-speed alignment), and 8 transfers in flight keep
# ~112 ms of scheduling runway against user-space jitter.
MAX_SCO_IN_PACKETS = 16
NUMBER_OF_SCO_IN_TRANSFERS = 8
# Each HCI SCO packet sent over the isochronous endpoint spans 3 USB (micro)frames,
# with the 3-byte HCI header at the start of the first one (Core Spec Vol 4, Part B,
# 2.1.1). For example, with alternate setting 2 (17-byte max packet size), each HCI SCO
# packet carries 3 * 17 - 3 = 48 bytes of data.
USB_FRAMES_PER_SCO_PACKET = 3
# Number of isochronous OUT transfers kept in flight, so that SCO data is sent at the
# rate of the SCO link instead of leaving gaps between transfers.
NUMBER_OF_SCO_OUT_TRANSFERS = 4
HCI_SCO_HEADER_SIZE = 3
HCI_SCO_MAX_DATA_SIZE = 255  # The Data_Total_Length field is 1 byte
# Input_Sample_Size bit of the Voice_Setting parameter (Core Spec Vol 4, Part E, 6.12)
VOICE_SETTING_16_BIT_SAMPLES = 0x0020
# With alternate setting 6 (transparent 16 kHz, e.g. mSBC / LC3 SWB), each HCI SCO
# packet (3 + 60 bytes, i.e. one 7.5 ms codec frame) fits in a single USB frame (Core
# Spec Vol 4, Part B, Table 2.1). Packets are sent back to back: controllers such as
# Intel BE200 do not accept empty frames in between.
SCO_ALT6_ALTERNATE_SETTING = 6
# Alternate settings for 1, 2 and 3 SCO links with 16-bit samples on HCI. With 8-bit
# samples, the alternate setting is the number of SCO links (Core Spec Vol 4, Part B,
# Table 2.1).
SCO_16_BIT_ALTERNATE_SETTINGS = (2, 4, 5)


# -----------------------------------------------------------------------------
def load_libusb():
    '''
    Attempt to load the libusb-1.0 C library from libusb_package in site-packages.
    If the library exists, we create a DLL object and initialize the usb1 backend.
    This only needs to be done once, but before a usb1.USBContext is created.
    If the library does not exists, do nothing and usb1 will search default system paths
    when usb1.USBContext is created.
    '''
    try:
        import libusb_package
    except ImportError:
        logger.debug('libusb_package is not available')
    else:
        if libusb_path := libusb_package.get_library_path():
            logger.debug(f'loading libusb library at {libusb_path}')
            dll_loader = (
                ctypes.WinDLL if platform.system() == 'Windows' else ctypes.CDLL
            )
            libusb_dll = dll_loader(
                str(libusb_path), use_errno=True, use_last_error=True
            )
            usb1.loadLibrary(libusb_dll)


@dataclasses.dataclass(frozen=True)
class ScoEndpoints:
    '''Isochronous endpoints of a SCO alternate setting.'''

    isochronous_in: usb1.USBEndpoint
    isochronous_out: usb1.USBEndpoint

    @property
    def max_packet_sizes(self) -> tuple[int, int]:
        return (
            self.isochronous_in.getMaxPacketSize(),
            self.isochronous_out.getMaxPacketSize(),
        )


def _is_bluetooth_hci(setting: usb1.USBInterfaceSetting) -> bool:
    return (
        setting.getClass(),
        setting.getSubClass(),
        setting.getProtocol(),
    ) == USB_BT_HCI_CLASS_TUPLE


def _find_isochronous_endpoints(
    setting: usb1.USBInterfaceSetting,
) -> ScoEndpoints | None:
    '''Returns the IN and OUT isochronous endpoints with the largest max packet size.'''
    endpoints = [
        endpoint
        for endpoint in setting
        if endpoint.getAttributes() & 0x03 == USB_ENDPOINT_TRANSFER_TYPE_ISOCHRONOUS
        and endpoint.getMaxPacketSize() > 0
    ]

    def largest_endpoint(direction_in: bool) -> usb1.USBEndpoint | None:
        candidates = [
            endpoint
            for endpoint in endpoints
            if bool(endpoint.getAddress() & USB_ENDPOINT_IN) == direction_in
        ]
        if not candidates:
            return None
        return max(candidates, key=lambda endpoint: endpoint.getMaxPacketSize())

    isochronous_in = largest_endpoint(direction_in=True)
    isochronous_out = largest_endpoint(direction_in=False)
    if isochronous_in is None or isochronous_out is None:
        return None
    return ScoEndpoints(isochronous_in, isochronous_out)


def _cancel_transfers(transfers: Iterable[usb1.USBTransfer]) -> None:
    '''Cancels the submitted transfers, ignoring those that already completed.'''
    for transfer in transfers:
        if transfer.isSubmitted():
            try:
                transfer.cancel()
            except usb1.USBError as error:
                logger.debug(f'transfer likely already completed ({error})')


def _drain(queue: asyncio.Queue[Any]) -> None:
    while not queue.empty():
        queue.get_nowait()


def find_endpoints(
    device: usb1.USBDevice, forced_mode: bool, sco_alternate: int | None = None
) -> (
    tuple[
        int,
        usb1.USBInterfaceSetting,
        usb1.USBInterfaceSetting | None,
        usb1.USBEndpoint,
        usb1.USBEndpoint,
        usb1.USBEndpoint | None,
        usb1.USBEndpoint,
        usb1.USBEndpoint | None,
    ]
    | None
):
    '''Look for the interfaces with the right class and endpoints'''
    # pylint: disable-next=too-many-nested-blocks
    for configuration_index, configuration in enumerate(device):
        # Select the interface and endpoints for ACL
        acl_interface = None
        bulk_in = None
        bulk_out = None
        interrupt_in = None
        for interface in configuration:
            for setting in interface:
                if acl_interface is not None:
                    continue

                if (
                    not forced_mode
                    and (
                        setting.getClass(),
                        setting.getSubClass(),
                        setting.getProtocol(),
                    )
                    != USB_BT_HCI_CLASS_TUPLE
                ):
                    continue

                for endpoint in setting:
                    attributes = endpoint.getAttributes()
                    address = endpoint.getAddress()
                    if attributes & 0x03 == USB_ENDPOINT_TRANSFER_TYPE_BULK:
                        if address & USB_ENDPOINT_IN:
                            if bulk_in is None:
                                bulk_in = endpoint
                        else:
                            if bulk_out is None:
                                bulk_out = endpoint
                    elif attributes & 0x03 == USB_ENDPOINT_TRANSFER_TYPE_INTERRUPT:
                        if address & USB_ENDPOINT_IN and interrupt_in is None:
                            interrupt_in = endpoint

                # Only keep complete sets (endpoints that should be under the
                # same interface)
                if (
                    bulk_in is not None
                    and bulk_out is not None
                    and interrupt_in is not None
                ):
                    acl_interface = setting

        # Select the interface and endpoints for SCO
        sco_interface: usb1.USBInterfaceSetting | None = None
        sco_endpoints: ScoEndpoints | None = None
        if sco_alternate is not None:
            for interface in configuration:
                candidates = [
                    (setting, endpoints)
                    for setting in interface
                    if (forced_mode or _is_bluetooth_hci(setting))
                    and sco_alternate in (0, setting.getAlternateSetting())
                    and (endpoints := _find_isochronous_endpoints(setting))
                ]
                if candidates:
                    # With sco_alternate=0, pick the largest max packet sizes
                    sco_interface, sco_endpoints = max(
                        candidates, key=lambda candidate: candidate[1].max_packet_sizes
                    )
                    break

        # Return if we found at least a compatible ACL interface
        if acl_interface is not None:
            return (
                configuration_index + 1,
                acl_interface,
                sco_interface,
                interrupt_in,
                bulk_in,
                sco_endpoints.isochronous_in if sco_endpoints else None,
                bulk_out,
                sco_endpoints.isochronous_out if sco_endpoints else None,
            )

        logger.debug(f'skipping configuration {configuration_index + 1}')

    return None


def find_sco_settings(
    configuration: usb1.USBConfiguration, interface_number: int
) -> dict[int, ScoEndpoints]:
    '''Returns the isochronous endpoints of each SCO alternate setting.'''
    settings = {
        setting.getAlternateSetting(): endpoints
        for interface in configuration
        for setting in interface
        if setting.getNumber() == interface_number
        and (endpoints := _find_isochronous_endpoints(setting))
    }
    logger.debug(
        'SCO alternate settings (IN, OUT max packet sizes): '
        + ', '.join(
            f'{alternate_setting}: {endpoints.max_packet_sizes}'
            for alternate_setting, endpoints in sorted(settings.items())
        )
    )
    return settings


class UsbPacketSink:
    def __init__(
        self,
        device: usb1.USBDeviceHandle,
        bulk_out: usb1.USBEndpoint,
        isochronous_out: usb1.USBEndpoint | None,
        interface_number: int = 0,
        sco_alternate_setting: int = 0,
    ) -> None:
        self.device = device
        self.bulk_out = bulk_out
        self.isochronous_out = isochronous_out
        self.interface_number = interface_number
        self.bulk_or_control_out_transfer = device.getTransfer()
        self.out_transfer_ready = asyncio.Semaphore(1)
        self.packets: asyncio.Queue[bytes] = (
            asyncio.Queue()
        )  # Queue of packets waiting to be sent
        self.loop = asyncio.get_running_loop()
        self.queue_task: asyncio.Task[None] | None = None
        self.closed = False

        # SCO data is sent on its own path, so that it is not delayed by ACL data or
        # commands, with several isochronous transfers in flight.
        self.sco_packet_data_size = 0
        self.sco_buffers: dict[int, bytearray] = {}  # Pending SCO data, by handle
        self.sco_packets: asyncio.Queue[bytes] = asyncio.Queue()
        self.sco_queue_task: asyncio.Task[None] | None = None
        self.isochronous_out_transfers: list[usb1.USBTransfer] = []
        self.free_isochronous_out_transfers: asyncio.Queue[usb1.USBTransfer] = (
            asyncio.Queue()
        )
        self.sco_frames_per_packet = USB_FRAMES_PER_SCO_PACKET
        self.command_hook: Callable[[bytes], None] | None = None
        self.configure_sco(isochronous_out, sco_alternate_setting)

    def configure_sco(
        self, isochronous_out: usb1.USBEndpoint | None, sco_alternate_setting: int
    ) -> None:
        '''Sets up the SCO OUT transfers for an isochronous endpoint.'''
        self.isochronous_out = isochronous_out
        self.sco_frames_per_packet = (
            1
            if sco_alternate_setting == SCO_ALT6_ALTERNATE_SETTING
            else USB_FRAMES_PER_SCO_PACKET
        )
        self.sco_packet_data_size = 0
        self.isochronous_out_transfers = []
        self.free_isochronous_out_transfers = asyncio.Queue()
        if isochronous_out is None:
            return
        sco_packet_data_size = (
            self.sco_frames_per_packet * isochronous_out.getMaxPacketSize()
            - HCI_SCO_HEADER_SIZE
        )
        if not 0 < sco_packet_data_size <= HCI_SCO_MAX_DATA_SIZE:
            logger.warning(
                f'unsupported SCO max packet size {isochronous_out.getMaxPacketSize()} '
                f'for alternate setting {sco_alternate_setting}'
            )
            return
        self.sco_packet_data_size = sco_packet_data_size
        self.isochronous_out_transfers = [
            self.device.getTransfer(iso_packets=self.sco_frames_per_packet)
            for _ in range(NUMBER_OF_SCO_OUT_TRANSFERS)
        ]
        for transfer in self.isochronous_out_transfers:
            self.free_isochronous_out_transfers.put_nowait(transfer)
        if self.queue_task is not None and self.sco_queue_task is None:
            self.sco_queue_task = asyncio.create_task(self.process_sco_queue())
        logger.debug(
            f'SCO OUT: alternate setting {sco_alternate_setting}, '
            f'{self.sco_packet_data_size} bytes per packet'
        )

    def stop_sco(self) -> None:
        '''Stops sending SCO data, dropping pending data.'''
        if self.sco_queue_task:
            self.sco_queue_task.cancel()
            self.sco_queue_task = None
        _cancel_transfers(self.isochronous_out_transfers)
        self.isochronous_out_transfers = []
        self.sco_buffers.clear()
        _drain(self.sco_packets)

    def start(self):
        self.queue_task = asyncio.create_task(self.process_queue())
        if self.isochronous_out_transfers:
            self.sco_queue_task = asyncio.create_task(self.process_sco_queue())

    def on_packet(self, packet):
        # Ignore packets if we're closed
        if self.closed:
            return

        if len(packet) == 0:
            logger.warning('packet too short')
            return

        if packet[0] == hci.HCI_SYNCHRONOUS_DATA_PACKET:
            self.on_sco_packet(packet[1:])
            return

        if self.command_hook and packet[0] == hci.HCI_COMMAND_PACKET:
            try:
                self.command_hook(packet)
            except Exception:
                logger.exception(color('!!! Exception in command hook', 'red'))

        # Queue the packet
        self.packets.put_nowait(packet)

    def on_sco_packet(self, packet: bytes) -> None:
        if not self.isochronous_out_transfers:
            logger.warning(color('isochronous packets not supported', 'red'))
            return

        if len(packet) < HCI_SCO_HEADER_SIZE:
            logger.warning('SCO packet too short')
            return

        # Re-packetize the data into HCI SCO packets that exactly fill the
        # isochronous packets of the alternate setting, keeping the remainder until
        # more data is available.
        handle = int.from_bytes(packet[:2], 'little') & 0x0FFF
        buffer = self.sco_buffers.setdefault(handle, bytearray())
        buffer.extend(packet[HCI_SCO_HEADER_SIZE:])
        size = self.sco_packet_data_size
        complete_size = len(buffer) - len(buffer) % size
        header = packet[:2] + bytes([size])
        for offset in range(0, complete_size, size):
            self.sco_packets.put_nowait(header + bytes(buffer[offset : offset + size]))
        del buffer[:complete_size]

    def sco_transfer_callback(self, transfer: usb1.USBTransfer) -> None:
        status = transfer.getStatus()
        if status == usb1.TRANSFER_CANCELLED or self.closed:
            # Expected when the transport is closed or the alternate setting
            # changes. The transfer is not reused.
            logger.debug(f'SCO OUT transfer ended: status={status}')
            return
        if status != usb1.TRANSFER_COMPLETED:
            logger.warning(
                color(f'!!! SCO OUT transfer not completed: status={status}', 'red')
            )
        _safe_call_soon(self.loop, self.release_isochronous_out_transfer, transfer)

    def release_isochronous_out_transfer(self, transfer: usb1.USBTransfer) -> None:
        # Transfers from a previous alternate setting are not reused.
        if transfer in self.isochronous_out_transfers:
            self.free_isochronous_out_transfers.put_nowait(transfer)

    async def process_sco_queue(self) -> None:
        assert self.isochronous_out is not None
        iso_transfer_length_list = [
            (self.sco_packet_data_size + HCI_SCO_HEADER_SIZE)
            // self.sco_frames_per_packet
        ] * self.sco_frames_per_packet
        while not self.closed:
            packet = await self.sco_packets.get()
            transfer = await self.free_isochronous_out_transfers.get()
            try:
                transfer.setIsochronous(
                    self.isochronous_out.getAddress(),
                    packet,
                    callback=self.sco_transfer_callback,
                    iso_transfer_length_list=iso_transfer_length_list,
                )
                transfer.submit()
            except Exception as error:
                logger.warning(f'!!! exception while submitting SCO transfer: {error}')
                self.free_isochronous_out_transfers.put_nowait(transfer)

    def transfer_callback(self, transfer):
        _safe_call_soon(self.loop, self.out_transfer_ready.release)
        status = transfer.getStatus()

        logger.debug(f"OUT CALLBACK: {status}")

        if status != usb1.TRANSFER_COMPLETED:
            logger.warning(
                color(
                    f'!!! OUT transfer not completed: status={status}',
                    'red',
                )
            )

    async def process_queue(self):
        while not self.closed:
            # Wait for a packet to transfer.
            packet = await self.packets.get()

            # Wait until we can start a transfer.
            await self.out_transfer_ready.acquire()

            # Transfer the packet.
            packet_type = packet[0]
            packet_payload = packet[1:]
            submitted = False
            try:
                if packet_type == hci.HCI_ACL_DATA_PACKET:
                    self.bulk_or_control_out_transfer.setBulk(
                        self.bulk_out.getAddress(),
                        packet_payload,
                        callback=self.transfer_callback,
                    )
                    self.bulk_or_control_out_transfer.submit()
                    submitted = True
                elif packet_type == hci.HCI_COMMAND_PACKET:
                    # A controller that isn't the first interface of a composite
                    # device must be addressed by its interface number, or the
                    # command goes to whichever function owns interface 0
                    # (Core Spec Vol 4, Part B, 2.2.2)
                    self.bulk_or_control_out_transfer.setControl(
                        (
                            USB_RECIPIENT_INTERFACE
                            if self.interface_number
                            else USB_RECIPIENT_DEVICE
                        )
                        | USB_REQUEST_TYPE_CLASS,
                        0,
                        0,
                        self.interface_number,
                        packet_payload,
                        callback=self.transfer_callback,
                    )
                    self.bulk_or_control_out_transfer.submit()
                    submitted = True
                elif packet_type == hci.HCI_ISO_DATA_PACKET:
                    if not self.isochronous_out_transfers:
                        # Workaround: Send ISO packets over Bulk Out when Isochronous endpoints are not enabled
                        self.bulk_or_control_out_transfer.setBulk(
                            self.bulk_out.getAddress(),
                            packet_payload,
                            callback=self.transfer_callback,
                        )
                        self.bulk_or_control_out_transfer.submit()
                        submitted = True
                    else:
                        logger.warning(
                            color(
                                'ISO packets over Isochronous endpoints not supported yet',
                                'red',
                            )
                        )
                        self.out_transfer_ready.release()
                        continue
                else:
                    logger.warning(
                        color(f'unsupported packet type {packet_type}', 'red')
                    )
            except Exception as error:
                logger.warning(f'!!! exception while submitting transfer: {error}')

            if not submitted:
                self.out_transfer_ready.release()

    def close(self):
        self.closed = True

    async def terminate(self):
        self.close()

        if self.queue_task:
            self.queue_task.cancel()
        if self.sco_queue_task:
            self.sco_queue_task.cancel()

        # Empty the packet queues so that we don't send any more data
        _drain(self.packets)
        _drain(self.sco_packets)

        # SCO transfers in flight complete on their own within a few frames, and are
        # finalized after the libusb event thread is joined (see below).
        _cancel_transfers(self.isochronous_out_transfers)

        # If we have transfers in flight, cancel them
        for transfer in (self.bulk_or_control_out_transfer,):
            if transfer.isSubmitted():
                # Try to cancel the transfer, but that may fail because it may have
                # already completed
                try:
                    transfer.cancel()

                    logger.debug('waiting for OUT transfer cancellation to be done...')
                    await self.out_transfer_ready.acquire()
                    logger.debug('OUT transfer cancellation done')
                except usb1.USBError as error:
                    logger.debug(f'OUT transfer likely already completed ({error})')

        # Do not close the transfer objects here. The callbacks that wake this
        # coroutine run on the libusb event thread and may not have returned yet.
        # UsbTransport.close() stops and joins that thread before device.close()
        # finalizes the transfers.


READ_SIZE = 4096


class PacketSplitter:
    """Splitter than can parse a byte stream and extract packets that consist of a
    header and a body, where the header includes an n-byte 'length' field at a
    certain offset.
    Extracted packets are emitted by calling a function passed to the constructor,
    with the full packet (header + body) as argument.
    """

    def __init__(
        self, length_offset: int, length_size: int, emit: Callable[[bytes], Any]
    ) -> None:
        self.emit = emit
        self.packet = b''
        self.length_offset = length_offset
        self.length_size = length_size
        self.header_size = length_offset + length_size

    def feed(self, data: bytes) -> None:
        while data:
            # Accumulate until we have a complete header
            if (bytes_needed := self.header_size - len(self.packet)) > 0:
                self.packet += data[:bytes_needed]
                data = data[bytes_needed:]
                if len(self.packet) < self.header_size:
                    continue

            packet_length = self.header_size + int.from_bytes(
                self.packet[self.length_offset : self.length_offset + self.length_size],
                'little',
            )
            bytes_needed = packet_length - len(self.packet)
            self.packet += data[:bytes_needed]
            data = data[bytes_needed:]
            if len(self.packet) == packet_length:
                # Packet complete
                self.emit(self.packet)
                self.packet = b''


class ScoPacketSplitter(PacketSplitter):
    def __init__(self, emit: Callable[[bytes], Any]) -> None:
        # The length field is 1 byte at offset 2 in the HCI SCO packet header
        super().__init__(length_offset=2, length_size=1, emit=emit)


class EventPacketSplitter(PacketSplitter):
    def __init__(self, emit: Callable[[bytes], Any]) -> None:
        # The length field is 1 byte at offset 1 in the HCI Event packet header
        super().__init__(length_offset=1, length_size=1, emit=emit)

    def feed(self, data: bytes) -> None:
        """Ignore all-zero tails after complete events in the same USB transfer."""
        completed_event = False
        while data:
            if completed_event and not self.packet and not any(data):
                logger.debug(
                    'discarding %d zero padding bytes after USB HCI event', len(data)
                )
                return

            # Feed only the missing header or body so the next iteration can
            # inspect a transfer tail before it becomes another event header.
            if len(self.packet) < self.header_size:
                needed = self.header_size - len(self.packet)
            else:
                needed = (
                    self.header_size
                    + self.packet[self.length_offset]
                    - len(self.packet)
                )
            # An emit error may leave a complete packet buffered; ensure progress.
            chunk = data[: max(1, needed)]
            super().feed(chunk)
            data = data[len(chunk) :]
            completed_event = completed_event or not self.packet


class AclPacketSplitter(PacketSplitter):
    def __init__(self, emit: Callable[[bytes], Any]) -> None:
        # The length field is 2 bytes at offset 2 in the HCI ACL packet header
        super().__init__(length_offset=2, length_size=2, emit=emit)


# Minimum default USB interrupt polling sync window (4 ms, matching Linux btusb
# jiffies at HZ=250) and fallback when the endpoint descriptor does not report a
# valid bInterval. Callers can override this window via intr_interval or
# +poll_sync=<ms>.
DEFAULT_INTR_INTERVAL = 0.004

# USB Vendor IDs that require ACL-vs-Event poll synchronization by default due
# to Bulk IN completing ahead of periodic Interrupt IN polling.
USB_VENDOR_ID_INTEL = 0x8087
POLL_SYNC_VENDOR_IDS = {USB_VENDOR_ID_INTEL}

# Intel vendor HCI opcodes used to track bootloader firmware download framing.
HCI_INTEL_RESET_COMMAND = hci.hci_vendor_command_op_code(0x0001)
HCI_INTEL_SECURE_SEND_COMMAND = hci.hci_vendor_command_op_code(0x0009)


def _get_intr_interval(
    device: usb1.USBDeviceHandle, interrupt_in: usb1.USBEndpoint
) -> float:
    """Compute the HCI interrupt endpoint polling sync window in seconds."""
    raw_interval = interrupt_in.getInterval()
    if raw_interval <= 0:
        return DEFAULT_INTR_INTERVAL

    speed = device.getDevice().getDeviceSpeed()
    # pylint: disable=no-member
    if speed is not None and speed in (
        usb1.SPEED_HIGH,
        usb1.SPEED_SUPER,
        usb1.SPEED_SUPER_PLUS,
        getattr(usb1, 'SPEED_SUPER_PLUS_X2', None),
    ):
        exponent = min(raw_interval, 16)
        interval = (1 << (exponent - 1)) * 0.000125
    else:
        interval = float(raw_interval) / 1000.0
    return max(interval, DEFAULT_INTR_INTERVAL)


class UsbPacketSource(asyncio.Protocol, BaseSource):
    def __init__(
        self,
        device: usb1.USBDeviceHandle,
        metadata: dict[str, Any],
        interrupt_in: usb1.USBEndpoint,
        bulk_in: usb1.USBEndpoint,
        isochronous_in: usb1.USBEndpoint | None,
        intr_interval: float | None = None,
        poll_sync: bool | None = None,
    ) -> None:
        super().__init__()
        self.device = device
        self.metadata = metadata
        self.interrupt_in = interrupt_in
        self.interrupt_in_transfer: usb1.USBTransfer | None = None
        self.bulk_in = bulk_in
        self.bulk_in_transfer: usb1.USBTransfer | None = None
        self.isochronous_in = isochronous_in
        self.isochronous_in_transfers: list[usb1.USBTransfer] = []
        self.loop = asyncio.get_running_loop()
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()
        self.acl_queue: deque[tuple[float, bytes]] = deque()
        self.acl_flush_handle: asyncio.TimerHandle | None = None
        if poll_sync is False:
            self.intr_interval = 0.0
        elif intr_interval is not None:
            self.intr_interval = float(intr_interval)
        else:
            if poll_sync is None:
                poll_sync = (
                    isinstance(metadata, dict)
                    and metadata.get('vendor_id') in POLL_SYNC_VENDOR_IDS
                )
            self.intr_interval = (
                _get_intr_interval(device, interrupt_in) if poll_sync else 0.0
            )
        self.dequeue_task: asyncio.Task[None] | None = None
        self.done: dict[usb1.USBTransfer, asyncio.Event] = {}
        self.splitters = {
            hci.HCI_EVENT_PACKET: EventPacketSplitter(
                lambda packet: self.queue_packet(hci.HCI_EVENT_PACKET, packet)
            ),
            hci.HCI_ACL_DATA_PACKET: AclPacketSplitter(
                lambda packet: self.queue_packet(hci.HCI_ACL_DATA_PACKET, packet)
            ),
            hci.HCI_SYNCHRONOUS_DATA_PACKET: ScoPacketSplitter(
                lambda packet: self.queue_packet(
                    hci.HCI_SYNCHRONOUS_DATA_PACKET, packet
                )
            ),
        }
        self.closed = False
        self.lock = threading.Lock()
        self.event_hook: Callable[[bytes], None] | None = None
        self.bulk_in_event_mode = False

    def set_bulk_in_event_mode(self, enabled: bool) -> None:
        """Switches the bulk IN (ACL) endpoint between ACL and HCI event framing.

        Some controllers (such as Intel controllers in bootloader mode during
        firmware download) return HCI event packets on the bulk IN endpoint
        instead of the interrupt IN endpoint.
        """
        with self.lock:
            if enabled == self.bulk_in_event_mode:
                return
            self.bulk_in_event_mode = enabled
            if enabled:
                self.splitters[hci.HCI_ACL_DATA_PACKET] = EventPacketSplitter(
                    lambda packet: self.queue_packet(hci.HCI_EVENT_PACKET, packet)
                )
            else:
                self.splitters[hci.HCI_ACL_DATA_PACKET] = AclPacketSplitter(
                    lambda packet: self.queue_packet(hci.HCI_ACL_DATA_PACKET, packet)
                )

    def start_sco(self, isochronous_in: usb1.USBEndpoint) -> None:
        '''Starts receiving SCO data from an isochronous endpoint.'''
        self.isochronous_in = isochronous_in
        self.isochronous_in_transfers = [
            self.make_sco_in_transfer(isochronous_in)
            for _ in range(NUMBER_OF_SCO_IN_TRANSFERS)
        ]
        for transfer in self.isochronous_in_transfers:
            self.done[transfer] = asyncio.Event()
            transfer.submit()

    def make_sco_in_transfer(
        self, isochronous_in: usb1.USBEndpoint
    ) -> usb1.USBTransfer:
        transfer = self.device.getTransfer(iso_packets=MAX_SCO_IN_PACKETS)
        transfer.setIsochronous(
            isochronous_in.getAddress(),
            MAX_SCO_IN_PACKETS * isochronous_in.getMaxPacketSize(),
            callback=self.transfer_callback,
            user_data=hci.HCI_SYNCHRONOUS_DATA_PACKET,
        )
        return transfer

    def stop_sco(self) -> None:
        '''Stops receiving SCO data.'''
        _cancel_transfers(self.isochronous_in_transfers)
        self.isochronous_in_transfers = []

    def start(self):
        # Set up transfer objects for input
        self.interrupt_in_transfer = self.device.getTransfer()
        self.interrupt_in_transfer.setInterrupt(
            self.interrupt_in.getAddress(),
            READ_SIZE,
            callback=self.transfer_callback,
            user_data=hci.HCI_EVENT_PACKET,
        )
        self.done[self.interrupt_in_transfer] = asyncio.Event()
        self.interrupt_in_transfer.submit()

        self.bulk_in_transfer = self.device.getTransfer()
        self.bulk_in_transfer.setBulk(
            self.bulk_in.getAddress(),
            READ_SIZE,
            callback=self.transfer_callback,
            user_data=hci.HCI_ACL_DATA_PACKET,
        )
        self.done[self.bulk_in_transfer] = asyncio.Event()
        self.bulk_in_transfer.submit()

        if self.isochronous_in is not None:
            self.start_sco(self.isochronous_in)

        self.dequeue_task = self.loop.create_task(self.dequeue())

    def _clear_acl_queue(self) -> None:
        if self.acl_flush_handle is not None:
            self.acl_flush_handle.cancel()
            self.acl_flush_handle = None
        self.acl_queue.clear()

    def _flush_acl_queue(self) -> None:
        if self.acl_flush_handle is not None:
            self.acl_flush_handle.cancel()
            self.acl_flush_handle = None
        while self.acl_queue:
            _, packet = self.acl_queue.popleft()
            self.queue.put_nowait(packet)

    def _on_acl_timer(self) -> None:
        self.acl_flush_handle = None
        now = self.loop.time()
        # Pop the head packet unconditionally because asyncio.call_at may fire
        # slightly before the nominal deadline due to OS timer resolution.
        if self.acl_queue:
            _, packet = self.acl_queue.popleft()
            self.queue.put_nowait(packet)
        while self.acl_queue and self.acl_queue[0][0] <= now:
            _, packet = self.acl_queue.popleft()
            self.queue.put_nowait(packet)
        if self.acl_queue:
            self.acl_flush_handle = self.loop.call_at(
                self.acl_queue[0][0], self._on_acl_timer
            )

    def _enqueue_packet(self, packet_type: int, packet_data: bytes) -> None:
        if self.closed:
            return

        packet = bytes([packet_type]) + packet_data
        if packet_type == hci.HCI_ACL_DATA_PACKET and self.intr_interval > 0:
            # Inspired by Linux btusb poll_sync: defer ACL packets over the
            # Interrupt IN polling window so an HCI event generated by the
            # controller at the same time (which waits for the periodic
            # Interrupt IN poll) is delivered first. Unlike btusb's single
            # rx_work delayed work item (which drains the entire queue when the
            # first packet's timer expires), each ACL packet gets its own
            # intr_interval deadline so an earlier timer expiry does not
            # prematurely flush a newer ACL packet.
            # Note: Inbound ISO data packets (LE Audio) share the USB Bulk IN
            # endpoint and pass through AclPacketSplitter, so they are also
            # deferred by up to intr_interval when poll-sync is enabled.
            deadline = self.loop.time() + self.intr_interval
            self.acl_queue.append((deadline, packet))
            if self.acl_flush_handle is None:
                self.acl_flush_handle = self.loop.call_at(deadline, self._on_acl_timer)
            return

        if (
            packet_type == hci.HCI_EVENT_PACKET
            and self.acl_queue
            and len(packet_data) > 0
            and packet_data[0] == hci.HCI_DISCONNECTION_COMPLETE_EVENT
        ):
            # Unlike btusb, flush any deferred ACL packets BEFORE delivering
            # HCI_Disconnection_Complete_Event. A connection cannot receive
            # valid ACL data after Disconnection Complete, so flushing first
            # ensures the Host processes the final ACL frames before tearing
            # down connection state.
            self._flush_acl_queue()
            self.queue.put_nowait(packet)
            return

        # Enqueue the HCI Event (or SCO/unbuffered packet) BEFORE flushing
        # deferred ACL packets so state-transition events (such as
        # HCI_Encryption_Change) are processed ahead of subsequent ACL data.
        self.queue.put_nowait(packet)
        if packet_type == hci.HCI_EVENT_PACKET and self.acl_queue:
            self._flush_acl_queue()

    def queue_packet(self, packet_type: int, packet_data: bytes) -> None:
        if (
            packet_type == hci.HCI_SYNCHRONOUS_DATA_PACKET
            and len(packet_data) >= HCI_SCO_HEADER_SIZE
            and packet_data[2] == 0
        ):
            # Empty SCO packets may be received around alternate setting changes.
            return
        _safe_call_soon(self.loop, self._enqueue_packet, packet_type, packet_data)

    def transfer_callback(self, transfer):
        packet_type = transfer.getUserData()
        status = transfer.getStatus()

        # pylint: disable=no-member
        if (
            packet_type != hci.HCI_SYNCHRONOUS_DATA_PACKET
            or transfer.getActualLength()
            or status != usb1.TRANSFER_COMPLETED
        ):
            logger.debug(
                f"IN[{packet_type}] CALLBACK: status={status}, length={transfer.getActualLength()}"
            )
        if status == usb1.TRANSFER_COMPLETED:
            with self.lock:
                if self.closed:
                    logger.debug("packet source closed, discarding transfer")
                elif (splitter := self.splitters.get(packet_type)) is None:
                    logger.warning(f'no splitter for packet type {packet_type}')
                else:
                    if packet_type == hci.HCI_SYNCHRONOUS_DATA_PACKET:
                        for iso_status, iso_buffer in transfer.iterISO():
                            if not iso_buffer:
                                continue
                            if iso_status:
                                logger.warning(f"ISO packet status error: {iso_status}")
                                continue
                            logger.debug(
                                "### SCO packet: %d %s",
                                len(iso_buffer),
                                iso_buffer.hex(),
                            )
                            splitter.feed(iso_buffer)
                    else:
                        splitter.feed(
                            transfer.getBuffer()[: transfer.getActualLength()]
                        )

                    # Re-submit the transfer so we can receive more data
                    try:
                        transfer.submit()
                    except usb1.USBError as error:
                        logger.warning(f"Failed to re-submit transfer: {error}")
                        _safe_call_soon(self.loop, self.on_transport_lost)
        elif status == usb1.TRANSFER_CANCELLED:
            logger.debug(f"IN[{packet_type}] transfer canceled")
            _safe_call_soon(self.loop, self.done[transfer].set)
        else:
            logger.warning(
                color(f'!!! IN[{packet_type}] transfer not completed', 'red')
            )
            _safe_call_soon(self.loop, self.done[transfer].set)
            _safe_call_soon(self.loop, self.on_transport_lost)

    async def dequeue(self):
        while not self.closed:
            try:
                packet = await self.queue.get()
            except asyncio.CancelledError:
                return
            if self.event_hook and packet[0] == hci.HCI_EVENT_PACKET:
                try:
                    self.event_hook(packet)
                except Exception:
                    logger.exception(color('!!! Exception in event hook', 'red'))
            if self.sink:
                try:
                    self.sink.on_packet(packet)
                except Exception:
                    logger.exception(color('!!! Exception in sink.on_packet', 'red'))

    def on_transport_lost(self):
        self._clear_acl_queue()
        super().on_transport_lost()

    def close(self):
        with self.lock:
            self.closed = True
        self._clear_acl_queue()

    async def terminate(self):
        self.close()

        if self.dequeue_task:
            self.dequeue_task.cancel()

        # Cancel the transfers
        for transfer in (
            self.interrupt_in_transfer,
            self.bulk_in_transfer,
            *self.isochronous_in_transfers,
        ):
            if transfer is None:
                continue

            if transfer.isSubmitted():
                # Try to cancel the transfer, but that may fail because it may
                # have already completed
                packet_type = transfer.getUserData()
                assert isinstance(packet_type, int)
                try:
                    transfer.cancel()
                    logger.debug(
                        f'waiting for IN[{packet_type}] transfer cancellation '
                        'to be done...'
                    )
                    await self.done[transfer].wait()
                    logger.debug(f'IN[{packet_type}] transfer cancellation done')
                except usb1.USBError as error:
                    logger.debug(
                        f'IN[{packet_type}] transfer likely already completed '
                        f'({error})'
                    )


class UsbTransport(Transport):
    intel_bulk_in_events: bool = False

    def __init__(
        self,
        context: usb1.USBContext,
        device: usb1.USBDeviceHandle,
        acl_interface: usb1.USBInterfaceSetting,
        sco_interface: usb1.USBInterfaceSetting | None,
        source: UsbPacketSource,
        sink: UsbPacketSink,
    ) -> None:
        super().__init__(source, sink)
        self.usb_source = source
        self.usb_sink = sink
        # Dynamic SCO alternate setting (see enable_dynamic_sco_alternate_setting)
        self.sco_settings: dict[int, ScoEndpoints] = {}
        self.sco_links: dict[int, int] = {}  # Air mode, by handle
        self.sco_16_bit_samples = True
        self.sco_alternate_setting = -1
        self.context = context
        self.device = device
        self.acl_interface = acl_interface
        self.sco_interface = sco_interface
        self.event_loop_should_exit = False
        self.lock = threading.Lock()
        self.closed = False
        self.intel_bulk_in_events = (
            isinstance(source.metadata, dict)
            and source.metadata.get('vendor_id') == USB_VENDOR_ID_INTEL
        )
        if self.intel_bulk_in_events:
            self.usb_sink.command_hook = self._on_command

        # Get exclusive access
        device.claimInterface(acl_interface.getNumber())
        if sco_interface is not None:
            device.claimInterface(sco_interface.getNumber())

        # Set the alternate setting if not the default
        if acl_interface.getAlternateSetting() != 0:
            logger.debug(
                f'setting ACL interface {acl_interface.getNumber()} '
                f'altsetting {acl_interface.getAlternateSetting()}'
            )
            device.setInterfaceAltSetting(
                acl_interface.getNumber(), acl_interface.getAlternateSetting()
            )
        if sco_interface is not None and sco_interface.getAlternateSetting() != 0:
            logger.debug(
                f'setting SCO interface {sco_interface.getNumber()} '
                f'altsetting {sco_interface.getAlternateSetting()}'
            )
            device.setInterfaceAltSetting(
                sco_interface.getNumber(), sco_interface.getAlternateSetting()
            )

        # The source and sink can now start
        source.start()
        sink.start()

        # Create a thread to process events
        self.event_thread = threading.Thread(target=self.run, daemon=True)
        self.event_thread.start()

    def enable_dynamic_sco_alternate_setting(
        self, sco_settings: dict[int, ScoEndpoints]
    ) -> None:
        """Select the SCO alternate setting when SCO links are established.

        Like Linux btusb, keep alternate setting 0 while there is no SCO link, and
        switch according to the air mode, the sample size on HCI and the number of
        links when links are established or closed. Some controllers (e.g. Intel
        BE200) do not send or receive data with alternate setting 6 unless it is
        selected after the SCO link is established.
        """
        assert self.sco_interface is not None
        self.sco_settings = sco_settings
        self.sco_links = {}
        self.sco_16_bit_samples = True
        self.sco_alternate_setting = -1
        self.set_sco_alternate_setting(0)
        self.usb_source.event_hook = self.on_event_for_sco
        self.usb_sink.command_hook = self._on_command

    def select_sco_alternate_setting(self) -> int:
        '''Returns the alternate setting for the current SCO links.

        See Core Spec Vol 4, Part B, Table 2.1.
        '''
        if not self.sco_links:
            return 0
        candidates: tuple[int, ...]
        if hci.CodecID.TRANSPARENT in self.sco_links.values():
            candidates = (SCO_ALT6_ALTERNATE_SETTING, 1)
        else:
            link_count = min(len(self.sco_links), len(SCO_16_BIT_ALTERNATE_SETTINGS))
            candidates = (
                (
                    SCO_16_BIT_ALTERNATE_SETTINGS[link_count - 1]
                    if self.sco_16_bit_samples
                    else link_count
                ),
            )
        return next(
            (setting for setting in candidates if setting in self.sco_settings),
            max(self.sco_settings),
        )

    def set_sco_alternate_setting(self, alternate_setting: int) -> None:
        if alternate_setting == self.sco_alternate_setting:
            return
        assert self.sco_interface is not None
        logger.debug(f'switching SCO alternate setting to {alternate_setting}')
        self.usb_source.stop_sco()
        self.usb_sink.stop_sco()
        self.device.setInterfaceAltSetting(
            self.sco_interface.getNumber(), alternate_setting
        )
        self.sco_alternate_setting = alternate_setting
        if alternate_setting:
            endpoints = self.sco_settings[alternate_setting]
            self.usb_source.start_sco(endpoints.isochronous_in)
            self.usb_sink.configure_sco(endpoints.isochronous_out, alternate_setting)

    def _on_command(self, packet: bytes) -> None:
        if self.intel_bulk_in_events:
            self.on_command_for_intel(packet)
        if self.sco_settings:
            self.on_command_for_sco(packet)

    def on_command_for_intel(self, packet: bytes) -> None:
        """Tracks Intel bootloader firmware download on the bulk IN endpoint.

        Intel controllers in bootloader mode return HCI event packets for
        HCI_Intel_Secure_Send on the USB bulk IN (ACL) endpoint instead of the
        interrupt IN endpoint. Switch bulk IN framing to HCI events while a
        firmware download is active, and restore ACL framing on reset.
        """
        if len(packet) < 3:
            return
        opcode = int.from_bytes(packet[1:3], 'little')
        if opcode == HCI_INTEL_SECURE_SEND_COMMAND:
            self.usb_source.set_bulk_in_event_mode(True)
        elif opcode in (HCI_INTEL_RESET_COMMAND, hci.HCI_RESET_COMMAND):
            self.usb_source.set_bulk_in_event_mode(False)

    def on_command_for_sco(self, packet: bytes) -> None:
        '''Tracks the sample size of SCO data on HCI from the host commands.'''
        if int.from_bytes(packet[1:3], 'little') not in (
            hci.HCI_WRITE_VOICE_SETTING_COMMAND,
            hci.HCI_ENHANCED_SETUP_SYNCHRONOUS_CONNECTION_COMMAND,
            hci.HCI_ENHANCED_ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST_COMMAND,
        ):
            return
        match hci.HCI_Command.from_bytes(packet):
            case hci.HCI_Write_Voice_Setting_Command(voice_setting=voice_setting):
                self.sco_16_bit_samples = bool(
                    voice_setting & VOICE_SETTING_16_BIT_SAMPLES
                )
            case hci.HCI_Enhanced_Setup_Synchronous_Connection_Command(
                input_coded_data_size=coded_data_size
            ) | hci.HCI_Enhanced_Accept_Synchronous_Connection_Request_Command(
                input_coded_data_size=coded_data_size
            ):
                self.sco_16_bit_samples = coded_data_size != 8

    def on_event_for_sco(self, packet: bytes) -> None:
        '''Tracks the SCO links, and selects the alternate setting accordingly.'''
        if packet[1] not in (
            hci.HCI_SYNCHRONOUS_CONNECTION_COMPLETE_EVENT,
            hci.HCI_DISCONNECTION_COMPLETE_EVENT,
        ):
            return
        match hci.HCI_Event.from_bytes(packet):
            case hci.HCI_Synchronous_Connection_Complete_Event(
                status=hci.HCI_SUCCESS,
                connection_handle=connection_handle,
                air_mode=air_mode,
            ):
                logger.debug(
                    f'SCO link 0x{connection_handle:04X} established, '
                    f'air mode {air_mode}'
                )
                self.sco_links[connection_handle] = air_mode
            case hci.HCI_Disconnection_Complete_Event(
                status=hci.HCI_SUCCESS, connection_handle=connection_handle
            ):
                if self.sco_links.pop(connection_handle, None) is None:
                    return
            case _:
                return
        self.set_sco_alternate_setting(self.select_sco_alternate_setting())

    def run(self):
        logger.debug('starting USB event loop')
        while True:
            with self.lock:
                if self.event_loop_should_exit:
                    logger.debug("USB event loop exit requested")
                    break

            # pylint: disable=no-member
            try:
                self.context.handleEvents()
            except usb1.USBErrorInterrupted:
                pass
            except Exception as error:
                logger.warning(f'!!! Exception while handling events: {error}')

        logger.debug('ending USB event loop')

    async def close(self):
        # close() may be reached both explicitly and through Transport.__aexit__.
        # Guard the native resources from a second teardown.
        if self.closed:
            return
        self.closed = True

        self.source.close()
        self.sink.close()
        await self.source.terminate()
        await self.sink.terminate()

        # We no longer need the event loop to run
        with self.lock:
            self.event_loop_should_exit = True
        try:
            self.context.interruptEventHandler()
        except (AttributeError, usb1.USBError) as error:
            logger.warning(f"Failed to interrupt event handler: {error}")

        # handleEvents() owns libusb state until the event thread has returned.
        # In particular, transfer cancellation callbacks only schedule their
        # asyncio completion signals; those signals do not prove that the native
        # callback has returned. Wait and join before freeing transfers, the
        # device handle, or the context.
        logger.debug("waiting for USB event loop to be done...")
        await asyncio.to_thread(self.event_thread.join)
        logger.debug("USB event loop done")

        self.device.releaseInterface(self.acl_interface.getNumber())
        if self.sco_interface:
            self.device.releaseInterface(self.sco_interface.getNumber())
        self.device.close()
        self.context.close()


async def open_usb_transport(
    spec: str,
    intr_interval: float | None = None,
    poll_sync: bool | None = None,
) -> Transport:
    '''
    Open a USB transport.
    The moniker string has this syntax:
    either <index> or
    <vendor>:<product> or
    <vendor>:<product>/<serial-number>] or
    <vendor>:<product>#<index>
    With <index> as the 0-based index to select amongst all the devices that appear
    to be supporting Bluetooth HCI (0 being the first one), or
    Where <vendor> and <product> are the vendor ID and product ID in hexadecimal. The
    /<serial-number> suffix or #<index> suffix max be specified when more than one
    device with the same vendor and product identifiers are present.

    Opotionally, the moniker may include a +sco=<alternate> suffix to enable SCO/eSCO
    and specify the alternate setting to use for SCO/eSCO transfers, with 0 meaning an
    automatic selection, and/or +poll_sync, +poll_sync=<ms>, or +nopoll_sync to
    control Interrupt IN / Bulk IN packet poll synchronization.

    Poll synchronization precedence:
    - Explicit keyword arguments (`poll_sync`, `intr_interval`) override moniker options.
    - `poll_sync=False` (or `+nopoll_sync`) disables poll-sync (`intr_interval = 0.0`),
      even when `intr_interval` is also provided.
    - Otherwise, an explicit `intr_interval` (in seconds) or `+poll_sync=<ms>` (in
      milliseconds) sets the exact deferral window without applying the default 4 ms
      floor (`DEFAULT_INTR_INTERVAL`).
    - When `intr_interval` is omitted and poll-sync is enabled (automatically for
      controllers in `POLL_SYNC_VENDOR_IDS` such as Intel `0x8087`, or via
      `poll_sync=True` / `+poll_sync`), the window is derived from the endpoint's
      `bInterval` and device speed with a 4 ms floor (`DEFAULT_INTR_INTERVAL`).

    Note on ISO / LE Audio latency:
    Inbound HCI ISO data packets share the USB Bulk IN endpoint and pass through
    `AclPacketSplitter`, so enabling poll-sync delays inbound LE Audio ISO packets by
    up to `intr_interval` (>= 4 ms by default). Callers sensitive to LE Audio ISO
    latency can reduce the window with `+poll_sync=<ms>` or disable it with
    `+nopoll_sync` (or `poll_sync=False`).

    In addition, if the moniker ends with the symbol "!", the device will be used in
    "forced" mode:
    the first USB interface of the device will be used, regardless of the interface
    class/subclass.
    This may be useful for some devices that use a custom class/subclass but may
    nonetheless work as-is.

    Examples:
    0 --> the first BT USB dongle
    04b4:f901 --> the BT USB dongle with vendor=04b4 and product=f901
    04b4:f901#2 --> the third USB device with vendor=04b4 and product=f901
    04b4:f901/00E04C239987 --> the BT USB dongle with vendor=04b4 and product=f901 and
    serial number 00E04C239987
    0B05:17CB! --> the BT USB dongle with vendor=0B05 and product=17CB, in "forced"
    mode.
    0+sco=0 --> the first BT USB dongle, with SCO enabled using auto-selection.
    0+sco=5 --> the first BT USB dongle, with SCO enabled using alternate setting 5.
    0+poll_sync --> the first BT USB dongle, with ACL poll-sync explicitly enabled.
    0+poll_sync=2 --> the first BT USB dongle, with ACL poll-sync set to 2 ms.
    0+nopoll_sync --> the first BT USB dongle, with ACL poll-sync explicitly disabled.
    '''

    # Find the device according to the spec moniker
    load_libusb()
    context = usb1.USBContext()
    context.open()
    try:
        found = None
        device = None

        if spec.endswith('!'):
            spec = spec[:-1]
            forced_mode = True
        else:
            forced_mode = False

        spec_parts = spec.split('+')
        spec = spec_parts[0]
        sco_alternate = None
        moniker_poll_sync: bool | None = None
        moniker_intr_interval: float | None = None
        for option in spec_parts[1:]:
            if option.startswith('sco='):
                sco_alternate = int(option.split('=', 1)[1])
            elif option == 'poll_sync':
                moniker_poll_sync = True
            elif option.startswith('poll_sync='):
                try:
                    ms = float(option.split('=', 1)[1])
                except ValueError as error:
                    context.close()
                    raise ValueError(
                        f'Invalid poll_sync interval in ms: {option}'
                    ) from error
                if ms <= 0 or not math.isfinite(ms):
                    context.close()
                    raise ValueError(f'Invalid poll_sync interval in ms: {option}')
                moniker_poll_sync = True
                moniker_intr_interval = ms / 1000.0
            elif option == 'nopoll_sync':
                moniker_poll_sync = False
                moniker_intr_interval = None
            else:
                context.close()
                raise ValueError(f'Unknown USB transport option: {option}')

        if poll_sync is None:
            poll_sync = moniker_poll_sync
        if intr_interval is None:
            intr_interval = moniker_intr_interval

        if ':' in spec:
            vendor_id, product_id = spec.split(':')
            serial_number = None
            device_index = 0
            if '/' in product_id:
                product_id, serial_number = product_id.split('/')
            elif '#' in product_id:
                product_id, device_index_str = product_id.split('#')
                device_index = int(device_index_str)

            for device in context.getDeviceIterator(skip_on_error=True):
                try:
                    device_serial_number = device.getSerialNumber()
                except usb1.USBError:
                    device_serial_number = None
                if (
                    device.getVendorID() == int(vendor_id, 16)
                    and device.getProductID() == int(product_id, 16)
                    and (serial_number is None or serial_number == device_serial_number)
                ):
                    if device_index == 0:
                        found = device
                        break
                    device_index -= 1
                device.close()
        elif '-' in spec:

            def device_path(device):
                return f'{device.getBusNumber()}-{".".join(map(str, device.getPortNumberList()))}'

            for device in context.getDeviceIterator(skip_on_error=True):
                if device_path(device) == spec:
                    found = device
                    break
                device.close()
        else:
            # Look for a compatible device by index
            def device_is_bluetooth_hci(device):
                # Check if the device class indicates a match
                if (
                    device.getDeviceClass(),
                    device.getDeviceSubClass(),
                    device.getDeviceProtocol(),
                ) == USB_BT_HCI_CLASS_TUPLE:
                    return True

                # If the device class is 'Device' or 'Miscellaneous' (composite
                # devices), look for a matching interface
                if device.getDeviceClass() in (
                    USB_DEVICE_CLASS_DEVICE,
                    USB_DEVICE_CLASS_MISCELLANEOUS,
                ):
                    for configuration in device:
                        for interface in configuration:
                            for setting in interface:
                                if (
                                    setting.getClass(),
                                    setting.getSubClass(),
                                    setting.getProtocol(),
                                ) == USB_BT_HCI_CLASS_TUPLE:
                                    return True

                return False

            device_index = int(spec)
            for device in context.getDeviceIterator(skip_on_error=True):
                if device_is_bluetooth_hci(device):
                    if device_index == 0:
                        found = device
                        break
                    device_index -= 1
                device.close()

        if found is None:
            context.close()
            raise TransportInitError('device not found')

        logger.debug(f'USB Device: {found}')

        assert device is not None
        endpoints = find_endpoints(device, forced_mode, sco_alternate)
        if endpoints is None:
            raise TransportInitError('no compatible interface found for device')
        (
            configuration,
            acl_interface,
            sco_interface,
            interrupt_in,
            bulk_in,
            isochronous_in,
            bulk_out,
            isochronous_out,
        ) = endpoints
        acl_interface_info = (
            f'acl_interface={acl_interface.getNumber()}/'
            f'{acl_interface.getAlternateSetting()}'
        )
        sco_interface_info = (
            '<none>'
            if sco_interface is None
            else (
                f'sco_interface={sco_interface.getNumber()}/'
                f'{sco_interface.getAlternateSetting()}'
            )
        )
        logger.debug(
            f'selected endpoints: configuration={configuration}, '
            f'acl_interface={acl_interface_info}, '
            f'sco_interface={sco_interface_info}, '
            f'interrupt_in=0x{interrupt_in.getAddress():02X}, '
            f'bulk_in=0x{bulk_in.getAddress():02X}, '
            f'bulk_out=0x{bulk_out.getAddress():02X}, '
            f'isochronous_in=0x{isochronous_in.getAddress() if isochronous_in else 0:02X}, '
            f'isochronous_out=0x{isochronous_out.getAddress() if isochronous_out else 0:02X}'
        )

        # With sco=0, the SCO alternate setting is selected when SCO links are
        # established (see UsbTransport.enable_dynamic_sco_alternate_setting).
        dynamic_sco_settings = (
            find_sco_settings(
                next(
                    device_configuration
                    for index, device_configuration in enumerate(found, start=1)
                    if index == configuration
                ),
                sco_interface.getNumber(),
            )
            if sco_alternate == 0 and sco_interface is not None
            else None
        )
        device_metadata = {
            'vendor_id': found.getVendorID(),
            'product_id': found.getProductID(),
        }
        device = found.open()

        # Auto-detach the kernel driver if supported
        # pylint: disable=no-member
        if usb1.hasCapability(usb1.CAP_SUPPORTS_DETACH_KERNEL_DRIVER):
            try:
                logger.debug('auto-detaching kernel driver')
                device.setAutoDetachKernelDriver(True)
            except usb1.USBError as error:
                logger.warning(f'unable to auto-detach kernel driver: {error}')

        # Set the configuration if needed
        try:
            current_configuration = device.getConfiguration()
            logger.debug(f'current configuration = {current_configuration}')
        except usb1.USBError:
            current_configuration = 0

        if current_configuration != configuration:
            try:
                logger.debug(f'setting configuration {configuration}')
                device.setConfiguration(configuration)
            except usb1.USBError:
                logger.warning('failed to set configuration')

        if dynamic_sco_settings is not None:
            # The SCO endpoints are selected once a SCO link is established.
            isochronous_in = isochronous_out = None
        source = UsbPacketSource(
            device,
            device_metadata,
            interrupt_in,
            bulk_in,
            isochronous_in,
            intr_interval=intr_interval,
            poll_sync=poll_sync,
        )
        sink = UsbPacketSink(
            device,
            bulk_out,
            isochronous_out,
            acl_interface.getNumber(),
            (
                sco_interface.getAlternateSetting()
                if sco_interface is not None and dynamic_sco_settings is None
                else 0
            ),
        )
        transport = UsbTransport(
            context, device, acl_interface, sco_interface, source, sink
        )
        if dynamic_sco_settings is not None:
            transport.enable_dynamic_sco_alternate_setting(dynamic_sco_settings)
        return transport
    except usb1.USBError as error:
        logger.warning(color(f'!!! failed to open USB device: {error}', 'red'))
        context.close()
        raise

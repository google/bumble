# Copyright 2026 Google LLC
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

import asyncio
from collections.abc import Iterable
from typing import Any, Literal
from unittest import mock

import pytest

from bumble import hci
from bumble.transport import usb


def test_safe_call_soon_ignores_closed_loop():
    closed_loop = asyncio.new_event_loop()
    closed_loop.close()
    callback = mock.Mock()

    usb._safe_call_soon(closed_loop, callback)

    callback.assert_not_called()


@pytest.mark.asyncio
async def test_safe_call_soon_schedules_callback_on_open_loop():
    called = asyncio.Event()
    args = []

    def callback(value):
        args.append(value)
        called.set()

    usb._safe_call_soon(asyncio.get_running_loop(), callback, 'scheduled')

    await asyncio.wait_for(called.wait(), timeout=1.0)
    assert args == ['scheduled']


@pytest.mark.parametrize('padding_size', [1, 2, 8, 64])
def test_event_packet_splitter_discards_zero_tail(padding_size):
    packets = []
    splitter = usb.EventPacketSplitter(packets.append)
    # Read Local Extended Features responses captured at the USB boundary.
    first = bytes.fromhex('0e0e0104100001020200000000000000')
    second = bytes.fromhex('0e0e0104100002025807000000000000')

    splitter.feed(first + bytes(padding_size))
    assert packets == [first]
    assert splitter.packet == b''

    splitter.feed(second)
    assert packets == [first, second]
    assert splitter.packet == b''


@pytest.mark.parametrize('padding_size', [0, 1, 8])
def test_event_packet_splitter_preserves_multiple_events(padding_size):
    packets = []
    splitter = usb.EventPacketSplitter(packets.append)
    first = b'\xff\x00'
    second = b'\xff\x03\x00\x00\x00'

    splitter.feed(first + second + bytes(padding_size))

    assert packets == [first, second]
    assert splitter.packet == b''


@pytest.mark.parametrize('split_at', range(1, 16))
def test_event_packet_splitter_preserves_fragmented_event(split_at):
    packets = []
    splitter = usb.EventPacketSplitter(packets.append)
    event = bytes.fromhex('0e0e0104100001020200000000000000')

    splitter.feed(event[:split_at])
    assert packets == []
    assert splitter.packet == event[:split_at]

    splitter.feed(event[split_at:] + b'\x00')
    assert packets == [event]
    assert splitter.packet == b''


@pytest.mark.parametrize('split_at', range(1, 16))
def test_event_packet_splitter_preserves_next_event_fragment(split_at):
    packets = []
    splitter = usb.EventPacketSplitter(packets.append)
    first = b'\xff\x03\x00\x00\x00'
    second = bytes.fromhex('0e0e0104100002025807000000000000')

    splitter.feed(first + second[:split_at])
    assert packets == [first]
    assert splitter.packet == second[:split_at]

    splitter.feed(second[split_at:])
    assert packets == [first, second]
    assert splitter.packet == b''


def test_event_packet_splitter_preserves_zero_only_callback():
    packets = []
    splitter = usb.EventPacketSplitter(packets.append)
    event = b'\xff\x03\x00\x00\x00'

    splitter.feed(event[:2])
    splitter.feed(b'\x00\x00')
    assert packets == []
    assert splitter.packet == event[:4]

    splitter.feed(b'\x00')
    assert packets == [event]
    assert splitter.packet == b''

    # Completion in a previous callback must not discard a new fragment.
    splitter.feed(b'\x00')
    splitter.feed(b'')
    assert packets == [event]
    assert splitter.packet == b'\x00'


def test_event_packet_splitter_recovers_after_emit_error():
    packets = []
    fail_once = True

    def emit(packet):
        nonlocal fail_once
        if fail_once:
            fail_once = False
            raise ValueError('emit failed')
        packets.append(packet)

    splitter = usb.EventPacketSplitter(emit)
    first = b'\xff\x03\x00\x00\x00'
    second = bytes.fromhex('0e0e0104100002025807000000000000')

    with pytest.raises(ValueError, match='emit failed'):
        splitter.feed(first)
    assert splitter.packet == first

    splitter.feed(second)
    assert packets == [first, second]
    assert splitter.packet == b''


@pytest.mark.parametrize(
    ('splitter_type', 'packet'),
    [
        (usb.AclPacketSplitter, b'\x00\x00\x02\x00\x00\x00'),
        (usb.ScoPacketSplitter, b'\x00\x00\x02\x00\x00'),
    ],
)
def test_non_event_packet_splitter_preserves_zero_data(splitter_type, packet):
    packets = []
    splitter = splitter_type(packets.append)

    splitter.feed(packet + b'\x00')

    assert packets == [packet]
    assert splitter.packet == b'\x00'


@pytest.mark.asyncio
async def test_usb_packet_source_event_padding():
    source = usb.UsbPacketSource(
        mock.Mock(), {}, mock.Mock(), mock.Mock(), None, intr_interval=0
    )
    packets = [
        bytes.fromhex('0e0e0104100001020200000000000000'),
        bytes.fromhex('0e0e0104100002025807000000000000'),
    ]
    try:
        for packet in packets:
            transfer = mock.Mock()
            transfer.getUserData.return_value = hci.HCI_EVENT_PACKET
            transfer.getStatus.return_value = usb.usb1.TRANSFER_COMPLETED
            transfer.getActualLength.return_value = len(packet) + 1
            # Nonzero bytes beyond actual length must never enter the splitter.
            transfer.getBuffer.return_value = packet + b'\x00\xff\xff'

            source.transfer_callback(transfer)
            await asyncio.sleep(0)

            assert source.queue.get_nowait() == bytes([hci.HCI_EVENT_PACKET]) + packet
            assert source.splitters[hci.HCI_EVENT_PACKET].packet == b''
            transfer.submit.assert_called_once()
        assert source.queue.empty()
    finally:
        await source.terminate()


@pytest.mark.asyncio
async def test_usb_packet_sink_iso_routing():
    # Mock usb1 device and endpoints
    mock_device = mock.Mock()
    mock_bulk_out = mock.Mock()
    mock_bulk_out.getAddress.return_value = 0x02

    # Scenario 1: Isochronous endpoints are not enabled (isochronous_out is None)
    mock_transfer = mock.Mock()
    mock_device.getTransfer.return_value = mock_transfer

    sink = usb.UsbPacketSink(mock_device, mock_bulk_out, isochronous_out=None)
    sink.start()

    # Send HCI_ISO_DATA_PACKET
    iso_packet = bytes([hci.HCI_ISO_DATA_PACKET, 0x01, 0x02, 0x03])
    sink.on_packet(iso_packet)

    # Yield control to let the queue processor run
    await asyncio.sleep(0.01)

    # Verify it was sent via bulk transfer
    mock_transfer.setBulk.assert_called_once_with(
        0x02,
        bytes([0x01, 0x02, 0x03]),
        callback=sink.transfer_callback,
    )
    mock_transfer.submit.assert_called_once()

    if sink.queue_task:
        sink.queue_task.cancel()
        try:
            await sink.queue_task
        except asyncio.CancelledError:
            pass


@pytest.mark.asyncio
async def test_usb_packet_sink_iso_routing_with_iso_endpoint():
    # Mock usb1 device and endpoints
    mock_device = mock.Mock()
    mock_bulk_out = mock.Mock()
    mock_bulk_out.getAddress.return_value = 0x02
    mock_iso_out = mock.Mock()
    mock_iso_out.getMaxPacketSize.return_value = 64

    # Scenario 2: Isochronous endpoints are enabled
    mock_transfer_bulk = mock.Mock()
    mock_transfer_iso = mock.Mock()

    # getTransfer is called once for bulk_or_control, then for each isochronous transfer
    mock_device.getTransfer.side_effect = [mock_transfer_bulk] + [
        mock_transfer_iso
    ] * usb.NUMBER_OF_SCO_OUT_TRANSFERS

    sink = usb.UsbPacketSink(mock_device, mock_bulk_out, isochronous_out=mock_iso_out)
    sink.start()

    # Send HCI_ISO_DATA_PACKET
    iso_packet = bytes([hci.HCI_ISO_DATA_PACKET, 0x01, 0x02, 0x03])
    sink.on_packet(iso_packet)

    # Yield control to let the queue processor run
    await asyncio.sleep(0.01)

    # Verify it was NOT sent via bulk transfer
    mock_transfer_bulk.setBulk.assert_not_called()

    if sink.queue_task:
        sink.queue_task.cancel()
        try:
            await sink.queue_task
        except asyncio.CancelledError:
            pass


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('interface_number', 'request_type'),
    [
        # Single function controller: addressed to the device
        (0, 0x20),
        # Controller behind other functions in a composite device: addressed to
        # its interface
        (2, 0x21),
    ],
)
async def test_usb_packet_sink_command_addressing(interface_number, request_type):
    mock_device = mock.Mock()
    mock_bulk_out = mock.Mock()
    mock_transfer = mock.Mock()
    mock_device.getTransfer.return_value = mock_transfer

    sink = usb.UsbPacketSink(
        mock_device,
        mock_bulk_out,
        isochronous_out=None,
        interface_number=interface_number,
    )
    sink.start()

    # Send HCI_Reset
    sink.on_packet(bytes([hci.HCI_COMMAND_PACKET, 0x03, 0x0C, 0x00]))

    # Yield control to let the queue processor run
    await asyncio.sleep(0.01)

    mock_transfer.setControl.assert_called_once_with(
        request_type,
        0,
        0,
        interface_number,
        bytes([0x03, 0x0C, 0x00]),
        callback=sink.transfer_callback,
    )
    mock_transfer.submit.assert_called_once()

    if sink.queue_task:
        sink.queue_task.cancel()
        try:
            await sink.queue_task
        except asyncio.CancelledError:
            pass


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'device_class',
    [
        # Class defined per interface
        0x00,
        # Miscellaneous: composite device with interface associations
        0xEF,
    ],
)
async def test_open_usb_transport_by_index_checks_interfaces(device_class):
    # A Bluetooth interface without endpoints: enough to be selected by index,
    # but not to open a transport
    setting = mock.MagicMock()
    setting.getClass.return_value = 0xE0
    setting.getSubClass.return_value = 0x01
    setting.getProtocol.return_value = 0x01
    setting.__iter__.side_effect = lambda: iter([])
    interface = mock.MagicMock()
    interface.__iter__.side_effect = lambda: iter([setting])
    configuration = mock.MagicMock()
    configuration.__iter__.side_effect = lambda: iter([interface])
    device = mock.MagicMock()
    device.getDeviceClass.return_value = device_class
    device.getDeviceSubClass.return_value = 0x02
    device.getDeviceProtocol.return_value = 0x01
    device.__iter__.side_effect = lambda: iter([configuration])
    context = mock.Mock()
    context.getDeviceIterator.return_value = [device]

    with (
        mock.patch.object(usb, 'load_libusb'),
        mock.patch.object(usb.usb1, 'USBContext', return_value=context),
        pytest.raises(usb.TransportInitError, match='no compatible interface'),
    ):
        await usb.open_usb_transport('0')


# -----------------------------------------------------------------------------
def _make_sco_sink(
    iso_max_packet_size: int, sco_alternate_setting: int = 0
) -> tuple[usb.UsbPacketSink, list[mock.Mock], list[bytes]]:
    mock_device = mock.Mock()
    mock_bulk_out = mock.Mock()
    mock_iso_out = mock.Mock()
    mock_iso_out.getAddress.return_value = 0x03
    mock_iso_out.getMaxPacketSize.return_value = iso_max_packet_size
    sent_packets: list[bytes] = []
    iso_transfers = [mock.Mock() for _ in range(usb.NUMBER_OF_SCO_OUT_TRANSFERS)]
    for transfer in iso_transfers:
        transfer.isSubmitted.return_value = False
        # Record the packets in the order they are sent.
        transfer.setIsochronous.side_effect = (
            lambda _address, buffer, **_kwargs: sent_packets.append(buffer)
        )
    mock_device.getTransfer.side_effect = [mock.Mock()] + iso_transfers
    sink = usb.UsbPacketSink(
        mock_device,
        mock_bulk_out,
        isochronous_out=mock_iso_out,
        sco_alternate_setting=sco_alternate_setting,
    )
    return sink, iso_transfers, sent_packets


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('iso_max_packet_size', 'sco_packet_data_size'),
    [
        # Alternate setting 1
        (9, 24),
        # Alternate setting 2
        (17, 48),
    ],
)
async def test_usb_packet_sink_sco_repacketization(
    iso_max_packet_size: int, sco_packet_data_size: int
) -> None:
    sink, iso_transfers, sent_packets = _make_sco_sink(iso_max_packet_size)
    assert sink.sco_packet_data_size == sco_packet_data_size
    sink.start()

    # 2 SCO packets of 60 bytes on handle 0x0101, sent faster than they complete.
    data = bytes(range(120))
    for i in (0, 60):
        sink.on_packet(
            bytes([hci.HCI_SYNCHRONOUS_DATA_PACKET, 0x01, 0x01, 60]) + data[i : i + 60]
        )
    await asyncio.sleep(0.01)

    expected_packets = [
        bytes([0x01, 0x01, sco_packet_data_size]) + data[i : i + sco_packet_data_size]
        for i in range(
            0,
            len(data) // sco_packet_data_size * sco_packet_data_size,
            sco_packet_data_size,
        )
    ]
    in_flight = min(len(expected_packets), usb.NUMBER_OF_SCO_OUT_TRANSFERS)
    # Several transfers are in flight at the same time.
    assert sent_packets == expected_packets[:in_flight]
    for transfer in iso_transfers:
        for call in transfer.setIsochronous.call_args_list:
            assert (
                call.kwargs['iso_transfer_length_list']
                == [iso_max_packet_size] * usb.USB_FRAMES_PER_SCO_PACKET
            )

    # Completing transfers lets the remaining packets go.
    for transfer in iso_transfers:
        transfer.getStatus.return_value = usb.usb1.TRANSFER_COMPLETED
        if transfer.setIsochronous.called:
            sink.sco_transfer_callback(transfer)
    await asyncio.sleep(0.01)
    assert sent_packets == expected_packets

    # The remainder is kept until more data comes in.
    assert len(sink.sco_buffers[0x0101]) == len(data) % sco_packet_data_size

    await sink.terminate()


def _make_sco_setting(
    alternate: int, max_packet_size: int
) -> tuple[mock.MagicMock, list[mock.Mock]]:
    setting = mock.MagicMock()
    setting.getClass.return_value = 0xE0
    setting.getSubClass.return_value = 0x01
    setting.getProtocol.return_value = 0x01
    setting.getAlternateSetting.return_value = alternate
    endpoints = []
    for address in (0x83, 0x03):
        endpoint = mock.Mock()
        endpoint.getAttributes.return_value = usb.USB_ENDPOINT_TRANSFER_TYPE_ISOCHRONOUS
        endpoint.getAddress.return_value = address
        endpoint.getMaxPacketSize.return_value = max_packet_size
        endpoints.append(endpoint)
    setting.__iter__.side_effect = lambda: iter(endpoints)
    return setting, endpoints


def _make_acl_setting() -> mock.MagicMock:
    setting = mock.MagicMock()
    setting.getClass.return_value = 0xE0
    setting.getSubClass.return_value = 0x01
    setting.getProtocol.return_value = 0x01
    endpoints = []
    for attributes, address in (
        (usb.USB_ENDPOINT_TRANSFER_TYPE_INTERRUPT, 0x81),
        (usb.USB_ENDPOINT_TRANSFER_TYPE_BULK, 0x82),
        (usb.USB_ENDPOINT_TRANSFER_TYPE_BULK, 0x02),
    ):
        endpoint = mock.Mock()
        endpoint.getAttributes.return_value = attributes
        endpoint.getAddress.return_value = address
        endpoints.append(endpoint)
    setting.__iter__.side_effect = lambda: iter(endpoints)
    return setting


@pytest.mark.parametrize(
    ('sco_alternate', 'expected_alternate'),
    [
        (1, 1),
        (2, 2),
        # Largest max packet size, which isn't the last setting here.
        (0, 2),
    ],
)
def test_find_endpoints_returns_selected_sco_endpoints(
    sco_alternate: int, expected_alternate: int
) -> None:
    acl_interface = mock.MagicMock()
    acl_setting = _make_acl_setting()
    acl_interface.__iter__.side_effect = lambda: iter([acl_setting])
    sco_settings = {
        1: _make_sco_setting(1, 9),
        2: _make_sco_setting(2, 17),
        3: _make_sco_setting(3, 13),
    }
    sco_interface = mock.MagicMock()
    sco_interface.__iter__.side_effect = lambda: iter(
        [setting for setting, _ in sco_settings.values()]
    )
    configuration = mock.MagicMock()
    configuration.__iter__.side_effect = lambda: iter([acl_interface, sco_interface])
    device = mock.MagicMock()
    device.__iter__.side_effect = lambda: iter([configuration])

    endpoints = usb.find_endpoints(device, False, sco_alternate)

    assert endpoints is not None
    _, _, selected_setting, _, _, isochronous_in, _, isochronous_out = endpoints
    expected_setting, (expected_in, expected_out) = sco_settings[expected_alternate]
    assert selected_setting is expected_setting
    assert isochronous_in is expected_in
    assert isochronous_out is expected_out


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_usb_packet_sink_sco_alternate_setting_6() -> None:
    sink, iso_transfers, sent_packets = _make_sco_sink(63, sco_alternate_setting=6)
    # One codec frame (60 bytes) per HCI SCO packet, in a single USB frame.
    assert sink.sco_packet_data_size == 60
    sink.start()

    frames = [bytes([i]) * 60 for i in range(2)]
    for frame in frames:
        sink.on_packet(bytes([hci.HCI_SYNCHRONOUS_DATA_PACKET, 0x0A, 0x01, 60]) + frame)
    await asyncio.sleep(0.01)

    assert sent_packets == [bytes([0x0A, 0x01, 60]) + frame for frame in frames]
    for transfer in iso_transfers:
        for call in transfer.setIsochronous.call_args_list:
            assert call.kwargs['iso_transfer_length_list'] == [63]

    await sink.terminate()


def _make_dynamic_sco_transport(
    alternate_settings: Iterable[int],
) -> tuple[Any, dict[int, usb.ScoEndpoints]]:
    # The transport is returned as Any, as its source and sink are mocks.
    transport = usb.UsbTransport.__new__(usb.UsbTransport)
    transport.device = mock.Mock()
    transport.sco_interface = mock.Mock()
    transport.sco_interface.getNumber.return_value = 1
    transport.usb_source = mock.Mock()
    transport.usb_sink = mock.Mock()
    sco_settings = {
        alternate_setting: usb.ScoEndpoints(
            mock.Mock(name=f'in{alternate_setting}'),
            mock.Mock(name=f'out{alternate_setting}'),
        )
        for alternate_setting in alternate_settings
    }
    transport.enable_dynamic_sco_alternate_setting(sco_settings)
    return transport, sco_settings


def _sync_connection_complete(handle: int, air_mode: int) -> bytes:
    parameters = (
        bytes([hci.HCI_SUCCESS])
        + handle.to_bytes(2, 'little')
        + bytes(6)  # BD_ADDR
        + bytes([0x02, 0x0C, 0x06])  # Link_Type, Transmission_Interval, Window
        + (60).to_bytes(2, 'little')  # RX_Packet_Length
        + (60).to_bytes(2, 'little')  # TX_Packet_Length
        + bytes([air_mode])
    )
    return (
        bytes(
            [
                hci.HCI_EVENT_PACKET,
                hci.HCI_SYNCHRONOUS_CONNECTION_COMPLETE_EVENT,
                len(parameters),
            ]
        )
        + parameters
    )


def _disconnection_complete(handle: int) -> bytes:
    return (
        bytes([hci.HCI_EVENT_PACKET, hci.HCI_DISCONNECTION_COMPLETE_EVENT, 4, 0])
        + handle.to_bytes(2, 'little')
        + bytes([0x13])
    )


def _current_alternate_setting(transport: Any) -> int:
    return transport.device.setInterfaceAltSetting.call_args.args[1]


@pytest.mark.parametrize(
    ('alternate_settings', 'expected_alternate_setting'),
    [
        ((1, 2, 3, 4, 5, 6), 6),
        # Without alternate setting 6, fall back to alternate setting 1
        ((1, 2, 3, 4, 5), 1),
    ],
)
def test_dynamic_sco_alternate_setting_transparent(
    alternate_settings: tuple[int, ...], expected_alternate_setting: int
) -> None:
    transport, sco_settings = _make_dynamic_sco_transport(alternate_settings)
    # No SCO link: alternate setting 0
    assert _current_alternate_setting(transport) == 0
    transport.usb_source.start_sco.assert_not_called()

    transport.on_event_for_sco(
        _sync_connection_complete(0x010A, hci.CodecID.TRANSPARENT)
    )
    assert _current_alternate_setting(transport) == expected_alternate_setting
    endpoints = sco_settings[expected_alternate_setting]
    transport.usb_source.start_sco.assert_called_once_with(endpoints.isochronous_in)
    transport.usb_sink.configure_sco.assert_called_once_with(
        endpoints.isochronous_out, expected_alternate_setting
    )

    transport.on_event_for_sco(_disconnection_complete(0x010A))
    assert _current_alternate_setting(transport) == 0


def test_dynamic_sco_alternate_setting_cvsd() -> None:
    transport, _ = _make_dynamic_sco_transport((1, 2, 3, 4, 5, 6))

    # 16-bit samples (default): 2, 4 and 5 for 1, 2 and 3 links
    transport.on_event_for_sco(_sync_connection_complete(0x0101, 0x02))
    assert _current_alternate_setting(transport) == 2
    transport.on_event_for_sco(_sync_connection_complete(0x0102, 0x02))
    assert _current_alternate_setting(transport) == 4
    transport.on_event_for_sco(_disconnection_complete(0x0102))
    assert _current_alternate_setting(transport) == 2
    transport.on_event_for_sco(_disconnection_complete(0x0101))
    assert _current_alternate_setting(transport) == 0

    # 8-bit samples (Voice_Setting input sample size bit cleared): number of links
    transport.on_command_for_sco(
        bytes([hci.HCI_COMMAND_PACKET])
        + hci.HCI_WRITE_VOICE_SETTING_COMMAND.to_bytes(2, 'little')
        + bytes([2, 0x40, 0x00])
    )
    transport.on_event_for_sco(_sync_connection_complete(0x0101, 0x02))
    assert _current_alternate_setting(transport) == 1


@pytest.mark.asyncio
async def test_usb_packet_source_drops_empty_sco_packets() -> None:
    source = usb.UsbPacketSource(mock.Mock(), {}, None, None, None)
    source.queue_packet(hci.HCI_SYNCHRONOUS_DATA_PACKET, bytes([0x0A, 0x01, 0]))
    source.queue_packet(hci.HCI_SYNCHRONOUS_DATA_PACKET, bytes([0x0A, 0x01, 1, 0xAB]))
    await asyncio.sleep(0.01)
    assert source.queue.qsize() == 1
    assert source.queue.get_nowait() == bytes(
        [hci.HCI_SYNCHRONOUS_DATA_PACKET, 0x0A, 0x01, 1, 0xAB]
    )


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_usb_packet_sink_sco_unsupported_max_packet_size() -> None:
    # 3 * 1 - 3 = 0 bytes of data per packet: SCO data can't be sent.
    sink, iso_transfers, sent_packets = _make_sco_sink(1)
    assert sink.sco_packet_data_size == 0
    assert not sink.isochronous_out_transfers
    sink.start()

    # Must not loop forever.
    sink.on_packet(bytes([hci.HCI_SYNCHRONOUS_DATA_PACKET, 0x01, 0x01, 2, 0, 0]))
    await asyncio.sleep(0.01)
    assert not sent_packets
    for transfer in iso_transfers:
        transfer.setIsochronous.assert_not_called()

    await sink.terminate()


@pytest.mark.asyncio
async def test_usb_packet_sink_sco_cancelled_transfers_not_reused() -> None:
    sink, iso_transfers, _ = _make_sco_sink(17)
    sink.start()
    previous_transfer = iso_transfers[0]

    # The alternate setting changes: transfers of the previous setting are
    # cancelled, and their callbacks come after the new transfers are created.
    sink.stop_sco()
    new_transfers = [mock.Mock() for _ in range(usb.NUMBER_OF_SCO_OUT_TRANSFERS)]
    sink.device.getTransfer.side_effect = new_transfers
    sink.configure_sco(sink.isochronous_out, 2)

    previous_transfer.getStatus.return_value = usb.usb1.TRANSFER_CANCELLED
    sink.sco_transfer_callback(previous_transfer)
    previous_transfer.getStatus.return_value = usb.usb1.TRANSFER_COMPLETED
    sink.sco_transfer_callback(previous_transfer)
    await asyncio.sleep(0.01)

    free_transfers = []
    while not sink.free_isochronous_out_transfers.empty():
        free_transfers.append(sink.free_isochronous_out_transfers.get_nowait())
    assert free_transfers == new_transfers

    await sink.terminate()


@pytest.mark.asyncio
async def test_usb_packet_source_acl_ordering():
    source = usb.UsbPacketSource(
        mock.Mock(),
        {},
        mock.Mock(),
        mock.Mock(),
        None,
        intr_interval=0.05,
    )
    acl = b'\x00\x28\x02\x00\xaa\xbb'
    enc_event = b'\x08\x04\x00\x00\x08\x01'
    disconn_event = bytes(
        [hci.HCI_DISCONNECTION_COMPLETE_EVENT, 0x04, 0x00, 0x00, 0x08, 0x13]
    )

    # 1. Event arrives while ACL is deferred -> Event is queued before ACL.
    source.splitters[hci.HCI_ACL_DATA_PACKET].feed(acl)
    source.splitters[hci.HCI_EVENT_PACKET].feed(enc_event)
    await asyncio.sleep(0)
    assert source.queue.get_nowait() == bytes([hci.HCI_EVENT_PACKET]) + enc_event
    assert source.queue.get_nowait() == bytes([hci.HCI_ACL_DATA_PACKET]) + acl

    # 2. Disconnection Complete arrives while ACL is deferred -> ACL is flushed
    # immediately before the timer expires, ahead of Disconnection Complete.
    source.splitters[hci.HCI_ACL_DATA_PACKET].feed(acl)
    source.splitters[hci.HCI_EVENT_PACKET].feed(disconn_event)
    await asyncio.sleep(0)
    assert source.acl_flush_handle is None
    assert len(source.acl_queue) == 0
    assert source.queue.get_nowait() == bytes([hci.HCI_ACL_DATA_PACKET]) + acl
    assert source.queue.get_nowait() == bytes([hci.HCI_EVENT_PACKET]) + disconn_event

    # 3. Standalone ACL packet remains deferred after _enqueue_packet runs, and is
    # flushed only after intr_interval expires.
    source.splitters[hci.HCI_ACL_DATA_PACKET].feed(acl)
    await asyncio.sleep(0)
    assert source.queue.empty()
    assert len(source.acl_queue) == 1
    assert await asyncio.wait_for(source.queue.get(), timeout=1.0) == (
        bytes([hci.HCI_ACL_DATA_PACKET]) + acl
    )
    source.close()


@pytest.mark.asyncio
async def test_usb_packet_source_staggered_acl_deadlines():
    loop = asyncio.get_running_loop()
    real_time = loop.time
    offset = 0.0
    with mock.patch.object(loop, 'time', side_effect=lambda: real_time() + offset):
        source = usb.UsbPacketSource(
            mock.Mock(),
            {},
            mock.Mock(),
            mock.Mock(),
            None,
            intr_interval=0.5,
        )
        acl_1 = b'\x00\x28\x02\x00\x01\x01'
        acl_2 = b'\x00\x28\x02\x00\x02\x02'

        source.splitters[hci.HCI_ACL_DATA_PACKET].feed(acl_1)
        await asyncio.sleep(0)
        offset = 0.2
        source.splitters[hci.HCI_ACL_DATA_PACKET].feed(acl_2)
        await asyncio.sleep(0)
        assert len(source.acl_queue) == 2

        # Because loop.time is not frozen, wait_for times out properly before deadline.
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(source.queue.get(), timeout=0.01)

        # When acl_1's deadline (+0.5s) expires, acl_2 (+0.7s) remains deferred.
        offset = 0.5
        assert await asyncio.wait_for(source.queue.get(), timeout=0.1) == (
            bytes([hci.HCI_ACL_DATA_PACKET]) + acl_1
        )
        assert source.queue.empty()
        assert len(source.acl_queue) == 1

        offset = 0.7
        assert await asyncio.wait_for(source.queue.get(), timeout=0.1) == (
            bytes([hci.HCI_ACL_DATA_PACKET]) + acl_2
        )
        source.close()


@pytest.mark.asyncio
async def test_usb_packet_source_close_cancels_pending_timer():
    source = usb.UsbPacketSource(
        mock.Mock(),
        {},
        mock.Mock(),
        mock.Mock(),
        None,
        intr_interval=0.03,
    )
    acl = b'\x00\x28\x02\x00\xaa\xbb'

    # 1. _clear_acl_queue() directly cancels pending timer and clears acl_queue.
    source.splitters[hci.HCI_ACL_DATA_PACKET].feed(acl)
    await asyncio.sleep(0)
    assert source.acl_flush_handle is not None
    assert len(source.acl_queue) == 1
    source._clear_acl_queue()
    assert source.acl_flush_handle is None
    assert len(source.acl_queue) == 0

    # 2. on_transport_lost() cancels pending timer and clears acl_queue.
    source.splitters[hci.HCI_ACL_DATA_PACKET].feed(acl)
    await asyncio.sleep(0)
    assert source.acl_flush_handle is not None
    assert len(source.acl_queue) == 1
    source.on_transport_lost()
    assert source.acl_flush_handle is None
    assert len(source.acl_queue) == 0

    # 3. close() cancels pending timer and clears acl_queue.
    source.splitters[hci.HCI_ACL_DATA_PACKET].feed(acl)
    await asyncio.sleep(0)
    assert source.acl_flush_handle is not None
    assert len(source.acl_queue) == 1

    source.close()
    assert source.acl_flush_handle is None
    assert len(source.acl_queue) == 0

    await asyncio.sleep(0.04)
    assert source.queue.empty()


@pytest.mark.asyncio
async def test_usb_packet_source_zero_intr_interval_bypass():
    source = usb.UsbPacketSource(
        mock.Mock(),
        {},
        mock.Mock(),
        mock.Mock(),
        None,
        intr_interval=0,
    )
    acl = b'\x00\x28\x02\x00\xaa\xbb'

    source.splitters[hci.HCI_ACL_DATA_PACKET].feed(acl)
    await asyncio.sleep(0)
    assert source.acl_flush_handle is None
    assert len(source.acl_queue) == 0
    assert source.queue.get_nowait() == bytes([hci.HCI_ACL_DATA_PACKET]) + acl
    source.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('speed', 'b_interval', 'expected'),
    [
        # Intervals below DEFAULT_INTR_INTERVAL (4 ms) clamp to 4 ms floor
        (usb.usb1.SPEED_FULL, 1, usb.DEFAULT_INTR_INTERVAL),
        (usb.usb1.SPEED_HIGH, 4, usb.DEFAULT_INTR_INTERVAL),
        (usb.usb1.SPEED_HIGH, 1, usb.DEFAULT_INTR_INTERVAL),
        (usb.usb1.SPEED_SUPER, 4, usb.DEFAULT_INTR_INTERVAL),
        # Intervals above 4 ms are preserved
        (usb.usb1.SPEED_FULL, 6, 0.006),
        (usb.usb1.SPEED_LOW, 10, 0.010),
        (usb.usb1.SPEED_HIGH, 7, 0.008),
        (usb.usb1.SPEED_SUPER, 7, 0.008),
        # Invalid/zero bInterval falls back to DEFAULT_INTR_INTERVAL
        (usb.usb1.SPEED_FULL, 0, usb.DEFAULT_INTR_INTERVAL),
    ],
)
async def test_usb_packet_source_endpoint_interval_derivation(
    speed, b_interval, expected
):
    mock_device = mock.Mock()
    mock_device.getDevice.return_value.getDeviceSpeed.return_value = speed

    mock_interrupt_in = mock.Mock()
    mock_interrupt_in.getInterval.return_value = b_interval

    source = usb.UsbPacketSource(
        mock_device,
        {'vendor_id': usb.USB_VENDOR_ID_INTEL},
        mock_interrupt_in,
        mock.Mock(),
        None,
    )
    assert source.intr_interval == pytest.approx(expected)
    source.close()


@pytest.mark.asyncio
async def test_usb_packet_source_speed_super_plus_x2_missing(monkeypatch):
    monkeypatch.delattr(usb.usb1, 'SPEED_SUPER_PLUS_X2', raising=False)
    mock_device = mock.Mock()
    mock_device.getDevice.return_value.getDeviceSpeed.return_value = usb.usb1.SPEED_HIGH
    mock_interrupt_in = mock.Mock()
    mock_interrupt_in.getInterval.return_value = 7  # 8 ms at High-Speed

    source = usb.UsbPacketSource(
        mock_device,
        {'vendor_id': usb.USB_VENDOR_ID_INTEL},
        mock_interrupt_in,
        mock.Mock(),
        None,
    )
    assert source.intr_interval == pytest.approx(0.008)
    source.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('metadata', 'intr_interval', 'poll_sync', 'expected'),
    [
        # Non-Intel controller defaults to 0.0 (no ACL latency penalty)
        ({'vendor_id': 0x0A12, 'product_id': 0x0001}, None, None, 0.0),
        ({}, None, None, 0.0),
        # Intel controller enables poll-sync automatically by default (4 ms floor)
        (
            {'vendor_id': 0x8087, 'product_id': 0x0036},
            None,
            None,
            usb.DEFAULT_INTR_INTERVAL,
        ),
        # Explicit poll_sync=True enables deferral on non-Intel controller (4 ms floor)
        (
            {'vendor_id': 0x0A12, 'product_id': 0x0001},
            None,
            True,
            usb.DEFAULT_INTR_INTERVAL,
        ),
        # Explicit poll_sync=False disables deferral on Intel controller
        ({'vendor_id': 0x8087, 'product_id': 0x0036}, None, False, 0.0),
        # Explicit poll_sync=False takes precedence over intr_interval
        ({'vendor_id': 0x8087, 'product_id': 0x0036}, 0.005, False, 0.0),
        # Explicit intr_interval overrides endpoint interval (including < 4 ms)
        ({'vendor_id': 0x0A12, 'product_id': 0x0001}, 0.005, None, 0.005),
        ({'vendor_id': 0x8087, 'product_id': 0x0036}, 0.001, None, 0.001),
    ],
)
async def test_usb_packet_source_poll_sync_vendor_and_opt_in(
    metadata, intr_interval, poll_sync, expected
):
    mock_device = mock.Mock()
    mock_device.getDevice.return_value.getDeviceSpeed.return_value = usb.usb1.SPEED_HIGH
    mock_interrupt_in = mock.Mock()
    mock_interrupt_in.getInterval.return_value = (
        4  # 1 ms raw at High-Speed -> 4 ms floor
    )

    source = usb.UsbPacketSource(
        mock_device,
        metadata,
        mock_interrupt_in,
        mock.Mock(),
        None,
        intr_interval=intr_interval,
        poll_sync=poll_sync,
    )
    assert source.intr_interval == pytest.approx(expected)
    source.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('spec', 'kwargs', 'expected_poll_sync', 'expected_intr_interval'),
    [
        ('0', {}, None, None),
        ('0+poll_sync', {}, True, None),
        ('0+poll_sync=2', {}, True, 0.002),
        ('0+poll_sync=1.5', {}, True, 0.0015),
        ('0+nopoll_sync', {}, False, None),
        ('0+sco=0+poll_sync', {}, True, None),
        ('0+sco=0+poll_sync=2', {}, True, 0.002),
        ('0', {'poll_sync': False}, False, None),
        ('0+poll_sync=2', {'poll_sync': False}, False, 0.002),
        ('0+poll_sync=2', {'intr_interval': 0.003}, True, 0.003),
        ('0', {'poll_sync': True, 'intr_interval': 0.002}, True, 0.002),
    ],
)
async def test_open_usb_transport_poll_sync_plumbing(
    spec, kwargs, expected_poll_sync, expected_intr_interval
):
    device = mock.Mock()
    device.getDeviceClass.return_value = usb.USB_DEVICE_CLASS_WIRELESS_CONTROLLER
    device.getDeviceSubClass.return_value = usb.USB_DEVICE_SUBCLASS_RF_CONTROLLER
    device.getDeviceProtocol.return_value = (
        usb.USB_DEVICE_PROTOCOL_BLUETOOTH_PRIMARY_CONTROLLER
    )
    device.getVendorID.return_value = 0x0A12
    device.getProductID.return_value = 0x0001
    handle = mock.Mock()
    handle.getConfiguration.return_value = 1
    device.open.return_value = handle

    context = mock.Mock()
    context.getDeviceIterator.return_value = [device]

    acl_interface = mock.Mock()
    acl_interface.getNumber.return_value = 0
    acl_interface.getAlternateSetting.return_value = 0
    interrupt_in = mock.Mock()
    interrupt_in.getAddress.return_value = 0x81
    bulk_in = mock.Mock()
    bulk_in.getAddress.return_value = 0x82
    bulk_out = mock.Mock()
    bulk_out.getAddress.return_value = 0x02

    mock_source = mock.Mock()
    mock_sink = mock.Mock()
    mock_transport = mock.Mock()

    with (
        mock.patch.object(usb, 'load_libusb'),
        mock.patch.object(usb.usb1, 'USBContext', return_value=context),
        mock.patch.object(usb.usb1, 'hasCapability', return_value=False),
        mock.patch.object(
            usb,
            'find_endpoints',
            return_value=(
                1,
                acl_interface,
                None,
                interrupt_in,
                bulk_in,
                None,
                bulk_out,
                None,
            ),
        ),
        mock.patch.object(
            usb, 'UsbPacketSource', return_value=mock_source
        ) as source_cls,
        mock.patch.object(usb, 'UsbPacketSink', return_value=mock_sink),
        mock.patch.object(usb, 'UsbTransport', return_value=mock_transport),
    ):
        result = await usb.open_usb_transport(spec, **kwargs)

    assert result is mock_transport
    source_cls.assert_called_once_with(
        handle,
        {'vendor_id': 0x0A12, 'product_id': 0x0001},
        interrupt_in,
        bulk_in,
        None,
        intr_interval=expected_intr_interval,
        poll_sync=expected_poll_sync,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'spec',
    [
        '0+unknown',
        '0+foo=1',
        '0+poll_sync=0',
        '0+poll_sync=-2',
        '0+poll_sync=abc',
    ],
)
async def test_open_usb_transport_invalid_options(spec):
    context = mock.Mock()
    with (
        mock.patch.object(usb, 'load_libusb'),
        mock.patch.object(usb.usb1, 'USBContext', return_value=context),
        pytest.raises(ValueError),
    ):
        await usb.open_usb_transport(spec)
    context.close.assert_called_once()


def _make_bulk_in_transfer(payload: bytes) -> mock.Mock:
    transfer = mock.Mock()
    transfer.getUserData.return_value = hci.HCI_ACL_DATA_PACKET
    transfer.getStatus.return_value = usb.usb1.TRANSFER_COMPLETED
    transfer.getBuffer.return_value = payload
    transfer.getActualLength.return_value = len(payload)
    return transfer


@pytest.mark.asyncio
async def test_usb_packet_source_bulk_in_event_mode() -> None:
    # Enable poll_sync deferral (Intel VID 0x8087) to verify bulk IN events are
    # emitted immediately as HCI_EVENT_PACKET rather than deferred as ACL.
    source = usb.UsbPacketSource(
        mock.Mock(),
        {'vendor_id': 0x8087, 'product_id': 0x0036},
        None,
        None,
        None,
        intr_interval=1.0,
        poll_sync=True,
    )
    # 6-byte HCI_Command_Complete for HCI_Intel_Secure_Send (0xFC09); bytes 2-3
    # (0x1f, 0x09) would be misread as a 2335-byte ACL length by AclPacketSplitter.
    cmd_complete = bytes([0x0E, 0x04, 0x1F, 0x09, 0xFC, 0x00])

    source.set_bulk_in_event_mode(True)
    event_splitter = source.splitters[hci.HCI_ACL_DATA_PACKET]
    # Repeated calls with the same mode must be a no-op to preserve buffered bytes.
    source.set_bulk_in_event_mode(True)
    assert source.splitters[hci.HCI_ACL_DATA_PACKET] is event_splitter
    source.transfer_callback(_make_bulk_in_transfer(cmd_complete))
    await asyncio.sleep(0.01)

    assert source.queue.qsize() == 1
    assert source.queue.get_nowait() == bytes([hci.HCI_EVENT_PACKET]) + cmd_complete
    assert not source.acl_queue

    # Restoring ACL mode frames normal ACL packets again.
    source.set_bulk_in_event_mode(False)
    source.intr_interval = 0.0
    acl_payload = bytes([0x01, 0x00, 0x02, 0x00, 0xDE, 0xAD])
    source.transfer_callback(_make_bulk_in_transfer(acl_payload))
    await asyncio.sleep(0.01)

    assert source.queue.qsize() == 1
    assert source.queue.get_nowait() == bytes([hci.HCI_ACL_DATA_PACKET]) + acl_payload
    await source.terminate()


@pytest.mark.asyncio
@pytest.mark.parametrize('with_snooper', [False, True])
async def test_intel_load_firmware_toggles_bulk_in_event_mode(
    tmp_path, with_snooper: bool
) -> None:
    from bumble import host as bumble_host  # pylint: disable=import-outside-toplevel
    from bumble.drivers import intel  # pylint: disable=import-outside-toplevel
    from bumble.transport import common  # pylint: disable=import-outside-toplevel

    fw_file = tmp_path / 'ibt-0291-0291.sfi'
    fw_file.write_bytes(bytes(964))

    source = usb.UsbPacketSource(
        mock.Mock(),
        {'vendor_id': 0x8087, 'product_id': 0x0036},
        None,
        None,
        None,
        intr_interval=1.0,
        poll_sync=True,
    )
    events: list[bool] = []
    orig_set = source.set_bulk_in_event_mode

    def _spy_set(enabled: bool) -> None:
        if enabled != source.bulk_in_event_mode:
            events.append(enabled)
        orig_set(enabled)

    source.set_bulk_in_event_mode = _spy_set  # type: ignore[method-assign]

    mock_bulk_out = mock.Mock()
    mock_bulk_out.getAddress.return_value = 0x02
    sink = usb.UsbPacketSink(mock.Mock(), mock_bulk_out, isochronous_out=None)

    def _fake_put_nowait(item: bytes) -> None:
        opcode = int.from_bytes(item[1:3], 'little')
        if opcode == intel.HCI_INTEL_SECURE_SEND_COMMAND:
            resp = bytes([0x0E, 0x04, 0x1F, 0x09, 0xFC, 0x00])
            source.transfer_callback(_make_bulk_in_transfer(resp))
        elif opcode == intel.HCI_INTEL_RESET_COMMAND:
            # Boot complete vendor event (0x02).
            boot_evt = bytes([0xFF, 0x01, 0x02])
            source.queue_packet(hci.HCI_EVENT_PACKET, boot_evt)

    sink.packets.put_nowait = _fake_put_nowait  # type: ignore[method-assign]

    acl_interface = mock.Mock()
    acl_interface.getNumber.return_value = 0
    acl_interface.getAlternateSetting.return_value = 0
    with (
        mock.patch.object(source, 'start'),
        mock.patch.object(sink, 'start'),
        mock.patch.object(usb.threading, 'Thread'),
    ):
        usb_transport = usb.UsbTransport(
            mock.Mock(), mock.Mock(), acl_interface, None, source, sink
        )

    transport: common.Transport = usb_transport
    if with_snooper:
        transport = common.SnoopingTransport(usb_transport, mock.Mock())

    h = bumble_host.Host(
        controller_source=transport.source, controller_sink=transport.sink
    )
    assert not hasattr(h, 'hci_source')
    source.dequeue_task = asyncio.create_task(source.dequeue())
    driver = intel.Driver(h)

    device_info = {
        intel.ValueType.CURRENT_MODE_OF_OPERATION: intel.ModeOfOperation.BOOTLOADER,
        intel.ValueType.HARDWARE_INFO: intel.HardwareInfo(
            intel.HardwarePlatform.INTEL_37, intel.HardwareVariant.GALE_PEAK
        ),
        intel.ValueType.CNVI: 0x0291,
        intel.ValueType.CNVR: 0x0291,
        intel.ValueType.SECURE_BOOT_ENGINE_TYPE: intel.SecureBootEngineType.ECDSA,
    }

    orig_wait = driver.firmware_load_complete.wait

    async def _complete_wait() -> Literal[True]:
        # Firmware download complete vendor event (0x06) on bulk IN.
        dl_evt = bytes([0xFF, 0x01, 0x06])
        source.transfer_callback(_make_bulk_in_transfer(dl_evt))
        return await orig_wait()

    driver.firmware_load_complete.wait = _complete_wait  # type: ignore[method-assign]

    try:
        with (
            mock.patch.object(driver, 'read_device_info', return_value=device_info),
            mock.patch.object(intel, '_find_binary_path', return_value=fw_file),
            mock.patch.object(driver, 'load_ddc_if_any', new=mock.AsyncMock()),
        ):
            await asyncio.wait_for(driver.load_firmware(), timeout=2.0)

        assert events == [True, False]
        assert isinstance(
            source.splitters[hci.HCI_ACL_DATA_PACKET], usb.AclPacketSplitter
        )

        # Also verify HCI_Reset restores ACL framing after a Secure_Send.
        events.clear()
        secure_send = bytes([hci.HCI_COMMAND_PACKET, 0x09, 0xFC, 0x00])
        hci_reset = bytes([hci.HCI_COMMAND_PACKET, 0x03, 0x0C, 0x00])
        transport.sink.on_packet(secure_send)
        assert source.bulk_in_event_mode is True
        transport.sink.on_packet(hci_reset)
        assert source.bulk_in_event_mode is False
        assert events == [True, False]
        assert isinstance(
            source.splitters[hci.HCI_ACL_DATA_PACKET], usb.AclPacketSplitter
        )
    finally:
        await source.terminate()


def test_usb_transport_intel_command_hook_scoping() -> None:
    acl_interface = mock.Mock()
    acl_interface.getNumber.return_value = 0
    acl_interface.getAlternateSetting.return_value = 0

    # Non-Intel controller should not install the Intel command hook.
    non_intel_source = mock.Mock()
    non_intel_source.metadata = {'vendor_id': 0x0A12, 'product_id': 0x0001}
    non_intel_sink = mock.Mock()
    non_intel_sink.command_hook = None
    with mock.patch.object(usb.threading, 'Thread'):
        usb.UsbTransport(
            mock.Mock(),
            mock.Mock(),
            acl_interface,
            None,
            non_intel_source,
            non_intel_sink,
        )
    assert non_intel_sink.command_hook is None

    # Intel controller with dynamic SCO keeps both hooks dispatched.
    intel_source = mock.Mock()
    intel_source.metadata = {'vendor_id': 0x8087, 'product_id': 0x0036}
    intel_sink = mock.Mock()
    sco_interface = mock.Mock()
    sco_interface.getNumber.return_value = 1
    sco_interface.getAlternateSetting.return_value = 0
    with mock.patch.object(usb.threading, 'Thread'):
        transport = usb.UsbTransport(
            mock.Mock(),
            mock.Mock(),
            acl_interface,
            sco_interface,
            intel_source,
            intel_sink,
        )
    transport.enable_dynamic_sco_alternate_setting(
        {0: usb.ScoEndpoints(None, None), 1: usb.ScoEndpoints(mock.Mock(), mock.Mock())}
    )
    hook = intel_sink.command_hook
    assert hook is not None
    hook(bytes([hci.HCI_COMMAND_PACKET, 0x09, 0xFC, 0x00]))
    intel_source.set_bulk_in_event_mode.assert_called_once_with(True)
    hook(bytes(hci.HCI_Write_Voice_Setting_Command(voice_setting=0x0040)))
    assert transport.sco_16_bit_samples is False

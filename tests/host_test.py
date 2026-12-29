# Copyright 2021-2024 Google LLC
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
import gc
import logging
import unittest
import unittest.mock

import pytest

from bumble import controller, hci
from bumble.controller import Controller
from bumble.hci import (
    HCI_AclDataPacket,
    HCI_Command_Complete_Event,
    HCI_Command_Status_Event,
    HCI_CommandStatus,
    HCI_Disconnect_Command,
    HCI_Error,
    HCI_ErrorCode,
    HCI_Event,
    HCI_GenericReturnParameters,
    HCI_LE_Terminate_BIG_Command,
    HCI_Reset_Command,
    HCI_StatusReturnParameters,
)
from bumble.host import DataPacketQueue, Host
from bumble.transport.common import AsyncPipeSink, TransportSink

# -----------------------------------------------------------------------------
# Logging
# -----------------------------------------------------------------------------
logger = logging.getLogger(__name__)


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize(
    'supported_commands, max_lmp_features_page_number',
    [
        (controller.Controller.supported_commands, 0),
        (
            # All commands
            set(hci.HCI_Command.command_names.keys()),
            # 3 pages of LMP features
            2,
        ),
    ],
)
async def test_reset(supported_commands: set[int], max_lmp_features_page_number: int):
    controller = Controller('C')
    controller.supported_commands = supported_commands
    controller.lmp_features_max_page_number = max_lmp_features_page_number
    host = Host(controller, AsyncPipeSink(controller))

    await host.reset()

    assert host.local_lmp_features == (
        controller.lmp_features & ~(1 << (64 * max_lmp_features_page_number + 1))
    )


@pytest.mark.asyncio
async def test_reset_enables_number_of_completed_packets_event() -> None:
    controller = Controller('C')
    controller.total_num_le_acl_data_packets = 3
    host = Host(controller, AsyncPipeSink(controller))

    await host.reset()

    completed_packets_event_bit = 1 << (hci.HCI_NUMBER_OF_COMPLETED_PACKETS_EVENT - 1)
    assert controller.event_mask & completed_packets_event_bit
    assert host.le_acl_packet_queue is not None
    assert host.le_acl_packet_queue.max_in_flight == 3


# -----------------------------------------------------------------------------
def test_data_packet_queue():
    controller = unittest.mock.Mock()
    queue = DataPacketQueue(10, 2, controller.send)
    assert queue.queued == 0
    assert queue.completed == 0
    packet = HCI_AclDataPacket(
        connection_handle=123, pb_flag=0, bc_flag=0, data_total_length=0, data=b''
    )

    queue.enqueue(packet, packet.connection_handle)
    assert queue.queued == 1
    assert queue.completed == 0
    assert controller.send.call_count == 1

    queue.enqueue(packet, packet.connection_handle)
    assert queue.queued == 2
    assert queue.completed == 0
    assert controller.send.call_count == 2

    queue.enqueue(packet, packet.connection_handle)
    assert queue.queued == 3
    assert queue.completed == 0
    assert controller.send.call_count == 2

    queue.on_packets_completed(1, 8000)
    assert queue.queued == 3
    assert queue.completed == 0
    assert controller.send.call_count == 2

    queue.on_packets_completed(1, 123)
    assert queue.queued == 3
    assert queue.completed == 1
    assert controller.send.call_count == 3

    queue.enqueue(packet, packet.connection_handle)
    assert queue.queued == 4
    assert queue.completed == 1
    assert controller.send.call_count == 3

    queue.on_packets_completed(2, 123)
    assert queue.queued == 4
    assert queue.completed == 3
    assert controller.send.call_count == 4

    queue.on_packets_completed(1, 123)
    assert queue.queued == 4
    assert queue.completed == 4
    assert controller.send.call_count == 4

    queue.enqueue(packet, 123)
    queue.enqueue(packet, 123)
    queue.enqueue(packet, 123)
    queue.enqueue(packet, 124)
    queue.enqueue(packet, 124)
    queue.enqueue(packet, 124)
    queue.on_packets_completed(1, 123)
    assert queue.queued == 10
    assert queue.completed == 5
    queue.flush(123)
    queue.flush(124)
    assert queue.queued == 10
    assert queue.completed == 10

    queue.enqueue(packet, 123)
    queue.on_packets_completed(1, 124)
    assert queue.queued == 11
    assert queue.completed == 10
    queue.on_packets_completed(1000, 123)
    assert queue.queued == 11
    assert queue.completed == 11

    drain_listener = unittest.mock.Mock()
    queue.on('flow', drain_listener.on_flow)
    queue.enqueue(packet, 123)
    assert drain_listener.on_flow.call_count == 0
    queue.on_packets_completed(1, 123)
    assert drain_listener.on_flow.call_count == 1
    queue.enqueue(packet, 123)
    queue.enqueue(packet, 123)
    queue.enqueue(packet, 123)
    queue.flush(123)
    assert drain_listener.on_flow.call_count == 1
    assert queue.queued == 15
    assert queue.completed == 15


# -----------------------------------------------------------------------------
class Source:
    terminated: asyncio.Future[None]
    sink: TransportSink

    def set_packet_sink(self, sink: TransportSink) -> None:
        self.sink = sink


class Sink:
    response: HCI_Event | None

    def __init__(self, source: Source, response: HCI_Event | None) -> None:
        self.source = source
        self.response = response

    def on_packet(self, packet: bytes) -> None:
        if self.response is not None:
            self.source.sink.on_packet(bytes(self.response))


@pytest.mark.asyncio
async def test_send_sync_command() -> None:
    source = Source()
    sink = Sink(
        source,
        HCI_Command_Complete_Event(
            1,
            HCI_Reset_Command.op_code,
            HCI_StatusReturnParameters(status=HCI_ErrorCode.SUCCESS),
        ),
    )

    host = Host(source, sink)
    host.ready = True

    # Sync command with success
    response1 = await host.send_sync_command(HCI_Reset_Command())
    assert response1.status == HCI_ErrorCode.SUCCESS

    # Sync command with error status should raise
    error_response = HCI_Command_Complete_Event(
        1,
        HCI_Reset_Command.op_code,
        HCI_StatusReturnParameters(status=HCI_ErrorCode.COMMAND_DISALLOWED_ERROR),
    )
    sink.response = error_response
    with pytest.raises(HCI_Error) as excinfo:
        await host.send_sync_command(HCI_Reset_Command())

    assert excinfo.value.error_code == error_response.return_parameters.status

    # Sync command with raw result
    response2 = await host.send_sync_command_raw(HCI_Reset_Command())
    assert response2.return_parameters.status == HCI_ErrorCode.COMMAND_DISALLOWED_ERROR

    # Sync command with a command that's not an HCI_SyncCommand
    # (here, for convenience, we use an HCI_AsyncCommand instance)
    command = HCI_Disconnect_Command(connection_handle=0x1234, reason=0x13)
    sink.response = HCI_Command_Complete_Event(
        1,
        command.op_code,
        HCI_GenericReturnParameters(data=bytes.fromhex("00112233")),
    )
    response3 = await host.send_sync_command_raw(command)  # type: ignore
    assert isinstance(response3.return_parameters, HCI_GenericReturnParameters)


@pytest.mark.asyncio
async def test_send_sync_command_timeout() -> None:
    source = Source()
    sink = Sink(source, None)

    host = Host(source, sink)
    host.ready = True

    with pytest.raises(asyncio.TimeoutError):
        await host.send_sync_command(HCI_Reset_Command(), response_timeout=0.01)

    # The sending semaphore should have been released, so this should not block
    # indefinitely
    with pytest.raises(asyncio.TimeoutError):
        await host.send_sync_command(hci.HCI_Reset_Command(), response_timeout=0.01)


@pytest.mark.asyncio
async def test_response_to_other_command_is_ignored() -> None:
    source = Source()
    host = Host(source, Sink(source, None))
    host.ready = True

    command = asyncio.create_task(host.send_sync_command(HCI_Reset_Command()))
    await asyncio.sleep(0)

    # Late response to an earlier command
    source.sink.on_packet(
        bytes(
            HCI_Command_Complete_Event(
                1,
                hci.HCI_SET_EVENT_MASK_COMMAND,
                HCI_StatusReturnParameters(status=HCI_ErrorCode.SUCCESS),
            )
        )
    )
    await asyncio.wait([command], timeout=0.01)
    assert not command.done()

    source.sink.on_packet(
        bytes(
            HCI_Command_Complete_Event(
                1,
                HCI_Reset_Command.op_code,
                HCI_StatusReturnParameters(status=HCI_ErrorCode.SUCCESS),
            )
        )
    )
    assert (await command).status == HCI_ErrorCode.SUCCESS


@pytest.mark.asyncio
async def test_send_command_cancelled_preserves_flow_control() -> None:
    source = Source()
    sent_commands: list[hci.HCI_Command] = []
    packet_sent = asyncio.Event()

    class RecordingSink:
        def on_packet(self, packet: bytes) -> None:
            parsed = hci.HCI_Packet.from_bytes(packet)
            assert isinstance(parsed, hci.HCI_Command)
            sent_commands.append(parsed)
            packet_sent.set()

    host = Host(source, RecordingSink())
    host.ready = True

    first_command = hci.HCI_Set_Event_Mask_Command(event_mask=bytes(8))
    queued_command = hci.HCI_LE_Set_Event_Mask_Command(le_event_mask=bytes(8))
    next_command = HCI_Reset_Command()

    # Wait until the first command is actually sent on the wire.
    first_task = asyncio.create_task(host.send_sync_command(first_command))
    await asyncio.wait_for(packet_sent.wait(), timeout=1.0)
    packet_sent.clear()
    assert [cmd.op_code for cmd in sent_commands] == [first_command.op_code]

    # Queue a second command behind it, then cancel it before it is sent.
    queued_task = asyncio.create_task(host.send_sync_command(queued_command))
    await asyncio.sleep(0)
    assert len(sent_commands) == 1
    queued_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await queued_task

    # Cancel the already-sent command before its Command Complete arrives.
    first_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first_task

    # A subsequent command must wait until the controller completes the first command.
    next_task = asyncio.create_task(host.send_sync_command(next_command))
    await asyncio.wait([next_task], timeout=0.02)
    assert [cmd.op_code for cmd in sent_commands] == [first_command.op_code]
    assert not next_task.done()

    # Complete the first command; the cancelled queued command must not be sent,
    # and the subsequent command should now be sent.
    source.sink.on_packet(
        bytes(
            HCI_Command_Complete_Event(
                1,
                first_command.op_code,
                HCI_StatusReturnParameters(status=HCI_ErrorCode.SUCCESS),
            )
        )
    )
    await asyncio.wait_for(packet_sent.wait(), timeout=1.0)
    assert [cmd.op_code for cmd in sent_commands] == [
        first_command.op_code,
        next_command.op_code,
    ]

    source.sink.on_packet(
        bytes(
            HCI_Command_Complete_Event(
                1,
                next_command.op_code,
                HCI_StatusReturnParameters(status=HCI_ErrorCode.SUCCESS),
            )
        )
    )
    assert (await asyncio.wait_for(next_task, timeout=1.0)).status == (
        HCI_ErrorCode.SUCCESS
    )


@pytest.mark.asyncio
async def test_send_command_cancelled_then_reset() -> None:
    controller = Controller('C')
    host = Host(controller, AsyncPipeSink(controller))
    await host.reset()

    # Delay delivery of the in-flight command's Command Complete until after
    # host.reset() has started.
    command = hci.HCI_Set_Event_Mask_Command(event_mask=bytes(8))
    sent_event = asyncio.Event()

    def hold_response(_command):
        sent_event.set()
        return None

    with unittest.mock.patch.object(
        controller, 'on_hci_set_event_mask_command', side_effect=hold_response
    ):
        task = asyncio.create_task(host.send_sync_command(command))
        await asyncio.wait_for(sent_event.wait(), timeout=1.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    reset_task = asyncio.create_task(host.reset())
    await asyncio.sleep(0)
    await asyncio.sleep(0)

    # Controller finishes the cancelled command; Host.reset() must still accept
    # this Command Complete while flushing instead of dropping it.
    controller.send_hci_packet(
        HCI_Command_Complete_Event(
            1,
            command.op_code,
            HCI_StatusReturnParameters(status=HCI_ErrorCode.SUCCESS),
        )
    )
    await asyncio.wait_for(reset_task, timeout=1.0)

    # Also verify recovery when response_timeout is None and the controller never
    # responds to the cancelled command.
    sent_event.clear()
    with unittest.mock.patch.object(host, 'DEFAULT_ABANDONED_COMMAND_TIMEOUT', 0.05):
        with unittest.mock.patch.object(
            controller, 'on_hci_set_event_mask_command', side_effect=hold_response
        ):
            task2 = asyncio.create_task(host.send_sync_command(command))
            await asyncio.wait_for(sent_event.wait(), timeout=1.0)
            task2.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task2
        await asyncio.wait_for(host.reset(), timeout=1.0)


@pytest.mark.asyncio
async def test_send_command_cancelled_no_unhandled_exception() -> None:
    loop = asyncio.get_running_loop()
    unhandled: list[dict] = []
    previous_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _loop, context: unhandled.append(context))
    try:
        # Case 1: Controller never responds and response_timeout expires.
        source = Source()
        host = Host(source, Sink(source, None))
        host.ready = True
        task = asyncio.create_task(
            host.send_sync_command(
                hci.HCI_Set_Event_Mask_Command(event_mask=bytes(8)),
                response_timeout=0.02,
            )
        )
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.05)
        gc.collect()
        assert not unhandled

        # Semaphore is released after the bounded timeout expires.
        sink = Sink(
            source,
            HCI_Command_Complete_Event(
                1,
                HCI_Reset_Command.op_code,
                HCI_StatusReturnParameters(status=HCI_ErrorCode.SUCCESS),
            ),
        )
        host.set_packet_sink(sink)
        assert (
            await asyncio.wait_for(host.send_sync_command(HCI_Reset_Command()), 1.0)
        ).status == HCI_ErrorCode.SUCCESS

        # Case 2: Transport is lost while the abandoned command is in flight.
        host.set_packet_sink(Sink(source, None))
        task2 = asyncio.create_task(
            host.send_sync_command(hci.HCI_Set_Event_Mask_Command(event_mask=bytes(8)))
        )
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        task2.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task2
        host.on_transport_lost()
        await asyncio.sleep(0)
        gc.collect()
        assert not unhandled
    finally:
        loop.set_exception_handler(previous_handler)


@pytest.mark.asyncio
async def test_send_command_resumes_before_flush() -> None:
    source = Source()
    packet_sent = asyncio.Event()

    class RecordingSink:
        def on_packet(self, _packet: bytes) -> None:
            packet_sent.set()

    host = Host(source, RecordingSink())
    host.ready = True

    command = hci.HCI_Set_Event_Mask_Command(event_mask=bytes(8))
    saw_flush = False

    async def caller() -> None:
        nonlocal saw_flush
        await host.send_sync_command(command)
        host.on('flush', lambda: _mark_flush())

    def _mark_flush() -> None:
        nonlocal saw_flush
        saw_flush = True

    caller_task = asyncio.create_task(caller())
    await asyncio.wait_for(packet_sent.wait(), timeout=1.0)

    # Flush queued behind the in-flight command must run after the caller resumes
    # from send_sync_command and arms its flush listener.
    flush_task = asyncio.create_task(host.flush())
    await asyncio.sleep(0)

    source.sink.on_packet(
        bytes(
            HCI_Command_Complete_Event(
                1,
                command.op_code,
                HCI_StatusReturnParameters(status=HCI_ErrorCode.SUCCESS),
            )
        )
    )
    await asyncio.wait_for(asyncio.gather(caller_task, flush_task), timeout=1.0)
    assert saw_flush


@pytest.mark.asyncio
async def test_send_command_zero_credits_then_flow_control_event() -> None:
    # Command Complete with Num_HCI_Command_Packets=0 followed in the same
    # loop tick by an opcode-0 Command Complete with Num=1 (Vol 4 Part E 4.4).
    source = Source()
    sent_commands: list[hci.HCI_Command] = []
    packet_sent = asyncio.Event()

    class RecordingSink:
        def on_packet(self, packet: bytes) -> None:
            parsed = hci.HCI_Packet.from_bytes(packet)
            assert isinstance(parsed, hci.HCI_Command)
            sent_commands.append(parsed)
            packet_sent.set()

    host = Host(source, RecordingSink())
    host.ready = True

    cmd_a = hci.HCI_Set_Event_Mask_Command(event_mask=bytes(8))
    cmd_b = HCI_Reset_Command()

    task_a = asyncio.create_task(host.send_sync_command(cmd_a))
    await asyncio.wait_for(packet_sent.wait(), timeout=1.0)
    packet_sent.clear()

    task_b = asyncio.create_task(host.send_sync_command(cmd_b))
    await asyncio.sleep(0)

    # Deliver Num=0 Command Complete for A and opcode-0 Num=1 in the same tick.
    source.sink.on_packet(
        bytes(
            HCI_Command_Complete_Event(
                0,
                cmd_a.op_code,
                HCI_StatusReturnParameters(status=HCI_ErrorCode.SUCCESS),
            )
        )
    )
    source.sink.on_packet(
        bytes(HCI_Command_Complete_Event(1, 0, HCI_GenericReturnParameters(b'')))
    )

    await asyncio.wait_for(packet_sent.wait(), timeout=1.0)
    assert [cmd.op_code for cmd in sent_commands] == [cmd_a.op_code, cmd_b.op_code]

    source.sink.on_packet(
        bytes(
            HCI_Command_Complete_Event(
                1,
                cmd_b.op_code,
                HCI_StatusReturnParameters(status=HCI_ErrorCode.SUCCESS),
            )
        )
    )
    res_a, res_b = await asyncio.wait_for(asyncio.gather(task_a, task_b), timeout=1.0)
    assert res_a.status == HCI_ErrorCode.SUCCESS
    assert res_b.status == HCI_ErrorCode.SUCCESS
    assert not host.command_semaphore.locked()


@pytest.mark.asyncio
async def test_reset_with_command_queued_behind_flush() -> None:
    # A command queued behind Host.reset()'s flush() must still receive its
    # Command Complete even after self.ready is False.
    controller = Controller('C')
    host = Host(controller, AsyncPipeSink(controller))
    await host.reset()

    cmd_a = hci.HCI_Set_Event_Mask_Command(event_mask=bytes(8))
    cmd_b = hci.HCI_LE_Set_Event_Mask_Command(le_event_mask=bytes(8))
    sent_a = asyncio.Event()

    def hold_a(_command):
        sent_a.set()
        return None

    with unittest.mock.patch.object(
        controller, 'on_hci_set_event_mask_command', side_effect=hold_a
    ):
        task_a = asyncio.create_task(host.send_sync_command(cmd_a))
        await asyncio.wait_for(sent_a.wait(), timeout=1.0)

        reset_task = asyncio.create_task(host.reset())
        await asyncio.sleep(0)
        task_b = asyncio.create_task(host.send_sync_command(cmd_b))
        await asyncio.sleep(0)

    controller.send_hci_packet(
        HCI_Command_Complete_Event(
            1,
            cmd_a.op_code,
            HCI_StatusReturnParameters(status=HCI_ErrorCode.SUCCESS),
        )
    )
    await asyncio.wait_for(asyncio.gather(task_a, task_b, reset_task), timeout=1.0)


@pytest.mark.asyncio
async def test_abandoned_command_keeps_remaining_timeout() -> None:
    # Cancelling a command shortly before response_timeout must keep the
    # remaining timeout budget rather than starting a fresh full window.
    source = Source()
    host = Host(source, Sink(source, None))
    host.ready = True

    cmd = hci.HCI_Set_Event_Mask_Command(event_mask=bytes(8))
    task = asyncio.create_task(host.send_sync_command(cmd, response_timeout=0.08))
    await asyncio.sleep(0.06)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    # Only ~0.02s remains; waiting 0.05s must see the slot released.
    await asyncio.sleep(0.05)
    assert not host.command_semaphore.locked()


@pytest.mark.asyncio
async def test_send_command_cancelled_same_tick_as_zero_credit_response() -> None:
    # Cancelling in the same tick as a Num_HCI_Command_Packets=0 response must
    # not release a credit that the controller did not grant.
    source = Source()
    packet_sent = asyncio.Event()

    class RecordingSink:
        def on_packet(self, _packet: bytes) -> None:
            packet_sent.set()

    host = Host(source, RecordingSink())
    host.ready = True

    cmd = hci.HCI_Set_Event_Mask_Command(event_mask=bytes(8))
    task = asyncio.create_task(host.send_sync_command(cmd))
    await asyncio.wait_for(packet_sent.wait(), timeout=1.0)

    source.sink.on_packet(
        bytes(
            HCI_Command_Complete_Event(
                0,
                cmd.op_code,
                HCI_StatusReturnParameters(status=HCI_ErrorCode.SUCCESS),
            )
        )
    )
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert host.command_semaphore.locked()
    # Granting credit via opcode-0 Command Complete unlocks the semaphore.
    source.sink.on_packet(
        bytes(HCI_Command_Complete_Event(1, 0, HCI_GenericReturnParameters(b'')))
    )
    assert not host.command_semaphore.locked()


@pytest.mark.asyncio
async def test_send_async_command() -> None:
    source = Source()
    sink = Sink(
        source,
        HCI_Command_Status_Event(
            HCI_CommandStatus.PENDING,
            1,
            HCI_LE_Terminate_BIG_Command.op_code,
        ),
    )

    host = Host(source, sink)
    host.ready = True

    # Normal pending status
    response = await host.send_async_command(
        HCI_LE_Terminate_BIG_Command(big_handle=0, reason=0)
    )
    assert response == HCI_CommandStatus.PENDING

    # Unknown HCI command result returned as a Command Status
    sink.response = HCI_Command_Status_Event(
        HCI_ErrorCode.UNKNOWN_HCI_COMMAND_ERROR,
        1,
        HCI_LE_Terminate_BIG_Command.op_code,
    )
    response = await host.send_async_command(
        HCI_LE_Terminate_BIG_Command(big_handle=0, reason=0), check_status=False
    )
    assert response == HCI_ErrorCode.UNKNOWN_HCI_COMMAND_ERROR

    # Unknown HCI command result returned as a Command Complete
    sink.response = HCI_Command_Complete_Event(
        1,
        HCI_LE_Terminate_BIG_Command.op_code,
        HCI_StatusReturnParameters(HCI_ErrorCode.UNKNOWN_HCI_COMMAND_ERROR),
    )
    response = await host.send_async_command(
        HCI_LE_Terminate_BIG_Command(big_handle=0, reason=0), check_status=False
    )
    assert response == HCI_ErrorCode.UNKNOWN_HCI_COMMAND_ERROR


# -----------------------------------------------------------------------------
@pytest.mark.parametrize(
    'iso_packet',
    [
        # Complete SDU, no Time_Stamp.
        hci.HCI_IsoDataPacket(
            connection_handle=0x60,
            data_total_length=4 + 240,
            iso_sdu_fragment=bytes(range(240)),
            pb_flag=0b10,
            packet_sequence_number=7,
            iso_sdu_length=240,
            packet_status_flag=0,
        ),
        # Empty SDU reported as lost data, no Time_Stamp.
        hci.HCI_IsoDataPacket(
            connection_handle=0x60,
            data_total_length=4,
            iso_sdu_fragment=b'',
            pb_flag=0b10,
            packet_sequence_number=8,
            iso_sdu_length=0,
            packet_status_flag=1,
        ),
        # Complete SDU, with Time_Stamp.
        hci.HCI_IsoDataPacket(
            connection_handle=0x60,
            data_total_length=8 + 120,
            iso_sdu_fragment=bytes(120),
            pb_flag=0b10,
            time_stamp=0x12345678,
            packet_sequence_number=9,
            iso_sdu_length=120,
            packet_status_flag=0,
        ),
        # First fragment of a fragmented SDU.
        hci.HCI_IsoDataPacket(
            connection_handle=0x60,
            data_total_length=4 + 120,
            iso_sdu_fragment=bytes([1] * 120),
            pb_flag=0b00,
            packet_sequence_number=10,
            iso_sdu_length=240,
            packet_status_flag=0,
        ),
        # Last fragment of a fragmented SDU (no SDU header).
        hci.HCI_IsoDataPacket(
            connection_handle=0x60,
            data_total_length=120,
            iso_sdu_fragment=bytes([2] * 120),
            pb_flag=0b11,
        ),
    ],
)
def test_iso_data_wrapped_in_acl_packet(iso_packet: hci.HCI_IsoDataPacket) -> None:
    host = Host()
    host.cis_links[0x60] = unittest.mock.MagicMock()
    received: list[hci.HCI_IsoDataPacket] = []
    host.on('iso_packet', lambda _handle, packet: received.append(packet))

    # Controllers sending ISO data over the USB Bulk endpoint deliver it as ACL data.
    raw_iso_packet = bytes(iso_packet)
    host.on_hci_acl_data_packet(
        HCI_AclDataPacket.from_bytes(
            bytes([hci.HCI_ACL_DATA_PACKET]) + raw_iso_packet[1:]
        )
    )

    assert len(received) == 1
    assert bytes(received[0]) == raw_iso_packet
    assert received[0].pb_flag == iso_packet.pb_flag
    assert received[0].time_stamp == iso_packet.time_stamp
    assert received[0].iso_sdu_length == iso_packet.iso_sdu_length
    assert received[0].iso_sdu_fragment == iso_packet.iso_sdu_fragment

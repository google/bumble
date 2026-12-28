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
from types import SimpleNamespace
from typing import cast

import pytest

from bumble import core
from bumble.rfcomm import (
    DLC,
    Multiplexer,
    RFCOMM_PSM,
    Client,
    RFCOMM_Frame,
    Server,
    find_rfcomm_channel_with_uuid,
    find_rfcomm_channels,
    make_service_sdp_records,
)
from bumble.testing import test_utils

_TIMEOUT = 0.1


# -----------------------------------------------------------------------------
def basic_frame_check(x):
    serialized = bytes(x)
    if len(serialized) < 500:
        print('Original:', x)
        print('Serialized:', serialized.hex())
    parsed = RFCOMM_Frame.from_bytes(serialized)
    if len(serialized) < 500:
        print('Parsed:', parsed)
    parsed_bytes = bytes(parsed)
    if len(serialized) < 500:
        print('Parsed Bytes:', parsed_bytes.hex())
    assert parsed_bytes == serialized
    x_str = str(x)
    parsed_str = str(parsed)
    assert x_str == parsed_str


# -----------------------------------------------------------------------------
def test_frames():
    data = bytes.fromhex('033f011c')
    frame = RFCOMM_Frame.from_bytes(data)
    basic_frame_check(frame)


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize('data', [b'', ''])
async def test_empty_write_does_not_block_drain(data: bytes | str) -> None:
    multiplexer = cast(
        Multiplexer,
        SimpleNamespace(
            role=Multiplexer.Role.INITIATOR,
            l2cap_channel=SimpleNamespace(peer_mtu=100),
        ),
    )
    dlc = DLC(
        multiplexer,
        dlci=2,
        tx_max_frame_size=100,
        tx_initial_credits=0,
        rx_max_frame_size=100,
        rx_initial_credits=7,
    )
    # Model a DLC after its initial receive credits have been replenished.
    dlc.rx_credits = dlc.rx_max_credits

    dlc.write(data)

    assert dlc.drained.is_set()
    await dlc.drain()


# -----------------------------------------------------------------------------
def test_empty_write_preserves_pending_drain() -> None:
    multiplexer = cast(
        Multiplexer,
        SimpleNamespace(
            role=Multiplexer.Role.INITIATOR,
            l2cap_channel=SimpleNamespace(peer_mtu=100),
        ),
    )
    dlc = DLC(
        multiplexer,
        dlci=2,
        tx_max_frame_size=100,
        tx_initial_credits=0,
        rx_max_frame_size=100,
        rx_initial_credits=7,
    )
    dlc.rx_credits = dlc.rx_max_credits
    dlc.write(b'pending')

    dlc.write(b'')

    assert dlc.tx_buffer == b'pending'
    assert not dlc.drained.is_set()


# -----------------------------------------------------------------------------
def _make_send_recording_dlc(
    mtu: int, tx_initial_credits: int
) -> tuple[DLC, list[tuple[bytes, int]]]:
    multiplexer = cast(
        Multiplexer,
        SimpleNamespace(
            role=Multiplexer.Role.INITIATOR,
            l2cap_channel=SimpleNamespace(peer_mtu=mtu + 5),
        ),
    )
    dlc = DLC(
        multiplexer,
        dlci=2,
        tx_max_frame_size=mtu,
        tx_initial_credits=tx_initial_credits,
        rx_max_frame_size=mtu,
        rx_initial_credits=7,
    )
    assert dlc.mtu == mtu
    frames: list[tuple[bytes, int]] = []
    dlc.send_frame = lambda frame: frames.append(  # type: ignore[method-assign]
        (bytes(frame.information), frame.p_f)
    )
    return dlc, frames


# -----------------------------------------------------------------------------
def test_writes_are_sent_in_order_across_credit_grants() -> None:
    dlc, frames = _make_send_recording_dlc(mtu=100, tx_initial_credits=0)
    dlc.rx_credits = dlc.rx_max_credits
    data = bytes(range(256)) * 20

    # Several writes queue up while there are no credits, then credits trickle in.
    for start in range(0, len(data), 700):
        dlc.write(data[start : start + 700])
    assert not frames
    for _ in range(len(data)):
        if dlc.drained.is_set():
            break
        dlc.tx_credits += 3
        dlc.process_tx()

    assert b''.join(information for information, _ in frames) == data
    assert [len(information) for information, _ in frames] == [100] * 51 + [20]
    assert all(p_f == 0 for _, p_f in frames)
    assert dlc.tx_buffer == b''


# -----------------------------------------------------------------------------
def test_rx_credits_are_sent_with_the_next_data_frame() -> None:
    dlc, frames = _make_send_recording_dlc(mtu=10, tx_initial_credits=2)
    dlc.rx_credits = 0
    rx_credits_needed = dlc.rx_max_credits

    dlc.write(b'0123456789abcdefghijklmnopq')

    assert frames == [
        (bytes([rx_credits_needed]) + b'012345678', 1),
        (b'9abcdefghi', 0),
    ]
    assert dlc.tx_buffer == b'jklmnopq'
    assert not dlc.drained.is_set()


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_connection_and_disconnection() -> None:
    devices = test_utils.TwoDevices()
    await devices.setup_connection()

    accept_future: asyncio.Future[DLC] = asyncio.get_running_loop().create_future()
    channel = Server(devices[0]).listen(acceptor=accept_future.set_result)

    assert devices.connections[1]
    multiplexer = await Client(devices.connections[1]).start()
    dlcs = await asyncio.gather(accept_future, multiplexer.open_dlc(channel))

    queues: list[asyncio.Queue] = [asyncio.Queue(), asyncio.Queue()]
    for dlc, queue in zip(dlcs, queues):
        dlc.sink = queue.put_nowait

    dlcs[0].write(b'The quick brown fox jumps over the lazy dog')
    assert await queues[1].get() == b'The quick brown fox jumps over the lazy dog'

    dlcs[1].write(b'Lorem ipsum dolor sit amet')
    assert await queues[0].get() == b'Lorem ipsum dolor sit amet'

    closed = asyncio.Event()
    dlcs[1].on('close', closed.set)
    await dlcs[1].disconnect()
    await closed.wait()


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize('closers', ((0,), (1,), (0, 1)))
async def test_disconnection_closes_both_sides(closers: tuple[int, ...]) -> None:
    devices = await test_utils.TwoDevices.create_with_connection()

    accepted: asyncio.Queue[DLC] = asyncio.Queue()
    channel = Server(devices[0]).listen(acceptor=accepted.put_nowait)

    assert devices.connections[1]
    multiplexer = await Client(devices.connections[1]).start()
    initiator = await multiplexer.open_dlc(channel)
    dlcs = (await accepted.get(), initiator)

    # Both sides should be closed once, no matter which one disconnects
    close_events: list[int] = []
    for i, dlc in enumerate(dlcs):
        dlc.on(dlc.EVENT_CLOSE, lambda i=i: close_events.append(i))
    await asyncio.wait_for(
        asyncio.gather(*(dlcs[closer].disconnect() for closer in closers)),
        timeout=_TIMEOUT,
    )

    assert sorted(close_events) == [0, 1]
    for dlc in dlcs:
        assert dlc.state == DLC.State.DISCONNECTED
        assert not dlc.multiplexer.dlcs

    # The same channel can be opened again
    initiator = await asyncio.wait_for(multiplexer.open_dlc(channel), timeout=_TIMEOUT)
    assert initiator.state == DLC.State.CONNECTED


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_simultaneous_disconnection_with_dm_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    devices = await test_utils.TwoDevices.create_with_connection()

    accepted: asyncio.Queue[DLC] = asyncio.Queue()
    channel = Server(devices[0]).listen(acceptor=accepted.put_nowait)

    assert devices.connections[1]
    multiplexer = await Client(devices.connections[1]).start()
    dlc = await multiplexer.open_dlc(channel)
    peer_dlc = await accepted.get()

    # Like Android, answer a DISC with DM instead of UA while disconnecting
    def on_disc_frame(_frame: RFCOMM_Frame) -> None:
        assert peer_dlc.state == DLC.State.DISCONNECTING
        peer_dlc.send_frame(RFCOMM_Frame.dm(c_r=1 - peer_dlc.c_r, dlci=peer_dlc.dlci))

    monkeypatch.setattr(peer_dlc, 'on_disc_frame', on_disc_frame)

    close_events: list[DLC] = []
    dlc.on(dlc.EVENT_CLOSE, lambda: close_events.append(dlc))
    await asyncio.wait_for(
        asyncio.gather(dlc.disconnect(), peer_dlc.disconnect()), timeout=_TIMEOUT
    )

    assert close_events == [dlc]
    assert dlc.state == DLC.State.DISCONNECTED
    assert not multiplexer.dlcs


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_receive_pdu_before_open_dlc_returns() -> None:
    devices = await test_utils.TwoDevices.create_with_connection()
    DATA = b'123'

    accept_future: asyncio.Future[DLC] = asyncio.get_running_loop().create_future()
    channel = Server(devices[0]).listen(acceptor=accept_future.set_result)

    assert devices.connections[1]
    multiplexer = await Client(devices.connections[1]).start()
    open_dlc_task = asyncio.create_task(multiplexer.open_dlc(channel))

    dlc_responder = await accept_future
    dlc_responder.write(DATA)

    dlc_initiator = await open_dlc_task
    dlc_initiator_queue = asyncio.Queue()  # type: ignore[var-annotated]
    dlc_initiator.sink = dlc_initiator_queue.put_nowait

    assert await asyncio.wait_for(dlc_initiator_queue.get(), timeout=_TIMEOUT) == DATA


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_service_record():
    HANDLE = 2
    CHANNEL = 1
    SERVICE_UUID = core.UUID('00000000-0000-0000-0000-000000000001')

    devices = test_utils.TwoDevices()
    await devices.setup_connection()

    devices[0].sdp_service_records[HANDLE] = make_service_sdp_records(
        HANDLE, CHANNEL, SERVICE_UUID
    )

    assert SERVICE_UUID in (await find_rfcomm_channels(devices.connections[1]))[CHANNEL]
    assert (
        await find_rfcomm_channel_with_uuid(devices.connections[1], SERVICE_UUID)
        == CHANNEL
    )


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_context():
    devices = test_utils.TwoDevices()
    await devices.setup_connection()

    server = Server(devices[0])
    with server:
        assert server.l2cap_server is not None

        client = Client(devices.connections[1])
        async with client:
            assert client.l2cap_channel is not None

        assert client.l2cap_channel is None
    assert RFCOMM_PSM not in devices[0].l2cap_channel_manager.servers


# -----------------------------------------------------------------------------
if __name__ == '__main__':
    test_frames()

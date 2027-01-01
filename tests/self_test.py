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
import itertools
import logging
import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from bumble.att import ATT_INSUFFICIENT_AUTHENTICATION_ERROR, ATT_Error
from bumble.core import InvalidStateError, PhysicalTransport, ProtocolError
from bumble.device import Peer
from bumble.gatt import Characteristic, Service
from bumble.hci import Role
from bumble.keys import PairingKeys
from bumble.pairing import PairingConfig, PairingDelegate
from bumble.smp import (
    ErrorCode,
    OobContext,
    OobLegacyContext,
)
from bumble.testing.test_utils import TwoDevices, async_barrier

# -----------------------------------------------------------------------------
# Logging
# -----------------------------------------------------------------------------
logger = logging.getLogger(__name__)


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_self_connection():
    two_devices = TwoDevices()
    await two_devices.setup_connection()


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_self_disconnection():
    two_devices = TwoDevices()
    await two_devices.setup_connection()
    await two_devices.connections[0].disconnect()
    await async_barrier()
    assert not two_devices.connections

    two_devices = TwoDevices()
    await two_devices.setup_connection()
    await two_devices.connections[1].disconnect()
    await async_barrier()
    assert not two_devices.connections


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize(
    'responder_role',
    (Role.CENTRAL, Role.PERIPHERAL),
)
async def test_self_classic_connection(responder_role):
    two_devices = TwoDevices()

    # Enable Classic connections
    two_devices.devices[0].classic_enabled = True
    two_devices.devices[1].classic_enabled = True

    # Start
    for dev in two_devices.devices:
        await dev.power_on()

    # Connect the two devices
    await asyncio.gather(
        two_devices.devices[0].connect(
            two_devices.devices[1].public_address, transport=PhysicalTransport.BR_EDR
        ),
        two_devices.devices[1].accept(
            two_devices.devices[0].public_address, responder_role
        ),
    )

    # Check the post conditions
    assert two_devices.connections[0] is not None
    assert two_devices.connections[1] is not None

    # Check the role
    assert two_devices.connections[0].role != responder_role
    assert two_devices.connections[1].role == responder_role

    # Role switch
    await two_devices.connections[0].switch_role(responder_role)

    # Check the role
    assert two_devices.connections[0].role == responder_role
    assert two_devices.connections[1].role != responder_role

    await two_devices.connections[0].disconnect()


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_self_gatt():
    # Create two devices, each with a controller, attached to the same link
    two_devices = TwoDevices()

    # Add some GATT characteristics to device 1
    c1 = Characteristic(
        '3A143AD7-D4A7-436B-97D6-5B62C315E833',
        Characteristic.Properties.READ,
        Characteristic.READABLE,
        bytes([1, 2, 3]),
    )
    c2 = Characteristic(
        '9557CCE2-DB37-46EB-94C4-50AE5B9CB0F8',
        Characteristic.Properties.READ | Characteristic.Properties.WRITE,
        Characteristic.READABLE | Characteristic.WRITEABLE,
        bytes([4, 5, 6]),
    )
    c3 = Characteristic(
        '84FC1A2E-C52D-4A2D-B8C3-8855BAB86638',
        Characteristic.Properties.READ
        | Characteristic.Properties.WRITE_WITHOUT_RESPONSE,
        Characteristic.READABLE | Characteristic.WRITEABLE,
        bytes([7, 8, 9]),
    )
    c4 = Characteristic(
        '84FC1A2E-C52D-4A2D-B8C3-8855BAB86638',
        Characteristic.Properties.READ
        | Characteristic.Properties.NOTIFY
        | Characteristic.Properties.INDICATE,
        Characteristic.READABLE,
        bytes([1, 1, 1]),
    )

    s1 = Service('8140E247-04F0-42C1-BC34-534C344DAFCA', [c1, c2, c3])
    s2 = Service('97210A0F-1875-4D05-9E5D-326EB171257A', [c4])
    s3 = Service('1853', [])
    s4 = Service('3A12C182-14E2-4FE0-8C5B-65D7C569F9DB', [], included_services=[s2, s3])
    two_devices.devices[1].add_services([s1, s2, s4])

    # Connect the two devices
    await two_devices.setup_connection()
    peer = Peer(two_devices.connections[0])

    bogus_uuid = 'A0AA6007-0B48-4BBE-80AC-0DE9AAF541EA'
    result = await peer.discover_services([bogus_uuid])
    assert result == []
    services = peer.get_services_by_uuid(bogus_uuid)
    assert len(services) == 0

    result = await peer.discover_service(s1.uuid)
    assert len(result) == 1
    services = peer.get_services_by_uuid(s1.uuid)
    assert len(services) == 1
    s = services[0]
    assert services[0].uuid == s1.uuid

    result = await peer.discover_characteristics([c1.uuid], s)
    assert len(result) == 1
    characteristics = peer.get_characteristics_by_uuid(c1.uuid)
    assert len(characteristics) == 1
    c = characteristics[0]
    assert c.uuid == c1.uuid
    result = await peer.read_value(c)
    assert result is not None
    assert result == c1.value

    result = await peer.discover_service(s4.uuid)
    assert len(result) == 1
    result = await peer.discover_included_services(result[0])
    assert len(result) == 2
    # Service UUID is only present when the UUID is 16-bit Bluetooth UUID
    assert bytes(result[1].uuid) == bytes(s3.uuid)


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_self_gatt_long_read():
    # Create two devices, each with a controller, attached to the same link
    two_devices = TwoDevices()

    # Add some GATT characteristics to device 1
    characteristics = [
        Characteristic(
            f'3A143AD7-D4A7-436B-97D6-5B62C315{i:04X}',
            Characteristic.Properties.READ,
            Characteristic.READABLE,
            bytes([x & 255 for x in range(i)]),
        )
        for i in range(0, 513)
    ]

    service = Service('8140E247-04F0-42C1-BC34-534C344DAFCA', characteristics)
    two_devices.devices[1].add_service(service)

    # Connect the two devices
    await two_devices.setup_connection()
    peer = Peer(two_devices.connections[0])

    result = await peer.discover_service(service.uuid)
    assert len(result) == 1
    found_service = result[0]
    found_characteristics = await found_service.discover_characteristics()
    assert len(found_characteristics) == 513
    for i, characteristic in enumerate(found_characteristics):
        value = await characteristic.read_value()
        assert value == characteristics[i].value


# -----------------------------------------------------------------------------
async def _test_self_smp_with_configs(pairing_config1, pairing_config2):
    # Create two devices, each with a controller, attached to the same link
    two_devices = TwoDevices()

    # Connect the two devices
    await two_devices.setup_connection()
    connection = two_devices.connections[0]
    assert not connection.is_encrypted

    # Attach pairing listeners
    two_devices.connections[0].on(
        'pairing', lambda keys: two_devices.on_paired(0, keys)
    )
    two_devices.connections[1].on(
        'pairing', lambda keys: two_devices.on_paired(1, keys)
    )

    # Set up the pairing configs
    if pairing_config1:
        two_devices.devices[0].pairing_config_factory = (
            lambda connection: pairing_config1
        )
    if pairing_config2:
        two_devices.devices[1].pairing_config_factory = (
            lambda connection: pairing_config2
        )

    # Pair
    await two_devices.devices[0].pair(connection)
    assert connection.is_encrypted
    assert await two_devices.paired[0] is not None
    assert await two_devices.paired[1] is not None

    return two_devices


# -----------------------------------------------------------------------------
IO_CAP = [
    PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT,
    PairingDelegate.IoCapability.KEYBOARD_INPUT_ONLY,
    PairingDelegate.IoCapability.DISPLAY_OUTPUT_ONLY,
    PairingDelegate.IoCapability.DISPLAY_OUTPUT_AND_YES_NO_INPUT,
    PairingDelegate.IoCapability.DISPLAY_OUTPUT_AND_KEYBOARD_INPUT,
]
SC = [False, True]
MITM = [False, True]
# Key distribution is a 4-bit bitmask
KEY_DIST = range(16)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'io_caps, sc, mitm, key_dist',
    itertools.chain(
        itertools.product([IO_CAP], SC, MITM, [15]),
        itertools.product(
            [[PairingDelegate.IoCapability.DISPLAY_OUTPUT_AND_KEYBOARD_INPUT]],
            SC,
            MITM,
            KEY_DIST,
        ),
    ),
)
async def test_self_smp(io_caps, sc, mitm, key_dist):
    class Delegate(PairingDelegate):
        def __init__(
            self,
            name,
            io_capability,
            local_initiator_key_distribution,
            local_responder_key_distribution,
        ):
            super().__init__(
                io_capability,
                local_initiator_key_distribution,
                local_responder_key_distribution,
            )
            self.name = name
            self.reset()

        def reset(self):
            self.peer_delegate = None
            self.number = asyncio.get_running_loop().create_future()

        # pylint: disable-next=unused-argument
        async def compare_numbers(self, number, digits):
            if self.peer_delegate is None:
                logger.warning(f'[{self.name}] no peer delegate')
                return False
            await self.display_number(number, digits=6)
            logger.debug(f'[{self.name}] waiting for peer number')
            peer_number = await self.peer_delegate.number
            logger.debug(f'[{self.name}] comparing numbers: {number} and {peer_number}')
            return number == peer_number

        async def get_number(self):
            if self.peer_delegate is None:
                logger.warning(f'[{self.name}] no peer delegate')
                return 0
            else:
                if (
                    self.io_capability
                    == PairingDelegate.IoCapability.KEYBOARD_INPUT_ONLY
                    and self.peer_delegate.io_capability
                    == PairingDelegate.IoCapability.KEYBOARD_INPUT_ONLY
                ):
                    peer_number = 6789
                else:
                    logger.debug(f'[{self.name}] waiting for peer number')
                    peer_number = await self.peer_delegate.number
                logger.debug(f'[{self.name}] returning number: {peer_number}')
                return peer_number

        async def display_number(self, number, digits):
            logger.debug(f'[{self.name}] displaying number: {number}')
            self.number.set_result(number)

        def __str__(self):
            return f'Delegate(name={self.name}, io_capability={self.io_capability})'

    pairing_config_sets = [('Initiator', [None]), ('Responder', [None])]
    for pairing_config_set in pairing_config_sets:
        for io_cap in io_caps:
            delegate = Delegate(pairing_config_set[0], io_cap, key_dist, key_dist)
            pairing_config_set[1].append(PairingConfig(sc, mitm, True, delegate))

    for pairing_config1 in pairing_config_sets[0][1]:
        for pairing_config2 in pairing_config_sets[1][1]:
            logger.info(
                f'########## self_smp with {pairing_config1} and {pairing_config2}'
            )
            if pairing_config1:
                pairing_config1.delegate.reset()
            if pairing_config2:
                pairing_config2.delegate.reset()
            if pairing_config1 and pairing_config2:
                pairing_config1.delegate.peer_delegate = pairing_config2.delegate
                pairing_config2.delegate.peer_delegate = pairing_config1.delegate

            await _test_self_smp_with_configs(pairing_config1, pairing_config2)


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_self_smp_waits_for_key_distribution():
    two_devices = await TwoDevices.create_with_connection()
    for device in two_devices.devices:
        device.pairing_config_factory = lambda _: PairingConfig(
            delegate=PairingDelegate(PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT)
        )

    connection = two_devices.connections[0]
    packet_queue = connection.data_packet_queue
    assert packet_queue is not None

    # Withhold the controller's packet completions, so that everything the
    # initiator sends stays in flight.
    withheld: list[tuple[int, int]] = []
    complete_packets = packet_queue.on_packets_completed
    packet_queue.on_packets_completed = lambda count, handle: withheld.append(
        (count, handle)
    )

    pairing = asyncio.create_task(connection.pair())
    for _ in range(100):
        if connection.is_encrypted:
            break
        await asyncio.sleep(0.01)
    await async_barrier()

    # Check that the withholding is in effect, then that pairing has not been
    # reported as complete while the keys may still be sitting in the queue,
    # even though the keys have already been saved to the keystore.
    assert connection.is_encrypted
    assert packet_queue.pending > 0
    assert not pairing.done()
    assert two_devices.devices[0].keystore is not None
    assert (
        await two_devices.devices[0].keystore.get(
            str(two_devices.devices[1].public_address)
        )
        is not None
    )

    # Complete the packets: pairing may now finish.
    packet_queue.on_packets_completed = complete_packets
    for count, handle in withheld:
        complete_packets(count, handle)
    await asyncio.wait_for(pairing, timeout=5.0)
    assert packet_queue.pending == 0


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_self_smp_reject():
    class RejectingDelegate(PairingDelegate):
        def __init__(self):
            super().__init__(PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT)

        async def accept(self):
            return False

    rejecting_pairing_config = PairingConfig(delegate=RejectingDelegate())
    paired = False
    try:
        await _test_self_smp_with_configs(None, rejecting_pairing_config)
        paired = True
    except ProtocolError as error:
        assert error.error_code == ErrorCode.PAIRING_NOT_SUPPORTED

    assert not paired


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_self_smp_wrong_pin():
    class WrongPinDelegate(PairingDelegate):
        def __init__(self):
            super().__init__(
                PairingDelegate.IoCapability.DISPLAY_OUTPUT_AND_KEYBOARD_INPUT
            )

        async def compare_numbers(self, number, digits):
            return False

    wrong_pin_pairing_config = PairingConfig(mitm=True, delegate=WrongPinDelegate())
    paired = False
    try:
        await _test_self_smp_with_configs(
            wrong_pin_pairing_config, wrong_pin_pairing_config
        )
        paired = True
    except ProtocolError as error:
        assert error.error_code == ErrorCode.CONFIRM_VALUE_FAILED

    assert not paired


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize(
    'sc, initiator_key_size, responder_key_size',
    [
        (False, 7, 16),
        (False, 16, 10),
        (True, 7, 16),
        (True, 16, 10),
        (True, 16, 16),
    ],
)
async def test_self_smp_encryption_key_size(sc, initiator_key_size, responder_key_size):
    two_devices = await _test_self_smp_with_configs(
        PairingConfig(
            sc=sc,
            delegate=PairingDelegate(maximum_encryption_key_size=initiator_key_size),
        ),
        PairingConfig(
            sc=sc,
            delegate=PairingDelegate(maximum_encryption_key_size=responder_key_size),
        ),
    )
    initiator_keys = await two_devices.paired[0]
    responder_keys = await two_devices.paired[1]

    # Both sides must use keys shortened to the smaller maximum key size
    key_size = min(initiator_key_size, responder_key_size)
    if sc:
        assert initiator_keys.ltk.value == responder_keys.ltk.value
        ltks = [initiator_keys.ltk.value]
    else:
        assert initiator_keys.ltk_central.value == responder_keys.ltk_central.value
        assert (
            initiator_keys.ltk_peripheral.value == responder_keys.ltk_peripheral.value
        )
        ltks = [initiator_keys.ltk_central.value, initiator_keys.ltk_peripheral.value]
    for ltk in ltks:
        assert len(ltk) == 16
        assert ltk[key_size:] == bytes(16 - key_size)
        assert any(ltk[:key_size])


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize(
    'initiator_key_size, responder_key_size',
    [
        (6, 16),
        (17, 16),
        (16, 6),
        (16, 17),
    ],
)
async def test_self_smp_invalid_maximum_encryption_key_size(
    initiator_key_size, responder_key_size
):
    with pytest.raises(ProtocolError) as error:
        await _test_self_smp_with_configs(
            PairingConfig(
                delegate=PairingDelegate(maximum_encryption_key_size=initiator_key_size)
            ),
            PairingConfig(
                delegate=PairingDelegate(maximum_encryption_key_size=responder_key_size)
            ),
        )
    assert error.value.error_code == ErrorCode.INVALID_PARAMETERS


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize(
    'sc, authenticated, reconnect',
    [
        (False, False, False),
        (False, True, False),
        (True, False, False),
        (True, True, False),
        (True, False, True),
        (True, True, True),
    ],
)
async def test_self_smp_authentication_requirement(sc, authenticated, reconnect):
    # Create two devices, each with a controller, attached to the same link
    two_devices = TwoDevices()

    # Add a GATT characteristic that requires authentication to device 1
    characteristic = Characteristic(
        'FDB159DB-036C-49E3-B3DB-6325AC750806',
        Characteristic.Properties.READ | Characteristic.Properties.WRITE,
        Characteristic.READABLE
        | Characteristic.WRITEABLE
        | Characteristic.READ_REQUIRES_AUTHENTICATION
        | Characteristic.WRITE_REQUIRES_AUTHENTICATION,
        bytes([1, 2, 3]),
    )
    service = Service('3A657F47-D34F-46B3-B1EC-698E29B6B829', [characteristic])
    two_devices.devices[1].add_service(service)

    # Pair with a passkey, or with Just Works when there is no way to enter one
    passkey = asyncio.get_running_loop().create_future()

    class Delegate(PairingDelegate):
        async def display_number(self, number, digits):
            passkey.set_result(number)

        async def get_number(self):
            return await passkey

    if authenticated:
        io_capabilities = [
            PairingDelegate.IoCapability.KEYBOARD_INPUT_ONLY,
            PairingDelegate.IoCapability.DISPLAY_OUTPUT_ONLY,
        ]
    else:
        io_capabilities = [PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT] * 2
    # Bond with the random addresses, which are the ones used to connect
    pairing_configs = [
        PairingConfig(
            sc=sc,
            identity_address_type=PairingConfig.AddressType.RANDOM,
            delegate=Delegate(io_capability),
        )
        for io_capability in io_capabilities
    ]
    two_devices.devices[0].pairing_config_factory = lambda connection: pairing_configs[
        0
    ]
    two_devices.devices[1].pairing_config_factory = lambda connection: pairing_configs[
        1
    ]

    # Connect and pair the two devices
    await two_devices.setup_connection()
    two_devices.connections[0].on(
        'pairing', lambda keys: two_devices.on_paired(0, keys)
    )
    two_devices.connections[1].on(
        'pairing', lambda keys: two_devices.on_paired(1, keys)
    )
    await two_devices.devices[0].pair(two_devices.connections[0])
    await asyncio.gather(*two_devices.paired)

    if reconnect:
        # Reconnect and encrypt the link with the stored keys
        await two_devices.connections[0].disconnect()
        await async_barrier()
        await two_devices.devices[1].start_advertising(advertising_interval_min=1.0)
        await two_devices.devices[0].connect(two_devices.devices[1].random_address)
        await async_barrier()
        assert not two_devices.connections[1].authenticated
        await two_devices.connections[0].encrypt()
        await async_barrier()

    for connection in two_devices.connections.values():
        assert connection.is_encrypted
        assert connection.authenticated == authenticated
        assert connection.sc == sc

    # Only an authenticated link gives access to the characteristic
    peer = Peer(two_devices.connections[0])
    await peer.discover_services()
    await peer.discover_characteristics()
    remote_characteristic = peer.get_characteristics_by_uuid(characteristic.uuid)[0]
    if authenticated:
        assert await remote_characteristic.read_value() == bytes([1, 2, 3])
        await remote_characteristic.write_value(bytes([4]), with_response=True)
        assert characteristic.value == bytes([4])
    else:
        with pytest.raises(ATT_Error) as error:
            await remote_characteristic.read_value()
        assert error.value.error_code == ATT_INSUFFICIENT_AUTHENTICATION_ERROR
        with pytest.raises(ATT_Error) as error:
            await remote_characteristic.write_value(bytes([4]), with_response=True)
        assert error.value.error_code == ATT_INSUFFICIENT_AUTHENTICATION_ERROR
        assert characteristic.value == bytes([1, 2, 3])


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_self_smp_stale_stored_key_security():
    # Create two devices, each with a controller, attached to the same link
    two_devices = TwoDevices()
    await two_devices.setup_connection()
    connection = two_devices.connections[0]
    connection.on('pairing', lambda keys: two_devices.on_paired(0, keys))

    # As left by a failed attempt to encrypt with a stored authenticated key
    connection.ltk_security = (True, True)
    authenticated = []
    connection.on(
        'connection_encryption_change',
        lambda: authenticated.append(connection.authenticated),
    )

    # Pairing with Just Works must not make the link authenticated at any point
    await two_devices.devices[0].pair(connection)
    await two_devices.paired[0]
    assert authenticated == [False]
    assert not connection.authenticated


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_self_smp_unused_stored_key_security():
    # Create two devices, each with a controller, attached to the same link
    two_devices = TwoDevices()
    await two_devices.setup_connection()
    device = two_devices.devices[1]
    connection = two_devices.connections[1]

    # A peripheral cannot start encryption, so its stored key is not used
    assert device.keystore is not None
    await device.keystore.update(
        str(connection.peer_address),
        PairingKeys(ltk=PairingKeys.Key(value=bytes(16), authenticated=True)),
    )
    with pytest.raises(InvalidStateError):
        await connection.encrypt()
    assert connection.ltk_security is None

    # Nor is a stored key that fails to encrypt the link
    connection.ltk_security = (True, True)
    device.on_connection_encryption_failure(connection.handle, 0x06)
    assert connection.ltk_security is None


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_self_smp_over_classic():
    # Create two devices, each with a controller, attached to the same link
    two_devices = TwoDevices()

    # Enable Classic connections
    two_devices.devices[0].classic_enabled = True
    two_devices.devices[1].classic_enabled = True

    # Connect the two devices
    for dev in two_devices.devices:
        await dev.power_on()

    await asyncio.gather(
        two_devices.devices[0].connect(
            two_devices.devices[1].public_address, transport=PhysicalTransport.BR_EDR
        ),
        two_devices.devices[1].accept(two_devices.devices[0].public_address),
    )

    # Check the post conditions
    assert two_devices.connections[0] is not None
    assert two_devices.connections[1] is not None

    # Mock connection
    # TODO: Implement Classic SSP and encryption in link relayer
    LINK_KEY = bytes.fromhex('287ad379dca402530a39f1f43047b835')
    two_devices.devices[0].get_link_key = AsyncMock(return_value=LINK_KEY)
    two_devices.devices[1].get_link_key = AsyncMock(return_value=LINK_KEY)
    two_devices.connections[0].encryption = 1
    two_devices.connections[1].encryption = 1

    two_devices.connections[0].on(
        'pairing', lambda keys: two_devices.on_paired(0, keys)
    )
    two_devices.connections[1].on(
        'pairing', lambda keys: two_devices.on_paired(1, keys)
    )

    # Mock SMP
    with patch('bumble.smp.Session', spec=True) as MockSmpSession:
        MockSmpSession.send_pairing_confirm_command = MagicMock()
        MockSmpSession.send_pairing_dhkey_check_command = MagicMock()
        MockSmpSession.send_public_key_command = MagicMock()
        MockSmpSession.send_pairing_random_command = MagicMock()

        # Start CTKD
        await two_devices.connections[0].pair()
        await asyncio.gather(*two_devices.paired)

        # Phase 2 commands should not be invoked
        MockSmpSession.send_pairing_confirm_command.assert_not_called()
        MockSmpSession.send_pairing_dhkey_check_command.assert_not_called()
        MockSmpSession.send_public_key_command.assert_not_called()
        MockSmpSession.send_pairing_random_command.assert_not_called()

    for i in range(2):
        assert (
            await two_devices.devices[i].keystore.get(
                str(two_devices.connections[i].peer_address)
            )
        ).link_key


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_self_smp_public_address():
    pairing_config = PairingConfig(
        mitm=True,
        sc=True,
        bonding=True,
        identity_address_type=PairingConfig.AddressType.PUBLIC,
        delegate=PairingDelegate(
            PairingDelegate.IoCapability.DISPLAY_OUTPUT_AND_YES_NO_INPUT,
            PairingDelegate.KeyDistribution.DISTRIBUTE_ENCRYPTION_KEY
            | PairingDelegate.KeyDistribution.DISTRIBUTE_IDENTITY_KEY
            | PairingDelegate.KeyDistribution.DISTRIBUTE_SIGNING_KEY
            | PairingDelegate.KeyDistribution.DISTRIBUTE_LINK_KEY,
        ),
    )

    await _test_self_smp_with_configs(pairing_config, pairing_config)


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_self_smp_oob_sc():
    oob_context_1 = OobContext()
    oob_context_2 = OobContext()

    pairing_config_1 = PairingConfig(
        mitm=True,
        sc=True,
        bonding=True,
        oob=PairingConfig.OobConfig(oob_context_1, oob_context_2.share(), None),
    )

    pairing_config_2 = PairingConfig(
        mitm=True,
        sc=True,
        bonding=True,
        oob=PairingConfig.OobConfig(oob_context_2, oob_context_1.share(), None),
    )

    await _test_self_smp_with_configs(pairing_config_1, pairing_config_2)

    pairing_config_3 = PairingConfig(
        mitm=True,
        sc=True,
        bonding=True,
        oob=PairingConfig.OobConfig(oob_context_2, None, None),
    )

    await _test_self_smp_with_configs(pairing_config_1, pairing_config_3)
    await _test_self_smp_with_configs(pairing_config_3, pairing_config_1)

    pairing_config_4 = PairingConfig(
        mitm=True,
        sc=True,
        bonding=True,
        oob=PairingConfig.OobConfig(oob_context_2, oob_context_2.share(), None),
    )

    with pytest.raises(ProtocolError) as error:
        await _test_self_smp_with_configs(pairing_config_1, pairing_config_4)
    assert error.value.error_code == ErrorCode.CONFIRM_VALUE_FAILED

    with pytest.raises(ProtocolError):
        await _test_self_smp_with_configs(pairing_config_4, pairing_config_1)
    assert error.value.error_code == ErrorCode.CONFIRM_VALUE_FAILED


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_self_smp_oob_legacy():
    legacy_context = OobLegacyContext()

    pairing_config_1 = PairingConfig(
        mitm=True,
        sc=False,
        bonding=True,
        oob=PairingConfig.OobConfig(None, None, legacy_context),
    )

    pairing_config_2 = PairingConfig(
        mitm=True,
        sc=True,
        bonding=True,
        oob=PairingConfig.OobConfig(OobContext(), None, legacy_context),
    )

    await _test_self_smp_with_configs(pairing_config_1, pairing_config_2)
    await _test_self_smp_with_configs(pairing_config_2, pairing_config_1)


# -----------------------------------------------------------------------------
async def run_test_self():
    await test_self_connection()
    await test_self_disconnection()
    await test_self_gatt()
    await test_self_gatt_long_read()
    await test_self_smp()
    await test_self_smp_reject()
    await test_self_smp_wrong_pin()
    await test_self_smp_over_classic()
    await test_self_smp_public_address()
    await test_self_smp_oob_sc()
    await test_self_smp_oob_legacy()


# -----------------------------------------------------------------------------
if __name__ == '__main__':
    logging.basicConfig(level=os.environ.get('BUMBLE_LOGLEVEL', 'INFO').upper())
    asyncio.run(run_test_self())

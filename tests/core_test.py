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

from typing import assert_type

import pytest

from bumble import data_types
from bumble.core import (
    UUID,
    AdvertisingData,
    Appearance,
    ClassOfDevice,
    get_dict_key_by_value,
)
from bumble.hci import Address


# -----------------------------------------------------------------------------
def test_ad_data():
    data = bytes([2, AdvertisingData.TX_POWER_LEVEL, 123])
    ad = AdvertisingData.from_bytes(data)
    ad_bytes = bytes(ad)
    assert data == ad_bytes
    assert ad.get(AdvertisingData.COMPLETE_LOCAL_NAME, raw=True) is None
    assert ad.get(AdvertisingData.TX_POWER_LEVEL, raw=True) == bytes([123])
    assert ad.get_all(AdvertisingData.COMPLETE_LOCAL_NAME, raw=True) == []
    assert ad.get_all(AdvertisingData.TX_POWER_LEVEL, raw=True) == [bytes([123])]

    data2 = bytes([2, AdvertisingData.TX_POWER_LEVEL, 234])
    ad.append(data2)
    ad_bytes = bytes(ad)
    assert ad_bytes == data + data2
    assert ad.get(AdvertisingData.COMPLETE_LOCAL_NAME, raw=True) is None
    assert ad.get(AdvertisingData.TX_POWER_LEVEL, raw=True) == bytes([123])
    assert ad.get_all(AdvertisingData.COMPLETE_LOCAL_NAME, raw=True) == []
    assert ad.get_all(AdvertisingData.TX_POWER_LEVEL, raw=True) == [
        bytes([123]),
        bytes([234]),
    ]


# -----------------------------------------------------------------------------
@pytest.mark.parametrize("power", [-127, -20, 0, 127])
def test_advertising_tx_power_level(power: int) -> None:
    encoded = AdvertisingData([data_types.TxPowerLevel(power)])
    ad = AdvertisingData.from_bytes(bytes(encoded))
    assert ad.get(AdvertisingData.TX_POWER_LEVEL) == power
    assert ad.get_all(AdvertisingData.TX_POWER_LEVEL) == [power]
    assert str(ad) == f"[TX Power Level]: {power}"


@pytest.mark.parametrize(
    'ad_type, ad_data, name',
    [
        (AdvertisingData.FLAGS, b'', 'FLAGS'),
        (AdvertisingData.TX_POWER_LEVEL, b'', 'TX_POWER_LEVEL'),
        (
            AdvertisingData.MANUFACTURER_SPECIFIC_DATA,
            b'\x01',
            'MANUFACTURER_SPECIFIC_DATA',
        ),
        (AdvertisingData.APPEARANCE, b'\x01', 'APPEARANCE'),
        (AdvertisingData.SERVICE_DATA_16_BIT_UUID, b'\x01', 'SERVICE_DATA_16_BIT_UUID'),
        (AdvertisingData.SHORTENED_LOCAL_NAME, b'\xff', 'SHORTENED_LOCAL_NAME'),
        (AdvertisingData.BROADCAST_NAME, b'\xff', 'BROADCAST_NAME'),
    ],
)
def test_malformed_ad_data_to_string(ad_type: int, ad_data: bytes, name: str) -> None:
    ad = AdvertisingData([(ad_type, ad_data)])
    assert str(ad) == f'[{name}]: {ad_data.hex()}'


@pytest.mark.parametrize(
    'ad_type, ad_data',
    [
        (AdvertisingData.TX_POWER_LEVEL, b''),
        (AdvertisingData.SHORTENED_LOCAL_NAME, b'\xff'),
        (AdvertisingData.SERVICE_DATA_16_BIT_UUID, b'\x01'),
        (AdvertisingData.COMPLETE_LIST_OF_128_BIT_SERVICE_CLASS_UUIDS, b'\x01\x02'),
    ],
)
def test_malformed_ad_data_to_data_types(ad_type: int, ad_data: bytes) -> None:
    ad = AdvertisingData([(ad_type, ad_data)])
    assert data_types.data_types_from_advertising_data(ad) == [
        data_types.GenericAdvertisingData(ad_data, AdvertisingData.Type(ad_type))
    ]


# -----------------------------------------------------------------------------
def test_ad_data_legacy_constants_pick_the_same_overload() -> None:
    # Annotated so that mypy checks the body. The forwarded constants must keep
    # their literal type, or no Literal[Type...] overload of get()/get_all()
    # matches them and the return type widens to AdvertisingDataObject.
    ad = AdvertisingData.from_bytes(bytes([2, AdvertisingData.TX_POWER_LEVEL, 123]))
    assert_type(ad.get(AdvertisingData.TX_POWER_LEVEL), int | None)
    assert_type(ad.get(AdvertisingData.Type.TX_POWER_LEVEL), int | None)
    assert_type(ad.get_all(AdvertisingData.COMPLETE_LOCAL_NAME), list[str])
    assert ad.get(AdvertisingData.TX_POWER_LEVEL) == 123


# -----------------------------------------------------------------------------
def test_long_advertising_interval() -> None:
    interval_type = AdvertisingData.Type.ADVERTISING_INTERVAL_LONG
    interval_24 = bytes([0x03, 0x02, 0x01])
    interval_32 = bytes([0x04, 0x03, 0x02, 0x01])
    ad = AdvertisingData([(interval_type, interval_24), (interval_type, interval_32)])

    assert_type(ad.get(AdvertisingData.Type.ADVERTISING_INTERVAL_LONG), int | None)
    assert_type(ad.get_all(AdvertisingData.Type.ADVERTISING_INTERVAL_LONG), list[int])
    assert ad.get(interval_type) == 0x010203
    assert ad.get_all(interval_type) == [0x010203, 0x01020304]
    assert ad.get(interval_type, raw=True) == interval_24


# -----------------------------------------------------------------------------
def test_get_dict_key_by_value():
    dictionary = {"A": 1, "B": 2}
    assert get_dict_key_by_value(dictionary, 1) == "A"
    assert get_dict_key_by_value(dictionary, 2) == "B"
    assert get_dict_key_by_value(dictionary, 3) is None


# -----------------------------------------------------------------------------
def test_uuid_to_hex_str() -> None:
    assert UUID("b5ea").to_hex_str() == "B5EA"
    assert UUID("df5ce654").to_hex_str() == "DF5CE654"
    assert (
        UUID("df5ce654-e059-11ed-b5ea-0242ac120002").to_hex_str()
        == "DF5CE654E05911EDB5EA0242AC120002"
    )
    assert UUID("b5ea").to_hex_str('-') == "B5EA"
    assert UUID("df5ce654").to_hex_str('-') == "DF5CE654"
    assert (
        UUID("df5ce654-e059-11ed-b5ea-0242ac120002").to_hex_str('-')
        == "DF5CE654-E059-11ED-B5EA-0242AC120002"
    )


# -----------------------------------------------------------------------------
def test_uuid_hash() -> None:
    uuid = UUID("1234")
    uuid_128_bytes = UUID.from_bytes(uuid.to_bytes(force_128=True))
    assert uuid in {uuid_128_bytes}
    assert uuid_128_bytes in {uuid}


# -----------------------------------------------------------------------------
def test_appearance() -> None:
    a = Appearance(Appearance.Category.COMPUTER, Appearance.ComputerSubcategory.LAPTOP)
    assert str(a) == 'COMPUTER/LAPTOP'
    assert int(a) == 0x0083

    a = Appearance(Appearance.Category.HUMAN_INTERFACE_DEVICE, 0x77)
    assert str(a) == 'HUMAN_INTERFACE_DEVICE/HumanInterfaceDeviceSubcategory[119]'
    assert int(a) == 0x03C0 | 0x77

    a = Appearance.from_int(0x0381)
    assert a.category == Appearance.Category.BLOOD_PRESSURE
    assert a.subcategory == Appearance.BloodPressureSubcategory.ARM_BLOOD_PRESSURE
    assert int(a) == 0x381

    a = Appearance.from_int(0x038A)
    assert a.category == Appearance.Category.BLOOD_PRESSURE
    assert a.subcategory == 0x0A
    assert int(a) == 0x038A

    a = Appearance.from_int(0x3333)
    assert a.category == 0xCC
    assert a.subcategory == 0x33
    assert int(a) == 0x3333


# -----------------------------------------------------------------------------
def test_class_of_device() -> None:
    c1 = ClassOfDevice(
        ClassOfDevice.MajorServiceClasses.AUDIO
        | ClassOfDevice.MajorServiceClasses.RENDERING,
        ClassOfDevice.MajorDeviceClass.AUDIO_VIDEO,
        ClassOfDevice.AudioVideoMinorDeviceClass.CAMCORDER,
    )
    assert str(c1) == "ClassOfDevice(RENDERING|AUDIO,AUDIO_VIDEO/CAMCORDER)"

    c2 = ClassOfDevice(
        ClassOfDevice.MajorServiceClasses.AUDIO,
        ClassOfDevice.MajorDeviceClass.AUDIO_VIDEO,
        0x123,
    )
    assert str(c2) == "ClassOfDevice(AUDIO,AUDIO_VIDEO/0x123)"


# -----------------------------------------------------------------------------
@pytest.mark.parametrize(
    'address_type, expected',
    [
        (Address.PUBLIC_DEVICE_ADDRESS, '06050403020100'),
        (Address.RANDOM_DEVICE_ADDRESS, '06050403020101'),
        (Address.PUBLIC_IDENTITY_ADDRESS, '06050403020100'),
        (Address.RANDOM_IDENTITY_ADDRESS, '06050403020101'),
    ],
)
def test_le_bluetooth_device_address(address_type, expected) -> None:
    # See Supplement to the Bluetooth Core Specification, Part A
    # 1.16 LE BLUETOOTH DEVICE ADDRESS: 6 octets of address, followed by one octet
    # with the address type in its LSB (0: public, 1: random).
    address = Address("01:02:03:04:05:06", address_type)
    assert bytes(data_types.LeBluetoothDeviceAddress(address)) == bytes.fromhex(
        expected
    )

    parsed = data_types.LeBluetoothDeviceAddress.from_bytes(bytes.fromhex(expected))
    assert parsed.address_bytes == address.address_bytes
    assert parsed.is_public == address.is_public


# -----------------------------------------------------------------------------
if __name__ == '__main__':
    test_ad_data()
    test_get_dict_key_by_value()
    test_uuid_to_hex_str()
    test_appearance()

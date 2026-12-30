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
import dataclasses
import itertools
import logging
import random
import secrets
import struct
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any, cast

from bumble import crypto, hci, link, ll, lmp
from bumble import link as bumble_link
from bumble.colors import color
from bumble.core import PhysicalTransport

if TYPE_CHECKING:
    from bumble.transport.common import TransportSink

# -----------------------------------------------------------------------------
# Logging
# -----------------------------------------------------------------------------
logger = logging.getLogger(__name__)


# -----------------------------------------------------------------------------
# Utils
# -----------------------------------------------------------------------------
class DataObject:
    pass


# -----------------------------------------------------------------------------
@dataclasses.dataclass
class CisLink:
    handle: int
    cis_id: int
    cig_id: int
    acl_connection: Connection | None = None
    data_paths: set[int] = dataclasses.field(default_factory=set)


# -----------------------------------------------------------------------------
@dataclasses.dataclass
class LegacyAdvertiser:
    controller: Controller
    advertising_interval_min: int = 0
    advertising_interval_max: int = 0
    advertising_type: int = 0
    own_address_type: int = 0
    peer_address_type: int = 0
    peer_address: hci.Address = hci.Address.ANY
    advertising_channel_map: int = 0
    advertising_filter_policy: int = 0

    advertising_data: bytes = b''
    scan_response_data: bytes = b''

    enabled: bool = False
    timer_handle: asyncio.Handle | None = None

    @property
    def address(self) -> hci.Address:
        '''Address used in advertising PDU.'''
        if self.own_address_type == hci.Address.PUBLIC_DEVICE_ADDRESS:
            return self.controller.public_address
        else:
            return self.controller.random_address

    def _on_timer_fired(self) -> None:
        self.send_advertising_data()
        self.timer_handle = asyncio.get_running_loop().call_later(
            self.advertising_interval_min / 1000.0, self._on_timer_fired
        )

    def start(self) -> None:
        # Stop any ongoing advertising before we start again
        self.stop()
        self.enabled = True

        # Advertise now
        self.timer_handle = asyncio.get_running_loop().call_soon(self._on_timer_fired)

    def stop(self) -> None:
        if self.timer_handle is not None:
            self.timer_handle.cancel()
            self.timer_handle = None
        self.enabled = False

    def send_advertising_data(self) -> None:
        if not self.enabled:
            return

        if (
            self.advertising_type
            == hci.HCI_LE_Set_Advertising_Parameters_Command.AdvertisingType.ADV_IND
        ):
            self.controller.send_advertising_pdu(
                ll.AdvInd(
                    advertiser_address=self.address,
                    data=self.advertising_data,
                    scan_response_data=self.scan_response_data,
                )
            )


# -----------------------------------------------------------------------------
@dataclasses.dataclass
class AdvertisingSet:
    controller: Controller
    handle: int
    parameters: hci.HCI_LE_Set_Extended_Advertising_Parameters_Command | None = None
    data: bytearray = dataclasses.field(default_factory=bytearray)
    scan_response_data: bytearray = dataclasses.field(default_factory=bytearray)
    periodic_advertising_data: bytearray = dataclasses.field(default_factory=bytearray)
    enabled: bool = False
    timer_handle: asyncio.Handle | None = None
    random_address: hci.Address | None = None

    @property
    def address(self) -> hci.Address | None:
        '''Address used in advertising PDU.'''
        if not self.parameters:
            return None
        if self.parameters.own_address_type == hci.Address.PUBLIC_DEVICE_ADDRESS:
            return self.controller.public_address
        else:
            return self.random_address

    def _on_extended_advertising_timer_fired(self) -> None:
        if not self.enabled:
            return

        self.send_extended_advertising_data()

        interval = max(
            (
                self.parameters.primary_advertising_interval_min * 0.625 / 1000.0
                if self.parameters
                else 1.0
            ),
            0.01,
        )
        self.timer_handle = asyncio.get_running_loop().call_later(
            interval, self._on_extended_advertising_timer_fired
        )

    def start(self) -> None:
        self.enabled = True
        asyncio.get_running_loop().call_soon(self._on_extended_advertising_timer_fired)

    def stop(self) -> None:
        self.enabled = False
        if timer_handle := self.timer_handle:
            timer_handle.cancel()
        self.timer_handle = None

    def send_extended_advertising_data(self) -> None:
        if self.controller.link:
            address = self.address
            assert address
            sid = self.parameters.advertising_sid if self.parameters else 0
            self.controller.send_advertising_pdu(
                ll.AdvExtInd(
                    advertiser_address=address,
                    data=bytes(self.data),
                    scan_response_data=bytes(self.scan_response_data),
                    sid=sid,
                    periodic_advertising_data=(
                        bytes(self.periodic_advertising_data)
                        if self.periodic_advertising_data
                        else None
                    ),
                )
            )


# -----------------------------------------------------------------------------
def sco_air_mode(codec_id: int) -> int:
    '''
    Air mode (Core Spec Vol 4, Part E - 7.7.35) of a link for this codec: codecs that
    the controller codes itself keep their codec ID, anything else (mSBC, LC3,
    transparent data) is transparent to the controller.
    '''
    if codec_id in (hci.CodecID.U_LOG, hci.CodecID.A_LOG, hci.CodecID.CVSD):
        return codec_id
    return hci.CodecID.TRANSPARENT


# -----------------------------------------------------------------------------
@dataclasses.dataclass
class ScoLink:
    handle: int
    link_type: int
    peer_address: hci.Address
    air_mode: int = 0


@dataclasses.dataclass
class SspState:
    is_initiator: bool = False
    local_io_capability: int | None = None
    local_oob_data_present: int = 0
    local_auth_reqs: int = 0
    peer_io_capability: int | None = None
    peer_oob_data_present: int = 0
    peer_auth_reqs: int = 0
    local_nonce: bytes | None = None
    peer_nonce: bytes | None = None
    local_confirm: bytes | None = None
    peer_confirm: bytes | None = None
    local_confirmed: bool = False
    peer_confirmed: bool = False
    passkey: int | None = None
    passkey_round: int = 0
    oob_c: bytes | None = None
    oob_r: bytes | None = None
    link_key: bytes | None = None
    sent_dhkey_check: bool = False
    pending_peer_dhkey_check: bytes | None = None
    authenticated: bool = False


# -----------------------------------------------------------------------------
@dataclasses.dataclass
class LeDataLength:
    max_tx_octets: int
    max_tx_time: int
    max_rx_octets: int
    max_rx_time: int


@dataclasses.dataclass
class HdtDefaultParameters:
    preferred_mic_length: int = hci.HdtMicLength.MIC_128_BITS
    preferred_packet_format: int = hci.HdtPacketFormat.ANY
    preferred_acl_rates: int = hci.HdtRates.ALL


@dataclasses.dataclass
class LeEncryptionState:
    encrypted: bool = False
    request: ll.EncReq | None = None
    parameters: ll.EncReq | None = None
    hdt_mic_length: int = hci.HdtMicLength.MIC_128_BITS


@dataclasses.dataclass
class LePhyState:
    tx_phy: hci.Phy = hci.Phy.LE_1M
    rx_phy: hci.Phy = hci.Phy.LE_1M
    all_phys: int = 0
    tx_phys: int = 0
    rx_phys: int = 0
    phy_options: int = 0


# -----------------------------------------------------------------------------
@dataclasses.dataclass
class Connection:
    controller: Controller
    handle: int
    role: hci.Role
    self_address: hci.Address
    peer_address: hci.Address
    link: link.LocalLink
    transport: PhysicalTransport
    link_type: int
    classic_allow_role_switch: bool = False
    ssp_state: SspState = dataclasses.field(default_factory=SspState)
    le_encryption: LeEncryptionState = dataclasses.field(
        default_factory=LeEncryptionState
    )
    le_phy: LePhyState = dataclasses.field(default_factory=LePhyState)
    # LE Data Length, by hci.DataLengthPhys
    # Local preferred (Max_TX_Octets, Max_TX_Time)
    data_length_preferences: dict[int, tuple[int, int]] = dataclasses.field(
        default_factory=dict
    )
    effective_data_lengths: dict[int, LeDataLength] = dataclasses.field(
        default_factory=dict
    )
    # Pending HCI_LE_Read_All_Remote_Features Pages_Requested
    pending_le_feature_pages_requested: int | None = None
    # HCI_LE_Set_HDT_Parameters_Test parameters
    hdt_test_parameters: hci.HCI_LE_Set_HDT_Parameters_Test_Command | None = None

    def __post_init__(self) -> None:
        self.assembler = hci.HCI_AclDataPacketAssembler(self.on_acl_pdu)
        if self.transport == PhysicalTransport.LE:
            # Initial PHY preferences come from the default PHY and HDT parameters.
            hdt_defaults = self.controller.hdt_default_parameters
            self.le_phy = LePhyState(
                all_phys=self.controller.default_phy['all_phys'],
                tx_phys=self.controller.default_phy['tx_phys'],
                rx_phys=self.controller.default_phy['rx_phys'],
                phy_options=int(
                    hci.PhyOptions.from_hdt_preferences(
                        rates=hdt_defaults.preferred_acl_rates,
                        mic_length=hdt_defaults.preferred_mic_length,
                        packet_format=hdt_defaults.preferred_packet_format,
                    )
                ),
            )
            self.le_encryption.hdt_mic_length = hdt_defaults.preferred_mic_length

    def on_hci_acl_data_packet(self, packet: hci.HCI_AclDataPacket) -> None:
        self.assembler.feed_packet(packet)
        self.controller.send_hci_packet(
            hci.HCI_Number_Of_Completed_Packets_Event(
                connection_handles=[self.handle], num_completed_packets=[1]
            )
        )

    def on_acl_pdu(self, pdu: bytes) -> None:
        if self.link:
            self.link.send_acl_data(
                sender_controller=self.controller,
                sender_address=self.self_address,
                receiver_address=self.peer_address,
                transport=self.transport,
                data=pdu,
            )

    def send_ll_control_pdu(self, packet: ll.ControlPdu) -> None:
        if self.link:
            self.link.send_ll_control_pdu(
                sender_controller=self.controller,
                sender_address=self.self_address,
                receiver_address=self.peer_address,
                packet=packet,
            )


# -----------------------------------------------------------------------------
class Controller:
    hci_sink: TransportSink | None = None

    le_connections: dict[hci.Address, Connection]  # LE Connections by peer address
    classic_connections: dict[hci.Address, Connection]  # Connections in BR/EDR
    classic_pending_commands: dict[hci.Address, dict[lmp.Opcode, asyncio.Future[int]]]
    sco_links: dict[hci.Address, ScoLink]  # SCO links by address
    central_cis_links: dict[int, CisLink]  # CIS links by handle
    peripheral_cis_links: dict[int, CisLink]  # CIS links by handle
    advertising_sets: dict[int, AdvertisingSet]  # Advertising sets by handle
    le_legacy_advertiser: LegacyAdvertiser

    hci_version: int = hci.HCI_VERSION_BLUETOOTH_CORE_5_0
    hci_revision: int = 0
    lmp_version: int = hci.HCI_VERSION_BLUETOOTH_CORE_5_0
    lmp_subversion: int = 0
    lmp_features: hci.LmpFeatureMask = (
        hci.LmpFeatureMask.LE_SUPPORTED_CONTROLLER
        | hci.LmpFeatureMask.BR_EDR_NOT_SUPPORTED
        | hci.LmpFeatureMask.EXTENDED_FEATURES
    )
    lmp_features_max_page_number: int = 3
    manufacturer_company_identifier: int = 0xFFFF
    acl_data_packet_length: int = 27
    total_num_acl_data_packets: int = 64
    le_acl_data_packet_length: int = 27
    total_num_le_acl_data_packets: int = 64
    iso_data_packet_length: int = 960
    total_num_iso_data_packets: int = 64
    event_mask: int = 0
    event_mask_page_2: int = 0
    supported_commands: set[int] = {
        hci.HCI_DISCONNECT_COMMAND,
        hci.HCI_READ_REMOTE_VERSION_INFORMATION_COMMAND,
        hci.HCI_READ_CLOCK_OFFSET_COMMAND,
        hci.HCI_READ_LMP_HANDLE_COMMAND,
        hci.HCI_SET_EVENT_MASK_COMMAND,
        hci.HCI_RESET_COMMAND,
        hci.HCI_READ_TRANSMIT_POWER_LEVEL_COMMAND,
        hci.HCI_SET_CONTROLLER_TO_HOST_FLOW_CONTROL_COMMAND,
        hci.HCI_HOST_BUFFER_SIZE_COMMAND,
        hci.HCI_HOST_NUMBER_OF_COMPLETED_PACKETS_COMMAND,
        hci.HCI_READ_LOCAL_VERSION_INFORMATION_COMMAND,
        hci.HCI_READ_LOCAL_SUPPORTED_FEATURES_COMMAND,
        hci.HCI_READ_BUFFER_SIZE_COMMAND,
        hci.HCI_READ_BD_ADDR_COMMAND,
        hci.HCI_READ_RSSI_COMMAND,
        hci.HCI_SET_EVENT_MASK_PAGE_2_COMMAND,
        hci.HCI_LE_SET_EVENT_MASK_COMMAND,
        hci.HCI_LE_READ_BUFFER_SIZE_COMMAND,
        hci.HCI_LE_READ_LOCAL_SUPPORTED_FEATURES_COMMAND,
        hci.HCI_LE_SET_RANDOM_ADDRESS_COMMAND,
        hci.HCI_LE_SET_ADVERTISING_PARAMETERS_COMMAND,
        hci.HCI_LE_READ_ADVERTISING_PHYSICAL_CHANNEL_TX_POWER_COMMAND,
        hci.HCI_LE_SET_ADVERTISING_DATA_COMMAND,
        hci.HCI_LE_SET_SCAN_RESPONSE_DATA_COMMAND,
        hci.HCI_LE_SET_ADVERTISING_ENABLE_COMMAND,
        hci.HCI_LE_SET_SCAN_PARAMETERS_COMMAND,
        hci.HCI_LE_SET_SCAN_ENABLE_COMMAND,
        hci.HCI_LE_CREATE_CONNECTION_COMMAND,
        hci.HCI_LE_CREATE_CONNECTION_CANCEL_COMMAND,
        hci.HCI_LE_READ_FILTER_ACCEPT_LIST_SIZE_COMMAND,
        hci.HCI_LE_CLEAR_FILTER_ACCEPT_LIST_COMMAND,
        hci.HCI_LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST_COMMAND,
        hci.HCI_LE_REMOVE_DEVICE_FROM_FILTER_ACCEPT_LIST_COMMAND,
        hci.HCI_LE_CONNECTION_UPDATE_COMMAND,
        hci.HCI_LE_SET_HOST_CHANNEL_CLASSIFICATION_COMMAND,
        hci.HCI_LE_READ_CHANNEL_MAP_COMMAND,
        hci.HCI_LE_READ_REMOTE_FEATURES_COMMAND,
        hci.HCI_LE_ENCRYPT_COMMAND,
        hci.HCI_LE_RAND_COMMAND,
        hci.HCI_LE_ENABLE_ENCRYPTION_COMMAND,
        hci.HCI_LE_LONG_TERM_KEY_REQUEST_REPLY_COMMAND,
        hci.HCI_LE_LONG_TERM_KEY_REQUEST_NEGATIVE_REPLY_COMMAND,
        hci.HCI_LE_READ_SUPPORTED_STATES_COMMAND,
        hci.HCI_LE_RECEIVER_TEST_COMMAND,
        hci.HCI_LE_TRANSMITTER_TEST_COMMAND,
        hci.HCI_LE_TEST_END_COMMAND,
        hci.HCI_READ_AUTHENTICATED_PAYLOAD_TIMEOUT_COMMAND,
        hci.HCI_WRITE_AUTHENTICATED_PAYLOAD_TIMEOUT_COMMAND,
        hci.HCI_LE_REMOTE_CONNECTION_PARAMETER_REQUEST_REPLY_COMMAND,
        hci.HCI_LE_REMOTE_CONNECTION_PARAMETER_REQUEST_NEGATIVE_REPLY_COMMAND,
        hci.HCI_LE_SET_DATA_LENGTH_COMMAND,
        hci.HCI_LE_READ_SUGGESTED_DEFAULT_DATA_LENGTH_COMMAND,
        hci.HCI_LE_WRITE_SUGGESTED_DEFAULT_DATA_LENGTH_COMMAND,
        hci.HCI_LE_ADD_DEVICE_TO_RESOLVING_LIST_COMMAND,
        hci.HCI_LE_REMOVE_DEVICE_FROM_RESOLVING_LIST_COMMAND,
        hci.HCI_LE_CLEAR_RESOLVING_LIST_COMMAND,
        hci.HCI_LE_READ_RESOLVING_LIST_SIZE_COMMAND,
        hci.HCI_LE_READ_PEER_RESOLVABLE_ADDRESS_COMMAND,
        hci.HCI_LE_READ_LOCAL_RESOLVABLE_ADDRESS_COMMAND,
        hci.HCI_LE_SET_ADDRESS_RESOLUTION_ENABLE_COMMAND,
        hci.HCI_LE_SET_RESOLVABLE_PRIVATE_ADDRESS_TIMEOUT_COMMAND,
        hci.HCI_LE_READ_MAXIMUM_DATA_LENGTH_COMMAND,
        hci.HCI_LE_READ_PHY_COMMAND,
        hci.HCI_LE_SET_DEFAULT_PHY_COMMAND,
        hci.HCI_LE_SET_PHY_COMMAND,
        hci.HCI_LE_RECEIVER_TEST_V2_COMMAND,
        hci.HCI_LE_TRANSMITTER_TEST_V2_COMMAND,
        hci.HCI_LE_READ_TRANSMIT_POWER_COMMAND,
        hci.HCI_LE_SET_PRIVACY_MODE_COMMAND,
        hci.HCI_LE_READ_BUFFER_SIZE_V2_COMMAND,
        hci.HCI_LE_READ_ALL_LOCAL_SUPPORTED_FEATURES_COMMAND,
        hci.HCI_LE_READ_ALL_REMOTE_FEATURES_COMMAND,
        hci.HCI_LE_SET_EVENT_MASK_V2_COMMAND,
        hci.HCI_REFRESH_ENCRYPTION_KEY_COMMAND,
        hci.HCI_REFRESH_ENCRYPTION_KEY_V2_COMMAND,
        hci.HCI_LE_ENABLE_ENCRYPTION_V2_COMMAND,
        hci.HCI_LE_SET_DATA_LENGTH_V2_COMMAND,
        hci.HCI_LE_READ_SUGGESTED_DEFAULT_DATA_LENGTH_V2_COMMAND,
        hci.HCI_LE_WRITE_SUGGESTED_DEFAULT_DATA_LENGTH_V2_COMMAND,
        hci.HCI_LE_READ_MAXIMUM_DATA_LENGTH_V2_COMMAND,
        hci.HCI_LE_SET_CIG_PARAMETERS_V2_COMMAND,
        hci.HCI_LE_CREATE_CIS_V2_COMMAND,
        hci.HCI_LE_CREATE_BIG_V2_COMMAND,
        hci.HCI_LE_SET_HDT_DEFAULT_PARAMETERS_COMMAND,
        hci.HCI_LE_SET_HDT_PARAMETERS_TEST_COMMAND,
    }
    le_event_mask: int = 0
    le_features: hci.LeFeatureMask = (
        hci.LeFeatureMask.LE_ENCRYPTION
        | hci.LeFeatureMask.CONNECTION_PARAMETERS_REQUEST_PROCEDURE
        | hci.LeFeatureMask.EXTENDED_REJECT_INDICATION
        | hci.LeFeatureMask.PERIPHERAL_INITIATED_FEATURE_EXCHANGE
        | hci.LeFeatureMask.LE_PING
        | hci.LeFeatureMask.LE_DATA_PACKET_LENGTH_EXTENSION
        | hci.LeFeatureMask.LL_PRIVACY
        | hci.LeFeatureMask.EXTENDED_SCANNER_FILTER_POLICIES
        | hci.LeFeatureMask.LE_2M_PHY
        | hci.LeFeatureMask.LE_CODED_PHY
        | hci.LeFeatureMask.CHANNEL_SELECTION_ALGORITHM_2
        | hci.LeFeatureMask.MINIMUM_NUMBER_OF_USED_CHANNELS_PROCEDURE
        | hci.LeFeatureMask.LE_EXTENDED_ADVERTISING
        | hci.LeFeatureMask.LE_PERIODIC_ADVERTISING
        | hci.LeFeatureMask.LL_EXTENDED_FEATURE_SET
        | hci.LeFeatureMask.HIGH_DATA_THROUGHPUT
        | hci.LeFeatureMask.RECEIVE_HDT6_RATE
        | hci.LeFeatureMask.TRANSMIT_HDT6_RATE
        | hci.LeFeatureMask.RECEIVE_HDT7_5_RATE
        | hci.LeFeatureMask.TRANSMIT_HDT7_5_RATE
        | hci.LeFeatureMask.HDT_PACKET_FORMAT_1
    )
    le_states: bytes = bytes.fromhex('ffff3fffff030000')
    advertising_channel_tx_power: int = 0
    filter_accept_list_size: int = 8
    filter_duplicates: bool = False
    resolving_list_size: int = 8
    supported_max_tx_octets: int = 27
    supported_max_tx_time: int = 10000
    supported_max_rx_octets: int = 27
    supported_max_rx_time: int = 10000
    suggested_max_tx_octets: int = 27
    suggested_max_tx_time: int = 0x0148
    # LE HDT PHY data length limits and default parameters
    hdt_supported_data_length: LeDataLength
    hdt_suggested_data_length: tuple[int, int]  # (max_tx_octets, max_tx_time)
    supported_max_payload_window_size: tuple[int, int] = (1, 1)  # (tx, rx)
    hdt_default_parameters: HdtDefaultParameters
    default_phy: dict[str, int]
    le_scan_type: int = 0
    le_scan_interval: int = 0x10
    le_scan_window: int = 0x10
    le_scan_enable: bool = False
    le_scan_own_address_type: int = hci.Address.RANDOM_DEVICE_ADDRESS
    le_scanning_filter_policy: int = 0
    le_address_resolution: bool = False
    le_rpa_timeout: int = 0
    sync_flow_control: bool = False
    local_name: str = 'Bumble'
    advertising_interval: int = 2000
    advertising_data: bytes | None = None
    advertising_timer_handle: asyncio.Handle | None = None
    classic_scan_enable: int = 0
    classic_page_timeout: int = 0x2000  # 5.12 s, the default in the spec
    classic_allow_role_switch: bool = True
    pending_le_connection: (
        hci.HCI_LE_Create_Connection_Command
        | hci.HCI_LE_Extended_Create_Connection_Command
        | None
    ) = None

    _random_address: hci.Address = hci.Address('00:00:00:00:00:00')

    def __init__(
        self,
        name: str,
        host_source=None,
        host_sink: TransportSink | None = None,
        link: link.LocalLink | None = None,
        public_address: bytes | str | hci.Address | None = None,
    ) -> None:
        self.name = name
        self.link = link or bumble_link.LocalLink()
        self.le_connections = {}
        self.classic_connections = {}
        self.sco_links = {}
        self.classic_pending_commands = {}
        self.central_cis_links = {}
        self.peripheral_cis_links = {}
        self.advertising_sets = {}
        self.pending_periodic_advertising_syncs: dict[tuple[hci.Address, int], int] = {}
        self.established_periodic_advertising_syncs: dict[
            int, tuple[hci.Address, int]
        ] = {}
        # The default before HCI_LE_Set_Default_PHY is first issued is for All_PHYs to
        # equal 0x00 and for TX_PHYs and RX_PHYs to both equal 0x03 if the device
        # supports the LE 2M PHY and 0x01 otherwise.
        default_phys = int(
            self.supported_le_phys & (hci.PhyBit.LE_1M | hci.PhyBit.LE_2M)
        )
        self.default_phy = {
            'all_phys': 0,
            'tx_phys': default_phys,
            'rx_phys': default_phys,
        }
        self.hdt_supported_data_length = LeDataLength(
            max_tx_octets=0x1FEF,
            max_tx_time=0x4290,
            max_rx_octets=0x1FEF,
            max_rx_time=0x4290,
        )
        self.hdt_suggested_data_length = (0x1FEF, 0x4290)
        self.hdt_default_parameters = HdtDefaultParameters()
        self.le_legacy_advertiser = LegacyAdvertiser(self)

        if isinstance(public_address, hci.Address):
            self._public_address = public_address
        elif public_address is not None:
            self._public_address = hci.Address(
                public_address, hci.Address.PUBLIC_DEVICE_ADDRESS
            )
        else:
            self._public_address = hci.Address('00:00:00:00:00:00')

        # Set the source and sink interfaces
        if host_source:
            host_source.set_packet_sink(self)
        self.host = host_sink

        # Add this controller to the link if specified
        if link:
            link.add_controller(self)

        self.terminated: asyncio.Future[Any] = (
            asyncio.get_running_loop().create_future()
        )

    @property
    def host(self) -> TransportSink | None:
        return self.hci_sink

    @host.setter
    def host(self, host: TransportSink | None) -> None:
        '''
        Sets the host (sink) for this controller, and set this controller as the
        controller (sink) for the host
        '''
        self.set_packet_sink(host)

    def set_packet_sink(self, sink: TransportSink | None) -> None:
        '''
        Method from the Packet Source interface
        '''
        self.hci_sink = sink

    @property
    def public_address(self) -> hci.Address:
        return self._public_address

    @public_address.setter
    def public_address(self, address: hci.Address | str) -> None:
        if isinstance(address, str):
            address = hci.Address(address)
        self._public_address = address

    @property
    def random_address(self) -> hci.Address:
        return self._random_address

    @random_address.setter
    def random_address(self, address: hci.Address | str) -> None:
        if isinstance(address, str):
            address = hci.Address(address)
        self._random_address = address
        logger.debug(f'new random address: {address}')

    @property
    def lmp_features_bytes(self) -> bytes:
        return self.lmp_features.to_bytes(
            (self.lmp_features_max_page_number + 1) * 8, 'little'
        )

    # LE Features page 0 has 8 octets, pages 1 to 10 have 24 octets each.
    LE_FEATURES_PAGE_0_SIZE = 8
    LE_FEATURES_PAGE_SIZE = 24
    LE_FEATURES_MAX_PAGE = hci.LE_FEATURES_MAX_PAGE

    @classmethod
    def le_features_size(cls, max_page: int) -> int:
        '''Size, in octets, of the LE features pages 0 to max_page.'''
        return cls.LE_FEATURES_PAGE_0_SIZE + max_page * cls.LE_FEATURES_PAGE_SIZE

    @property
    def le_features_max_page(self) -> int:
        bit_length = self.le_features.value.bit_length()
        if bit_length <= self.LE_FEATURES_PAGE_0_SIZE * 8:
            return 0
        return 1 + (bit_length - 1 - self.LE_FEATURES_PAGE_0_SIZE * 8) // (
            self.LE_FEATURES_PAGE_SIZE * 8
        )

    def le_features_bytes(self, max_page: int = 0) -> bytes:
        '''LE features pages 0 to max_page, as little-endian bytes.'''
        size = self.le_features_size(max_page)
        return (self.le_features.value & ((1 << (size * 8)) - 1)).to_bytes(
            size, 'little'
        )

    @property
    def supported_le_phys(self) -> hci.PhyBit:
        phys = hci.PhyBit.LE_1M
        if self.le_features & hci.LeFeatureMask.LE_2M_PHY:
            phys |= hci.PhyBit.LE_2M
        if self.le_features & hci.LeFeatureMask.LE_CODED_PHY:
            phys |= hci.PhyBit.LE_CODED
        if self.le_features & hci.LeFeatureMask.HIGH_DATA_THROUGHPUT:
            phys |= hci.PhyBit.LE_HDT
        return phys

    @property
    def supports_hdt(self) -> bool:
        return bool(self.le_features & hci.LeFeatureMask.HIGH_DATA_THROUGHPUT)

    def is_le_event_unmasked(self, subevent_code: int) -> bool:
        return bool(
            self.le_event_mask
            & (1 << hci.HCI_LE_Set_Event_Mask_V2_Command.event_bit(subevent_code))
        )

    def is_event_page_2_unmasked(self, event_code: int) -> bool:
        # The bit number for each event code on page 2 is 64 less than the event code.
        return bool(self.event_mask_page_2 & (1 << (event_code - 64)))

    # Packet Sink protocol (packets coming from the host via HCI)
    def on_packet(self, packet: bytes) -> None:
        self.on_hci_packet(hci.HCI_Packet.from_bytes(packet))

    def on_hci_packet(self, packet: hci.HCI_Packet) -> None:
        logger.debug(
            f'{color("<<<", "blue")} [{self.name}] '
            f'{color("HOST -> CONTROLLER", "blue")}: {packet}'
        )

        # If the packet is a command, invoke the handler for this packet
        match packet:
            case hci.HCI_Command():
                self.on_hci_command_packet(packet)
            case hci.HCI_AclDataPacket():
                self.on_hci_acl_data_packet(packet)
            case hci.HCI_Event():
                self.on_hci_event_packet(packet)
            case _:
                logger.warning(f'!!! unknown packet type {packet.hci_packet_type}')

    def on_hci_command_packet(self, command: hci.HCI_Command) -> None:
        handler_name = f'on_{command.name.lower()}'
        handler = getattr(self, handler_name, self.on_hci_command)
        result: hci.HCI_ReturnParameters | None = handler(command)
        if isinstance(command, hci.HCI_SyncCommand):
            if result is None:
                logger.error("Sync command handlers should return parameters, got None")
                return
            self.send_hci_packet(
                hci.HCI_Command_Complete_Event(
                    num_hci_command_packets=1,
                    command_opcode=command.op_code,
                    return_parameters=result,
                )
            )
        elif result is not None:
            logger.error("Async command handlers should return None, got %s", result)

    def on_hci_event_packet(self, _event: hci.HCI_Packet) -> None:
        logger.warning('!!! unexpected event packet')

    def on_hci_acl_data_packet(self, packet: hci.HCI_AclDataPacket) -> None:
        # Look for the connection to which this data belongs
        connection = self.find_connection_by_handle(packet.connection_handle)
        if connection is None:
            logger.warning(
                f'!!! no connection for handle 0x{packet.connection_handle:04X}'
            )
            return

        # Pass the packet to the connection
        connection.on_hci_acl_data_packet(packet)

    def send_hci_packet(self, packet: hci.HCI_Packet) -> None:
        logger.debug(
            f'{color(">>>", "green")} [{self.name}] '
            f'{color("CONTROLLER -> HOST", "green")}: {packet}'
        )
        if self.host:
            asyncio.get_running_loop().call_soon(self.host.on_packet, bytes(packet))

    def _send_hci_command_status(self, status: int, op_code: int) -> None:
        self.send_hci_packet(
            hci.HCI_Command_Status_Event(
                status=status, num_hci_command_packets=1, command_opcode=op_code
            )
        )

    # This method allows the controller to emulate the same API as a transport source
    async def wait_for_termination(self) -> None:
        await self.terminated

    ############################################################
    # Link connections
    ############################################################
    def allocate_connection_handle(self) -> int:
        current_handles = set(
            cast(Connection | CisLink | ScoLink, link).handle
            for link in itertools.chain(
                self.le_connections.values(),
                self.classic_connections.values(),
                self.sco_links.values(),
                self.central_cis_links.values(),
                self.peripheral_cis_links.values(),
            )
        )
        return next(
            handle
            for handle in range(0x0001, 0xEFF + 1)
            if handle not in current_handles
        )

    def find_connection_by_handle(self, handle: int) -> Connection | None:
        for connection in itertools.chain(
            self.le_connections.values(),
            self.classic_connections.values(),
        ):
            if connection.handle == handle:
                return connection
        return None

    def find_le_connection_by_handle(self, handle: int) -> Connection | None:
        for connection in self.le_connections.values():
            if connection.handle == handle:
                return connection
        return None

    def find_classic_connection_by_handle(self, handle: int) -> Connection | None:
        for connection in self.classic_connections.values():
            if connection.handle == handle:
                return connection
        return None

    def find_classic_sco_link_by_handle(self, handle: int) -> ScoLink | None:
        for connection in self.sco_links.values():
            if connection.handle == handle:
                return connection
        return None

    def find_iso_link_by_handle(self, handle: int) -> CisLink | None:
        return self.central_cis_links.get(handle) or self.peripheral_cis_links.get(
            handle
        )

    def send_advertising_pdu(self, packet: ll.AdvertisingPdu) -> None:
        logger.debug("[%s] >>> Advertising PDU: %s", self.name, packet)
        if self.link:
            self.link.send_advertising_pdu(self, packet)

    def on_ll_control_pdu(
        self,
        sender_address: hci.Address,
        receiver_address: hci.Address,
        packet: ll.ControlPdu,
    ) -> None:
        connection = self.le_connections.get(sender_address)
        if connection is None or connection.self_address != receiver_address:
            return
        logger.debug("[%s] <<< LL Control PDU: %s", self.name, packet)

        match packet:
            case ll.TerminateInd():
                self.on_le_disconnected(connection, packet.error_code)
            case ll.CisReq():
                self.on_le_cis_request(connection, packet.cig_id, packet.cis_id)
            case ll.CisRsp():
                self.on_le_cis_established(packet.cig_id, packet.cis_id)
                connection.send_ll_control_pdu(ll.CisInd(packet.cig_id, packet.cis_id))
            case ll.CisInd():
                self.on_le_cis_established(packet.cig_id, packet.cis_id)
            case ll.CisTerminateInd():
                self.on_le_cis_disconnected(packet.cig_id, packet.cis_id)
            case ll.EncReq():
                self.on_le_encryption_request(connection, packet)
            case ll.StartEncRsp():
                self.on_le_encryption_change(connection, hci.HCI_ErrorCode.SUCCESS)
            case ll.RejectExtInd(
                reject_opcode=ll.ControlPdu.Opcode.LL_ENC_REQ, error_code=error_code
            ):
                self.on_le_encryption_change(connection, error_code)
            case ll.FeatureReq() | ll.PeripheralFeatureReq():
                connection.send_ll_control_pdu(
                    ll.FeatureRsp(feature_set=self.le_features_bytes())
                )
            case ll.FeatureRsp(feature_set):
                self.send_hci_packet(
                    hci.HCI_LE_Read_Remote_Features_Complete_Event(
                        status=hci.HCI_ErrorCode.SUCCESS,
                        connection_handle=connection.handle,
                        le_features=feature_set,
                    )
                )
            case ll.FeatureExtReq():
                max_page = self.le_features_max_page
                connection.send_ll_control_pdu(
                    ll.FeatureExtRsp(
                        max_page=max_page,
                        feature_set=self.le_features_bytes(max_page),
                    )
                )
            case ll.FeatureExtRsp():
                self.on_le_all_remote_features(connection, packet)
            case ll.LengthReq():
                self.on_le_length_request(connection, packet)
            case ll.LengthRsp():
                self.on_le_length_response(connection, packet)
            case ll.PhyReq():
                self.on_le_phy_request(connection, packet)
            case ll.PhyUpdateInd():
                self.on_le_phy_update_indication(connection, packet)
            case ll.ConnectionUpdateInd():
                self.send_hci_packet(
                    hci.HCI_LE_Connection_Update_Complete_Event(
                        status=hci.HCI_ErrorCode.SUCCESS,
                        connection_handle=connection.handle,
                        connection_interval=packet.interval,
                        peripheral_latency=packet.latency,
                        supervision_timeout=packet.timeout,
                    )
                )
            case ll.ConnectionRateInd():
                self.send_hci_packet(
                    hci.HCI_LE_Connection_Rate_Change_Event(
                        status=hci.HCI_ErrorCode.SUCCESS,
                        connection_handle=connection.handle,
                        connection_interval=packet.interval,
                        subrate_factor=packet.subrate_factor,
                        peripheral_latency=packet.peripheral_latency,
                        continuation_number=packet.continuation_number,
                        supervision_timeout=packet.timeout,
                    )
                )
            case ll.SubrateInd():
                self.send_hci_packet(
                    hci.HCI_LE_Subrate_Change_Event(
                        status=hci.HCI_ErrorCode.SUCCESS,
                        connection_handle=connection.handle,
                        subrate_factor=packet.subrate_factor,
                        peripheral_latency=packet.peripheral_latency,
                        continuation_number=packet.continuation_number,
                        supervision_timeout=packet.timeout,
                    )
                )
            case ll.CsConfigReq():
                self.send_hci_packet(
                    hci.HCI_LE_CS_Config_Complete_Event(
                        status=hci.HCI_ErrorCode.SUCCESS,
                        connection_handle=connection.handle,
                        config_id=packet.config_id,
                        action=packet.action,
                        main_mode_type=packet.main_mode_type,
                        sub_mode_type=packet.sub_mode_type,
                        min_main_mode_steps=packet.min_main_mode_steps,
                        max_main_mode_steps=packet.max_main_mode_steps,
                        main_mode_repetition=packet.main_mode_repetition,
                        mode_0_steps=packet.mode_0_steps,
                        role=packet.role,
                        rtt_type=packet.rtt_type,
                        cs_sync_phy=packet.cs_sync_phy,
                        channel_map=packet.channel_map,
                        channel_map_repetition=packet.channel_map_repetition,
                        channel_selection_type=packet.channel_selection_type,
                        ch3c_shape=packet.ch3c_shape,
                        ch3c_jump=packet.ch3c_jump,
                        reserved=0,
                        t_ip1_time=10,
                        t_ip2_time=10,
                        t_fcs_time=10,
                        t_pm_time=10,
                    )
                )
                reply_role = (
                    hci.CsRole.INITIATOR
                    if packet.role == hci.CsRole.REFLECTOR
                    else hci.CsRole.REFLECTOR
                )
                connection.send_ll_control_pdu(
                    ll.CsConfigRsp(
                        config_id=packet.config_id,
                        action=packet.action,
                        main_mode_type=packet.main_mode_type,
                        sub_mode_type=packet.sub_mode_type,
                        min_main_mode_steps=packet.min_main_mode_steps,
                        max_main_mode_steps=packet.max_main_mode_steps,
                        main_mode_repetition=packet.main_mode_repetition,
                        mode_0_steps=packet.mode_0_steps,
                        role=reply_role,
                        rtt_type=packet.rtt_type,
                        cs_sync_phy=packet.cs_sync_phy,
                        channel_map=packet.channel_map,
                        channel_map_repetition=packet.channel_map_repetition,
                        channel_selection_type=packet.channel_selection_type,
                        ch3c_shape=packet.ch3c_shape,
                        ch3c_jump=packet.ch3c_jump,
                    )
                )
            case ll.CsConfigRsp():
                self.send_hci_packet(
                    hci.HCI_LE_CS_Config_Complete_Event(
                        status=hci.HCI_ErrorCode.SUCCESS,
                        connection_handle=connection.handle,
                        config_id=packet.config_id,
                        action=packet.action,
                        main_mode_type=packet.main_mode_type,
                        sub_mode_type=packet.sub_mode_type,
                        min_main_mode_steps=packet.min_main_mode_steps,
                        max_main_mode_steps=packet.max_main_mode_steps,
                        main_mode_repetition=packet.main_mode_repetition,
                        mode_0_steps=packet.mode_0_steps,
                        role=packet.role,
                        rtt_type=packet.rtt_type,
                        cs_sync_phy=packet.cs_sync_phy,
                        channel_map=packet.channel_map,
                        channel_map_repetition=packet.channel_map_repetition,
                        channel_selection_type=packet.channel_selection_type,
                        ch3c_shape=packet.ch3c_shape,
                        ch3c_jump=packet.ch3c_jump,
                        reserved=0,
                        t_ip1_time=10,
                        t_ip2_time=10,
                        t_fcs_time=10,
                        t_pm_time=10,
                    )
                )
            case ll.CsSecReq():
                self.send_hci_packet(
                    hci.HCI_LE_CS_Security_Enable_Complete_Event(
                        status=hci.HCI_ErrorCode.SUCCESS,
                        connection_handle=connection.handle,
                    )
                )
                connection.send_ll_control_pdu(ll.CsSecRsp())
            case ll.CsSecRsp():
                self.send_hci_packet(
                    hci.HCI_LE_CS_Security_Enable_Complete_Event(
                        status=hci.HCI_ErrorCode.SUCCESS,
                        connection_handle=connection.handle,
                    )
                )
            case ll.CsReq():
                connection.send_ll_control_pdu(
                    ll.CsRsp(
                        config_id=packet.config_id,
                        state=packet.state,
                    )
                )
            case ll.CsRsp():
                connection.send_ll_control_pdu(
                    ll.CsInd(
                        config_id=packet.config_id,
                        state=packet.state,
                    )
                )
                self.send_hci_packet(
                    hci.HCI_LE_CS_Procedure_Enable_Complete_Event(
                        status=hci.HCI_ErrorCode.SUCCESS,
                        connection_handle=connection.handle,
                        config_id=packet.config_id,
                        state=packet.state,
                        tone_antenna_config_selection=0,
                        selected_tx_power=0,
                        subevent_len=1250,
                        subevents_per_event=1,
                        subevent_interval=10,
                        event_interval=10,
                        procedure_interval=10,
                        procedure_count=1,
                        max_procedure_len=100,
                    )
                )
            case ll.CsInd():
                self.send_hci_packet(
                    hci.HCI_LE_CS_Procedure_Enable_Complete_Event(
                        status=hci.HCI_ErrorCode.SUCCESS,
                        connection_handle=connection.handle,
                        config_id=packet.config_id,
                        state=packet.state,
                        tone_antenna_config_selection=0,
                        selected_tx_power=0,
                        subevent_len=1250,
                        subevents_per_event=1,
                        subevent_interval=10,
                        event_interval=10,
                        procedure_interval=10,
                        procedure_count=1,
                        max_procedure_len=100,
                    )
                )

    def on_ll_advertising_pdu(self, packet: ll.AdvertisingPdu) -> None:
        logger.debug("[%s] <<< Advertising PDU: %s", self.name, packet)
        match packet:
            case ll.ConnectInd():
                self.on_le_connect_ind(packet)
            case ll.AdvInd() | ll.AdvExtInd():
                self.on_advertising_pdu(packet)

    def on_le_connect_ind(self, packet: ll.ConnectInd) -> None:
        '''
        Called when an incoming connection occurs from a central on the link
        '''
        advertiser: LegacyAdvertiser | AdvertisingSet | None
        if (
            self.le_legacy_advertiser.address == packet.advertiser_address
            and self.le_legacy_advertiser.enabled
        ):
            advertiser = self.le_legacy_advertiser
        else:
            advertiser = next(
                (
                    advertising_set
                    for advertising_set in self.advertising_sets.values()
                    if advertising_set.address == packet.advertiser_address
                    and advertising_set.enabled
                ),
                None,
            )

        if not advertiser:
            # This is not send to us.
            return

        # Allocate (or reuse) a connection handle
        peer_address = packet.initiator_address
        if peer_address in self.le_connections:
            logger.debug("LE connection for %s already exists", peer_address)
            return

        connection_handle = self.allocate_connection_handle()
        connection = Connection(
            controller=self,
            handle=connection_handle,
            role=hci.Role.PERIPHERAL,
            self_address=packet.advertiser_address,
            peer_address=peer_address,
            link=self.link,
            transport=PhysicalTransport.LE,
            link_type=hci.HCI_Connection_Complete_Event.LinkType.ACL,
        )
        self.le_connections[peer_address] = connection
        logger.debug(f'New PERIPHERAL connection handle: 0x{connection_handle:04X}')

        # Then say that the connection has completed
        self.send_le_connection_complete_event(
            connection_handle=connection.handle,
            role=connection.role,
            peer_address=peer_address,
            connection_interval=packet.interval,
            peripheral_latency=packet.latency,
            supervision_timeout=packet.timeout,
            central_clock_accuracy=7,  # FIXME
        )

        if isinstance(advertiser, AdvertisingSet):
            self.send_hci_packet(
                hci.HCI_LE_Advertising_Set_Terminated_Event(
                    status=hci.HCI_ErrorCode.SUCCESS,
                    advertising_handle=advertiser.handle,
                    connection_handle=connection.handle,
                    num_completed_extended_advertising_events=0,
                )
            )
        advertiser.stop()

    def on_le_disconnected(self, connection: Connection, reason: int) -> None:
        # Send a disconnection complete event
        self.send_hci_packet(
            hci.HCI_Disconnection_Complete_Event(
                status=hci.HCI_ErrorCode.SUCCESS,
                connection_handle=connection.handle,
                reason=reason,
            )
        )

        self.le_connections.pop(connection.peer_address, None)

    def create_le_connection(self, peer_address: hci.Address) -> None:
        '''
        Called when we receive advertisement matching connection filter.
        '''
        pending_le_connection = self.pending_le_connection
        assert pending_le_connection

        self_address = (
            self.public_address
            if pending_le_connection.own_address_type == hci.OwnAddressType.PUBLIC
            else self.random_address
        )

        # Allocate (or reuse) a connection handle
        peer_address = pending_le_connection.peer_address
        if peer_address in self.le_connections:
            logger.error("Connection for %s already exists?", peer_address)
            return

        connection_handle = self.allocate_connection_handle()
        connection = Connection(
            controller=self,
            handle=connection_handle,
            role=hci.Role.CENTRAL,
            self_address=self_address,
            peer_address=peer_address,
            link=self.link,
            transport=PhysicalTransport.LE,
            link_type=hci.HCI_Connection_Complete_Event.LinkType.ACL,
        )
        self.le_connections[peer_address] = connection
        logger.debug(f'New CENTRAL connection handle: 0x{connection_handle:04X}')

        if isinstance(
            pending_le_connection, hci.HCI_LE_Extended_Create_Connection_Command
        ):
            interval = pending_le_connection.connection_interval_mins[0]
            latency = pending_le_connection.max_latencies[0]
            timeout = pending_le_connection.supervision_timeouts[0]
        else:
            interval = pending_le_connection.connection_interval_min
            latency = pending_le_connection.max_latency
            timeout = pending_le_connection.supervision_timeout

        self.send_advertising_pdu(
            ll.ConnectInd(
                initiator_address=self_address,
                advertiser_address=peer_address,
                interval=interval,
                latency=latency,
                timeout=timeout,
            )
        )
        # Say that the connection has completed
        self.send_le_connection_complete_event(
            connection_handle=connection.handle if connection else 0,
            role=hci.Role.CENTRAL,
            peer_address=peer_address,
            connection_interval=interval,
            peripheral_latency=latency,
            supervision_timeout=timeout,
            central_clock_accuracy=0,
        )
        self.pending_le_connection = None

    def send_le_connection_complete_event(
        self,
        connection_handle: int,
        role: hci.Role,
        peer_address: hci.Address,
        connection_interval: int,
        peripheral_latency: int,
        supervision_timeout: int,
        central_clock_accuracy: int,
    ) -> None:
        '''
        Send an LE Enhanced Connection Complete event if the host has unmasked it,
        otherwise an LE Connection Complete event (Vol 4, Part E - 7.7.65.10).
        '''
        if self.le_event_mask & (
            1 << (hci.HCI_LE_ENHANCED_CONNECTION_COMPLETE_EVENT - 1)
        ):
            self.send_hci_packet(
                hci.HCI_LE_Enhanced_Connection_Complete_Event(
                    status=hci.HCI_ErrorCode.SUCCESS,
                    connection_handle=connection_handle,
                    role=role,
                    peer_address_type=peer_address.address_type,
                    peer_address=peer_address,
                    local_resolvable_private_address=hci.Address.ANY_RANDOM,
                    peer_resolvable_private_address=hci.Address.ANY_RANDOM,
                    connection_interval=connection_interval,
                    peripheral_latency=peripheral_latency,
                    supervision_timeout=supervision_timeout,
                    central_clock_accuracy=central_clock_accuracy,
                )
            )
        else:
            self.send_hci_packet(
                hci.HCI_LE_Connection_Complete_Event(
                    status=hci.HCI_ErrorCode.SUCCESS,
                    connection_handle=connection_handle,
                    role=role,
                    peer_address_type=peer_address.address_type,
                    peer_address=peer_address,
                    connection_interval=connection_interval,
                    peripheral_latency=peripheral_latency,
                    supervision_timeout=supervision_timeout,
                    central_clock_accuracy=central_clock_accuracy,
                )
            )

    def on_le_encryption_request(
        self, connection: Connection, packet: ll.EncReq
    ) -> None:
        # The peripheral's host provides the LTK, which must match the central's.
        connection.le_encryption.request = packet
        self.send_hci_packet(
            hci.HCI_LE_Long_Term_Key_Request_Event(
                connection_handle=connection.handle,
                random_number=packet.rand,
                encryption_diversifier=packet.ediv,
            )
        )

    def on_le_long_term_key_reply(
        self, connection: Connection, request: ll.EncReq, long_term_key: bytes | None
    ) -> None:
        if long_term_key is None:
            connection.send_ll_control_pdu(
                ll.RejectExtInd(
                    reject_opcode=ll.ControlPdu.Opcode.LL_ENC_REQ,
                    error_code=hci.HCI_ErrorCode.PIN_OR_KEY_MISSING_ERROR,
                )
            )
        elif long_term_key != request.ltk:
            # The peers cannot decrypt each other's packets.
            reason = hci.HCI_ErrorCode.CONNECTION_TERMINATED_DUE_TO_MIC_FAILURE_ERROR
            connection.send_ll_control_pdu(ll.TerminateInd(reason))
            self.on_le_disconnected(connection, reason)
        else:
            connection.send_ll_control_pdu(ll.StartEncRsp())
            self.on_le_encryption_change(connection, hci.HCI_ErrorCode.SUCCESS)

    def on_le_encryption_change(self, connection: Connection, status: int) -> None:
        if status == hci.HCI_ErrorCode.SUCCESS and connection.le_encryption.encrypted:
            # The connection was already encrypted: this is a key refresh.
            self.send_encryption_key_refresh_complete_event(connection, status)
            return

        if status == hci.HCI_ErrorCode.SUCCESS:
            connection.le_encryption.encrypted = True
        self.send_encryption_change_event(connection, status)

    def le_mic_length(self, connection: Connection) -> hci.HdtMicLength:
        '''
        Length of the MIC used on an (encrypted) LE connection.
        '''
        if hci.Phy.LE_HDT in (connection.le_phy.tx_phy, connection.le_phy.rx_phy):
            return hci.HdtMicLength(connection.le_encryption.hdt_mic_length)
        return hci.HdtMicLength.MIC_32_BITS

    def send_encryption_change_event(self, connection: Connection, status: int) -> None:
        '''
        Send the highest version of the HCI_Encryption_Change event unmasked by the
        host (Vol 4, Part E - 7.7.8).
        '''
        encryption_enabled = int(status == hci.HCI_ErrorCode.SUCCESS)
        if self.is_event_page_2_unmasked(hci.HCI_ENCRYPTION_CHANGE_V3_EVENT):
            self.send_hci_packet(
                hci.HCI_Encryption_Change_V3_Event(
                    status=status,
                    connection_handle=connection.handle,
                    encryption_enabled=encryption_enabled,
                    encryption_key_size=16,
                    mic_length=self.le_mic_length(connection),
                    key_schedule_enabled=hci.KeyScheduleEnabled.NOT_USED,
                    key_schedule_debug_flag=0,
                )
            )
        elif self.is_event_page_2_unmasked(hci.HCI_ENCRYPTION_CHANGE_V2_EVENT):
            self.send_hci_packet(
                hci.HCI_Encryption_Change_V2_Event(
                    status=status,
                    connection_handle=connection.handle,
                    encryption_enabled=encryption_enabled,
                    encryption_key_size=16,
                )
            )
        else:
            self.send_hci_packet(
                hci.HCI_Encryption_Change_Event(
                    status=status,
                    connection_handle=connection.handle,
                    encryption_enabled=encryption_enabled,
                )
            )

    def send_encryption_key_refresh_complete_event(
        self, connection: Connection, status: int
    ) -> None:
        '''
        Send the highest version of the HCI_Encryption_Key_Refresh_Complete event
        unmasked by the host (Vol 4, Part E - 7.7.39).
        '''
        if self.is_event_page_2_unmasked(
            hci.HCI_ENCRYPTION_KEY_REFRESH_COMPLETE_V2_EVENT
        ):
            self.send_hci_packet(
                hci.HCI_Encryption_Key_Refresh_Complete_V2_Event(
                    status=status,
                    connection_handle=connection.handle,
                    mic_length=self.le_mic_length(connection),
                    key_schedule_enabled=hci.KeyScheduleEnabled.NOT_USED,
                    key_schedule_debug_flag=0,
                )
            )
        else:
            self.send_hci_packet(
                hci.HCI_Encryption_Key_Refresh_Complete_Event(
                    status=status, connection_handle=connection.handle
                )
            )

    def on_le_all_remote_features(
        self, connection: Connection, packet: ll.FeatureExtRsp
    ) -> None:
        if (pages_requested := connection.pending_le_feature_pages_requested) is None:
            logger.warning('unexpected LL_FEATURE_EXT_RSP')
            return
        connection.pending_le_feature_pages_requested = None

        max_valid_page = min(pages_requested, packet.max_page)
        valid_size = self.le_features_size(max_valid_page)
        self.send_hci_packet(
            hci.HCI_LE_Read_All_Remote_Features_Complete_Event(
                status=hci.HCI_ErrorCode.SUCCESS,
                connection_handle=connection.handle,
                max_remote_page=packet.max_page,
                max_valid_page=max_valid_page,
                le_features=packet.feature_set[:valid_size].ljust(
                    self.le_features_size(self.LE_FEATURES_MAX_PAGE), b'\x00'
                ),
            )
        )

    ############################################################
    # LE Data Length
    ############################################################
    def le_supported_data_length(self, phys: int) -> LeDataLength:
        '''
        Supported LE data length limits for the given PHYS.
        '''
        if phys == hci.DataLengthPhys.LE_HDT:
            return self.hdt_supported_data_length
        return LeDataLength(
            max_tx_octets=self.supported_max_tx_octets,
            max_tx_time=self.supported_max_tx_time,
            max_rx_octets=self.supported_max_rx_octets,
            max_rx_time=self.supported_max_rx_time,
        )

    def le_suggested_data_length(self, phys: int) -> tuple[int, int]:
        if phys == hci.DataLengthPhys.LE_HDT:
            return self.hdt_suggested_data_length
        return (self.suggested_max_tx_octets, self.suggested_max_tx_time)

    def le_local_data_length(self, connection: Connection, phys: int) -> LeDataLength:
        '''
        Local LE data length limits of a connection.
        '''
        supported = self.le_supported_data_length(phys)
        tx_octets, tx_time = connection.data_length_preferences.get(
            phys, self.le_suggested_data_length(phys)
        )
        return LeDataLength(
            max_tx_octets=min(tx_octets, supported.max_tx_octets),
            max_tx_time=min(tx_time, supported.max_tx_time),
            max_rx_octets=supported.max_rx_octets,
            max_rx_time=supported.max_rx_time,
        )

    def send_le_length_pdu(
        self, connection: Connection, phys: int, response: bool
    ) -> None:
        local = self.le_local_data_length(connection, phys)
        pdu_class = ll.LengthRsp if response else ll.LengthReq
        connection.send_ll_control_pdu(
            pdu_class(
                max_rx_octets=local.max_rx_octets,
                max_rx_time=local.max_rx_time,
                max_tx_octets=local.max_tx_octets,
                max_tx_time=local.max_tx_time,
                phys=phys,
            )
        )

    def update_le_effective_data_length(
        self, connection: Connection, packet: ll.LengthReq | ll.LengthRsp
    ) -> None:
        local = self.le_local_data_length(connection, packet.phys)
        effective = LeDataLength(
            max_tx_octets=min(local.max_tx_octets, packet.max_rx_octets),
            max_tx_time=min(local.max_tx_time, packet.max_rx_time),
            max_rx_octets=min(local.max_rx_octets, packet.max_tx_octets),
            max_rx_time=min(local.max_rx_time, packet.max_tx_time),
        )
        if connection.effective_data_lengths.get(packet.phys) == effective:
            # This event shall not be generated if the values have not changed.
            return
        connection.effective_data_lengths[packet.phys] = effective
        self.send_le_data_length_change_event(connection, packet.phys, effective)

    def send_le_data_length_change_event(
        self,
        connection: Connection,
        phys: int,
        data_length: LeDataLength,
    ) -> None:
        '''
        Send the highest version of the HCI_LE_Data_Length_Change event unmasked by
        the host (Vol 4, Part E - 7.7.65.7).
        '''
        if self.is_le_event_unmasked(hci.HCI_LE_DATA_LENGTH_CHANGE_V2_EVENT):
            self.send_hci_packet(
                hci.HCI_LE_Data_Length_Change_V2_Event(
                    connection_handle=connection.handle,
                    max_tx_octets=data_length.max_tx_octets,
                    max_tx_time=data_length.max_tx_time,
                    max_rx_octets=data_length.max_rx_octets,
                    max_rx_time=data_length.max_rx_time,
                    phys=phys,
                )
            )
        elif phys == hci.DataLengthPhys.GFSK:
            # Without PHYS, the parameters apply to GFSK PHYs.
            self.send_hci_packet(
                hci.HCI_LE_Data_Length_Change_Event(
                    connection_handle=connection.handle,
                    max_tx_octets=data_length.max_tx_octets,
                    max_tx_time=data_length.max_tx_time,
                    max_rx_octets=data_length.max_rx_octets,
                    max_rx_time=data_length.max_rx_time,
                )
            )

    def on_le_length_request(
        self, connection: Connection, packet: ll.LengthReq
    ) -> None:
        self.send_le_length_pdu(connection, packet.phys, response=True)
        self.update_le_effective_data_length(connection, packet)

    def on_le_length_response(
        self, connection: Connection, packet: ll.LengthRsp
    ) -> None:
        self.update_le_effective_data_length(connection, packet)

    ############################################################
    # LE PHY
    ############################################################
    # Order in which PHYs are selected when several are possible.
    LE_PHY_SELECTION_ORDER = (
        hci.Phy.LE_HDT,
        hci.Phy.LE_2M,
        hci.Phy.LE_1M,
        hci.Phy.LE_CODED,
    )

    def le_preferred_phys(self, connection: Connection) -> tuple[int, int]:
        '''
        PHYs, as (TX_PHYs, RX_PHYs) bit fields, that the local Controller may use on
        a connection.
        '''
        supported = int(self.supported_le_phys)
        tx_phys = (
            supported if connection.le_phy.all_phys & 1 else connection.le_phy.tx_phys
        )
        rx_phys = (
            supported if connection.le_phy.all_phys & 2 else connection.le_phy.rx_phys
        )
        return (tx_phys & supported, rx_phys & supported)

    def select_le_phy(self, phys: int, current: hci.Phy) -> hci.Phy:
        for phy in self.LE_PHY_SELECTION_ORDER:
            if phys & (1 << hci.HCI_LE_PHY_TYPE_TO_BIT[phy]):
                return phy
        return current

    def set_le_connection_phy(
        self,
        connection: Connection,
        phy_c_to_p: int,
        phy_p_to_c: int,
        always_notify: bool,
    ) -> None:
        if connection.role == hci.Role.CENTRAL:
            tx_phy, rx_phy = hci.Phy(phy_c_to_p), hci.Phy(phy_p_to_c)
        else:
            tx_phy, rx_phy = hci.Phy(phy_p_to_c), hci.Phy(phy_c_to_p)
        changed = (tx_phy, rx_phy) != (
            connection.le_phy.tx_phy,
            connection.le_phy.rx_phy,
        )
        connection.le_phy.tx_phy, connection.le_phy.rx_phy = tx_phy, rx_phy
        if changed or always_notify:
            self.send_hci_packet(
                hci.HCI_LE_PHY_Update_Complete_Event(
                    status=hci.HCI_ErrorCode.SUCCESS,
                    connection_handle=connection.handle,
                    tx_phy=tx_phy,
                    rx_phy=rx_phy,
                )
            )

    def on_le_phy_request(self, connection: Connection, packet: ll.PhyReq) -> None:
        local_tx_phys, local_rx_phys = self.le_preferred_phys(connection)
        # The peer transmits on what we receive, and receives on what we transmit.
        rx_phy = self.select_le_phy(
            packet.tx_phys & local_rx_phys, connection.le_phy.rx_phy
        )
        tx_phy = self.select_le_phy(
            packet.rx_phys & local_tx_phys, connection.le_phy.tx_phy
        )
        if connection.role == hci.Role.CENTRAL:
            phy_c_to_p, phy_p_to_c = tx_phy, rx_phy
        else:
            phy_c_to_p, phy_p_to_c = rx_phy, tx_phy
        connection.send_ll_control_pdu(
            ll.PhyUpdateInd(phy_c_to_p=phy_c_to_p, phy_p_to_c=phy_p_to_c)
        )
        self.set_le_connection_phy(
            connection, phy_c_to_p, phy_p_to_c, always_notify=False
        )

    def on_le_phy_update_indication(
        self, connection: Connection, packet: ll.PhyUpdateInd
    ) -> None:
        self.set_le_connection_phy(
            connection, packet.phy_c_to_p, packet.phy_p_to_c, always_notify=True
        )

    def on_link_acl_data(
        self,
        sender_address: hci.Address,
        receiver_address: hci.Address,
        transport: PhysicalTransport,
        data: bytes,
    ) -> None:
        # Look for the connection to which this data belongs
        if transport == PhysicalTransport.LE:
            connection = self.le_connections.get(sender_address)
            if connection is None or connection.self_address != receiver_address:
                return
        elif transport == PhysicalTransport.BR_EDR:
            if receiver_address != self.public_address:
                return
            connection = self.classic_connections.get(sender_address)
            if connection is None:
                return
        else:
            raise ValueError("unsupported transport type")

        # Send the data to the host
        # TODO: should fragment
        acl_packet = hci.HCI_AclDataPacket(connection.handle, 2, 0, len(data), data)
        self.send_hci_packet(acl_packet)

    def on_advertising_pdu(self, pdu: ll.AdvInd | ll.AdvExtInd) -> None:
        if isinstance(pdu, ll.AdvExtInd):
            direct_address = pdu.target_address
            sync_key = (pdu.advertiser_address, pdu.sid)
            if sync_handle := self.pending_periodic_advertising_syncs.pop(
                sync_key, None
            ):
                self.established_periodic_advertising_syncs[sync_handle] = sync_key
                self.send_hci_packet(
                    hci.HCI_LE_Periodic_Advertising_Sync_Established_Event(
                        status=hci.HCI_ErrorCode.SUCCESS,
                        sync_handle=sync_handle,
                        advertising_sid=pdu.sid,
                        advertiser_address_type=pdu.advertiser_address.address_type,
                        advertiser_address=pdu.advertiser_address,
                        advertiser_phy=hci.Phy.LE_1M,
                        periodic_advertising_interval=80,
                        advertiser_clock_accuracy=0,
                    )
                )
            for sync_handle, (
                adv_addr,
                sid,
            ) in self.established_periodic_advertising_syncs.items():
                if (
                    adv_addr == pdu.advertiser_address
                    and sid == pdu.sid
                    and pdu.periodic_advertising_data is not None
                ):
                    self.send_hci_packet(
                        hci.HCI_LE_Periodic_Advertising_Report_Event(
                            sync_handle=sync_handle,
                            tx_power=0,
                            rssi=-50,
                            cte_type=0xFF,
                            data_status=0,
                            data=pdu.periodic_advertising_data,
                        )
                    )
        else:
            direct_address = None

        if self.le_scan_enable:
            # Send a scan report
            if self.le_features & hci.LeFeatureMask.LE_EXTENDED_ADVERTISING:
                ext_report = hci.HCI_LE_Extended_Advertising_Report_Event.Report(
                    event_type=hci.HCI_LE_Extended_Advertising_Report_Event.EventType.CONNECTABLE_ADVERTISING,
                    address_type=pdu.advertiser_address.address_type,
                    address=pdu.advertiser_address,
                    primary_phy=hci.Phy.LE_1M,
                    secondary_phy=hci.Phy.LE_1M,
                    advertising_sid=0,
                    tx_power=0,
                    rssi=-50,
                    periodic_advertising_interval=0,
                    direct_address_type=(
                        direct_address.address_type if direct_address else 0
                    ),
                    direct_address=direct_address or hci.Address.ANY,
                    data=pdu.data,
                )
                self.send_hci_packet(
                    hci.HCI_LE_Extended_Advertising_Report_Event([ext_report])
                )
                ext_report = hci.HCI_LE_Extended_Advertising_Report_Event.Report(
                    event_type=hci.HCI_LE_Extended_Advertising_Report_Event.EventType.SCAN_RESPONSE,
                    address_type=pdu.advertiser_address.address_type,
                    address=pdu.advertiser_address,
                    primary_phy=hci.Phy.LE_1M,
                    secondary_phy=hci.Phy.LE_1M,
                    advertising_sid=0,
                    tx_power=0,
                    rssi=-50,
                    periodic_advertising_interval=0,
                    direct_address_type=(
                        direct_address.address_type if direct_address else 0
                    ),
                    direct_address=direct_address or hci.Address.ANY,
                    data=pdu.scan_response_data,
                )
                self.send_hci_packet(
                    hci.HCI_LE_Extended_Advertising_Report_Event([ext_report])
                )
            else:
                report = hci.HCI_LE_Advertising_Report_Event.Report(
                    event_type=hci.HCI_LE_Advertising_Report_Event.EventType.ADV_IND,
                    address_type=pdu.advertiser_address.address_type,
                    address=pdu.advertiser_address,
                    data=pdu.data,
                    rssi=-50,
                )
                self.send_hci_packet(hci.HCI_LE_Advertising_Report_Event([report]))
                report = hci.HCI_LE_Advertising_Report_Event.Report(
                    event_type=hci.HCI_LE_Advertising_Report_Event.EventType.SCAN_RSP,
                    address_type=pdu.advertiser_address.address_type,
                    address=pdu.advertiser_address,
                    data=pdu.scan_response_data,
                    rssi=-50,
                )
                self.send_hci_packet(hci.HCI_LE_Advertising_Report_Event([report]))

        # Create connection.
        if (
            pending_le_connection := self.pending_le_connection
        ) and pending_le_connection.peer_address == pdu.advertiser_address:
            self.create_le_connection(pdu.advertiser_address)

    def on_le_cis_request(
        self, connection: Connection, cig_id: int, cis_id: int
    ) -> None:
        '''
        Called when an incoming CIS request occurs from a central on the link
        '''
        pending_cis_link = CisLink(
            handle=self.allocate_connection_handle(),
            cis_id=cis_id,
            cig_id=cig_id,
            acl_connection=connection,
        )
        self.peripheral_cis_links[pending_cis_link.handle] = pending_cis_link

        self.send_hci_packet(
            hci.HCI_LE_CIS_Request_Event(
                acl_connection_handle=connection.handle,
                cis_connection_handle=pending_cis_link.handle,
                cig_id=cig_id,
                cis_id=cis_id,
            )
        )

    def on_le_cis_established(self, cig_id: int, cis_id: int) -> None:
        '''
        Called when an incoming CIS established.
        '''

        cis_link = next(
            cis_link
            for cis_link in itertools.chain(
                self.central_cis_links.values(), self.peripheral_cis_links.values()
            )
            if cis_link.cis_id == cis_id and cis_link.cig_id == cig_id
        )

        # CIS parameters are ignored.
        parameters: dict[str, Any] = dict(  # pylint: disable=use-dict-literal
            status=hci.HCI_ErrorCode.SUCCESS,
            connection_handle=cis_link.handle,
            cig_sync_delay=0,
            cis_sync_delay=0,
            transport_latency_c_to_p=0,
            transport_latency_p_to_c=0,
            phy_c_to_p=hci.Phy.LE_1M,
            phy_p_to_c=hci.Phy.LE_1M,
            nse=0,
            bn_c_to_p=0,
            bn_p_to_c=0,
            ft_c_to_p=0,
            ft_p_to_c=0,
            max_pdu_c_to_p=0,
            max_pdu_p_to_c=0,
            iso_interval=0,
        )
        v2_parameters: dict[str, Any] = dict(  # pylint: disable=use-dict-literal
            sub_interval=0,
            max_sdu_c_to_p=0,
            max_sdu_p_to_c=0,
            sdu_interval_c_to_p=0,
            sdu_interval_p_to_c=0,
            framing=0,
        )
        # Send the highest version of the event unmasked by the host.
        if self.is_le_event_unmasked(hci.HCI_LE_CIS_ESTABLISHED_V3_EVENT):
            encrypted = bool(
                cis_link.acl_connection
                and cis_link.acl_connection.le_encryption.encrypted
            )
            self.send_hci_packet(
                hci.HCI_LE_CIS_Established_V3_Event(
                    **parameters,
                    **v2_parameters,
                    rates_c_to_p=0,
                    rates_p_to_c=0,
                    config_id=0,
                    tl_group_id=0,
                    encryption_enabled=int(encrypted),
                    mic_length=hci.HdtMicLength.MIC_32_BITS,
                )
            )
        elif self.is_le_event_unmasked(hci.HCI_LE_CIS_ESTABLISHED_V2_EVENT):
            self.send_hci_packet(
                hci.HCI_LE_CIS_Established_V2_Event(**parameters, **v2_parameters)
            )
        else:
            self.send_hci_packet(hci.HCI_LE_CIS_Established_Event(**parameters))

    def on_le_cis_disconnected(self, cig_id: int, cis_id: int) -> None:
        '''
        Called when a CIS disconnected.
        '''

        if cis_link := next(
            (
                cis_link
                for cis_link in self.peripheral_cis_links.values()
                if cis_link.cis_id == cis_id and cis_link.cig_id == cig_id
            ),
            None,
        ):
            # Remove peripheral CIS on disconnection.
            self.peripheral_cis_links.pop(cis_link.handle)
        elif cis_link := next(
            (
                cis_link
                for cis_link in self.central_cis_links.values()
                if cis_link.cis_id == cis_id and cis_link.cig_id == cig_id
            ),
            None,
        ):
            # Keep central CIS on disconnection. They should be removed by hci.HCI_LE_Remove_CIG_Command.
            cis_link.acl_connection = None
        else:
            return

        self.send_hci_packet(
            hci.HCI_Disconnection_Complete_Event(
                status=hci.HCI_ErrorCode.SUCCESS,
                connection_handle=cis_link.handle,
                reason=hci.HCI_ErrorCode.REMOTE_USER_TERMINATED_CONNECTION_ERROR,
            )
        )

    ############################################################
    # Classic link connections
    ############################################################

    def send_lmp_packet(
        self, receiver_address: hci.Address, packet: lmp.Packet
    ) -> asyncio.Future[int]:
        loop = asyncio.get_running_loop()
        assert self.link
        self.link.send_lmp_packet(self, self.public_address, receiver_address, packet)
        future = self.classic_pending_commands.setdefault(receiver_address, {})[
            packet.opcode
        ] = loop.create_future()
        return future

    def on_lmp_packet(
        self,
        sender_address: hci.Address,
        receiver_address: hci.Address,
        packet: lmp.Packet,
    ) -> None:
        if receiver_address != self.public_address:
            return
        match packet:
            case lmp.LmpAccepted() | lmp.LmpAcceptedExt():
                if future := self.classic_pending_commands.setdefault(
                    sender_address, {}
                ).get(lmp.Opcode(packet.response_opcode)):
                    future.set_result(hci.HCI_ErrorCode.SUCCESS)
                else:
                    logger.error("!!! Unhandled packet: %s", packet)
            case lmp.LmpNotAccepted(response_opcode, error_code):
                if future := self.classic_pending_commands.setdefault(
                    sender_address, {}
                ).pop(lmp.Opcode(response_opcode), None):
                    future.set_result(error_code)
                if connection := self.classic_connections.get(sender_address):
                    if response_opcode in (
                        lmp.Opcode.LMP_IO_CAPABILITY_REQ,
                        lmp.Opcode.LMP_IO_CAPABILITY_RES,
                    ):
                        self._on_ssp_failed(connection, error_code)
            case lmp.LmpNotAcceptedExt(response_opcode, error_code):
                if future := self.classic_pending_commands.setdefault(
                    sender_address, {}
                ).pop(lmp.Opcode((127 << 8) + response_opcode), None):
                    future.set_result(error_code)
                if connection := self.classic_connections.get(sender_address):
                    if response_opcode in (
                        lmp.Opcode.LMP_IO_CAPABILITY_REQ & 0xFF,
                        lmp.Opcode.LMP_IO_CAPABILITY_RES & 0xFF,
                    ):
                        self._on_ssp_failed(connection, error_code)
            case lmp.LmpHostConnectionReq():
                self.on_classic_connection_request(
                    sender_address, hci.HCI_Connection_Complete_Event.LinkType.ACL
                )
            case lmp.LmpScoLinkReq():
                self.on_classic_connection_request(
                    sender_address,
                    hci.HCI_Connection_Complete_Event.LinkType.SCO,
                    packet.air_mode,
                )
            case lmp.LmpEscoLinkReq():
                self.on_classic_connection_request(
                    sender_address,
                    hci.HCI_Connection_Complete_Event.LinkType.ESCO,
                    packet.air_mode,
                )
            case lmp.LmpDetach():
                self.on_classic_disconnected(
                    sender_address,
                    hci.HCI_ErrorCode.REMOTE_USER_TERMINATED_CONNECTION_ERROR,
                )
            case lmp.LmpSwitchReq():
                self.on_classic_role_change_request(sender_address)
            case lmp.LmpRemoveScoLinkReq() | lmp.LmpRemoveEscoLinkReq():
                self.on_classic_sco_disconnected(sender_address, packet.error_code)
            case lmp.LmpNameReq():
                self.on_classic_remote_name_request(sender_address, packet.name_offset)
            case lmp.LmpNameRes():
                self.on_classic_remote_name_response(
                    sender_address,
                    packet.name_offset,
                    packet.name_length,
                    packet.name_fregment,
                )
            case lmp.LmpFeaturesReq(features):
                self.send_lmp_packet(
                    sender_address,
                    lmp.LmpFeaturesRes(features=self.lmp_features_bytes[:8]),
                )
            case lmp.LmpFeaturesRes(features):
                if connection := self.classic_connections.get(sender_address):
                    self.send_hci_packet(
                        hci.HCI_Read_Remote_Supported_Features_Complete_Event(
                            status=hci.HCI_ErrorCode.SUCCESS,
                            connection_handle=connection.handle,
                            lmp_features=features,
                        )
                    )
            case lmp.LmpFeaturesReqExt(features_page, features):
                # Calculate start/end of page
                page_start = features_page * 8
                page_end = page_start + 8
                features_bytes = self.lmp_features_bytes
                if page_start < len(features_bytes):
                    page_features = features_bytes[page_start:page_end].ljust(
                        8, b'\x00'
                    )
                else:
                    page_features = b'\x00' * 8

                self.send_lmp_packet(
                    sender_address,
                    lmp.LmpFeaturesResExt(
                        features_page=features_page,
                        max_features_page=len(features_bytes) // 8 - 1,
                        features=page_features,
                    ),
                )
            case lmp.LmpFeaturesResExt(features_page, max_features_page, features):
                if connection := self.classic_connections.get(sender_address):
                    self.send_hci_packet(
                        hci.HCI_Read_Remote_Extended_Features_Complete_Event(
                            status=hci.HCI_ErrorCode.SUCCESS,
                            connection_handle=connection.handle,
                            page_number=features_page,
                            maximum_page_number=max_features_page,
                            extended_lmp_features=features,
                        )
                    )
            case lmp.LmpIoCapabilityReq(io_cap, oob_data, auth_reqs):
                if connection := self.classic_connections.get(sender_address):
                    connection.ssp_state.peer_io_capability = io_cap
                    connection.ssp_state.peer_oob_data_present = oob_data
                    connection.ssp_state.peer_auth_reqs = auth_reqs
                    self.send_hci_packet(
                        hci.HCI_IO_Capability_Response_Event(
                            bd_addr=sender_address,
                            io_capability=io_cap,
                            oob_data_present=oob_data,
                            authentication_requirements=auth_reqs,
                        )
                    )
                    self.send_hci_packet(
                        hci.HCI_IO_Capability_Request_Event(bd_addr=sender_address)
                    )
            case lmp.LmpIoCapabilityRes(io_cap, oob_data, auth_reqs):
                if connection := self.classic_connections.get(sender_address):
                    connection.ssp_state.peer_io_capability = io_cap
                    connection.ssp_state.peer_oob_data_present = oob_data
                    connection.ssp_state.peer_auth_reqs = auth_reqs
                    self.send_hci_packet(
                        hci.HCI_IO_Capability_Response_Event(
                            bd_addr=sender_address,
                            io_capability=io_cap,
                            oob_data_present=oob_data,
                            authentication_requirements=auth_reqs,
                        )
                    )
                    self._start_ssp_exchange(connection)
            case lmp.LmpSimplePairingConfirm(commitment):
                if connection := self.classic_connections.get(sender_address):
                    connection.ssp_state.peer_confirm = commitment
                    self._on_ssp_confirm_or_nonce_received(connection)
            case lmp.LmpSimplePairingNumber(nonce):
                if connection := self.classic_connections.get(sender_address):
                    connection.ssp_state.peer_nonce = nonce
                    self._on_ssp_confirm_or_nonce_received(connection)
            case lmp.LmpDhkeyCheck(check_value):
                if connection := self.classic_connections.get(sender_address):
                    if (
                        connection.ssp_state.local_io_capability
                        == hci.IoCapability.KEYBOARD_ONLY
                        and connection.ssp_state.peer_io_capability
                        != hci.IoCapability.NO_INPUT_NO_OUTPUT
                        and connection.ssp_state.passkey is None
                    ):
                        connection.ssp_state.pending_peer_dhkey_check = check_value
                    else:
                        self._verify_peer_dhkey_check(connection, check_value)
            case lmp.LmpNumericComparisonFailed():
                if connection := self.classic_connections.get(sender_address):
                    self._on_ssp_failed(
                        connection, hci.HCI_ErrorCode.AUTHENTICATION_FAILURE_ERROR
                    )
            case lmp.LmpPasskeyFailed():
                if connection := self.classic_connections.get(sender_address):
                    self._on_ssp_failed(
                        connection, hci.HCI_ErrorCode.AUTHENTICATION_FAILURE_ERROR
                    )
            case lmp.LmpOobFailed():
                if connection := self.classic_connections.get(sender_address):
                    self._on_ssp_failed(
                        connection, hci.HCI_ErrorCode.AUTHENTICATION_FAILURE_ERROR
                    )
            case lmp.LmpKeypressNotification(notification_type):
                if connection := self.classic_connections.get(sender_address):
                    self.send_hci_packet(
                        hci.HCI_Keypress_Notification_Event(
                            bd_addr=sender_address,
                            notification_type=notification_type,
                        )
                    )

            case _:
                logger.error("!!! Unhandled packet: %s", packet)

    def _start_ssp_exchange(self, connection: Connection) -> None:
        if connection.ssp_state.local_nonce is None:
            connection.ssp_state.local_nonce = crypto.r()
        connection.ssp_state.local_confirm = crypto.f4(
            bytes(connection.self_address),
            bytes(connection.peer_address),
            connection.ssp_state.local_nonce,
            bytes(1),
        )
        self.send_lmp_packet(
            connection.peer_address,
            lmp.LmpSimplePairingConfirm(commitment=connection.ssp_state.local_confirm),
        )
        self.send_lmp_packet(
            connection.peer_address,
            lmp.LmpSimplePairingNumber(nonce=connection.ssp_state.local_nonce),
        )

    def _on_ssp_confirm_or_nonce_received(self, connection: Connection) -> None:
        if (
            connection.ssp_state.local_nonce is not None
            and connection.ssp_state.peer_nonce is not None
        ):
            # Check association model per spec (Vol 3, Part H, Table 2.4)
            if (
                connection.ssp_state.local_io_capability
                == hci.IoCapability.NO_INPUT_NO_OUTPUT
                or connection.ssp_state.peer_io_capability
                == hci.IoCapability.NO_INPUT_NO_OUTPUT
            ):
                # Just Works
                if connection.ssp_state.is_initiator:
                    u = bytes(connection.self_address)
                    v = bytes(connection.peer_address)
                    x = connection.ssp_state.local_nonce
                    y = connection.ssp_state.peer_nonce
                else:
                    u = bytes(connection.peer_address)
                    v = bytes(connection.self_address)
                    x = connection.ssp_state.peer_nonce
                    y = connection.ssp_state.local_nonce
                numeric_val = crypto.g2(u, v, x, y) % 1000000
                self.send_hci_packet(
                    hci.HCI_User_Confirmation_Request_Event(
                        bd_addr=connection.peer_address,
                        numeric_value=numeric_val,
                    )
                )
            elif (
                connection.ssp_state.local_io_capability
                == hci.IoCapability.KEYBOARD_ONLY
                or connection.ssp_state.peer_io_capability
                == hci.IoCapability.KEYBOARD_ONLY
            ):
                # Passkey Entry
                if connection.ssp_state.local_io_capability in (
                    hci.IoCapability.DISPLAY_ONLY,
                    hci.IoCapability.DISPLAY_YES_NO,
                ):
                    passkey = secrets.randbelow(1000000)
                    connection.ssp_state.passkey = passkey
                    connection.ssp_state.local_confirmed = True
                    self.send_hci_packet(
                        hci.HCI_User_Passkey_Notification_Event(
                            bd_addr=connection.peer_address,
                            passkey=passkey,
                        )
                    )
                    self._check_ssp_completion(connection)
                else:
                    self.send_hci_packet(
                        hci.HCI_User_Passkey_Request_Event(
                            bd_addr=connection.peer_address
                        )
                    )
            else:
                # Numeric Comparison
                if connection.ssp_state.is_initiator:
                    u = bytes(connection.self_address)
                    v = bytes(connection.peer_address)
                    x = connection.ssp_state.local_nonce
                    y = connection.ssp_state.peer_nonce
                else:
                    u = bytes(connection.peer_address)
                    v = bytes(connection.self_address)
                    x = connection.ssp_state.peer_nonce
                    y = connection.ssp_state.local_nonce
                numeric_val = crypto.g2(u, v, x, y) % 1000000
                self.send_hci_packet(
                    hci.HCI_User_Confirmation_Request_Event(
                        bd_addr=connection.peer_address,
                        numeric_value=numeric_val,
                    )
                )

    def _check_ssp_completion(self, connection: Connection) -> None:
        if (
            connection.ssp_state.local_confirmed
            and not connection.ssp_state.sent_dhkey_check
        ):
            n1 = connection.ssp_state.local_nonce or bytes(16)
            n2 = connection.ssp_state.peer_nonce or bytes(16)
            a1 = bytes(connection.self_address)
            a2 = bytes(connection.peer_address)

            r = (connection.ssp_state.passkey or 0).to_bytes(16, 'big')
            local_io_cap_bytes = bytes(
                [
                    connection.ssp_state.local_io_capability or 0,
                    connection.ssp_state.local_oob_data_present or 0,
                    connection.ssp_state.local_auth_reqs or 0,
                ]
            )

            dhkey_check = crypto.f6(
                bytes(32),
                n1,
                n2,
                r,
                local_io_cap_bytes,
                a1,
                a2,
            )
            self.send_lmp_packet(
                connection.peer_address,
                lmp.LmpDhkeyCheck(check_value=dhkey_check),
            )
            connection.ssp_state.sent_dhkey_check = True

        if connection.ssp_state.local_confirmed and connection.ssp_state.peer_confirmed:
            if not connection.ssp_state.authenticated:
                connection.ssp_state.authenticated = True
                if connection.ssp_state.is_initiator:
                    n1 = connection.ssp_state.local_nonce or bytes(16)
                    n2 = connection.ssp_state.peer_nonce or bytes(16)
                    a1 = bytes(connection.self_address)
                    a2 = bytes(connection.peer_address)
                else:
                    n1 = connection.ssp_state.peer_nonce or bytes(16)
                    n2 = connection.ssp_state.local_nonce or bytes(16)
                    a1 = bytes(connection.peer_address)
                    a2 = bytes(connection.self_address)

                link_key = crypto.f5(bytes(32), n1, n2, a1, a2)[1]
                connection.ssp_state.link_key = link_key

                self.send_hci_packet(
                    hci.HCI_Simple_Pairing_Complete_Event(
                        status=hci.HCI_ErrorCode.SUCCESS,
                        bd_addr=connection.peer_address,
                    )
                )
                self.send_hci_packet(
                    hci.HCI_Link_Key_Notification_Event(
                        bd_addr=connection.peer_address,
                        link_key=link_key,
                        key_type=hci.LinkKeyType.AUTHENTICATED_COMBINATION_KEY_GENERATED_FROM_P_256,
                    )
                )
                self.send_hci_packet(
                    hci.HCI_Authentication_Complete_Event(
                        status=hci.HCI_ErrorCode.SUCCESS,
                        connection_handle=connection.handle,
                    )
                )

    def _verify_peer_dhkey_check(
        self, connection: Connection, check_value: bytes
    ) -> None:
        n1 = connection.ssp_state.peer_nonce or bytes(16)
        n2 = connection.ssp_state.local_nonce or bytes(16)
        a1 = bytes(connection.peer_address)
        a2 = bytes(connection.self_address)

        r = (connection.ssp_state.passkey or 0).to_bytes(16, 'big')
        peer_io_cap_bytes = bytes(
            [
                connection.ssp_state.peer_io_capability or 0,
                connection.ssp_state.peer_oob_data_present or 0,
                connection.ssp_state.peer_auth_reqs or 0,
            ]
        )
        expected_dhkey_check = crypto.f6(
            bytes(32),
            n1,
            n2,
            r,
            peer_io_cap_bytes,
            a1,
            a2,
        )
        if check_value != expected_dhkey_check:
            logger.error(
                "DHKey check failed: expected %s, got %s",
                expected_dhkey_check.hex(),
                check_value.hex(),
            )
            self._on_ssp_failed(
                connection, hci.HCI_ErrorCode.AUTHENTICATION_FAILURE_ERROR
            )
        else:
            connection.ssp_state.peer_confirmed = True
            self._check_ssp_completion(connection)

    def _on_ssp_failed(self, connection: Connection, error_code: int) -> None:
        self.send_hci_packet(
            hci.HCI_Simple_Pairing_Complete_Event(
                status=error_code,
                bd_addr=connection.peer_address,
            )
        )
        self.send_hci_packet(
            hci.HCI_Authentication_Complete_Event(
                status=error_code,
                connection_handle=connection.handle,
            )
        )

    def on_classic_connection_request(
        self, peer_address: hci.Address, link_type: int, air_mode: int = 0
    ) -> None:
        if link_type == hci.HCI_Connection_Complete_Event.LinkType.ACL:
            self.classic_connections[peer_address] = Connection(
                controller=self,
                handle=0,
                role=hci.Role.PERIPHERAL,
                self_address=self.public_address,
                peer_address=peer_address,
                link=self.link,
                transport=PhysicalTransport.BR_EDR,
                link_type=link_type,
                classic_allow_role_switch=self.classic_allow_role_switch,
            )
        else:
            # Remember the requested air mode for the Synchronous Connection Complete
            # event, in case the host accepts the request without a voice setting.
            self.sco_links[peer_address] = ScoLink(
                handle=0,
                link_type=link_type,
                peer_address=peer_address,
                air_mode=air_mode,
            )
        self.send_hci_packet(
            hci.HCI_Connection_Request_Event(
                bd_addr=peer_address,
                class_of_device=0,
                link_type=link_type,
            )
        )

    def on_classic_connection_complete(
        self, peer_address: hci.Address, status: int
    ) -> None:
        if status == hci.HCI_ErrorCode.SUCCESS:
            # Allocate (or reuse) a connection handle
            peer_address = peer_address
            connection_handle = self.allocate_connection_handle()
            if connection := self.classic_connections.get(peer_address):
                connection.handle = connection_handle
            else:
                connection = Connection(
                    controller=self,
                    handle=connection_handle,
                    role=hci.Role.CENTRAL,
                    self_address=self.public_address,
                    peer_address=peer_address,
                    link=self.link,
                    transport=PhysicalTransport.BR_EDR,
                    link_type=hci.HCI_Connection_Complete_Event.LinkType.ACL,
                )
                self.classic_connections[peer_address] = connection
                logger.debug(
                    f'New CLASSIC connection handle: 0x{connection_handle:04X}'
                )
            self.send_hci_packet(
                hci.HCI_Connection_Complete_Event(
                    status=status,
                    connection_handle=connection_handle,
                    bd_addr=peer_address,
                    encryption_enabled=False,
                    link_type=hci.HCI_Connection_Complete_Event.LinkType.ACL,
                )
            )
        else:
            connection = None
            self.send_hci_packet(
                hci.HCI_Connection_Complete_Event(
                    status=status,
                    connection_handle=0,
                    bd_addr=peer_address,
                    encryption_enabled=False,
                    link_type=hci.HCI_Connection_Complete_Event.LinkType.ACL,
                )
            )

    def on_classic_disconnected(self, peer_address: hci.Address, reason: int) -> None:
        # Send a disconnection complete event
        if connection := self.classic_connections.pop(peer_address, None):
            self.send_hci_packet(
                hci.HCI_Disconnection_Complete_Event(
                    status=hci.HCI_ErrorCode.SUCCESS,
                    connection_handle=connection.handle,
                    reason=reason,
                )
            )
        else:
            logger.warning(f'!!! No classic connection found for {peer_address}')

    def on_classic_sco_disconnected(
        self, peer_address: hci.Address, reason: int
    ) -> None:
        # Send a disconnection complete event
        if sco_link := self.sco_links.pop(peer_address, None):
            self.send_hci_packet(
                hci.HCI_Disconnection_Complete_Event(
                    status=hci.HCI_ErrorCode.SUCCESS,
                    connection_handle=sco_link.handle,
                    reason=reason,
                )
            )
        else:
            logger.warning(f'!!! No classic connection found for {peer_address}')

    def on_classic_role_change_request(self, peer_address: hci.Address) -> None:
        assert (connection := self.classic_connections.get(peer_address))
        if not connection.classic_allow_role_switch:
            self.send_lmp_packet(
                peer_address,
                lmp.LmpNotAccepted(
                    lmp.Opcode.LMP_SWITCH_REQ,
                    hci.HCI_ErrorCode.ROLE_CHANGE_NOT_ALLOWED_ERROR,
                ),
            )
        else:
            self.send_lmp_packet(
                peer_address,
                lmp.LmpAccepted(lmp.Opcode.LMP_SWITCH_REQ),
            )
            self.classic_role_change(connection)

    def classic_role_change(self, connection: Connection) -> None:
        new_role = (
            hci.Role.CENTRAL
            if connection.role == hci.Role.PERIPHERAL
            else hci.Role.PERIPHERAL
        )
        connection.role = new_role
        self.send_hci_packet(
            hci.HCI_Role_Change_Event(
                status=hci.HCI_ErrorCode.SUCCESS,
                bd_addr=connection.peer_address,
                new_role=new_role,
            )
        )

    def on_classic_sco_connection_complete(
        self, peer_address: hci.Address, status: int, link_type: int
    ) -> None:
        # The requester's parameters, which include the air mode, are kept on the
        # pending link while the request is in flight.
        pending_link = self.sco_links.pop(peer_address, None)
        air_mode = pending_link.air_mode if pending_link else 0
        if status == hci.HCI_ErrorCode.SUCCESS:
            # Allocate (or reuse) a connection handle
            connection_handle = self.allocate_connection_handle()
            sco_link = ScoLink(
                handle=connection_handle,
                link_type=link_type,
                peer_address=peer_address,
                air_mode=air_mode,
            )
            self.sco_links[peer_address] = sco_link
            logger.debug(f'New SCO connection handle: 0x{connection_handle:04X}')
        else:
            connection_handle = 0

        self.send_hci_packet(
            hci.HCI_Synchronous_Connection_Complete_Event(
                status=status,
                connection_handle=connection_handle,
                bd_addr=peer_address,
                link_type=link_type,
                # TODO: Provide SCO connection parameters.
                transmission_interval=0,
                retransmission_window=0,
                rx_packet_length=0,
                tx_packet_length=0,
                air_mode=air_mode,
            )
        )

    def on_classic_remote_name_request(
        self, peer_address: hci.Address, name_offset: int
    ) -> None:
        self.send_lmp_packet(
            peer_address,
            lmp.LmpNameRes(
                name_offset=name_offset,
                name_length=len(self.local_name),
                name_fregment=self.local_name.encode('utf-8'),
            ),
        )

    def on_classic_remote_name_response(
        self,
        peer_address: hci.Address,
        name_offset: int,
        name_length: int,
        name_fregment: bytes,
    ) -> None:
        self.send_hci_packet(
            hci.HCI_Remote_Name_Request_Complete_Event(
                status=hci.HCI_ErrorCode.SUCCESS,
                bd_addr=peer_address,
                remote_name=name_fregment,
            )
        )

    ############################################################
    # Advertising support
    ############################################################

    @property
    def is_advertising(self) -> bool:
        return self.le_legacy_advertiser.enabled or any(
            s.enabled for s in self.advertising_sets.values()
        )

    ############################################################
    # HCI handlers
    ############################################################
    def on_hci_command(
        self, command: hci.HCI_Command
    ) -> hci.HCI_StatusReturnParameters:
        logger.warning(color(f'--- Unsupported command {command}', 'red'))
        return hci.HCI_StatusReturnParameters(
            hci.HCI_ErrorCode.UNKNOWN_HCI_COMMAND_ERROR
        )

    def on_hci_create_connection_command(
        self, command: hci.HCI_Create_Connection_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.5 Create Connection command
        '''

        if self.link is None:
            return None
        logger.debug(f'Connection request to {command.bd_addr}')

        # Check that we don't already have a pending connection
        if self.pending_le_connection:
            self._send_hci_command_status(
                hci.HCI_ErrorCode.CONTROLLER_BUSY_ERROR, command.op_code
            )
            return None

        self.classic_connections[command.bd_addr] = Connection(
            controller=self,
            handle=0,
            role=hci.Role.CENTRAL,
            self_address=self.public_address,
            peer_address=command.bd_addr,
            link=self.link,
            transport=PhysicalTransport.BR_EDR,
            link_type=hci.HCI_Connection_Complete_Event.LinkType.ACL,
            classic_allow_role_switch=bool(command.allow_role_switch),
        )

        # Say that the connection is pending
        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        future = self.send_lmp_packet(command.bd_addr, lmp.LmpHostConnectionReq())

        def on_response(future: asyncio.Future[int]) -> None:
            self.on_classic_connection_complete(command.bd_addr, future.result())

        future.add_done_callback(on_response)

        # When no controller on the link has the address, nothing answers the page,
        # so report a page timeout once the page timeout has passed.
        controllers = getattr(self.link, 'controllers', None)
        if controllers is not None and not any(
            controller is not self and controller.public_address == command.bd_addr
            for controller in controllers
        ):

            def on_page_timeout() -> None:
                if not future.done():
                    self.classic_connections.pop(command.bd_addr, None)
                    # A late LMP response must not find the finished future.
                    self.classic_pending_commands[command.bd_addr].pop(
                        lmp.Opcode.LMP_HOST_CONNECTION_REQ, None
                    )
                    future.set_result(hci.HCI_ErrorCode.PAGE_TIMEOUT_ERROR)

            timer = asyncio.get_running_loop().call_later(
                self.classic_page_timeout * 0.000625, on_page_timeout
            )
            future.add_done_callback(lambda _: timer.cancel())
        return None

    def on_hci_create_connection_cancel_command(
        self, command: hci.HCI_Create_Connection_Cancel_Command
    ) -> hci.HCI_StatusAndAddressReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.7 Create Connection Cancel Command
        '''
        future = self.classic_pending_commands.get(command.bd_addr, {}).get(
            lmp.Opcode.LMP_HOST_CONNECTION_REQ
        )
        if future is None or future.done():
            return hci.HCI_StatusAndAddressReturnParameters(
                status=hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR,
                bd_addr=command.bd_addr,
            )

        # The Connection Complete event that follows reports the cancellation.
        self.classic_connections.pop(command.bd_addr, None)
        self.classic_pending_commands[command.bd_addr].pop(
            lmp.Opcode.LMP_HOST_CONNECTION_REQ
        )
        future.set_result(hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR)
        return hci.HCI_StatusAndAddressReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS, bd_addr=command.bd_addr
        )

    def on_hci_disconnect_command(self, command: hci.HCI_Disconnect_Command) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.6 Disconnect Command
        '''
        # First, say that the disconnection is pending
        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)

        # Notify the link of the disconnection
        handle = command.connection_handle
        if connection := self.find_classic_connection_by_handle(handle):
            if self.link:
                self.send_lmp_packet(
                    connection.peer_address,
                    lmp.LmpDetach(command.reason),
                )
                self.on_classic_disconnected(connection.peer_address, command.reason)
            else:
                # Remove the connection
                del self.classic_connections[connection.peer_address]
        elif connection := self.find_le_connection_by_handle(handle):
            if self.link:
                connection.send_ll_control_pdu(ll.TerminateInd(command.reason))
                self.on_le_disconnected(connection, command.reason)
            else:
                # Remove the connection
                self.le_connections.pop(connection.peer_address, None)
        elif sco_link := self.find_classic_sco_link_by_handle(handle):
            if self.link:
                if (
                    sco_link.link_type
                    == hci.HCI_Connection_Complete_Event.LinkType.ESCO
                ):
                    self.send_lmp_packet(
                        sco_link.peer_address,
                        lmp.LmpRemoveScoLinkReq(
                            sco_handle=0, error_code=command.reason
                        ),
                    )
                else:
                    self.send_lmp_packet(
                        sco_link.peer_address,
                        lmp.LmpRemoveEscoLinkReq(
                            esco_handle=0, error_code=command.reason
                        ),
                    )
                self.on_classic_sco_disconnected(sco_link.peer_address, command.reason)
            else:
                # Remove the connection
                del self.sco_links[sco_link.peer_address]
        elif cis_link := (
            self.central_cis_links.get(handle) or self.peripheral_cis_links.get(handle)
        ):
            if self.link and cis_link.acl_connection:
                cis_link.acl_connection.send_ll_control_pdu(
                    ll.CisTerminateInd(
                        cis_link.cig_id, cis_link.cis_id, command.reason
                    ),
                )
                self.on_le_cis_disconnected(cis_link.cig_id, cis_link.cis_id)
            # Spec requires handle to be kept after disconnection.

        return None

    def on_hci_accept_connection_request_command(
        self, command: hci.HCI_Accept_Connection_Request_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.8 Accept Connection Request command
        '''

        if self.link is None:
            return None

        if not (connection := self.classic_connections.get(command.bd_addr)):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return None
        self._send_hci_command_status(hci.HCI_ErrorCode.SUCCESS, command.op_code)

        if command.role == hci.Role.CENTRAL:
            # Perform role switching before accept.
            future = self.send_lmp_packet(command.bd_addr, lmp.LmpSwitchReq())

            def on_response(future: asyncio.Future[int]) -> None:
                if (status := future.result()) == hci.HCI_ErrorCode.SUCCESS:
                    self.classic_role_change(connection)
                    # Continue connection setup.
                    self.send_lmp_packet(
                        command.bd_addr,
                        lmp.LmpAccepted(lmp.Opcode.LMP_HOST_CONNECTION_REQ),
                    )
                else:
                    # Abort connection setup.
                    self.send_lmp_packet(
                        command.bd_addr,
                        lmp.LmpNotAccepted(lmp.Opcode.LMP_HOST_CONNECTION_REQ, status),
                    )
                self.on_classic_connection_complete(command.bd_addr, status)

            future.add_done_callback(on_response)

        else:
            # Simply accept connection.
            self.send_lmp_packet(
                command.bd_addr,
                lmp.LmpAccepted(lmp.Opcode.LMP_HOST_CONNECTION_REQ),
            )
            self.on_classic_connection_complete(
                command.bd_addr, hci.HCI_ErrorCode.SUCCESS
            )
        return None

    def on_hci_remote_name_request_command(
        self, command: hci.HCI_Remote_Name_Request_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.19 Remote Name Request command
        '''
        self._send_hci_command_status(hci.HCI_ErrorCode.SUCCESS, command.op_code)

        self.send_lmp_packet(command.bd_addr, lmp.LmpNameReq(0))

        return None

    def on_hci_read_remote_supported_features_command(
        self, command: hci.HCI_Read_Remote_Supported_Features_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.20 Read Remote Supported Features command
        '''
        handle = command.connection_handle
        if not (connection := self.find_classic_connection_by_handle(handle)):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return None

        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        self.send_lmp_packet(
            connection.peer_address,
            lmp.LmpFeaturesReq(self.lmp_features_bytes[:8]),
        )

        return None

    def on_hci_read_remote_extended_features_command(
        self, command: hci.HCI_Read_Remote_Extended_Features_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.21 Read Remote Extended Features command
        '''
        handle = command.connection_handle
        if not (connection := self.find_classic_connection_by_handle(handle)):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return None

        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        self.send_lmp_packet(
            connection.peer_address,
            lmp.LmpFeaturesReqExt(
                features_page=command.page_number,
                features=self.lmp_features_bytes[
                    command.page_number * 8 : (command.page_number + 1) * 8
                ],
            ),
        )

        return None

    def on_hci_setup_synchronous_connection_command(
        self, command: hci.HCI_Setup_Synchronous_Connection_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.26 Setup Synchronous Connection command
        '''

        if self.link is None:
            return None

        if not (
            connection := self.find_connection_by_handle(command.connection_handle)
        ):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return None

        self._send_hci_command_status(hci.HCI_ErrorCode.SUCCESS, command.op_code)
        # The link is an eSCO link if the host allows any eSCO packet type, and a SCO
        # link otherwise (the eSCO fields of the LMP packet are left unset, like the
        # enhanced command does).
        link_type = (
            hci.HCI_Connection_Complete_Event.LinkType.ESCO
            if command.packet_type
            & hci.HCI_Setup_Synchronous_Connection_Command.ESCO_PACKET_TYPES
            else hci.HCI_Connection_Complete_Event.LinkType.SCO
        )
        # Keep the parameters of the request until the peer answers, including the air
        # mode, which the Synchronous Connection Complete event reports.
        pending_link = ScoLink(
            handle=0,
            link_type=link_type,
            peer_address=connection.peer_address,
            air_mode=sco_air_mode(
                hci.VoiceSetting.from_int(command.voice_setting).codec_id()
            ),
        )
        self.sco_links[connection.peer_address] = pending_link
        if link_type == hci.HCI_Connection_Complete_Event.LinkType.ESCO:
            lmp_packet: lmp.Packet = lmp.LmpEscoLinkReq(
                esco_handle=0,
                esco_lt_addr=0,
                timing_control_flags=0,
                d_esco=0,
                t_esco=0,
                w_esco=0,
                esco_packet_type_c_to_p=0,
                esco_packet_type_p_to_c=0,
                packet_length_c_to_p=0,
                packet_length_p_to_c=0,
                air_mode=pending_link.air_mode,
                negotiation_state=0,
            )
        else:
            lmp_packet = lmp.LmpScoLinkReq(
                sco_handle=0,
                timing_control_flags=0,
                d_sco=0,
                t_sco=0,
                sco_packet=0,
                air_mode=pending_link.air_mode,
            )
        future = self.send_lmp_packet(connection.peer_address, lmp_packet)

        def on_response(future: asyncio.Future[int]) -> None:
            self.on_classic_sco_connection_complete(
                connection.peer_address, future.result(), link_type
            )

        future.add_done_callback(on_response)
        return None

    def on_hci_accept_synchronous_connection_request_command(
        self, command: hci.HCI_Accept_Synchronous_Connection_Request_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.27 Accept Synchronous Connection Request command
        '''

        if self.link is None:
            return None

        if not (connection := self.classic_connections.get(command.bd_addr)):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return None

        self._send_hci_command_status(hci.HCI_ErrorCode.SUCCESS, command.op_code)
        # The accepted link is the one the peer requested, if it is still pending.
        link = self.sco_links.get(command.bd_addr)
        link_type = (
            link.link_type if link else hci.HCI_Connection_Complete_Event.LinkType.ESCO
        )
        if link:
            # The host's voice setting decides how this side codes the audio.
            link.air_mode = sco_air_mode(
                hci.VoiceSetting.from_int(command.voice_setting).codec_id()
            )
        self.send_lmp_packet(
            connection.peer_address,
            (
                lmp.LmpAcceptedExt(lmp.Opcode.LMP_ESCO_LINK_REQ)
                if link_type == hci.HCI_Connection_Complete_Event.LinkType.ESCO
                else lmp.LmpAccepted(
                    response_opcode=lmp.Opcode.LMP_SCO_LINK_REQ,
                )
            ),
        )
        self.on_classic_sco_connection_complete(
            connection.peer_address, hci.HCI_ErrorCode.SUCCESS, link_type
        )
        return None

    def on_hci_reject_synchronous_connection_request_command(
        self, command: hci.HCI_Reject_Synchronous_Connection_Request_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.28 Reject Synchronous Connection Request command
        '''

        if self.link is None:
            return None

        if not (connection := self.classic_connections.get(command.bd_addr)):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return None

        self._send_hci_command_status(hci.HCI_ErrorCode.SUCCESS, command.op_code)
        link = self.sco_links.pop(command.bd_addr, None)
        # The eSCO link request is an extended LMP opcode, so its rejection is the
        # extended form, with the opcode code (see on_lmp_packet).
        self.send_lmp_packet(
            connection.peer_address,
            (
                lmp.LmpNotAcceptedExt(
                    response_opcode=lmp.Opcode.LMP_ESCO_LINK_REQ & 0xFF,
                    error_code=command.reason,
                )
                if link is not None
                and link.link_type == hci.HCI_Connection_Complete_Event.LinkType.ESCO
                else lmp.LmpNotAccepted(
                    response_opcode=lmp.Opcode.LMP_SCO_LINK_REQ,
                    error_code=command.reason,
                )
            ),
        )
        return None

    def on_hci_enhanced_setup_synchronous_connection_command(
        self, command: hci.HCI_Enhanced_Setup_Synchronous_Connection_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.45 Enhanced Setup Synchronous Connection command
        '''

        if self.link is None:
            return None

        if not (
            connection := self.find_connection_by_handle(command.connection_handle)
        ):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return None

        self._send_hci_command_status(hci.HCI_ErrorCode.SUCCESS, command.op_code)
        # Keep the parameters of the request until the peer answers, including the air
        # mode, which the Synchronous Connection Complete event reports.
        pending_link = ScoLink(
            handle=0,
            link_type=hci.HCI_Connection_Complete_Event.LinkType.ESCO,
            peer_address=connection.peer_address,
            air_mode=sco_air_mode(command.transmit_coding_format.codec_id),
        )
        self.sco_links[connection.peer_address] = pending_link
        future = self.send_lmp_packet(
            connection.peer_address,
            lmp.LmpEscoLinkReq(
                esco_handle=0,
                esco_lt_addr=0,
                timing_control_flags=0,
                d_esco=0,
                t_esco=0,
                w_esco=0,
                esco_packet_type_c_to_p=0,
                esco_packet_type_p_to_c=0,
                packet_length_c_to_p=0,
                packet_length_p_to_c=0,
                air_mode=pending_link.air_mode,
                negotiation_state=0,
            ),
        )

        def on_response(future: asyncio.Future[int]) -> None:
            self.on_classic_sco_connection_complete(
                connection.peer_address,
                future.result(),
                hci.HCI_Connection_Complete_Event.LinkType.ESCO,
            )

        future.add_done_callback(on_response)
        return None

    def on_hci_enhanced_accept_synchronous_connection_request_command(
        self, command: hci.HCI_Enhanced_Accept_Synchronous_Connection_Request_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.46 Enhanced Accept Synchronous Connection Request command
        '''

        if self.link is None:
            return None

        if not (connection := self.classic_connections.get(command.bd_addr)):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return None

        self._send_hci_command_status(hci.HCI_ErrorCode.SUCCESS, command.op_code)
        # The accepted link is the one the peer requested, if it is still pending.
        link = self.sco_links.get(command.bd_addr)
        if link:
            # The host's coding format decides how this side codes the audio.
            link.air_mode = sco_air_mode(command.transmit_coding_format.codec_id)
        self.send_lmp_packet(
            connection.peer_address,
            lmp.LmpAcceptedExt(lmp.Opcode.LMP_ESCO_LINK_REQ),
        )
        self.on_classic_sco_connection_complete(
            connection.peer_address,
            hci.HCI_ErrorCode.SUCCESS,
            (
                link.link_type
                if link
                else hci.HCI_Connection_Complete_Event.LinkType.ESCO
            ),
        )
        return None

    def on_hci_sniff_mode_command(self, command: hci.HCI_Sniff_Mode_Command) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.2.2 Sniff Mode command
        '''
        if self.link is None:
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return None

        self._send_hci_command_status(hci.HCI_ErrorCode.SUCCESS, command.op_code)
        self.send_hci_packet(
            hci.HCI_Mode_Change_Event(
                status=hci.HCI_ErrorCode.SUCCESS,
                connection_handle=command.connection_handle,
                current_mode=hci.HCI_Mode_Change_Event.Mode.SNIFF,
                interval=2,
            )
        )
        return None

    def on_hci_exit_sniff_mode_command(
        self, command: hci.HCI_Exit_Sniff_Mode_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.2.3 Exit Sniff Mode command
        '''

        if self.link is None:
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return None

        self._send_hci_command_status(hci.HCI_ErrorCode.SUCCESS, command.op_code)
        self.send_hci_packet(
            hci.HCI_Mode_Change_Event(
                status=hci.HCI_ErrorCode.SUCCESS,
                connection_handle=command.connection_handle,
                current_mode=hci.HCI_Mode_Change_Event.Mode.ACTIVE,
                interval=2,
            )
        )
        return None

    def on_hci_switch_role_command(self, command: hci.HCI_Switch_Role_Command) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.2.8 Switch hci.Role command
        '''

        if self.link is None:
            return None

        if connection := self.classic_connections.get(command.bd_addr):
            current_role = connection.role
            self._send_hci_command_status(hci.HCI_ErrorCode.SUCCESS, command.op_code)
        else:
            # Connection doesn't exist, reject.
            self._send_hci_command_status(
                hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR, command.op_code
            )
            return None

        # If role doesn't change, only send event to local host.
        if current_role == command.role:
            self.send_hci_packet(
                hci.HCI_Role_Change_Event(
                    status=hci.HCI_ErrorCode.SUCCESS,
                    bd_addr=command.bd_addr,
                    new_role=current_role,
                )
            )
        else:
            future = self.send_lmp_packet(command.bd_addr, lmp.LmpSwitchReq())

            def on_response(future: asyncio.Future[int]) -> None:
                if (status := future.result()) == hci.HCI_ErrorCode.SUCCESS:
                    connection.role = hci.Role(command.role)
                self.send_hci_packet(
                    hci.HCI_Role_Change_Event(
                        status=status,
                        bd_addr=command.bd_addr,
                        new_role=connection.role,
                    )
                )

            future.add_done_callback(on_response)

        return None

    def on_hci_set_event_mask_command(
        self, command: hci.HCI_Set_Event_Mask_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.1 Set Event Mask Command
        '''
        self.event_mask = int.from_bytes(
            command.event_mask, byteorder='little', signed=False
        )
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_reset_command(
        self, _command: hci.HCI_Reset_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.2 Reset Command
        '''
        # TODO: cleanup what needs to be reset
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_write_local_name_command(
        self, command: hci.HCI_Write_Local_Name_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.11 Write Local Name Command
        '''
        local_name = command.local_name
        if len(local_name):
            try:
                first_null = local_name.find(0)
                if first_null >= 0:
                    local_name = local_name[:first_null]
                self.local_name = str(local_name, 'utf-8')
            except UnicodeDecodeError:
                pass
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_read_local_name_command(
        self, _command: hci.HCI_Read_Local_Name_Command
    ) -> hci.HCI_Read_Local_Name_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.12 Read Local Name Command
        '''
        local_name = bytes(self.local_name, 'utf-8')[:248]
        if len(local_name) < 248:
            local_name = local_name + bytes(248 - len(local_name))

        return hci.HCI_Read_Local_Name_ReturnParameters(
            hci.HCI_ErrorCode.SUCCESS, local_name=local_name
        )

    def on_hci_read_class_of_device_command(
        self, _command: hci.HCI_Read_Class_Of_Device_Command
    ) -> hci.HCI_Read_Class_Of_Device_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.25 Read Class of Device Command
        '''
        return hci.HCI_Read_Class_Of_Device_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS, class_of_device=0
        )

    def on_hci_write_class_of_device_command(
        self, _command: hci.HCI_Write_Class_Of_Device_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.26 Write Class of Device Command
        '''
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_read_synchronous_flow_control_enable_command(
        self, _command: hci.HCI_Read_Synchronous_Flow_Control_Enable_Command
    ) -> hci.HCI_Read_Synchronous_Flow_Control_Enable_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.36 Read Synchronous Flow Control Enable
        Command
        '''
        if self.sync_flow_control:
            ret = 1
        else:
            ret = 0
        return hci.HCI_Read_Synchronous_Flow_Control_Enable_ReturnParameters(
            hci.HCI_ErrorCode.SUCCESS, ret
        )

    def on_hci_write_synchronous_flow_control_enable_command(
        self, command: hci.HCI_Write_Synchronous_Flow_Control_Enable_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.37 Write Synchronous Flow Control Enable
        Command
        '''
        ret = hci.HCI_ErrorCode.SUCCESS
        if command.synchronous_flow_control_enable == 1:
            self.sync_flow_control = True
        elif command.synchronous_flow_control_enable == 0:
            self.sync_flow_control = False
        else:
            ret = hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR
        return hci.HCI_StatusReturnParameters(ret)

    def on_hci_set_controller_to_host_flow_control_command(
        self, _command: hci.HCI_Set_Controller_To_Host_Flow_Control_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.38 Set Controller To Host Flow Control
        Command
        '''
        # For now we just accept the command but ignore the values.
        # TODO: respect the passed in values.
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_host_buffer_size_command(
        self, _command: hci.HCI_Host_Buffer_Size_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.39 Host Buffer Size Command
        '''
        # For now we just accept the command but ignore the values.
        # TODO: respect the passed in values.
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_write_extended_inquiry_response_command(
        self, _command: hci.HCI_Write_Extended_Inquiry_Response_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.56 Write Extended Inquiry Response
        Command
        '''
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_write_simple_pairing_mode_command(
        self, command: hci.HCI_Write_Simple_Pairing_Mode_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.59 Write Simple Pairing Mode Command
        '''
        if command.simple_pairing_mode:
            self.lmp_features |= hci.LmpFeatureMask.SECURE_SIMPLE_PAIRING_HOST_SUPPORT
        else:
            self.lmp_features &= ~hci.LmpFeatureMask.SECURE_SIMPLE_PAIRING_HOST_SUPPORT
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_read_simple_pairing_mode_command(
        self, _command: hci.HCI_Read_Simple_Pairing_Mode_Command
    ) -> hci.HCI_Read_Simple_Pairing_Mode_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.58 Read Simple Pairing Mode Command
        '''
        return hci.HCI_Read_Simple_Pairing_Mode_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            simple_pairing_mode=(
                1
                if (
                    self.lmp_features
                    & hci.LmpFeatureMask.SECURE_SIMPLE_PAIRING_HOST_SUPPORT
                )
                else 0
            ),
        )

    def on_hci_authentication_requested_command(
        self, command: hci.HCI_Authentication_Requested_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.19 Authentication Requested Command
        '''
        if not (
            connection := self.find_classic_connection_by_handle(
                command.connection_handle
            )
        ):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return
        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        connection.ssp_state.is_initiator = True
        self.send_hci_packet(
            hci.HCI_IO_Capability_Request_Event(bd_addr=connection.peer_address)
        )

    def on_hci_io_capability_request_reply_command(
        self, command: hci.HCI_IO_Capability_Request_Reply_Command
    ) -> hci.HCI_StatusAndAddressReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.29 IO Capability Request Reply Command
        '''
        if not (connection := self.classic_connections.get(command.bd_addr)):
            return hci.HCI_StatusAndAddressReturnParameters(
                status=hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR,
                bd_addr=command.bd_addr,
            )
        connection.ssp_state.local_io_capability = command.io_capability
        connection.ssp_state.local_oob_data_present = command.oob_data_present
        connection.ssp_state.local_auth_reqs = command.authentication_requirements

        if connection.ssp_state.is_initiator:
            self.send_lmp_packet(
                connection.peer_address,
                lmp.LmpIoCapabilityReq(
                    io_capability=command.io_capability,
                    oob_data_present=command.oob_data_present,
                    authentication_requirements=command.authentication_requirements,
                ),
            )
        else:
            self.send_lmp_packet(
                connection.peer_address,
                lmp.LmpIoCapabilityRes(
                    io_capability=command.io_capability,
                    oob_data_present=command.oob_data_present,
                    authentication_requirements=command.authentication_requirements,
                ),
            )
            if connection.ssp_state.peer_io_capability is not None:
                self.send_hci_packet(
                    hci.HCI_IO_Capability_Response_Event(
                        bd_addr=connection.peer_address,
                        io_capability=connection.ssp_state.peer_io_capability,
                        oob_data_present=connection.ssp_state.peer_oob_data_present,
                        authentication_requirements=connection.ssp_state.peer_auth_reqs,
                    )
                )
                self._start_ssp_exchange(connection)
        return hci.HCI_StatusAndAddressReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            bd_addr=command.bd_addr,
        )

    def on_hci_io_capability_request_negative_reply_command(
        self, command: hci.HCI_IO_Capability_Request_Negative_Reply_Command
    ) -> hci.HCI_StatusAndAddressReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.36 IO Capability Request Negative Reply
        Command
        '''
        if connection := self.classic_connections.get(command.bd_addr):
            self.send_lmp_packet(
                connection.peer_address,
                lmp.LmpNotAcceptedExt(
                    response_opcode=lmp.Opcode.LMP_IO_CAPABILITY_REQ & 0xFF,
                    error_code=command.reason,
                ),
            )
            self._on_ssp_failed(connection, command.reason)
        return hci.HCI_StatusAndAddressReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            bd_addr=command.bd_addr,
        )

    def on_hci_user_confirmation_request_reply_command(
        self, command: hci.HCI_User_Confirmation_Request_Reply_Command
    ) -> hci.HCI_StatusAndAddressReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.30 User Confirmation Request Reply
        Command
        '''
        if connection := self.classic_connections.get(command.bd_addr):
            connection.ssp_state.local_confirmed = True
            self._check_ssp_completion(connection)
        return hci.HCI_StatusAndAddressReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            bd_addr=command.bd_addr,
        )

    def on_hci_user_confirmation_request_negative_reply_command(
        self, command: hci.HCI_User_Confirmation_Request_Negative_Reply_Command
    ) -> hci.HCI_StatusAndAddressReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.31 User Confirmation Request Negative Reply
        Command
        '''
        if connection := self.classic_connections.get(command.bd_addr):
            self.send_lmp_packet(
                connection.peer_address,
                lmp.LmpNumericComparisonFailed(),
            )
            self._on_ssp_failed(
                connection, hci.HCI_ErrorCode.AUTHENTICATION_FAILURE_ERROR
            )
        return hci.HCI_StatusAndAddressReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            bd_addr=command.bd_addr,
        )

    def on_hci_user_passkey_request_reply_command(
        self, command: hci.HCI_User_Passkey_Request_Reply_Command
    ) -> hci.HCI_StatusAndAddressReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.32 User Passkey Request Reply Command
        '''
        if connection := self.classic_connections.get(command.bd_addr):
            connection.ssp_state.passkey = command.numeric_value
            connection.ssp_state.local_confirmed = True
            if pending_check := connection.ssp_state.pending_peer_dhkey_check:
                connection.ssp_state.pending_peer_dhkey_check = None
                self._verify_peer_dhkey_check(connection, pending_check)
            else:
                self._check_ssp_completion(connection)
        return hci.HCI_StatusAndAddressReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            bd_addr=command.bd_addr,
        )

    def on_hci_user_passkey_request_negative_reply_command(
        self, command: hci.HCI_User_Passkey_Request_Negative_Reply_Command
    ) -> hci.HCI_StatusAndAddressReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.33 User Passkey Request Negative Reply
        Command
        '''
        if connection := self.classic_connections.get(command.bd_addr):
            self.send_lmp_packet(
                connection.peer_address,
                lmp.LmpPasskeyFailed(),
            )
            self._on_ssp_failed(
                connection, hci.HCI_ErrorCode.AUTHENTICATION_FAILURE_ERROR
            )
        return hci.HCI_StatusAndAddressReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            bd_addr=command.bd_addr,
        )

    def on_hci_remote_oob_data_request_reply_command(
        self, command: hci.HCI_Remote_OOB_Data_Request_Reply_Command
    ) -> hci.HCI_StatusAndAddressReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.34 Remote OOB Data Request Reply Command
        '''
        if connection := self.classic_connections.get(command.bd_addr):
            connection.ssp_state.oob_c = command.c
            connection.ssp_state.oob_r = command.r
            connection.ssp_state.local_confirmed = True
            self._check_ssp_completion(connection)
        return hci.HCI_StatusAndAddressReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            bd_addr=command.bd_addr,
        )

    def on_hci_remote_oob_data_request_negative_reply_command(
        self, command: hci.HCI_Remote_OOB_Data_Request_Negative_Reply_Command
    ) -> hci.HCI_StatusAndAddressReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.35 Remote OOB Data Request Negative Reply
        Command
        '''
        if connection := self.classic_connections.get(command.bd_addr):
            self.send_lmp_packet(
                connection.peer_address,
                lmp.LmpOobFailed(),
            )
            self._on_ssp_failed(
                connection, hci.HCI_ErrorCode.AUTHENTICATION_FAILURE_ERROR
            )
        return hci.HCI_StatusAndAddressReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            bd_addr=command.bd_addr,
        )

    def on_hci_send_keypress_notification_command(
        self, command: hci.HCI_Send_Keypress_Notification_Command
    ) -> hci.HCI_StatusAndAddressReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.37 Send Keypress Notification Command
        '''
        if connection := self.classic_connections.get(command.bd_addr):
            self.send_lmp_packet(
                connection.peer_address,
                lmp.LmpKeypressNotification(
                    notification_type=command.notification_type
                ),
            )
        return hci.HCI_StatusAndAddressReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            bd_addr=command.bd_addr,
        )

    def on_hci_link_key_request_reply_command(
        self, command: hci.HCI_Link_Key_Request_Reply_Command
    ) -> hci.HCI_StatusAndAddressReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.10 Link Key Request Reply Command
        '''
        if connection := self.classic_connections.get(command.bd_addr):
            connection.ssp_state.link_key = command.link_key
            connection.ssp_state.authenticated = True
            self.send_hci_packet(
                hci.HCI_Authentication_Complete_Event(
                    status=hci.HCI_ErrorCode.SUCCESS,
                    connection_handle=connection.handle,
                )
            )
        return hci.HCI_StatusAndAddressReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            bd_addr=command.bd_addr,
        )

    def on_hci_link_key_request_negative_reply_command(
        self, command: hci.HCI_Link_Key_Request_Negative_Reply_Command
    ) -> hci.HCI_StatusAndAddressReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.1.11 Link Key Request Negative Reply
        Command
        '''
        if connection := self.classic_connections.get(command.bd_addr):
            connection.ssp_state.is_initiator = True
            self.send_hci_packet(
                hci.HCI_IO_Capability_Request_Event(bd_addr=connection.peer_address)
            )
        return hci.HCI_StatusAndAddressReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            bd_addr=command.bd_addr,
        )

    def on_hci_set_event_mask_page_2_command(
        self, command: hci.HCI_Set_Event_Mask_Page_2_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.69 Set Event Mask Page 2 Command
        '''
        self.event_mask_page_2 = int.from_bytes(
            command.event_mask_page_2, byteorder='little', signed=False
        )
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_read_le_host_support_command(
        self, _command: hci.HCI_Read_LE_Host_Support_Command
    ) -> hci.HCI_Read_LE_Host_Support_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.78 Write LE Host Support Command
        '''
        return hci.HCI_Read_LE_Host_Support_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            le_supported_host=(
                1 if self.lmp_features & hci.LmpFeatureMask.LE_SUPPORTED_HOST else 0
            ),
            unused=0,
        )

    def on_hci_write_le_host_support_command(
        self, command: hci.HCI_Write_LE_Host_Support_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.79 Write LE Host Support Command
        '''
        if command.le_supported_host:
            self.lmp_features |= hci.LmpFeatureMask.LE_SUPPORTED_HOST
        else:
            self.lmp_features &= ~hci.LmpFeatureMask.LE_SUPPORTED_HOST
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_write_authenticated_payload_timeout_command(
        self, command: hci.HCI_Write_Authenticated_Payload_Timeout_Command
    ) -> hci.HCI_StatusAndConnectionHandleReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.94 Write Authenticated Payload Timeout
        Command
        '''
        # TODO
        return hci.HCI_StatusAndConnectionHandleReturnParameters(
            hci.HCI_ErrorCode.SUCCESS, command.connection_handle
        )

    def on_hci_read_local_version_information_command(
        self, _command: hci.HCI_Read_Local_Version_Information_Command
    ) -> hci.HCI_Read_Local_Version_Information_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.4.1 Read Local Version Information Command
        '''
        return hci.HCI_Read_Local_Version_Information_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            hci_version=self.hci_version,
            hci_subversion=self.hci_revision,
            lmp_version=self.lmp_version,
            company_identifier=self.manufacturer_company_identifier,
            lmp_subversion=self.lmp_subversion,
        )

    def on_hci_read_local_supported_commands_command(
        self, _command: hci.HCI_Read_Local_Supported_Commands_Command
    ) -> hci.HCI_Read_Local_Supported_Commands_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.4.2 Read Local Supported Commands Command
        '''
        return hci.HCI_Read_Local_Supported_Commands_ReturnParameters(
            hci.HCI_ErrorCode.SUCCESS,
            supported_commands=sum(
                hci.HCI_SUPPORTED_COMMANDS_MASKS.get(opcode, 0)
                for opcode in self.supported_commands
            ).to_bytes(64, 'little'),
        )

    def on_hci_read_local_supported_features_command(
        self, _command: hci.HCI_Read_Local_Supported_Features_Command
    ) -> hci.HCI_Read_Local_Supported_Features_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.4.3 Read Local Supported Features Command
        '''
        return hci.HCI_Read_Local_Supported_Features_ReturnParameters(
            hci.HCI_ErrorCode.SUCCESS,
            lmp_features=self.lmp_features_bytes[:8],
        )

    def on_hci_read_local_extended_features_command(
        self, command: hci.HCI_Read_Local_Extended_Features_Command
    ) -> hci.HCI_Read_Local_Extended_Features_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.4.4 Read Local Extended Features Command
        '''
        feature_bytes = self.lmp_features_bytes
        if command.page_number * 8 > len(feature_bytes):
            return hci.HCI_Read_Local_Extended_Features_ReturnParameters(
                status=hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR,
                page_number=command.page_number,
                maximum_page_number=len(feature_bytes) // 8 - 1,
                extended_lmp_features=bytes(8),
            )
        return hci.HCI_Read_Local_Extended_Features_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            page_number=command.page_number,
            maximum_page_number=len(feature_bytes) // 8 - 1,
            extended_lmp_features=feature_bytes[
                command.page_number * 8 : (command.page_number + 1) * 8
            ],
        )

    def on_hci_read_buffer_size_command(
        self, _command: hci.HCI_Read_Buffer_Size_Command
    ) -> hci.HCI_Read_Buffer_Size_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.4.5 Read Buffer Size Command
        '''
        return hci.HCI_Read_Buffer_Size_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            hc_acl_data_packet_length=self.acl_data_packet_length,
            hc_synchronous_data_packet_length=0,
            hc_total_num_acl_data_packets=self.total_num_acl_data_packets,
            hc_total_num_synchronous_data_packets=0,
        )

    def on_hci_read_bd_addr_command(
        self, _command: hci.HCI_Read_BD_ADDR_Command
    ) -> hci.HCI_Read_BD_ADDR_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.4.6 Read BD_ADDR Command
        '''
        return hci.HCI_Read_BD_ADDR_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            bd_addr=self._public_address or hci.Address.ANY,
        )

    def on_hci_le_set_default_subrate_command(
        self, command: hci.HCI_LE_Set_Default_Subrate_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 6, Part E - 7.8.123 LE Set Event Mask Command
        '''

        if (
            command.subrate_max * (command.max_latency + 1) > 500
            or command.subrate_max < command.subrate_min
            or command.continuation_number >= command.subrate_max
        ):
            return hci.HCI_StatusReturnParameters(
                hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR
            )

        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_subrate_request_command(
        self, command: hci.HCI_LE_Subrate_Request_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 6, Part E - 7.8.124 LE Subrate Request command
        '''
        if not (
            connection := self.find_le_connection_by_handle(command.connection_handle)
        ):
            return self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )

        if (
            command.subrate_max * (command.max_latency + 1) > 500
            or command.subrate_max < command.subrate_min
            or command.continuation_number >= command.subrate_max
        ):
            return self._send_hci_command_status(
                hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR, command.op_code
            )

        self._send_hci_command_status(hci.HCI_ErrorCode.SUCCESS, command.op_code)

        self.send_hci_packet(
            hci.HCI_LE_Subrate_Change_Event(
                status=hci.HCI_ErrorCode.SUCCESS,
                connection_handle=command.connection_handle,
                subrate_factor=2,
                peripheral_latency=2,
                continuation_number=command.continuation_number,
                supervision_timeout=command.supervision_timeout,
            )
        )
        connection.send_ll_control_pdu(
            ll.SubrateInd(
                subrate_factor=2,
                peripheral_latency=2,
                continuation_number=command.continuation_number,
                timeout=command.supervision_timeout,
            )
        )
        return None

    def on_hci_le_set_event_mask_command(
        self, command: hci.HCI_LE_Set_Event_Mask_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.1 LE Set Event Mask Command
        '''
        self.le_event_mask = int.from_bytes(
            command.le_event_mask, byteorder='little', signed=False
        )
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_read_buffer_size_command(
        self, _command: hci.HCI_LE_Read_Buffer_Size_Command
    ) -> hci.HCI_LE_Read_Buffer_Size_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.2 LE Read Buffer Size Command
        '''
        return hci.HCI_LE_Read_Buffer_Size_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            le_acl_data_packet_length=self.le_acl_data_packet_length,
            total_num_le_acl_data_packets=self.total_num_le_acl_data_packets,
        )

    def on_hci_le_read_buffer_size_v2_command(
        self, _command: hci.HCI_LE_Read_Buffer_Size_V2_Command
    ) -> hci.HCI_LE_Read_Buffer_Size_V2_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.2 LE Read Buffer Size Command
        '''
        return hci.HCI_LE_Read_Buffer_Size_V2_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            le_acl_data_packet_length=self.le_acl_data_packet_length,
            total_num_le_acl_data_packets=self.total_num_le_acl_data_packets,
            iso_data_packet_length=self.iso_data_packet_length,
            total_num_iso_data_packets=self.total_num_iso_data_packets,
        )

    def on_hci_le_read_local_supported_features_command(
        self, _command: hci.HCI_LE_Read_Local_Supported_Features_Command
    ) -> hci.HCI_LE_Read_Local_Supported_Features_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.3 LE Read Local Supported Features
        Command
        '''
        return hci.HCI_LE_Read_Local_Supported_Features_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            le_features=self.le_features_bytes(),
        )

    def on_hci_le_read_all_local_supported_features_command(
        self, _command: hci.HCI_LE_Read_All_Local_Supported_Features_Command
    ) -> hci.HCI_LE_Read_All_Local_Supported_Features_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.128 LE Read All Local Supported Features
        Command
        '''
        return hci.HCI_LE_Read_All_Local_Supported_Features_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            max_page=self.le_features_max_page,
            le_features=self.le_features_bytes(self.LE_FEATURES_MAX_PAGE),
        )

    def on_hci_le_set_event_mask_v2_command(
        self, command: hci.HCI_LE_Set_Event_Mask_V2_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.1 LE Set Event Mask Command
        '''
        self.le_event_mask = int.from_bytes(
            command.le_event_mask, byteorder='little', signed=False
        )
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_random_address_command(
        self, command: hci.HCI_LE_Set_Random_Address_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.4 LE Set Random hci.Address Command
        '''
        self.random_address = command.random_address
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_advertising_parameters_command(
        self, command: hci.HCI_LE_Set_Advertising_Parameters_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.5 LE Set Advertising Parameters Command
        '''
        self.le_legacy_advertiser.advertising_interval_min = (
            command.advertising_interval_min
        )
        self.le_legacy_advertiser.advertising_interval_max = (
            command.advertising_interval_max
        )
        self.le_legacy_advertiser.advertising_type = command.advertising_type
        self.le_legacy_advertiser.own_address_type = command.own_address_type
        self.le_legacy_advertiser.peer_address_type = command.peer_address_type
        self.le_legacy_advertiser.peer_address = command.peer_address
        self.le_legacy_advertiser.advertising_channel_map = (
            command.advertising_channel_map
        )
        self.le_legacy_advertiser.advertising_filter_policy = (
            command.advertising_filter_policy
        )
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_read_advertising_physical_channel_tx_power_command(
        self, _command: hci.HCI_LE_Read_Advertising_Physical_Channel_Tx_Power_Command
    ) -> hci.HCI_LE_Read_Advertising_Physical_Channel_Tx_Power_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.6 LE Read Advertising Physical Channel
        Tx Power Command
        '''
        return hci.HCI_LE_Read_Advertising_Physical_Channel_Tx_Power_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS, tx_power_level=0
        )

    def on_hci_le_set_advertising_data_command(
        self, command: hci.HCI_LE_Set_Advertising_Data_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.7 LE Set Advertising Data Command
        '''
        self.le_legacy_advertiser.advertising_data = command.advertising_data

        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_scan_response_data_command(
        self, command: hci.HCI_LE_Set_Scan_Response_Data_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.8 LE Set Scan Response Data Command
        '''
        self.le_legacy_advertiser.scan_response_data = command.scan_response_data
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_advertising_enable_command(
        self, command: hci.HCI_LE_Set_Advertising_Enable_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.9 LE Set Advertising Enable Command
        '''
        if command.advertising_enable:
            self.le_legacy_advertiser.start()
        else:
            self.le_legacy_advertiser.stop()

        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_scan_parameters_command(
        self, command: hci.HCI_LE_Set_Scan_Parameters_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.10 LE Set Scan Parameters Command
        '''
        if self.le_scan_enable:
            return hci.HCI_StatusReturnParameters(
                hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR
            )

        self.le_scan_type = command.le_scan_type
        self.le_scan_interval = command.le_scan_interval
        self.le_scan_window = command.le_scan_window
        self.le_scan_own_address_type = hci.AddressType(command.own_address_type)
        self.le_scanning_filter_policy = command.scanning_filter_policy
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_scan_enable_command(
        self, command: hci.HCI_LE_Set_Scan_Enable_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.11 LE Set Scan Enable Command
        '''
        self.le_scan_enable = bool(command.le_scan_enable)
        self.filter_duplicates = bool(command.filter_duplicates)
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_extended_scan_parameters_command(
        self, command: hci.HCI_LE_Set_Extended_Scan_Parameters_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.64 LE Set Extended Scan Parameters Command
        '''
        self.le_scan_own_address_type = hci.AddressType(command.own_address_type)
        self.le_scanning_filter_policy = command.scanning_filter_policy
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_extended_scan_enable_command(
        self, command: hci.HCI_LE_Set_Extended_Scan_Enable_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.65 LE Set Extended Scan Enable Command
        '''
        self.le_scan_enable = bool(command.enable)
        self.filter_duplicates = bool(command.filter_duplicates)
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_create_connection_command(
        self, command: hci.HCI_LE_Create_Connection_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.12 LE Create Connection Command
        '''

        if not self.link:
            return None

        logger.debug(f'Connection request to {command.peer_address}')

        # Check that we don't already have a pending connection
        if self.pending_le_connection:
            self._send_hci_command_status(
                hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR, command.op_code
            )
            return None

        if command.peer_address in self.le_connections:
            self._send_hci_command_status(
                hci.HCI_ErrorCode.CONNECTION_ALREADY_EXISTS_ERROR, command.op_code
            )
            return None

        self.pending_le_connection = command

        # Say that the connection is pending
        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        return None

    def on_hci_le_create_connection_cancel_command(
        self, _command: hci.HCI_LE_Create_Connection_Cancel_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.13 LE Create Connection Cancel Command
        '''
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_extended_create_connection_command(
        self, command: hci.HCI_LE_Extended_Create_Connection_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.66 LE Extended Create Connection Command
        '''
        if not self.link:
            return

        # Check pending
        if self.pending_le_connection:
            self._send_hci_command_status(
                hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR, command.op_code
            )
            return

        if command.peer_address in self.le_connections:
            self._send_hci_command_status(
                hci.HCI_ErrorCode.CONNECTION_ALREADY_EXISTS_ERROR, command.op_code
            )
            return

        self.pending_le_connection = command

        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)

    def on_hci_le_read_filter_accept_list_size_command(
        self, _command: hci.HCI_LE_Read_Filter_Accept_List_Size_Command
    ) -> hci.HCI_LE_Read_Filter_Accept_List_Size_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.14 LE Read Filter Accept List Size
        Command
        '''
        return hci.HCI_LE_Read_Filter_Accept_List_Size_ReturnParameters(
            hci.HCI_ErrorCode.SUCCESS, self.filter_accept_list_size
        )

    def on_hci_le_clear_filter_accept_list_command(
        self, _command: hci.HCI_LE_Clear_Filter_Accept_List_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.15 LE Clear Filter Accept List Command
        '''
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_add_device_to_filter_accept_list_command(
        self, _command: hci.HCI_LE_Add_Device_To_Filter_Accept_List_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.16 LE Add Device To Filter Accept List
        Command
        '''
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_remove_device_from_filter_accept_list_command(
        self, _command: hci.HCI_LE_Remove_Device_From_Filter_Accept_List_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.17 LE Remove Device From Filter Accept
        List Command
        '''
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_write_scan_enable_command(
        self, command: hci.HCI_Write_Scan_Enable_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.18 Write Scan Enable Command
        '''
        self.classic_scan_enable = command.scan_enable
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_read_remote_features_command(
        self, command: hci.HCI_LE_Read_Remote_Features_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.21 LE Read Remote Features Command
        '''

        handle = command.connection_handle

        if not (connection := self.find_le_connection_by_handle(handle)):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR, command.op_code
            )
            return None

        # First, say that the command is pending
        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)

        if connection.role == hci.Role.CENTRAL:
            connection.send_ll_control_pdu(
                ll.FeatureReq(feature_set=self.le_features_bytes())
            )
        else:
            connection.send_ll_control_pdu(
                ll.PeripheralFeatureReq(feature_set=self.le_features_bytes())
            )
        return None

    def on_hci_le_read_all_remote_features_command(
        self, command: hci.HCI_LE_Read_All_Remote_Features_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.129 LE Read All Remote Features Command
        '''
        if not (
            connection := self.find_le_connection_by_handle(command.connection_handle)
        ):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return None

        if command.pages_requested > self.LE_FEATURES_MAX_PAGE:
            self._send_hci_command_status(
                hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR, command.op_code
            )
            return None

        if connection.pending_le_feature_pages_requested is not None:
            self._send_hci_command_status(
                hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR, command.op_code
            )
            return None

        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        connection.pending_le_feature_pages_requested = command.pages_requested
        max_page = self.le_features_max_page
        connection.send_ll_control_pdu(
            ll.FeatureExtReq(
                max_page=max_page, feature_set=self.le_features_bytes(max_page)
            )
        )
        return None

    def on_hci_le_rand_command(
        self, _command: hci.HCI_LE_Rand_Command
    ) -> hci.HCI_LE_Rand_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.23 LE Rand Command
        '''
        return hci.HCI_LE_Rand_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            random_number=struct.pack('Q', random.randint(0, 1 << 64)),
        )

    def on_hci_le_enable_encryption_command(
        self, command: hci.HCI_LE_Enable_Encryption_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.24 LE Enable Encryption Command
        '''
        self._le_enable_encryption(command, hci.HdtMicLength.MIC_128_BITS)

    def on_hci_le_enable_encryption_v2_command(
        self, command: hci.HCI_LE_Enable_Encryption_V2_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.24 LE Enable Encryption Command
        '''
        if command.hdt_mic_length not in (
            hci.HdtMicLength.MIC_64_BITS,
            hci.HdtMicLength.MIC_128_BITS,
        ) or command.encryption_type not in (
            hci.EncryptionType.LONG_TERM_KEY,
            hci.EncryptionType.OPPORTUNISTIC_ENCRYPTION_KEY_SCHEDULE,
        ):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR, command.op_code
            )
            return

        if (
            command.encryption_type
            == hci.EncryptionType.OPPORTUNISTIC_ENCRYPTION_KEY_SCHEDULE
        ):
            # Encryption Key Schedule is not supported.
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE_ERROR,
                command.op_code,
            )
            return

        self._le_enable_encryption(command, command.hdt_mic_length)

    def _le_enable_encryption(
        self,
        command: (
            hci.HCI_LE_Enable_Encryption_Command
            | hci.HCI_LE_Enable_Encryption_V2_Command
        ),
        hdt_mic_length: int,
    ) -> None:
        if not self.link:
            return

        # Check the parameters
        if (
            not (
                connection := self.find_connection_by_handle(command.connection_handle)
            )
            or connection.transport != PhysicalTransport.LE
        ):
            logger.warning('connection not found')
            self._send_hci_command_status(
                hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR, command.op_code
            )
            return

        connection.le_encryption.hdt_mic_length = hdt_mic_length
        connection.le_encryption.parameters = ll.EncReq(
            rand=command.random_number,
            ediv=command.encrypted_diversifier,
            ltk=command.long_term_key,
        )
        connection.send_ll_control_pdu(connection.le_encryption.parameters)

        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)

    def on_hci_refresh_encryption_key_command(
        self, command: hci.HCI_Refresh_Encryption_Key_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.57 Refresh Encryption Key Command
        '''
        self._refresh_encryption_key(command, None)

    def on_hci_refresh_encryption_key_v2_command(
        self, command: hci.HCI_Refresh_Encryption_Key_V2_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.3.57 Refresh Encryption Key Command
        '''
        if command.hdt_mic_length not in (
            hci.HdtMicLength.MIC_64_BITS,
            hci.HdtMicLength.MIC_128_BITS,
        ):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR, command.op_code
            )
            return
        self._refresh_encryption_key(command, command.hdt_mic_length)

    def _refresh_encryption_key(
        self,
        command: (
            hci.HCI_Refresh_Encryption_Key_Command
            | hci.HCI_Refresh_Encryption_Key_V2_Command
        ),
        hdt_mic_length: int | None,
    ) -> None:
        if not (
            connection := self.find_le_connection_by_handle(command.connection_handle)
        ):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return

        if not connection.le_encryption.encrypted:
            self._send_hci_command_status(
                hci.HCI_ErrorCode.INSUFFICIENT_SECURITY_ERROR, command.op_code
            )
            return

        if (
            connection.role != hci.Role.CENTRAL
            or connection.le_encryption.parameters is None
        ):
            # Only the Central can initiate the Encryption Refresh procedure.
            self._send_hci_command_status(
                hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR, command.op_code
            )
            return

        if hdt_mic_length is not None:
            connection.le_encryption.hdt_mic_length = hdt_mic_length
        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        connection.send_ll_control_pdu(connection.le_encryption.parameters)

    def on_hci_le_long_term_key_request_reply_command(
        self, command: hci.HCI_LE_Long_Term_Key_Request_Reply_Command
    ) -> hci.HCI_StatusAndConnectionHandleReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.25 LE Long Term Key Request Reply
        Command
        '''
        return self._le_long_term_key_request_response(
            command.connection_handle, command.long_term_key
        )

    def on_hci_le_long_term_key_request_negative_reply_command(
        self, command: hci.HCI_LE_Long_Term_Key_Request_Negative_Reply_Command
    ) -> hci.HCI_StatusAndConnectionHandleReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.26 LE Long Term Key Request Negative
        Reply Command
        '''
        return self._le_long_term_key_request_response(command.connection_handle, None)

    def _le_long_term_key_request_response(
        self, connection_handle: int, long_term_key: bytes | None
    ) -> hci.HCI_StatusAndConnectionHandleReturnParameters:
        if not (connection := self.find_le_connection_by_handle(connection_handle)):
            status = hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR
        elif not (request := connection.le_encryption.request):
            status = hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR
        else:
            connection.le_encryption.request = None
            # Complete the command before reporting the outcome.
            asyncio.get_running_loop().call_soon(
                self.on_le_long_term_key_reply, connection, request, long_term_key
            )
            status = hci.HCI_ErrorCode.SUCCESS
        return hci.HCI_StatusAndConnectionHandleReturnParameters(
            status=status, connection_handle=connection_handle
        )

    def on_hci_le_read_supported_states_command(
        self, _command: hci.HCI_LE_Read_Supported_States_Command
    ) -> hci.HCI_LE_Read_Supported_States_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.27 LE Read Supported States Command
        '''
        return hci.HCI_LE_Read_Supported_States_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS, le_states=self.le_states
        )

    def on_hci_le_read_suggested_default_data_length_command(
        self, _command: hci.HCI_LE_Read_Suggested_Default_Data_Length_Command
    ) -> hci.HCI_LE_Read_Suggested_Default_Data_Length_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.34 LE Read Suggested Default Data Length
        Command
        '''
        return hci.HCI_LE_Read_Suggested_Default_Data_Length_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            suggested_max_tx_octets=self.suggested_max_tx_octets,
            suggested_max_tx_time=self.suggested_max_tx_time,
        )

    def on_hci_le_write_suggested_default_data_length_command(
        self, command: hci.HCI_LE_Write_Suggested_Default_Data_Length_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.35 LE Write Suggested Default Data Length
        Command
        '''
        self.suggested_max_tx_octets, self.suggested_max_tx_time = struct.unpack(
            '<HH', command.parameters[:4]
        )
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def _check_data_length_phys(self, phys: int) -> hci.HCI_ErrorCode:
        if phys == hci.DataLengthPhys.GFSK:
            return hci.HCI_ErrorCode.SUCCESS
        if phys == hci.DataLengthPhys.LE_HDT:
            return (
                hci.HCI_ErrorCode.SUCCESS
                if self.supports_hdt
                else hci.HCI_ErrorCode.UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE_ERROR
            )
        return hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR

    def _check_data_length(
        self, phys: int, tx_octets: int, tx_time: int
    ) -> hci.HCI_ErrorCode:
        if (status := self._check_data_length_phys(phys)) != hci.HCI_ErrorCode.SUCCESS:
            return status
        if phys == hci.DataLengthPhys.LE_HDT:
            valid = 0x001B <= tx_octets <= 0x1FEF and 0x0109 <= tx_time <= 0x4290
        else:
            valid = 0x001B <= tx_octets <= 0x00FB and 0x0148 <= tx_time <= 0x4290
        return (
            hci.HCI_ErrorCode.SUCCESS
            if valid
            else hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR
        )

    def on_hci_le_read_suggested_default_data_length_v2_command(
        self, command: hci.HCI_LE_Read_Suggested_Default_Data_Length_V2_Command
    ) -> (
        hci.HCI_LE_Read_Suggested_Default_Data_Length_ReturnParameters
        | hci.HCI_StatusReturnParameters
    ):
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.34 LE Read Suggested Default Data Length
        Command
        '''
        if (
            status := self._check_data_length_phys(command.phys)
        ) != hci.HCI_ErrorCode.SUCCESS:
            return hci.HCI_StatusReturnParameters(status)

        suggested_max_tx_octets, suggested_max_tx_time = self.le_suggested_data_length(
            command.phys
        )
        return hci.HCI_LE_Read_Suggested_Default_Data_Length_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            suggested_max_tx_octets=suggested_max_tx_octets,
            suggested_max_tx_time=suggested_max_tx_time,
        )

    def on_hci_le_write_suggested_default_data_length_v2_command(
        self, command: hci.HCI_LE_Write_Suggested_Default_Data_Length_V2_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.35 LE Write Suggested Default Data Length
        Command
        '''
        if (
            status := self._check_data_length(
                command.phys,
                command.suggested_max_tx_octets,
                command.suggested_max_tx_time,
            )
        ) != hci.HCI_ErrorCode.SUCCESS:
            return hci.HCI_StatusReturnParameters(status)

        if command.phys == hci.DataLengthPhys.LE_HDT:
            self.hdt_suggested_data_length = (
                command.suggested_max_tx_octets,
                command.suggested_max_tx_time,
            )
        else:
            self.suggested_max_tx_octets = command.suggested_max_tx_octets
            self.suggested_max_tx_time = command.suggested_max_tx_time
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_data_length_command(
        self, command: hci.HCI_LE_Set_Data_Length_Command
    ) -> hci.HCI_StatusAndConnectionHandleReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.33 LE Set Data Length Command
        '''
        return self._le_set_data_length(
            command.connection_handle,
            command.tx_octets,
            command.tx_time,
            hci.DataLengthPhys.GFSK,
        )

    def on_hci_le_set_data_length_v2_command(
        self, command: hci.HCI_LE_Set_Data_Length_V2_Command
    ) -> hci.HCI_StatusAndConnectionHandleReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.33 LE Set Data Length Command
        '''
        return self._le_set_data_length(
            command.connection_handle,
            command.tx_octets,
            command.tx_time,
            command.phys,
        )

    def _le_set_data_length(
        self, connection_handle: int, tx_octets: int, tx_time: int, phys: int
    ) -> hci.HCI_StatusAndConnectionHandleReturnParameters:
        if not (connection := self.find_le_connection_by_handle(connection_handle)):
            status = hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR
        else:
            status = self._check_data_length(phys, tx_octets, tx_time)

        if connection and status == hci.HCI_ErrorCode.SUCCESS:
            connection.data_length_preferences[phys] = (tx_octets, tx_time)
            # Start the Data Length Update procedure after completing the command.
            asyncio.get_running_loop().call_soon(
                self.send_le_length_pdu, connection, phys, False
            )

        return hci.HCI_StatusAndConnectionHandleReturnParameters(
            status=status, connection_handle=connection_handle
        )

    def on_hci_le_read_local_p_256_public_key_command(
        self, _command: hci.HCI_LE_Read_Local_P_256_Public_Key_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.36 LE Read P-256 Public Key Command
        '''
        # TODO create key and send hci.HCI_LE_Read_Local_P-256_Public_Key_Complete event
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_add_device_to_resolving_list_command(
        self, _command: hci.HCI_LE_Add_Device_To_Resolving_List_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.38 LE Add Device To Resolving List
        Command
        '''
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_clear_resolving_list_command(
        self, _command: hci.HCI_LE_Clear_Resolving_List_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.40 LE Clear Resolving List Command
        '''
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_read_resolving_list_size_command(
        self, _command: hci.HCI_LE_Read_Resolving_List_Size_Command
    ) -> hci.HCI_LE_Read_Resolving_List_Size_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.41 LE Read Resolving List Size Command
        '''
        return hci.HCI_LE_Read_Resolving_List_Size_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            resolving_list_size=self.resolving_list_size,
        )

    def on_hci_le_set_address_resolution_enable_command(
        self, command: hci.HCI_LE_Set_Address_Resolution_Enable_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.44 LE Set hci.Address Resolution Enable
        Command
        '''
        ret = hci.HCI_ErrorCode.SUCCESS
        if command.address_resolution_enable == 1:
            self.le_address_resolution = True
        elif command.address_resolution_enable == 0:
            self.le_address_resolution = False
        else:
            ret = hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR
        return hci.HCI_StatusReturnParameters(ret)

    def on_hci_le_set_privacy_mode_command(
        self, _command: hci.HCI_LE_Set_Privacy_Mode_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.77 LE Set Privacy Mode Command
        '''
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_resolvable_private_address_timeout_command(
        self, command: hci.HCI_LE_Set_Resolvable_Private_Address_Timeout_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.45 LE Set Resolvable Private hci.Address
        Timeout Command
        '''
        self.le_rpa_timeout = command.rpa_timeout
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_read_maximum_data_length_command(
        self, _command: hci.HCI_LE_Read_Maximum_Data_Length_Command
    ) -> hci.HCI_LE_Read_Maximum_Data_Length_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.46 LE Read Maximum Data Length Command
        '''
        return hci.HCI_LE_Read_Maximum_Data_Length_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            supported_max_tx_octets=self.supported_max_tx_octets,
            supported_max_tx_time=self.supported_max_tx_time,
            supported_max_rx_octets=self.supported_max_rx_octets,
            supported_max_rx_time=self.supported_max_rx_time,
        )

    def on_hci_le_read_maximum_data_length_v2_command(
        self, command: hci.HCI_LE_Read_Maximum_Data_Length_V2_Command
    ) -> (
        hci.HCI_LE_Read_Maximum_Data_Length_V2_ReturnParameters
        | hci.HCI_StatusReturnParameters
    ):
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.46 LE Read Maximum Data Length Command
        '''
        if command.phy == 0:
            # No PHY selected: maximum across all PHYs.
            phys = (
                hci.DataLengthPhys.LE_HDT
                if self.supports_hdt
                else hci.DataLengthPhys.GFSK
            )
        elif command.phy in (
            hci.Phy.LE_1M,
            hci.Phy.LE_2M,
            hci.Phy.LE_CODED,
            hci.Phy.LE_HDT,
        ):
            if not (
                self.supported_le_phys
                & (1 << hci.HCI_LE_PHY_TYPE_TO_BIT[hci.Phy(command.phy)])
            ):
                return hci.HCI_StatusReturnParameters(
                    hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR
                )
            phys = (
                hci.DataLengthPhys.LE_HDT
                if command.phy == hci.Phy.LE_HDT
                else hci.DataLengthPhys.GFSK
            )
        else:
            return hci.HCI_StatusReturnParameters(
                hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR
            )

        supported = self.le_supported_data_length(phys)
        tx_window_size, rx_window_size = self.supported_max_payload_window_size
        return hci.HCI_LE_Read_Maximum_Data_Length_V2_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            supported_max_tx_octets=supported.max_tx_octets,
            supported_max_tx_time=supported.max_tx_time,
            supported_max_rx_octets=supported.max_rx_octets,
            supported_max_rx_time=supported.max_rx_time,
            supported_max_tx_payload_window_size=tx_window_size,
            supported_max_rx_payload_window_size=rx_window_size,
            supported_max_rx_octets_per_packet=min(
                rx_window_size * supported.max_rx_octets, 0x1FEF
            ),
        )

    def on_hci_le_read_phy_command(
        self, command: hci.HCI_LE_Read_PHY_Command
    ) -> hci.HCI_LE_Read_PHY_ReturnParameters | hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.47 LE Read PHY Command
        '''
        if not (
            connection := self.find_le_connection_by_handle(command.connection_handle)
        ):
            return hci.HCI_StatusReturnParameters(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR
            )

        return hci.HCI_LE_Read_PHY_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            connection_handle=command.connection_handle,
            tx_phy=connection.le_phy.tx_phy,
            rx_phy=connection.le_phy.rx_phy,
        )

    def _check_le_phys(
        self, all_phys: int, tx_phys: int, rx_phys: int
    ) -> hci.HCI_ErrorCode:
        supported = int(self.supported_le_phys)
        if (not all_phys & 1 and tx_phys & ~supported) or (
            not all_phys & 2 and rx_phys & ~supported
        ):
            return hci.HCI_ErrorCode.UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE_ERROR
        return hci.HCI_ErrorCode.SUCCESS

    def on_hci_le_set_default_phy_command(
        self, command: hci.HCI_LE_Set_Default_PHY_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.48 LE Set Default PHY Command
        '''
        if (
            status := self._check_le_phys(
                command.all_phys, command.tx_phys, command.rx_phys
            )
        ) != hci.HCI_ErrorCode.SUCCESS:
            return hci.HCI_StatusReturnParameters(status)

        self.default_phy['all_phys'] = command.all_phys
        self.default_phy['tx_phys'] = command.tx_phys
        self.default_phy['rx_phys'] = command.rx_phys
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_phy_command(self, command: hci.HCI_LE_Set_PHY_Command) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.49 LE Set PHY Command
        '''
        if not (
            connection := self.find_le_connection_by_handle(command.connection_handle)
        ):
            return self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )

        if (
            status := self._check_le_phys(
                command.all_phys, command.tx_phys, command.rx_phys
            )
        ) != hci.HCI_ErrorCode.SUCCESS:
            return self._send_hci_command_status(status, command.op_code)

        connection.le_phy.all_phys = command.all_phys
        connection.le_phy.tx_phys = command.tx_phys
        connection.le_phy.rx_phys = command.rx_phys
        connection.le_phy.phy_options = command.phy_options
        if connection.le_phy.phy_options & hci.PhyOptions.PREFER_HDT_64_BIT_MIC:
            connection.le_encryption.hdt_mic_length = hci.HdtMicLength.MIC_64_BITS
        else:
            connection.le_encryption.hdt_mic_length = hci.HdtMicLength.MIC_128_BITS

        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        tx_phys, rx_phys = self.le_preferred_phys(connection)
        connection.send_ll_control_pdu(
            ll.PhyReq(
                tx_phys=tx_phys,
                rx_phys=rx_phys,
                phy_options=connection.le_phy.phy_options,
            )
        )
        return None

    def on_hci_le_set_hdt_default_parameters_command(
        self, command: hci.HCI_LE_Set_HDT_Default_Parameters_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.159 LE Set HDT Default Parameters
        Command
        '''
        if not self.supports_hdt:
            return hci.HCI_StatusReturnParameters(
                hci.HCI_ErrorCode.UNKNOWN_HCI_COMMAND_ERROR
            )

        if (
            command.preferred_mic_length
            not in (hci.HdtMicLength.MIC_64_BITS, hci.HdtMicLength.MIC_128_BITS)
            or command.preferred_packet_format not in list(hci.HdtPacketFormat)
            or command.preferred_acl_rates & ~hci.HdtRates.ALL
        ):
            return hci.HCI_StatusReturnParameters(
                hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR
            )

        if command.preferred_packet_format == hci.HdtPacketFormat.FORMAT_1 and not (
            self.le_features & hci.LeFeatureMask.HDT_PACKET_FORMAT_1
        ):
            return hci.HCI_StatusReturnParameters(
                hci.HCI_ErrorCode.UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE_ERROR
            )

        # This command does not affect any existing connection.
        self.hdt_default_parameters = HdtDefaultParameters(
            preferred_mic_length=command.preferred_mic_length,
            preferred_packet_format=command.preferred_packet_format,
            preferred_acl_rates=command.preferred_acl_rates,
        )
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_hdt_parameters_test_command(
        self, command: hci.HCI_LE_Set_HDT_Parameters_Test_Command
    ) -> hci.HCI_StatusAndConnectionHandleReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.160 LE Set HDT Parameters Test Command
        '''

        def result(
            status: hci.HCI_ErrorCode,
        ) -> hci.HCI_StatusAndConnectionHandleReturnParameters:
            return hci.HCI_StatusAndConnectionHandleReturnParameters(
                status=status, connection_handle=command.connection_handle
            )

        if not self.supports_hdt:
            return result(hci.HCI_ErrorCode.UNKNOWN_HCI_COMMAND_ERROR)

        connection = self.find_le_connection_by_handle(command.connection_handle)
        cis_link = self.find_iso_link_by_handle(command.connection_handle)
        if connection is None and cis_link is None:
            return result(hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR)

        if (
            command.packet_format not in list(hci.HdtPacketFormat)
            or not 1 <= command.blocks_per_payload <= 16
        ):
            return result(hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR)

        # MIC_Length and TX_Rate shall be ignored when Connection_Handle specifies a
        # CIS. Only one bit shall be set in TX_Rate.
        if connection is not None and (
            command.mic_length
            not in (hci.HdtMicLength.MIC_64_BITS, hci.HdtMicLength.MIC_128_BITS)
            or command.tx_rate & ~hci.HdtRates.ALL
            or int(command.tx_rate).bit_count() != 1
        ):
            return result(hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR)

        if connection is not None and hci.Phy.LE_HDT in (
            connection.le_phy.tx_phy,
            connection.le_phy.rx_phy,
        ):
            return result(hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR)

        if command.packet_format == hci.HdtPacketFormat.FORMAT_1 and not (
            self.le_features & hci.LeFeatureMask.HDT_PACKET_FORMAT_1
        ):
            return result(hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR)

        if connection is not None:
            connection.hdt_test_parameters = command
            connection.le_encryption.hdt_mic_length = command.mic_length
        return result(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_advertising_set_random_address_command(
        self, command: hci.HCI_LE_Set_Advertising_Set_Random_Address_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.52 LE Set Advertising Set Random hci.Address
        Command
        '''
        handle = command.advertising_handle
        if handle not in self.advertising_sets:
            self.advertising_sets[handle] = AdvertisingSet(
                controller=self, handle=handle
            )
        self.advertising_sets[handle].random_address = command.random_address
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_extended_advertising_parameters_command(
        self, command: hci.HCI_LE_Set_Extended_Advertising_Parameters_Command
    ) -> hci.HCI_LE_Set_Extended_Advertising_Parameters_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.53 LE Set Extended Advertising Parameters
        Command
        '''
        handle = command.advertising_handle
        if handle not in self.advertising_sets:
            self.advertising_sets[handle] = AdvertisingSet(
                controller=self, handle=handle
            )

        self.advertising_sets[handle].parameters = command
        return hci.HCI_LE_Set_Extended_Advertising_Parameters_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS, selected_tx_power=0
        )

    def on_hci_le_set_extended_advertising_data_command(
        self, command: hci.HCI_LE_Set_Extended_Advertising_Data_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.54 LE Set Extended Advertising Data
        Command
        '''
        handle = command.advertising_handle
        if not (adv_set := self.advertising_sets.get(handle)):
            return hci.HCI_StatusReturnParameters(
                hci.HCI_ErrorCode.UNKNOWN_ADVERTISING_IDENTIFIER_ERROR
            )

        if command.operation in (
            hci.HCI_LE_Set_Extended_Advertising_Data_Command.Operation.FIRST_FRAGMENT,
            hci.HCI_LE_Set_Extended_Advertising_Data_Command.Operation.COMPLETE_DATA,
        ):
            adv_set.data = bytearray(command.advertising_data)
        elif command.operation in (
            hci.HCI_LE_Set_Extended_Advertising_Data_Command.Operation.INTERMEDIATE_FRAGMENT,
            hci.HCI_LE_Set_Extended_Advertising_Data_Command.Operation.LAST_FRAGMENT,
        ):
            adv_set.data.extend(command.advertising_data)

        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_extended_scan_response_data_command(
        self, command: hci.HCI_LE_Set_Extended_Scan_Response_Data_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.55 LE Set Extended Scan Response Data
        Command
        '''
        handle = command.advertising_handle
        if not (adv_set := self.advertising_sets.get(handle)):
            return hci.HCI_StatusReturnParameters(
                hci.HCI_ErrorCode.UNKNOWN_ADVERTISING_IDENTIFIER_ERROR
            )

        if command.operation in (
            hci.HCI_LE_Set_Extended_Advertising_Data_Command.Operation.FIRST_FRAGMENT,
            hci.HCI_LE_Set_Extended_Advertising_Data_Command.Operation.COMPLETE_DATA,
        ):
            adv_set.scan_response_data = bytearray(command.scan_response_data)
        elif command.operation in (
            hci.HCI_LE_Set_Extended_Advertising_Data_Command.Operation.INTERMEDIATE_FRAGMENT,
            hci.HCI_LE_Set_Extended_Advertising_Data_Command.Operation.LAST_FRAGMENT,
        ):
            adv_set.scan_response_data.extend(command.scan_response_data)

        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_extended_advertising_enable_command(
        self, command: hci.HCI_LE_Set_Extended_Advertising_Enable_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.56 LE Set Extended Advertising Enable
        Command
        '''
        if command.enable:
            for handle in command.advertising_handles:
                if advertising_set := self.advertising_sets.get(handle):
                    advertising_set.start()
        else:
            if not command.advertising_handles:
                for advertising_set in self.advertising_sets.values():
                    advertising_set.stop()
            else:
                for handle in command.advertising_handles:
                    if advertising_set := self.advertising_sets.get(handle):
                        advertising_set.stop()
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_remove_advertising_set_command(
        self, command: hci.HCI_LE_Remove_Advertising_Set_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.59 LE Remove Advertising Set Command
        '''
        handle = command.advertising_handle
        if advertising_set := self.advertising_sets.pop(handle, None):
            advertising_set.stop()
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_clear_advertising_sets_command(
        self, _command: hci.HCI_LE_Clear_Advertising_Sets_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.60 LE Clear Advertising Sets Command
        '''
        for advertising_set in self.advertising_sets.values():
            advertising_set.stop()
        self.advertising_sets.clear()
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_read_maximum_advertising_data_length_command(
        self, _command: hci.HCI_LE_Read_Maximum_Advertising_Data_Length_Command
    ) -> hci.HCI_LE_Read_Maximum_Advertising_Data_Length_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.57 LE Read Maximum Advertising Data
        Length Command
        '''
        return hci.HCI_LE_Read_Maximum_Advertising_Data_Length_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS, max_advertising_data_length=0x0672
        )

    def on_hci_le_read_number_of_supported_advertising_sets_command(
        self, _command: hci.HCI_LE_Read_Number_Of_Supported_Advertising_Sets_Command
    ) -> hci.HCI_LE_Read_Number_Of_Supported_Advertising_Sets_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.58 LE Read Number of Supported
        Advertising Set Command
        '''
        return hci.HCI_LE_Read_Number_Of_Supported_Advertising_Sets_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS, num_supported_advertising_sets=0xF0
        )

    def on_hci_le_set_periodic_advertising_parameters_command(
        self, _command: hci.HCI_LE_Set_Periodic_Advertising_Parameters_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.61 LE Set Periodic Advertising Parameters
        Command
        '''
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_periodic_advertising_data_command(
        self, command: hci.HCI_LE_Set_Periodic_Advertising_Data_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.62 LE Set Periodic Advertising Data
        Command
        '''
        if adv_set := self.advertising_sets.get(command.advertising_handle):
            adv_set.periodic_advertising_data = bytearray(command.advertising_data)
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_set_periodic_advertising_enable_command(
        self, command: hci.HCI_LE_Set_Periodic_Advertising_Enable_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.63 LE Set Periodic Advertising Enable
        Command
        '''
        if adv_set := self.advertising_sets.get(command.advertising_handle):
            if command.enable & 0x01:
                adv_set.start()
            else:
                adv_set.stop()
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_read_transmit_power_command(
        self, _command: hci.HCI_LE_Read_Transmit_Power_Command
    ) -> hci.HCI_LE_Read_Transmit_Power_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.74 LE Read Transmit Power Command
        '''
        return hci.HCI_LE_Read_Transmit_Power_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS, min_tx_power=0, max_tx_power=0
        )

    def on_hci_le_set_cig_parameters_command(
        self, command: hci.HCI_LE_Set_CIG_Parameters_Command
    ) -> hci.HCI_LE_Set_CIG_Parameters_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.97 LE Set CIG Parameter Command
        '''
        return self._le_set_cig_parameters(command.cig_id, command.cis_id)

    def on_hci_le_set_cig_parameters_v2_command(
        self, command: hci.HCI_LE_Set_CIG_Parameters_V2_Command
    ) -> (
        hci.HCI_LE_Set_CIG_Parameters_ReturnParameters | hci.HCI_StatusReturnParameters
    ):
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.97 LE Set CIG Parameter Command
        '''
        supported_phys = int(self.supported_le_phys)
        if any(
            phy & ~supported_phys
            for phy in itertools.chain(command.phy_c_to_p, command.phy_p_to_c)
        ):
            return hci.HCI_StatusReturnParameters(
                hci.HCI_ErrorCode.UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE_ERROR
            )
        return self._le_set_cig_parameters(command.cig_id, command.cis_id)

    def _le_set_cig_parameters(
        self, cig_id: int, cis_ids: Iterable[int]
    ) -> hci.HCI_LE_Set_CIG_Parameters_ReturnParameters:
        # Remove old CIG implicitly.
        cis_links = list(self.central_cis_links.items())
        for handle, cis_link in cis_links:
            if cis_link.cig_id == cig_id:
                self.central_cis_links.pop(handle)

        handles = []
        for cis_id in cis_ids:
            handle = self.allocate_connection_handle()
            handles.append(handle)
            self.central_cis_links[handle] = CisLink(
                cis_id=cis_id,
                cig_id=cig_id,
                handle=handle,
            )
        return hci.HCI_LE_Set_CIG_Parameters_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            cig_id=cig_id,
            connection_handle=handles,
        )

    def on_hci_le_create_cis_command(
        self, command: hci.HCI_LE_Create_CIS_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.99 LE Create CIS Command
        '''
        self._le_create_cis(command)

    def on_hci_le_create_cis_v2_command(
        self, command: hci.HCI_LE_Create_CIS_V2_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.99 LE Create CIS Command
        '''
        self._le_create_cis(command)

    def _le_create_cis(
        self, command: hci.HCI_LE_Create_CIS_Command | hci.HCI_LE_Create_CIS_V2_Command
    ) -> None:
        if not self.link:
            return None

        for cis_handle, acl_handle in zip(
            command.cis_connection_handle, command.acl_connection_handle
        ):
            if not (connection := self.find_connection_by_handle(acl_handle)):
                logger.error(f'Cannot find connection with handle={acl_handle}')
                self._send_hci_command_status(
                    hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR, command.op_code
                )
                return

            if not (cis_link := self.central_cis_links.get(cis_handle)):
                logger.error(f'Cannot find CIS with handle={cis_handle}')
                self._send_hci_command_status(
                    hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR, command.op_code
                )
                return

            cis_link.acl_connection = connection

            connection.send_ll_control_pdu(
                ll.CisReq(cig_id=cis_link.cig_id, cis_id=cis_link.cis_id)
            )

        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)

    def on_hci_le_remove_cig_command(
        self, command: hci.HCI_LE_Remove_CIG_Command
    ) -> hci.HCI_LE_Remove_CIG_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.100 LE Remove CIG Command
        '''

        status = hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR

        cis_links = list(self.central_cis_links.items())
        for cis_handle, cis_link in cis_links:
            if cis_link.cig_id == command.cig_id:
                self.central_cis_links.pop(cis_handle)
                status = hci.HCI_ErrorCode.SUCCESS

        return hci.HCI_LE_Remove_CIG_ReturnParameters(status, command.cig_id)

    def on_hci_le_accept_cis_request_command(
        self, command: hci.HCI_LE_Accept_CIS_Request_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.101 LE Accept CIS Request Command
        '''
        if not self.link:
            return None

        if not (
            pending_cis_link := self.peripheral_cis_links.get(command.connection_handle)
        ):
            logger.error(f'Cannot find CIS with handle={command.connection_handle}')
            self._send_hci_command_status(
                hci.HCI_ErrorCode.INVALID_COMMAND_PARAMETERS_ERROR, command.op_code
            )
            return

        assert pending_cis_link.acl_connection
        pending_cis_link.acl_connection.send_ll_control_pdu(
            ll.CisRsp(cig_id=pending_cis_link.cig_id, cis_id=pending_cis_link.cis_id),
        )

        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        return None

    def on_hci_le_setup_iso_data_path_command(
        self, command: hci.HCI_LE_Setup_ISO_Data_Path_Command
    ) -> hci.HCI_StatusAndConnectionHandleReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.109 LE Setup ISO Data Path Command
        '''
        if not (iso_link := self.find_iso_link_by_handle(command.connection_handle)):
            return hci.HCI_StatusAndConnectionHandleReturnParameters(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR,
                command.connection_handle,
            )
        if command.data_path_direction in iso_link.data_paths:
            return hci.HCI_StatusAndConnectionHandleReturnParameters(
                hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR, command.connection_handle
            )
        iso_link.data_paths.add(command.data_path_direction)
        return hci.HCI_StatusAndConnectionHandleReturnParameters(
            hci.HCI_ErrorCode.SUCCESS, command.connection_handle
        )

    def on_hci_le_remove_iso_data_path_command(
        self, command: hci.HCI_LE_Remove_ISO_Data_Path_Command
    ) -> hci.HCI_StatusAndConnectionHandleReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.110 LE Remove ISO Data Path Command
        '''
        if not (iso_link := self.find_iso_link_by_handle(command.connection_handle)):
            return hci.HCI_StatusAndConnectionHandleReturnParameters(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR,
                command.connection_handle,
            )
        data_paths: set[int] = set(
            direction
            for direction in hci.HCI_LE_Setup_ISO_Data_Path_Command.Direction
            if (1 << direction) & command.data_path_direction
        )
        if not data_paths.issubset(iso_link.data_paths):
            return hci.HCI_StatusAndConnectionHandleReturnParameters(
                hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR, command.connection_handle
            )
        iso_link.data_paths.difference_update(data_paths)
        return hci.HCI_StatusAndConnectionHandleReturnParameters(
            hci.HCI_ErrorCode.SUCCESS, command.connection_handle
        )

    def on_hci_le_set_host_feature_command(
        self, _command: hci.HCI_LE_Set_Host_Feature_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.115 LE Set Host Feature command
        '''
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_connection_update_command(
        self, command: hci.HCI_LE_Connection_Update_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.18 LE Connection Update Command
        '''
        if not (
            connection := self.find_le_connection_by_handle(command.connection_handle)
        ):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return

        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)

        event = hci.HCI_LE_Connection_Update_Complete_Event(
            status=hci.HCI_ErrorCode.SUCCESS,
            connection_handle=command.connection_handle,
            connection_interval=command.connection_interval_max,
            peripheral_latency=command.max_latency,
            supervision_timeout=command.supervision_timeout,
        )
        self.send_hci_packet(event)

        connection.send_ll_control_pdu(
            ll.ConnectionUpdateInd(
                interval=command.connection_interval_max,
                latency=command.max_latency,
                timeout=command.supervision_timeout,
            )
        )

    def on_hci_le_connection_rate_request_command(
        self, command: hci.HCI_LE_Connection_Rate_Request_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 6, Part E - 7.8.125 LE Connection Rate Request Command
        '''
        if not (
            connection := self.find_le_connection_by_handle(command.connection_handle)
        ):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNKNOWN_CONNECTION_IDENTIFIER_ERROR, command.op_code
            )
            return

        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)

        self.send_hci_packet(
            hci.HCI_LE_Connection_Rate_Change_Event(
                status=hci.HCI_ErrorCode.SUCCESS,
                connection_handle=command.connection_handle,
                connection_interval=command.connection_interval_max,
                subrate_factor=command.subrate_max,
                peripheral_latency=command.max_latency,
                continuation_number=command.continuation_number,
                supervision_timeout=command.supervision_timeout,
            )
        )
        connection.send_ll_control_pdu(
            ll.ConnectionRateInd(
                interval=command.connection_interval_max,
                subrate_factor=command.subrate_max,
                peripheral_latency=command.max_latency,
                continuation_number=command.continuation_number,
                timeout=command.supervision_timeout,
            )
        )

    def on_hci_le_periodic_advertising_create_sync_command(
        self, command: hci.HCI_LE_Periodic_Advertising_Create_Sync_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.67 LE Periodic Advertising Create Sync Command
        '''
        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        sync_handle = 0x0010 + command.advertising_sid
        sync_key = (command.advertiser_address, command.advertising_sid)
        self.pending_periodic_advertising_syncs[sync_key] = sync_handle

        def on_sync_timeout() -> None:
            if handle := self.pending_periodic_advertising_syncs.pop(sync_key, None):
                self.send_hci_packet(
                    hci.HCI_LE_Periodic_Advertising_Sync_Established_Event(
                        status=hci.HCI_ErrorCode.CONNECTION_FAILED_TO_BE_ESTABLISHED_ERROR,
                        sync_handle=handle,
                        advertising_sid=command.advertising_sid,
                        advertiser_address_type=command.advertiser_address.address_type,
                        advertiser_address=command.advertiser_address,
                        advertiser_phy=hci.Phy.LE_1M,
                        periodic_advertising_interval=0,
                        advertiser_clock_accuracy=0,
                    )
                )

        timeout_s = command.sync_timeout * 0.01
        asyncio.get_running_loop().call_later(timeout_s, on_sync_timeout)

    def on_hci_le_periodic_advertising_create_sync_cancel_command(
        self, _command: hci.HCI_LE_Periodic_Advertising_Create_Sync_Cancel_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.68 LE Periodic Advertising Create Sync Cancel
        Command
        '''
        if not self.pending_periodic_advertising_syncs:
            return hci.HCI_StatusReturnParameters(
                hci.HCI_ErrorCode.COMMAND_DISALLOWED_ERROR
            )
        (adv_addr, sid), sync_handle = self.pending_periodic_advertising_syncs.popitem()
        self.send_hci_packet(
            hci.HCI_LE_Periodic_Advertising_Sync_Established_Event(
                status=hci.HCI_ErrorCode.OPERATION_CANCELLED_BY_HOST_ERROR,
                sync_handle=sync_handle,
                advertising_sid=sid,
                advertiser_address_type=adv_addr.address_type,
                advertiser_address=adv_addr,
                advertiser_phy=hci.Phy.LE_1M,
                periodic_advertising_interval=0,
                advertiser_clock_accuracy=0,
            )
        )
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_periodic_advertising_terminate_sync_command(
        self, command: hci.HCI_LE_Periodic_Advertising_Terminate_Sync_Command
    ) -> hci.HCI_StatusReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.69 LE Periodic Advertising Terminate Sync Command
        '''
        self.established_periodic_advertising_syncs.pop(command.sync_handle, None)
        return hci.HCI_StatusReturnParameters(hci.HCI_ErrorCode.SUCCESS)

    def on_hci_le_create_big_command(
        self, command: hci.HCI_LE_Create_BIG_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.103 LE Create BIG Command
        '''
        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        handles = [0x0100 + i for i in range(command.num_bis)]
        parameters: dict[str, Any] = dict(  # pylint: disable=use-dict-literal
            status=hci.HCI_ErrorCode.SUCCESS,
            big_handle=command.big_handle,
            big_sync_delay=1000,
            transport_latency_big=2000,
            phy=command.phy,
            nse=1,
            bn=1,
            pto=0,
            irc=1,
            max_pdu=command.max_sdu,
            iso_interval=8,
            connection_handle=handles,
        )
        if self.is_le_event_unmasked(hci.HCI_LE_CREATE_BIG_COMPLETE_V2_EVENT):
            self.send_hci_packet(
                hci.HCI_LE_Create_BIG_Complete_V2_Event(
                    **parameters,
                    rates=0,
                    encryption_enabled=command.encryption,
                    mic_length=hci.HdtMicLength.MIC_32_BITS,
                )
            )
        else:
            self.send_hci_packet(hci.HCI_LE_Create_BIG_Complete_Event(**parameters))

    def on_hci_le_create_big_v2_command(
        self, command: hci.HCI_LE_Create_BIG_V2_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.103 LE Create BIG Command
        '''
        if command.phy & ~int(self.supported_le_phys) or (
            command.phy & hci.PhyBit.LE_HDT
            and not (
                self.le_features
                & hci.LeFeatureMask.ISOCHRONOUS_BROADCASTER_ON_LE_HDT_PHY
            )
        ):
            self._send_hci_command_status(
                hci.HCI_ErrorCode.UNSUPPORTED_FEATURE_OR_PARAMETER_VALUE_ERROR,
                command.op_code,
            )
            return

        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        phy = self.select_le_phy(command.phy, hci.Phy.LE_1M)
        if phy == hci.Phy.LE_HDT:
            rates = command.hdt_rates
            mic_length = command.hdt_mic_length
        elif phy == hci.Phy.LE_CODED:
            rates = command.coded_rates
            mic_length = hci.HdtMicLength.MIC_32_BITS
        else:
            rates = 0
            mic_length = hci.HdtMicLength.MIC_32_BITS
        handles = [0x0100 + i for i in range(command.num_bis)]
        parameters: dict[str, Any] = dict(  # pylint: disable=use-dict-literal
            status=hci.HCI_ErrorCode.SUCCESS,
            big_handle=command.big_handle,
            big_sync_delay=1000,
            transport_latency_big=2000,
            phy=phy,
            nse=1,
            bn=1,
            pto=0,
            irc=1,
            max_pdu=command.max_sdu,
            iso_interval=8,
            connection_handle=handles,
        )
        if self.is_le_event_unmasked(hci.HCI_LE_CREATE_BIG_COMPLETE_V2_EVENT):
            self.send_hci_packet(
                hci.HCI_LE_Create_BIG_Complete_V2_Event(
                    **parameters,
                    rates=rates,
                    encryption_enabled=command.encryption,
                    mic_length=mic_length,
                )
            )
        else:
            self.send_hci_packet(hci.HCI_LE_Create_BIG_Complete_Event(**parameters))

    def on_hci_le_terminate_big_command(
        self, command: hci.HCI_LE_Terminate_BIG_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.105 LE Terminate BIG Command
        '''
        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        self.send_hci_packet(
            hci.HCI_LE_Terminate_BIG_Complete_Event(
                big_handle=command.big_handle,
                reason=command.reason,
            )
        )

    def on_hci_le_big_create_sync_command(
        self, command: hci.HCI_LE_BIG_Create_Sync_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.106 LE BIG Create Sync Command
        '''
        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        handles = [0x0200 + i for i in range(len(command.bis))]
        self.send_hci_packet(
            hci.HCI_LE_BIG_Sync_Established_Event(
                status=hci.HCI_ErrorCode.SUCCESS,
                big_handle=command.big_handle,
                transport_latency_big=2000,
                nse=1,
                bn=1,
                pto=0,
                irc=1,
                max_pdu=100,
                iso_interval=8,
                connection_handle=handles,
            )
        )

    def on_hci_le_big_terminate_sync_command(
        self, command: hci.HCI_LE_BIG_Terminate_Sync_Command
    ) -> hci.HCI_LE_BIG_Terminate_Sync_ReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - 7.8.107 LE BIG Terminate Sync Command
        '''
        return hci.HCI_LE_BIG_Terminate_Sync_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            big_handle=command.big_handle,
        )

    def on_hci_le_cs_create_config_command(
        self, command: hci.HCI_LE_CS_Create_Config_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - LE CS Create Config Command
        '''
        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        if command.create_context == 1 and (
            connection := self.find_le_connection_by_handle(command.connection_handle)
        ):
            peer_role = (
                hci.CsRole.REFLECTOR
                if command.role == hci.CsRole.INITIATOR
                else hci.CsRole.INITIATOR
            )
            connection.send_ll_control_pdu(
                ll.CsConfigReq(
                    config_id=command.config_id,
                    action=1,
                    main_mode_type=command.main_mode_type,
                    sub_mode_type=command.sub_mode_type,
                    min_main_mode_steps=command.min_main_mode_steps,
                    max_main_mode_steps=command.max_main_mode_steps,
                    main_mode_repetition=command.main_mode_repetition,
                    mode_0_steps=command.mode_0_steps,
                    role=peer_role,
                    rtt_type=command.rtt_type,
                    cs_sync_phy=command.cs_sync_phy,
                    channel_map=command.channel_map,
                    channel_map_repetition=command.channel_map_repetition,
                    channel_selection_type=command.channel_selection_type,
                    ch3c_shape=command.ch3c_shape,
                    ch3c_jump=command.ch3c_jump,
                )
            )
        else:
            self.send_hci_packet(
                hci.HCI_LE_CS_Config_Complete_Event(
                    status=hci.HCI_ErrorCode.SUCCESS,
                    connection_handle=command.connection_handle,
                    config_id=command.config_id,
                    action=1,
                    main_mode_type=command.main_mode_type,
                    sub_mode_type=command.sub_mode_type,
                    min_main_mode_steps=command.min_main_mode_steps,
                    max_main_mode_steps=command.max_main_mode_steps,
                    main_mode_repetition=command.main_mode_repetition,
                    mode_0_steps=command.mode_0_steps,
                    role=command.role,
                    rtt_type=command.rtt_type,
                    cs_sync_phy=command.cs_sync_phy,
                    channel_map=command.channel_map,
                    channel_map_repetition=command.channel_map_repetition,
                    channel_selection_type=command.channel_selection_type,
                    ch3c_shape=command.ch3c_shape,
                    ch3c_jump=command.ch3c_jump,
                    reserved=0,
                    t_ip1_time=10,
                    t_ip2_time=10,
                    t_fcs_time=10,
                    t_pm_time=10,
                )
            )

    def on_hci_le_cs_security_enable_command(
        self, command: hci.HCI_LE_CS_Security_Enable_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - LE CS Security Enable Command
        '''
        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        if connection := self.find_le_connection_by_handle(command.connection_handle):
            connection.send_ll_control_pdu(ll.CsSecReq())

    def on_hci_le_cs_set_procedure_parameters_command(
        self, command: hci.HCI_LE_CS_Set_Procedure_Parameters_Command
    ) -> hci.HCI_StatusAndConnectionHandleReturnParameters:
        '''
        See Bluetooth spec Vol 4, Part E - LE CS Set Procedure Parameters Command
        '''
        return hci.HCI_StatusAndConnectionHandleReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS,
            connection_handle=command.connection_handle,
        )

    def on_hci_le_cs_procedure_enable_command(
        self, command: hci.HCI_LE_CS_Procedure_Enable_Command
    ) -> None:
        '''
        See Bluetooth spec Vol 4, Part E - LE CS Procedure Enable Command
        '''
        self._send_hci_command_status(hci.HCI_COMMAND_STATUS_PENDING, command.op_code)
        if connection := self.find_le_connection_by_handle(command.connection_handle):
            connection.send_ll_control_pdu(
                ll.CsReq(
                    config_id=command.config_id,
                    state=command.enable,
                )
            )

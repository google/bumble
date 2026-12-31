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

# -----------------------------------------------------------------------------
# Imports
# -----------------------------------------------------------------------------
import logging
from types import SimpleNamespace
from unittest import mock

import pytest

from bumble.drivers import rtk


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_no_matching_patch_logs_rom_version(caplog):
    driver = mock.Mock()
    driver.driver_info.has_rom_version = False

    with mock.patch.object(rtk, 'Firmware') as firmware:
        firmware.return_value.project_id = 1
        firmware.return_value.version = 1
        firmware.return_value.patches = []
        with caplog.at_level(logging.WARNING):
            assert await rtk.Driver.download_for_rtl8723b(driver) is None

    assert 'no valid patch found for rom version 0' in caplog.text


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('last_fragment', 'expected_suffix'),
    [
        (0, [0x80]),
        (127, [126, 0xFF]),
        (128, [127, 0x81]),
        (129, [127, 1, 0x82]),
        (138, [10, 0x8B]),
        (254, [126, 0xFF]),
        (255, [127, 0x81]),
        (256, [127, 1, 0x82]),
    ],
)
async def test_rtk_fragment_sequence(monkeypatch, last_fragment, expected_suffix):
    # One byte in the final fragment, including at each wrap boundary.
    image = bytes(last_fragment * rtk.RTK_FRAGMENT_LENGTH + 1)
    firmware = SimpleNamespace(project_id=0, version=1, patches=[(1, image)])
    monkeypatch.setattr(rtk, 'Firmware', lambda _: firmware)
    host = mock.AsyncMock()
    host.send_sync_command_raw.return_value.return_parameters = (
        rtk.HCI_RTK_Read_ROM_Version_ReturnParameters(status=0, version=0)
    )
    info = SimpleNamespace(has_rom_version=False)
    driver = rtk.Driver(host, info, b'', None)

    await driver.download_for_rtl8723b()

    indices = [call.args[0].index for call in host.send_sync_command.await_args_list]
    assert len(indices) == last_fragment + 1
    assert indices[-len(expected_suffix) :] == expected_suffix
    assert all(1 <= index <= 127 for index in indices[1:-1])

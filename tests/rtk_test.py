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


@pytest.mark.parametrize('length', [1, 10, rtk.RTK_FRAGMENT_LENGTH])
def test_download_command_is_not_padded(length):
    command = rtk.HCI_RTK_Download_Command(index=0x80, payload=bytes(length))
    assert len(command.parameters) == 1 + length

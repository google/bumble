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

from unittest import mock

import pytest

from bumble import hci
from bumble.drivers import rtk
from bumble.host import Host


@pytest.mark.asyncio
async def test_firmware_download_fragment_indices():
    host = mock.Mock(spec=Host)
    host.send_sync_command_raw.return_value.return_parameters = (
        rtk.HCI_RTK_Read_ROM_Version_ReturnParameters(
            status=hci.HCI_ErrorCode.SUCCESS, version=0
        )
    )
    driver = rtk.Driver(host, mock.Mock(has_rom_version=True), b'', None)

    # End on the first fragment after the second wrap.
    payload = bytes(255 * rtk.RTK_FRAGMENT_LENGTH + 1)
    with mock.patch.object(rtk, 'Firmware') as firmware:
        firmware.return_value.project_id = 0
        firmware.return_value.version = 1
        firmware.return_value.patches = [(1, payload, 0)]
        await driver.download_for_rtl8723b()

    indices = [call.args[0].index for call in host.send_sync_command.await_args_list]
    assert indices == [0, *range(1, 128), *range(1, 128), 0x81]

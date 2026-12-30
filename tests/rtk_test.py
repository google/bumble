from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from bumble.drivers import rtk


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
    host = AsyncMock()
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

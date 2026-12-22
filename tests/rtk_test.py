# Copyright 2021-2023 Google LLC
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

from bumble.drivers import rtk


def test_firmware_download_index_wraps_to_one_after_127():
    assert [rtk.rtk_firmware_download_index(i) for i in range(128)] == list(range(128))
    assert [rtk.rtk_firmware_download_index(i) for i in range(128, 132)] == [
        1,
        2,
        3,
        4,
    ]
    assert rtk.rtk_firmware_download_index(254) == 127
    assert rtk.rtk_firmware_download_index(255) == 1

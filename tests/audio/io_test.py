# Copyright 2027 Google LLC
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
import pathlib

import pytest

from bumble.audio import io


# -----------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_file_audio_output(tmp_path: pathlib.Path):
    path = tmp_path / 'output.pcm'
    output = await io.create_audio_output(f'file:{path}')
    assert isinstance(output, io.FileAudioOutput)

    output.write(b'\x01\x02\x03\x04')
    output.write(b'\x05\x06\x07\x08')

    # Wait until the write loop has taken all the samples from the queue
    # pylint: disable=protected-access
    while not output._pcm_samples.empty():
        await asyncio.sleep(0.01)
    await output.aclose()

    assert output._file.closed
    assert path.read_bytes() == bytes(range(1, 9))

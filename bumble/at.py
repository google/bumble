# Copyright 2023 Google LLC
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


from bumble import core


class AtParsingError(core.InvalidPacketError):
    """Error raised when parsing AT commands fails."""


def _tokenize_parameters(buffer: bytes) -> list[tuple[bytes, bool]]:
    """Split input parameters into (token, quoted) pairs, where quoted tells that
    the token comes from a double quote block and so is never a separator."""

    tokens: list[tuple[bytes, bool]] = []
    in_quotes = False
    token = bytearray()
    for b in buffer:
        char = bytearray([b])

        if in_quotes:
            token.extend(char)
            if char == b'"':
                in_quotes = False
                tokens.append((bytes(token[1:-1]), True))
                token = bytearray()
        else:
            match char:
                case b' ':
                    pass
                case b',' | b')':
                    tokens.append((bytes(token), False))
                    tokens.append((bytes(char), False))
                    token = bytearray()
                case b'(':
                    if len(token) > 0:
                        raise AtParsingError("open_paren following regular character")
                    tokens.append((bytes(char), False))
                case b'"':
                    if len(token) > 0:
                        raise AtParsingError("quote following regular character")
                    in_quotes = True
                    token.extend(char)
                case _:
                    token.extend(char)

    tokens.append((bytes(token), False))
    return [(token, quoted) for token, quoted in tokens if len(token) > 0]


def tokenize_parameters(buffer: bytes) -> list[bytes]:
    """Split input parameters into tokens.
    Removes space characters outside of double quote blocks:
    T-rec-V-25 - 5.2.1 Command line general format: "Space characters (IA5 2/0)
    are ignored [..], unless they are embedded in numeric or string constants"
    Raises AtParsingError in case of invalid input string."""

    return [token for token, _ in _tokenize_parameters(buffer)]


def parse_parameters(buffer: bytes) -> list[bytes | list]:
    """Parse the parameters using the comma and parenthesis separators.
    Raises AtParsingError in case of invalid input string."""

    tokens = _tokenize_parameters(buffer)
    accumulator: list[list] = [[]]
    current: bytes | list = b''

    for token, quoted in tokens:
        if quoted:
            current = token
            continue
        match token:
            case b',':
                accumulator[-1].append(current)
                current = b''
            case b'(':
                accumulator.append([])
            case b')':
                if len(accumulator) < 2:
                    raise AtParsingError("close_paren without matching open_paren")
                accumulator[-1].append(current)
                current = accumulator.pop()
            case _:
                current = token

    accumulator[-1].append(current)
    if len(accumulator) > 1:
        raise AtParsingError("missing close_paren")
    return accumulator[0]

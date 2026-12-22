"""Input conversion and PKCS#7 padding."""

from contextlib import suppress
from typing import Iterable, Union, cast

from ._schedule import BLOCK_BYTES

_Bufferable = Union[bytes, bytearray, memoryview, str]


def to_bufferable(binary: _Bufferable) -> bytes:
    """Convert input data to ``bytes``.

    Args:
        binary: Any bytes-like object, or a ``str`` with one byte per character.

    Raises:
        ValueError: The ``str`` has a character above 255.
        TypeError: ``binary`` is something else.
    """
    if isinstance(binary, bytes):
        return binary
    if isinstance(binary, str):
        # The UnicodeEncodeError holds the whole text, so the new error must not refer to it.
        with suppress(UnicodeEncodeError):
            return binary.encode("latin-1")
        raise ValueError("bytes must be in range(0, 256)")
    # bytes() alone would also take 5 or [1, 2] and return something for them.
    with suppress(TypeError):
        return bytes(memoryview(binary))
    # pyaes takes any iterable of single characters, such as a list of them.
    return bytes([ord(character) for character in cast("Iterable[str]", binary)])


def append_PKCS7_padding(data: Union[bytes, bytearray]) -> bytes:
    """Pad data to whole blocks, RFC 5652 section 6.3."""
    pad = BLOCK_BYTES - len(data) % BLOCK_BYTES
    return bytes(data + bytes([pad]) * pad)


def strip_PKCS7_padding(data: bytes) -> bytes:
    """Remove the padding after checking every byte of it.

    Raises:
        ValueError: ``data`` is not whole blocks, or the padding is wrong.
    """
    if len(data) % BLOCK_BYTES:
        raise ValueError("invalid length")
    pad = data[-1]
    if not 1 <= pad <= BLOCK_BYTES or bytes(data[-pad:]) != bytes([pad]) * pad:
        raise ValueError("invalid padding byte")
    return data[:-pad]

"""The checks of the arguments of the new API.

The messages say what to do. They hold sizes and type names, but never a part of the argument.
"""

from contextlib import suppress
from typing import TYPE_CHECKING, Union

from ._errors import InvalidInputError, InvalidKeyError, InvalidTypeError
from ._schedule import BLOCK_BYTES, ROUNDS

if TYPE_CHECKING:
    # Whatever has the buffer protocol, like mmap and array. This exists for type checkers only.
    from _typeshed import ReadableBuffer

    Buffer = ReadableBuffer
else:
    Buffer = Union[bytes, bytearray, memoryview]

# What to do about a str, depending on what the caller was about to do with it.
ENCODE_TEXT = "Use text.encode()"
DECODE_TEXT = "Decode it first, with bytes.fromhex() or base64.b64decode()"

_MAKE_A_KEY = (
    "Make one with generate_key(), or from a password with hashlib.scrypt as in "
    "https://github.com/Zikithezikit/pyaesng/wiki/Guide#keys"
)
_HEX_DIGITS = "0123456789abcdefABCDEF"
_HEX_KEY_SIZES = {2 * size for size in ROUNDS}


def checked_bytes(value: Buffer, name: str, str_advice: str) -> bytes:
    """Copy an argument to ``bytes``.

    Raises:
        InvalidTypeError: ``value`` is not bytes-like.
    """
    if isinstance(value, bytes):
        return value
    # bytes() alone would also take 5 or [1, 2] and return something for them.
    with suppress(TypeError):
        return bytes(memoryview(value))
    advice = f". {str_advice}" if isinstance(value, str) else ""
    raise InvalidTypeError(f"{name} must be bytes, not {type(value).__name__}{advice}")


def checked_int(value: int, name: str) -> int:
    """Return an argument that has to be an ``int``.

    Raises:
        InvalidTypeError: It is something else.
    """
    if not isinstance(value, int):
        raise InvalidTypeError(f"{name} must be int, not {type(value).__name__}")
    return value


def checked_key(key: Buffer) -> bytes:
    """Copy a key to ``bytes``.

    Raises:
        InvalidTypeError: The key is not bytes-like.
        InvalidKeyError: It doesn't have 16, 24 or 32 bytes.
    """
    if isinstance(key, str) and _is_hex_key(key):
        str_advice = "It looks like hex, use bytes.fromhex(key)"
    else:
        str_advice = _MAKE_A_KEY
    key = checked_bytes(key, "key", str_advice)
    if len(key) not in ROUNDS:
        advice = (
            "It looks like hex, use bytes.fromhex(key.decode())"
            if _is_hex_key(key.decode("latin-1"))
            else _MAKE_A_KEY
        )
        raise InvalidKeyError(f"key must be 16, 24 or 32 bytes, not {len(key)}. {advice}")
    return key


def checked_random_key(key: Buffer) -> bytes:
    """Copy a key to ``bytes`` and refuse one that somebody forgot to decode.

    32 hex digits have the right size for a key, but only the strength of 16 bytes. A random key
    looks like that once in 2**113 times.

    Raises:
        InvalidTypeError: The key is not bytes-like.
        InvalidKeyError: It doesn't have 16, 24 or 32 bytes, or they are hex digits.
    """
    key = checked_key(key)
    if _is_hex_key(key.decode("latin-1")):
        raise InvalidKeyError(
            f"key is {len(key)} hex digits, not {len(key)} random bytes. "
            "Use bytes.fromhex(key.decode())"
        )
    return key


def checked_iv(iv: Buffer, mode: str, size: int = BLOCK_BYTES) -> bytes:
    """Copy an iv to ``bytes``.

    Raises:
        InvalidTypeError: The iv is not bytes-like.
        InvalidInputError: It doesn't have ``size`` bytes.
    """
    iv = checked_bytes(iv, "iv", "Use bytes.fromhex(iv) for hex, or iv.encode()")
    if len(iv) != size:
        raise InvalidInputError(f"iv must be {size} bytes for {mode}, not {len(iv)}")
    return iv


def checked_blocks(data: Buffer, mode: str, str_advice: str) -> bytes:
    """Copy data to ``bytes`` that has to be whole blocks.

    Args:
        data: The argument to check.
        mode: The name of the mode for the message.
        str_advice: ``ENCODE_TEXT`` to encrypt, ``DECODE_TEXT`` to decrypt. The advice about a part
            of a block depends on it too.

    Raises:
        InvalidTypeError: ``data`` is not bytes-like.
        InvalidInputError: It is not a multiple of 16 bytes.
    """
    data = checked_bytes(data, "data", str_advice)
    if len(data) % BLOCK_BYTES:
        advice = (
            "Use pad() before encrypting"
            if str_advice == ENCODE_TEXT
            else "It was cut off, or it still needs base64.b64decode()"
        )
        raise InvalidInputError(
            f"data must be a multiple of {BLOCK_BYTES} bytes for {mode}, not {len(data)}. {advice}"
        )
    return data


def _is_hex_key(text: str) -> bool:
    return len(text) in _HEX_KEY_SIZES and not text.strip(_HEX_DIGITS)

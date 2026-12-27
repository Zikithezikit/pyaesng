"""The AES key schedule, FIPS 197 section 5.2, and its form for the decryption rounds."""

import struct
from typing import Tuple, Union

Key = Union[bytes, bytearray, memoryview]
Words = Tuple[int, ...]

BLOCK_BYTES = 16
WORD_BYTES = 4
BLOCK_WORDS = BLOCK_BYTES // WORD_BYTES

# Key size in bytes and number of rounds, FIPS 197 table 3.
ROUNDS = {16: 10, 24: 12, 32: 14}

# FIPS 197 table 4.
SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)

# The first byte of each Rcon word in FIPS 197 table 5. The other three bytes are zero.
_ROUND_CONSTANTS = bytes.fromhex("01020408102040801b36")

_AES_256_KEY_WORDS = 8
_WORD_MASK = 0xFFFFFFFF

# invert_schedule works on all the middle round keys as one integer. These masks are sized for
# AES-256 and do no harm on a shorter schedule.
_EACH_WORD = int.from_bytes(b"\x00\x00\x00\x01" * BLOCK_WORDS * (max(ROUNDS.values()) - 1), "big")
_HIGH_BIT_OF_EACH_BYTE = _EACH_WORD * 0x80808080
_UPPER_BYTES_OF_EACH_WORD = _EACH_WORD * 0xFFFFFF00
_LOWEST_BYTE_OF_EACH_WORD = _EACH_WORD * 0xFF
_REDUCTION = 0x1B


def expand_key(key: Key) -> Words:
    """Compute the round keys for encryption.

    Args:
        key: 16, 24 or 32 bytes, as any bytes-like object.

    Returns:
        ``4 * (rounds + 1)`` words, each made of four key bytes in big-endian order.

    Raises:
        ValueError: The key has another size.
        TypeError: The key is not bytes-like.
    """
    if len(key) not in ROUNDS:
        raise ValueError("Invalid key size")
    words = list(struct.unpack(f">{len(key) // WORD_BYTES}I", key))
    key_words = len(words)
    for index in range(key_words, BLOCK_WORDS * (ROUNDS[len(key)] + 1)):
        word = words[-1]
        if index % key_words == 0:
            word = _sub_word(_rot_word(word)) ^ _ROUND_CONSTANTS[index // key_words - 1] << 24
        elif key_words == _AES_256_KEY_WORDS and index % key_words == key_words // 2:
            word = _sub_word(word)
        words.append(words[-key_words] ^ word)
    return tuple(words)


def invert_schedule(words: Words) -> Words:
    """Turn the result of ``expand_key`` into the round keys of the decryption rounds.

    These are the words of the equivalent inverse cipher, FIPS 197 section 5.3.5: all round keys
    but the first and the last go through InvMixColumns. They are returned last round first, so
    that decryption reads them in the same direction as encryption.
    """
    schedule = struct.pack(f">{len(words)}I", *words)
    middle = int.from_bytes(schedule[BLOCK_BYTES:-BLOCK_BYTES], "big")
    times_2 = double_each_byte(middle, _HIGH_BIT_OF_EACH_BYTE)
    times_4 = double_each_byte(times_2, _HIGH_BIT_OF_EACH_BYTE)
    times_8 = double_each_byte(times_4, _HIGH_BIT_OF_EACH_BYTE)
    times_9 = times_8 ^ middle
    times_11 = times_9 ^ times_2
    times_13 = times_9 ^ times_4
    times_14 = times_8 ^ times_4 ^ times_2
    # The matrix of FIPS 197 equation 5.14 is circulant, so its rows are rotations of one another.
    mixed = times_14 ^ _rotate_each_word(
        times_11 ^ _rotate_each_word(times_13 ^ _rotate_each_word(times_9))
    )
    inverted = (
        schedule[:BLOCK_BYTES]
        + mixed.to_bytes(len(schedule) - 2 * BLOCK_BYTES, "big")
        + schedule[-BLOCK_BYTES:]
    )
    return struct.unpack(
        f">{len(words)}I",
        b"".join(
            [
                inverted[start : start + BLOCK_BYTES]
                for start in range(len(inverted) - BLOCK_BYTES, -1, -BLOCK_BYTES)
            ]
        ),
    )


def double_each_byte(packed: int, high_bits: int) -> int:
    """Multiply every byte by 2 in GF(2^8), FIPS 197 section 4.2.

    ``high_bits`` is ``0x80`` in every byte. It may have more bytes than ``packed``.
    """
    high = packed & high_bits
    return (packed ^ high) << 1 ^ (high >> 7) * _REDUCTION


def _sub_word(word: int) -> int:
    return int.from_bytes(word.to_bytes(WORD_BYTES, "big").translate(SBOX), "big")


def _rot_word(word: int) -> int:
    return (word << 8 | word >> 24) & _WORD_MASK


def _rotate_each_word(packed: int) -> int:
    return packed << 8 & _UPPER_BYTES_OF_EACH_WORD | packed >> 24 & _LOWEST_BYTE_OF_EACH_WORD

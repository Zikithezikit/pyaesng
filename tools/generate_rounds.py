"""Write src/pyaesng/_rounds.py: AES on lookup tables, with every round written out."""

import re
from pathlib import Path
from textwrap import indent, wrap
from typing import Iterator, List, NamedTuple, Sequence, Tuple

from pyaesng._schedule import BLOCK_WORDS, ROUNDS, SBOX, WORD_BYTES

OUTPUT = Path(__file__).resolve().parent.parent / "src" / "pyaesng" / "_rounds.py"
ROUND_COUNTS = tuple(ROUNDS.values())
ROWS, COLUMNS = WORD_BYTES, BLOCK_WORDS
TEXT_WIDTH = 92

# FIPS 197 equation 4.3.
MODULUS = 0x11B

# Row i of an output column takes MATRIX[i][j] times row j of the input column, FIPS 197
# equations 5.7 and 5.14. The last round has no MixColumns.
MIX_COLUMNS = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))
INV_MIX_COLUMNS = ((14, 11, 13, 9), (9, 14, 11, 13), (13, 9, 14, 11), (11, 13, 9, 14))
NO_MIX_COLUMNS = ((1, 0, 0, 0), (0, 1, 0, 0), (0, 0, 1, 0), (0, 0, 0, 1))

INV_SBOX = bytes(SBOX.index(value) for value in range(len(SBOX)))

TABLES = {
    "MIX": (SBOX, MIX_COLUMNS),
    "SUB": (SBOX, NO_MIX_COLUMNS),
    "INV_MIX": (INV_SBOX, INV_MIX_COLUMNS),
    "INV_SUB": (INV_SBOX, NO_MIX_COLUMNS),
}

HEADER = '''\
"""AES on lookup tables, with every round written out for 10, 12 and 14 rounds.

Written by tools/generate_rounds.py. Change and run that instead of editing this file.

``MIX0[x]`` to ``MIX3[x]`` are the S-box value of ``x`` times one column of the MixColumns matrix,
FIPS 197 equation 5.7, as a big-endian word. A round is then four lookups and a round key for each
column of the output, and ShiftRows decides which bytes are looked up. ``SUB0`` to ``SUB3`` are for
the last round, which has no MixColumns, and ``INV_MIX0`` to ``INV_SUB3`` for the equivalent
inverse cipher of section 5.3.5.

The state is unpacked into ``b0`` to ``b15``, where ``b[4 * c + r]`` is row ``r`` of column ``c``.
Packing the four words with struct and unpacking the bytes is about 40 percent faster than shifting
and masking each word. The functions copy the tables to local names, because Python reads those
faster than globals.

The dicts at the end map the number of rounds to a function. ``words`` comes from ``expand_key``, or
from ``invert_schedule`` for ``DECRYPT_BLOCK`` and ``IGE_DECRYPT``.
"""

import struct
from typing import Callable, Dict, List, Tuple

from ._schedule import BLOCK_BYTES, Words

_WORDS = struct.Struct(">4I")
_PACK = _WORDS.pack
_UNPACK = _WORDS.unpack
_COUNTER_MASK = (1 << 8 * BLOCK_BYTES) - 1
'''

ENCRYPT_BLOCK = """\
def encrypt_block_{rounds}(block: bytes, words: Words) -> bytes:
    {round_keys}
    {local_tables}
    s0, s1, s2, s3 = _UNPACK(block)
    {state} = _PACK(
        s0 ^ k0,
        s1 ^ k1,
        s2 ^ k2,
        s3 ^ k3,
    )
    {middle_rounds}
    return {last_round}
"""

DECRYPT_BLOCK = ENCRYPT_BLOCK.replace("encrypt_block", "decrypt_block")

CBC_ENCRYPT = """\
def cbc_encrypt_{rounds}(data: bytes, words: Words, iv: bytes) -> bytes:
    {round_keys}
    {local_tables}
    s0, s1, s2, s3 = _UNPACK(iv)
    ciphertext: List[bytes] = []
    for p0, p1, p2, p3 in _WORDS.iter_unpack(data):
        {state} = _PACK(
            p0 ^ s0 ^ k0,
            p1 ^ s1 ^ k1,
            p2 ^ s2 ^ k2,
            p3 ^ s3 ^ k3,
        )
        {middle_rounds}
        {last_round_to_words}
        ciphertext.append(_PACK(s0, s1, s2, s3))
    return b"".join(ciphertext)
"""

OFB_KEYSTREAM = """\
def ofb_keystream_{rounds}(iv: bytes, words: Words, blocks: int) -> bytes:
    {round_keys}
    {local_tables}
    s0, s1, s2, s3 = _UNPACK(iv)
    keystream: List[bytes] = []
    for _ in range(blocks):
        {state} = _PACK(
            s0 ^ k0,
            s1 ^ k1,
            s2 ^ k2,
            s3 ^ k3,
        )
        {middle_rounds}
        {last_round_to_words}
        keystream.append(_PACK(s0, s1, s2, s3))
    return b"".join(keystream)
"""

CTR_KEYSTREAM = """\
def ctr_keystream_{rounds}(start: int, words: Words, blocks: int) -> bytes:
    {round_keys}
    {local_tables}
    first_key = int.from_bytes(_PACK(k0, k1, k2, k3), "big")
    keystream: List[bytes] = []
    for counter in range(start, start + blocks):
        {state} = (
            counter & _COUNTER_MASK ^ first_key
        ).to_bytes(BLOCK_BYTES, "big")
        {middle_rounds}
        keystream.append({last_round})
    return b"".join(keystream)
"""

IGE_ENCRYPT = """\
def ige_encrypt_{rounds}(data: bytes, words: Words, iv: bytes) -> bytes:
    {round_keys}
    {local_tables}
    c0, c1, c2, c3 = _UNPACK(iv[:BLOCK_BYTES])
    q0, q1, q2, q3 = _UNPACK(iv[BLOCK_BYTES:])
    ciphertext: List[bytes] = []
    for p0, p1, p2, p3 in _WORDS.iter_unpack(data):
        {state} = _PACK(
            p0 ^ c0 ^ k0,
            p1 ^ c1 ^ k1,
            p2 ^ c2 ^ k2,
            p3 ^ c3 ^ k3,
        )
        {middle_rounds}
        {last_round_to_words}
        c0 = s0 ^ q0
        c1 = s1 ^ q1
        c2 = s2 ^ q2
        c3 = s3 ^ q3
        q0, q1, q2, q3 = p0, p1, p2, p3
        ciphertext.append(_PACK(c0, c1, c2, c3))
    return b"".join(ciphertext)
"""

IGE_DECRYPT = """\
def ige_decrypt_{rounds}(data: bytes, words: Words, iv: bytes) -> bytes:
    {round_keys}
    {local_tables}
    d0, d1, d2, d3 = _UNPACK(iv[:BLOCK_BYTES])
    p0, p1, p2, p3 = _UNPACK(iv[BLOCK_BYTES:])
    plaintext: List[bytes] = []
    for c0, c1, c2, c3 in _WORDS.iter_unpack(data):
        {state} = _PACK(
            c0 ^ p0 ^ k0,
            c1 ^ p1 ^ k1,
            c2 ^ p2 ^ k2,
            c3 ^ p3 ^ k3,
        )
        {middle_rounds}
        {last_round_to_words}
        p0 = s0 ^ d0
        p1 = s1 ^ d1
        p2 = s2 ^ d2
        p3 = s3 ^ d3
        d0, d1, d2, d3 = c0, c1, c2, c3
        plaintext.append(_PACK(p0, p1, p2, p3))
    return b"".join(plaintext)
"""


class Direction(NamedTuple):
    tables: str
    last_tables: str
    # ShiftRows moves row r left by r columns, InvShiftRows moves it right.
    column_step: int


ENCRYPTION = Direction("mix", "sub", 1)
DECRYPTION = Direction("inv_mix", "inv_sub", -1)

FUNCTIONS = (
    ("ENCRYPT_BLOCK", "Callable[[bytes, Words], bytes]", ENCRYPT_BLOCK, ENCRYPTION),
    ("DECRYPT_BLOCK", "Callable[[bytes, Words], bytes]", DECRYPT_BLOCK, DECRYPTION),
    ("CBC_ENCRYPT", "Callable[[bytes, Words, bytes], bytes]", CBC_ENCRYPT, ENCRYPTION),
    ("OFB_KEYSTREAM", "Callable[[bytes, Words, int], bytes]", OFB_KEYSTREAM, ENCRYPTION),
    ("CTR_KEYSTREAM", "Callable[[int, Words, int], bytes]", CTR_KEYSTREAM, ENCRYPTION),
    ("IGE_ENCRYPT", "Callable[[bytes, Words, bytes], bytes]", IGE_ENCRYPT, ENCRYPTION),
    ("IGE_DECRYPT", "Callable[[bytes, Words, bytes], bytes]", IGE_DECRYPT, DECRYPTION),
)


def multiply(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8), FIPS 197 section 4.2."""
    product = 0
    while b:
        if b & 1:
            product ^= a
        a <<= 1
        if a >> 8:
            a ^= MODULUS
        b >>= 1
    return product


def lookup_table(sbox: bytes, matrix: Sequence[Sequence[int]], column: int) -> Tuple[int, ...]:
    return tuple(
        int.from_bytes(bytes(multiply(row[column], value) for row in matrix), "big")
        for value in sbox
    )


def table_text(name: str, table: Sequence[int]) -> str:
    entries = "\n".join(wrap(", ".join(f"0x{entry:08x}" for entry in table) + ",", TEXT_WIDTH))
    return f"{name}: Tuple[int, ...] = (\n{indent(entries, '    ')}\n)\n"


def round_words(tables: str, column_step: int, round_number: int) -> List[str]:
    """Expressions for the four words of the state after a round."""
    return [
        " ^ ".join(
            [
                f"{tables}{row}[b{ROWS * ((column + column_step * row) % COLUMNS) + row}]"
                for row in range(ROWS)
            ]
            + [f"k{COLUMNS * round_number + column}"]
        )
        for column in range(COLUMNS)
    ]


def pack_call(words: Sequence[str]) -> str:
    return "_PACK(\n" + "".join(f"    {word},\n" for word in words) + ")"


def function_text(template: str, direction: Direction, rounds: int) -> str:
    """Fill in a template. A block of code takes over the indentation of its placeholder."""
    state = ", ".join(f"b{index}" for index in range(ROWS * COLUMNS))
    keys = ", ".join(f"k{index}" for index in range(COLUMNS * (rounds + 1))) + ","
    tables = [
        ", ".join(f"{name}{row}" for row in range(ROWS))
        for name in (direction.tables, direction.last_tables)
    ]
    last_round = round_words(direction.last_tables, direction.column_step, rounds)
    blocks = {
        "round_keys": "(\n" + indent("\n".join(wrap(keys, TEXT_WIDTH)), "    ") + "\n) = words",
        "local_tables": "\n".join(f"{names} = {names.upper()}" for names in tables),
        "middle_rounds": "\n".join(
            f"{state} = "
            + pack_call(round_words(direction.tables, direction.column_step, round_number))
            for round_number in range(1, rounds)
        ),
        "last_round": pack_call(last_round),
        "last_round_to_words": "\n".join(
            f"s{index} = {word}" for index, word in enumerate(last_round)
        ),
    }
    text = re.sub(
        r"^(?P<margin> +)(?P<before>[^{\n]*)\{(?P<name>\w+)\}(?P<after>\)?)$",
        lambda match: indent(
            match["before"] + blocks[match["name"]] + match["after"], match["margin"]
        ),
        template,
        flags=re.MULTILINE,
    )
    return text.format(rounds=rounds, state=state)


def dict_text(name: str, signature: str) -> str:
    entries = "".join(f"    {rounds}: {name.lower()}_{rounds},\n" for rounds in ROUND_COUNTS)
    return f"{name}: Dict[int, {signature}] = {{\n{entries}}}\n"


def sections() -> Iterator[str]:
    yield HEADER
    for name, (sbox, matrix) in TABLES.items():
        for column in range(COLUMNS):
            yield table_text(f"{name}{column}", lookup_table(sbox, matrix, column))
    for _, _, template, direction in FUNCTIONS:
        for rounds in ROUND_COUNTS:
            yield function_text(template, direction, rounds)
    for name, signature, _, _ in FUNCTIONS:
        yield dict_text(name, signature)


def render() -> str:
    return "\n\n".join(sections())


if __name__ == "__main__":
    OUTPUT.write_bytes(render().encode("ascii"))

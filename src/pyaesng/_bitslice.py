"""AES on many blocks at once, with each bit of a byte in an integer of its own.

The state of ``lanes`` blocks is eight integers, called planes, one per bit of a byte and the
most significant bit first. The data is cut into eight chunks of ``2 * lanes`` bytes, and an
8 by 8 bit transposition puts bit ``7 - j`` of byte ``k`` of chunk ``c`` into bit ``7 - c`` of
byte ``k`` of plane ``j``. Every 16 bytes of a plane then hold one AES state for eight blocks:
byte ``4 * c + r`` is row ``r`` of column ``c``, as in FIPS 197 section 3.4. A row is one byte
and a column 32 bits, so ShiftRows and MixColumns move whole bytes under a mask.
"""

import struct
from typing import List, Sequence, Tuple

from ._schedule import BLOCK_BYTES, Words

_PLANES = 8
_LANES_PER_BYTE = 8

# Masks over one state, with a group of digits per column, row 0 first.
_SWAP_ONE_COLUMN = 0x00000000_00FF00FF_00000000_00FF00FF
_SWAP_TWO_COLUMNS = 0x00000000_00000000_0000FFFF_00FFFF00
_ROWS_1_TO_3 = 0x00FFFFFF_00FFFFFF_00FFFFFF_00FFFFFF
_ROW_3 = 0x000000FF_000000FF_000000FF_000000FF
_ROWS_2_AND_3 = 0x0000FFFF_0000FFFF_0000FFFF_0000FFFF

_LOWEST_BITS = int.from_bytes(b"\x01" * BLOCK_BYTES, "big")
_SBOX_CONSTANT = 0x63 * _LOWEST_BITS

# Swap distance, the bits of every byte that move up by it, and the lower plane of each pair.
_TRANSPOSE_STEPS = (
    (1, 0x55, (0, 2, 4, 6)),
    (2, 0x33, (0, 1, 4, 5)),
    (4, 0x0F, (0, 1, 2, 3)),
)


class Bitslice:
    """AES on a fixed number of independent blocks per call, for one key.

    SubBytes leaves out its constant 0x63. ShiftRows and MixColumns map a state of 0x63 bytes to
    itself, so the constant can be added with round keys 1 to Nr instead.

    Decryption uses the same circuit and the same round keys. With ``S`` for SubBytes without its
    constant and ``L`` for the linear part of the inverse affine map (FIPS 197 equation 5.3 has
    the forward one), InvSubBytes is ``L(S(L(y ^ 0x63)))``, and the round keys already bring the
    0x63.

    Args:
        words: The result of ``expand_key``, also for decryption.
        lanes: Blocks per call, a multiple of 8.
    """

    def __init__(self, words: Words, lanes: int) -> None:
        groups = lanes // _LANES_PER_BYTE
        self._plane_bytes = BLOCK_BYTES * groups
        each_state = int.from_bytes((1).to_bytes(BLOCK_BYTES, "big") * groups, "big")
        self._transpose_steps = [
            (distance, mask * _LOWEST_BITS * each_state, lows)
            for distance, mask, lows in _TRANSPOSE_STEPS
        ]
        self._swap_one_column = _SWAP_ONE_COLUMN * each_state
        self._swap_two_columns = _SWAP_TWO_COLUMNS * each_state
        self._rows_1_to_3 = _ROWS_1_TO_3 * each_state
        self._row_3 = _ROW_3 * each_state
        self._rows_2_and_3 = _ROWS_2_AND_3 * each_state

        schedule = struct.pack(f">{len(words)}I", *words)
        round_keys = [
            int.from_bytes(schedule[start : start + BLOCK_BYTES], "big")
            for start in range(0, len(schedule), BLOCK_BYTES)
        ]
        round_keys[1:] = [round_key ^ _SBOX_CONSTANT for round_key in round_keys[1:]]
        spread = 0xFF * each_state
        self._round_keys = [
            [(round_key >> bit & _LOWEST_BITS) * spread for bit in reversed(range(_PLANES))]
            for round_key in round_keys
        ]

    def encrypt(self, data: bytes) -> bytes:
        """Encrypt ``16 * lanes`` bytes, every block on its own."""
        first, *middle, last = self._round_keys
        state = _add(self._load(data), first)
        for round_key in middle:
            # The name keeps these planes alive until the next round. Without it glibc shrinks and
            # grows the heap in every round, which costs 10 percent on Python 3.8.
            substituted = _sub_bytes(state)
            state = _add(self._mix_columns(self._shift_rows(substituted)), round_key)
        return self._store(_add(self._shift_rows(_sub_bytes(state)), last))

    def decrypt(self, data: bytes) -> bytes:
        """Decrypt ``16 * lanes`` bytes, every block on its own."""
        first, *middle, last = self._round_keys
        state = _add(self._load(data), last)
        for round_key in reversed(middle):
            # Kept alive for the same reason as in encrypt.
            keyed = _add(_inv_sub_bytes(self._inv_shift_rows(state)), round_key)
            state = self._inv_mix_columns(keyed)
        return self._store(_add(_inv_sub_bytes(self._inv_shift_rows(state)), first))

    def _load(self, data: bytes) -> List[int]:
        size = self._plane_bytes
        return self._transpose(
            [
                int.from_bytes(data[start : start + size], "big")
                for start in range(0, len(data), size)
            ]
        )

    def _store(self, planes: List[int]) -> bytes:
        return b"".join(
            [plane.to_bytes(self._plane_bytes, "big") for plane in self._transpose(planes)]
        )

    def _transpose(self, planes: List[int]) -> List[int]:
        """Swap bit ``b`` of integer ``i`` with bit ``7 - i`` of integer ``7 - b``, in every byte.

        Doing it twice gives the input back.
        """
        transposed = planes.copy()
        for distance, mask, lows in self._transpose_steps:
            for low in lows:
                high = low + distance
                moved = ((transposed[high] >> distance) ^ transposed[low]) & mask
                transposed[low] ^= moved
                transposed[high] ^= moved << distance
        return transposed

    def _shift_rows(self, planes: Sequence[int]) -> List[int]:
        """Rotate row ``r`` left by ``r`` columns, with two swaps instead of seven moves.

        Rows 1 and 3 first swap columns 0 and 1 and columns 2 and 3. Then the bytes that are still
        out of place swap with the column two to their left.
        """
        one_column, two_columns = self._swap_one_column, self._swap_two_columns
        shifted = []
        for plane in planes:
            moved = (plane ^ (plane >> 32)) & one_column
            swapped = plane ^ moved ^ (moved << 32)
            moved = (swapped ^ (swapped >> 64)) & two_columns
            shifted.append(swapped ^ moved ^ (moved << 64))
        return shifted

    def _inv_shift_rows(self, planes: Sequence[int]) -> List[int]:
        """Undo ``_shift_rows`` with the same two swaps in the opposite order."""
        one_column, two_columns = self._swap_one_column, self._swap_two_columns
        shifted = []
        for plane in planes:
            moved = (plane ^ (plane >> 64)) & two_columns
            swapped = plane ^ moved ^ (moved << 64)
            moved = (swapped ^ (swapped >> 32)) & one_column
            shifted.append(swapped ^ moved ^ (moved << 32))
        return shifted

    def _mix_columns(self, planes: Sequence[int]) -> List[int]:
        """Apply MixColumns, FIPS 197 section 5.1.3.

        Row ``r`` of a column ``a`` becomes ``2 * p[r] ^ q[r]``, where ``p[r]`` is
        ``a[r] ^ a[r + 1]`` and ``q[r]`` is ``a[r + 1] ^ a[r + 2] ^ a[r + 3]``. Doubling moves every
        bit up one plane and adds the top one to bits 0, 1, 3 and 4.
        """
        rows_1_to_3, row_3, rows_2_and_3 = self._rows_1_to_3, self._row_3, self._rows_2_and_3
        pairs = []
        others = []
        for plane in planes:
            below = ((plane & rows_1_to_3) << 8) | ((plane >> 24) & row_3)
            pair = plane ^ below
            pairs.append(pair)
            others.append(below ^ ((pair & rows_2_and_3) << 16) ^ ((pair >> 16) & rows_2_and_3))
        p0, p1, p2, p3, p4, p5, p6, p7 = pairs
        q0, q1, q2, q3, q4, q5, q6, q7 = others
        return [
            p1 ^ q0,
            p2 ^ q1,
            p3 ^ q2,
            p4 ^ p0 ^ q3,
            p5 ^ p0 ^ q4,
            p6 ^ q5,
            p7 ^ p0 ^ q6,
            p0 ^ q7,
        ]

    def _inv_mix_columns(self, planes: Sequence[int]) -> List[int]:
        """Apply InvMixColumns, FIPS 197 section 5.3.3.

        Its polynomial is that of MixColumns times ``{04}x^2 + {05}``, modulo ``x^4 + 1``. So this
        adds to every byte 4 times the sum ``s`` of itself and the byte two rows away, and leaves
        the rest to MixColumns.
        """
        rows_2_and_3 = self._rows_2_and_3
        a0, a1, a2, a3, a4, a5, a6, a7 = planes
        s0, s1, s2, s3, s4, s5, s6, s7 = [
            plane ^ ((plane & rows_2_and_3) << 16) ^ ((plane >> 16) & rows_2_and_3)
            for plane in planes
        ]
        return self._mix_columns(
            [
                a0 ^ s2,
                a1 ^ s3,
                a2 ^ s4 ^ s0,
                a3 ^ s5 ^ s0 ^ s1,
                a4 ^ s6 ^ s1,
                a5 ^ s7 ^ s0,
                a6 ^ s0 ^ s1,
                a7 ^ s1,
            ]
        )


def _add(planes: Sequence[int], round_key: Sequence[int]) -> List[int]:
    a0, a1, a2, a3, a4, a5, a6, a7 = planes
    k0, k1, k2, k3, k4, k5, k6, k7 = round_key
    return [a0 ^ k0, a1 ^ k1, a2 ^ k2, a3 ^ k3, a4 ^ k4, a5 ^ k5, a6 ^ k6, a7 ^ k7]


def _inv_sub_bytes(planes: Sequence[int]) -> List[int]:
    return _inv_affine(_sub_bytes(_inv_affine(planes)))


def _inv_affine(planes: Sequence[int]) -> List[int]:
    """Set bit ``i`` of every byte to the sum of bits ``i + 2``, ``i + 5`` and ``i + 7``, mod 8."""
    a0, a1, a2, a3, a4, a5, a6, a7 = planes
    return [
        a1 ^ a3 ^ a6,
        a2 ^ a4 ^ a7,
        a3 ^ a5 ^ a0,
        a4 ^ a6 ^ a1,
        a5 ^ a7 ^ a2,
        a6 ^ a0 ^ a3,
        a7 ^ a1 ^ a4,
        a0 ^ a2 ^ a5,
    ]


def _sub_bytes(planes: Sequence[int]) -> Tuple[int, ...]:  # noqa: PLR0915 -- one published circuit
    """Apply SubBytes without its constant, as a circuit of 113 gates by Boyar, Peralta and Calik.

    The gates have the names they have in SLP_AES_113.txt, in lower case, from
    http://www.cs.yale.edu/homes/peralta/CircuitStuff/. An AND that feeds a single XOR is written
    into it. The four XNOR gates (``#`` in the file) are XOR here, because all they add is the
    constant.
    """
    u0, u1, u2, u3, u4, u5, u6, u7 = planes
    y14 = u3 ^ u5
    y13 = u0 ^ u6
    y9 = u0 ^ u3
    y8 = u0 ^ u5
    t0 = u1 ^ u2
    y1 = t0 ^ u7
    y4 = y1 ^ u3
    y12 = y13 ^ y14
    y2 = y1 ^ u0
    y5 = y1 ^ u6
    y3 = y5 ^ y8
    t1 = u4 ^ y12
    y15 = t1 ^ u5
    y20 = t1 ^ u1
    y6 = y15 ^ u7
    y10 = y15 ^ t0
    y11 = y20 ^ y9
    y7 = u7 ^ y11
    y17 = y10 ^ y11
    y19 = y10 ^ y8
    y16 = t0 ^ y11
    y21 = y13 ^ y16
    y18 = u0 ^ y16
    t2 = y12 & y15
    t4 = (y3 & y6) ^ t2
    t6 = (y4 & u7) ^ t2
    t7 = y13 & y16
    t9 = (y5 & y1) ^ t7
    t11 = (y2 & y7) ^ t7
    t12 = y9 & y11
    t14 = (y14 & y17) ^ t12
    t16 = (y8 & y10) ^ t12
    t17 = t4 ^ y20
    t18 = t6 ^ t16
    t19 = t9 ^ t14
    t20 = t11 ^ t16
    t21 = t17 ^ t14
    t22 = t18 ^ y19
    t23 = t19 ^ y21
    t24 = t20 ^ y18
    t25 = t21 ^ t22
    t26 = t21 & t23
    t27 = t24 ^ t26
    t29 = (t25 & t27) ^ t22
    t30 = t23 ^ t24
    t31 = t22 ^ t26
    t33 = (t31 & t30) ^ t24
    t34 = t23 ^ t33
    t35 = t27 ^ t33
    t36 = t24 & t35
    t37 = t36 ^ t34
    t38 = t27 ^ t36
    t40 = t25 ^ (t29 & t38)
    t41 = t40 ^ t37
    t42 = t29 ^ t33
    t43 = t29 ^ t40
    t44 = t33 ^ t37
    t45 = t42 ^ t41
    z0 = t44 & y15
    z3 = t43 & y16
    z12 = t43 & y13
    z15 = t42 & y9
    tc1 = z15 ^ (t45 & y14)
    tc2 = (t37 & y3) ^ tc1
    tc3 = (t44 & y12) ^ tc2
    tc4 = z0 ^ (t33 & u7)
    tc5 = (t37 & y6) ^ z0
    tc6 = z3 ^ (t40 & y1)
    tc7 = z12 ^ tc4
    tc8 = (t45 & y17) ^ tc6
    tc9 = (t41 & y10) ^ tc7
    tc10 = tc8 ^ tc9
    tc11 = tc6 ^ tc5
    tc12 = z3 ^ (t29 & y7)
    tc13 = (t40 & y5) ^ tc1
    tc14 = tc4 ^ tc12
    s3 = tc3 ^ tc11
    tc16 = (t42 & y11) ^ tc8
    tc17 = (t29 & y2) ^ tc10
    tc18 = tc13 ^ tc14
    s7 = z12 ^ tc18
    tc20 = z15 ^ tc16
    tc21 = tc2 ^ (t33 & y4)
    s0 = tc3 ^ tc16
    s6 = tc10 ^ tc18
    s4 = tc14 ^ s3
    s1 = s3 ^ tc16
    tc26 = tc17 ^ tc20
    s2 = tc26 ^ (t41 & y8)
    s5 = tc21 ^ tc17
    return s0, s1, s2, s3, s4, s5, s6, s7

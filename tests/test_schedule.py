from typing import List

import pytest

from pyaesng._schedule import BLOCK_WORDS, WORD_BYTES, Words, expand_key, invert_schedule

# FIPS 197 appendix A, w[0] to w[4 * Nr + 3], one round key per line.
EXPANSION_128 = """
2b7e1516 28aed2a6 abf71588 09cf4f3c
a0fafe17 88542cb1 23a33939 2a6c7605
f2c295f2 7a96b943 5935807a 7359f67f
3d80477d 4716fe3e 1e237e44 6d7a883b
ef44a541 a8525b7f b671253b db0bad00
d4d1c6f8 7c839d87 caf2b8bc 11f915bc
6d88a37a 110b3efd dbf98641 ca0093fd
4e54f70e 5f5fc9f3 84a64fb2 4ea6dc4f
ead27321 b58dbad2 312bf560 7f8d292f
ac7766f3 19fadc21 28d12941 575c006e
d014f9a8 c9ee2589 e13f0cc8 b6630ca6
"""

EXPANSION_192 = """
8e73b0f7 da0e6452 c810f32b 809079e5
62f8ead2 522c6b7b fe0c91f7 2402f5a5
ec12068e 6c827f6b 0e7a95b9 5c56fec2
4db7b4bd 69b54118 85a74796 e92538fd
e75fad44 bb095386 485af057 21efb14f
a448f6d9 4d6dce24 aa326360 113b30e6
a25e7ed5 83b1cf9a 27f93943 6a94f767
c0a69407 d19da4e1 ec1786eb 6fa64971
485f7032 22cb8755 e26d1352 33f0b7b3
40beeb28 2f18a259 6747d26b 458c553e
a7e1466c 9411f1df 821f750a ad07d753
ca400538 8fcc5006 282d166a bc3ce7b5
e98ba06f 448c773c 8ecc7204 01002202
"""

EXPANSION_256 = """
603deb10 15ca71be 2b73aef0 857d7781
1f352c07 3b6108d7 2d9810a3 0914dff4
9ba35411 8e6925af a51a8b5f 2067fcde
a8b09c1a 93d194cd be49846e b75d5b9a
d59aecb8 5bf3c917 fee94248 de8ebe96
b5a9328a 2678a647 98312229 2f6c79b3
812c81ad dadf48ba 24360af2 fab8b464
98c5bfc9 bebd198e 268c3ba7 09e04214
68007bac b2df3316 96e939e4 6c518d80
c814e204 76a9fb8a 5025c02d 59c58239
de136967 6ccc5a71 fa256395 9674ee15
5886ca5d 2e2f31d7 7e0af1fa 27cf73c3
749c47ab 18501dda e2757e4f 7401905a
cafaaae3 e4d59b34 9adf6ace bd10190d
fe4890d1 e6188d0b 046df344 706c631e
"""

EXPANSIONS = {
    "2b7e151628aed2a6abf7158809cf4f3c": EXPANSION_128,
    "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b": EXPANSION_192,
    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4": EXPANSION_256,
}

# x^8 + x^4 + x^3 + x + 1, FIPS 197 section 4.2.
GF_MODULUS = 0x11B
# The first row of the InvMixColumns matrix, FIPS 197 equation 5.14.
INV_MIX_COLUMNS_ROW = (0x0E, 0x0B, 0x0D, 0x09)


def words_from_hex(text: str) -> Words:
    return tuple(int(word, 16) for word in text.split())


def gf_multiply(left: int, right: int) -> int:
    product = 0
    while right:
        if right & 1:
            product ^= left
        left <<= 1
        if left > 0xFF:
            left ^= GF_MODULUS
        right >>= 1
    return product


def inv_mix_column(word: int) -> int:
    column = word.to_bytes(WORD_BYTES, "big")
    mixed = 0
    for row in range(WORD_BYTES):
        value = 0
        for position, byte in enumerate(column):
            value ^= gf_multiply(INV_MIX_COLUMNS_ROW[(position - row) % WORD_BYTES], byte)
        mixed = mixed << 8 | value
    return mixed


@pytest.mark.parametrize(("key", "expansion"), EXPANSIONS.items())
def test_the_key_expansion_matches_fips_197_appendix_a(key: str, expansion: str) -> None:
    assert expand_key(bytes.fromhex(key)) == words_from_hex(expansion)


@pytest.mark.parametrize("size", [0, 15, 20, 33])
def test_a_key_of_another_size_is_rejected(size: int) -> None:
    with pytest.raises(ValueError, match=r"^Invalid key size$"):
        expand_key(bytes(size))


@pytest.mark.parametrize("expansion", EXPANSIONS.values())
def test_the_inverted_schedule_is_the_equivalent_inverse_cipher_schedule_last_round_first(
    expansion: str,
) -> None:
    words = words_from_hex(expansion)
    round_keys = [words[start : start + BLOCK_WORDS] for start in range(0, len(words), BLOCK_WORDS)]
    last_round = len(round_keys) - 1
    expected: List[int] = []
    for round_number in range(last_round, -1, -1):
        round_key = round_keys[round_number]
        if round_number not in (0, last_round):
            round_key = tuple(inv_mix_column(word) for word in round_key)
        expected.extend(round_key)
    assert invert_schedule(words) == tuple(expected)

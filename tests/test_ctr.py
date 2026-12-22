import random
import re
from types import MethodType
from typing import Any, List

import pyaes
import pytest

from pyaesng import AESModeOfOperationCTR, Counter
from support import BLOCK_BYTES, KEY, KEY_SIZES, reference_ctr, reference_ecb, seeded_bytes

MISSING_COUNTER = (
    "CTR needs a counter or iv. pyaes silently used Counter(1); "
    "pass counter=Counter(1) to read data encrypted that way."
)
MESSAGE_BYTES = 5000
# Small, medium and larger than one batch of the engine.
PIECE_LIMITS = (20, 300, 1100)
SPLIT_TRIALS = 20
# More than one batch, so a fast path that skipped increment() would show.
CUSTOM_COUNTER_BLOCKS = 100
# The second carries out of the low 64 bits, the last wraps around 2**128.
IVS = [bytes(range(16)), b"\x00" * 8 + b"\xff" * 7 + b"\xf0", b"\xff" * 15 + b"\xf0"]


def xor_with_counter_blocks(key: bytes, blocks: List[bytes], data: bytes) -> bytes:
    keystream = reference_ecb(key, b"".join(blocks))
    return bytes(left ^ right for left, right in zip(data, keystream))


MESSAGE = seeded_bytes(1, MESSAGE_BYTES)


@pytest.mark.parametrize("data", [b"data", b""])
@pytest.mark.parametrize("method", ["encrypt", "decrypt"])
def test_without_a_counter_the_first_call_is_refused(method: str, data: bytes) -> None:
    mode = AESModeOfOperationCTR(KEY)
    with pytest.raises(ValueError, match=re.escape(MISSING_COUNTER)):
        getattr(mode, method)(data)


@pytest.mark.parametrize("iv", IVS, ids=lambda iv: iv.hex())
@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_a_counter_set_like_telethon_does_matches_cryptography(key_size: int, iv: bytes) -> None:
    key = seeded_bytes(key_size, key_size)
    mode: Any = AESModeOfOperationCTR(key)
    mode._counter._counter = list(iv)
    assert mode.encrypt(MESSAGE) == reference_ctr(key, iv, MESSAGE)


@pytest.mark.parametrize("iv", IVS, ids=lambda iv: iv.hex())
@pytest.mark.parametrize("key_size", KEY_SIZES)
def test_an_iv_matches_cryptography(key_size: int, iv: bytes) -> None:
    key = seeded_bytes(key_size, key_size)
    assert AESModeOfOperationCTR(key, iv=iv).encrypt(MESSAGE) == reference_ctr(key, iv, MESSAGE)


@pytest.mark.parametrize("size", [BLOCK_BYTES - 1, BLOCK_BYTES + 1])
def test_an_iv_of_another_size_is_refused(size: int) -> None:
    with pytest.raises(ValueError, match="initialization vector must be 16 bytes"):
        AESModeOfOperationCTR(KEY, iv=bytes(size))


def test_an_iv_and_a_counter_together_are_refused() -> None:
    with pytest.raises(ValueError, match="not both"):
        AESModeOfOperationCTR(KEY, counter=Counter(1), iv=bytes(16))


def test_an_iv_has_to_be_named() -> None:
    mode: Any = AESModeOfOperationCTR
    with pytest.raises(TypeError):
        mode(KEY, None, bytes(16))


@pytest.mark.parametrize("iv", IVS, ids=lambda iv: iv.hex())
def test_random_splits_give_the_same_bytes_as_one_call(iv: bytes) -> None:
    rng = random.Random(2)
    expected = reference_ctr(KEY, iv, MESSAGE)
    for _ in range(SPLIT_TRIALS):
        mode = AESModeOfOperationCTR(KEY, Counter(int.from_bytes(iv, "big")))
        pieces = []
        start = 0
        while start < len(MESSAGE):
            end = start + rng.randrange(rng.choice(PIECE_LIMITS))
            pieces.append(mode.encrypt(MESSAGE[start:end]))
            start = end
        assert b"".join(pieces) == expected


def test_a_counter_passed_in_advances_only_for_the_blocks_used() -> None:
    counter = Counter(5)
    value = counter.value
    AESModeOfOperationCTR(KEY, counter).encrypt(bytes(40))
    assert counter.value == [0] * 15 + [8]
    assert value is counter.value


def test_a_counter_starts_at_1_as_in_pyaes() -> None:
    assert Counter().value == pyaes.Counter().value


@pytest.mark.parametrize("size", [15, 17])
def test_a_counter_block_of_the_wrong_size_is_refused(size: int) -> None:
    mode: Any = AESModeOfOperationCTR(KEY)
    mode._counter._counter = list(range(size))
    with pytest.raises(ValueError, match=r"^wrong block length$"):
        mode.encrypt(b"data")


class LittleEndianCounter(Counter):
    def increment(self) -> None:
        for index in range(BLOCK_BYTES):
            self._counter[index] = (self._counter[index] + 1) % 256
            if self._counter[index]:
                break


def test_a_counter_subclass_is_used_as_written() -> None:
    start = 0xFE
    counter = LittleEndianCounter(int.from_bytes(start.to_bytes(BLOCK_BYTES, "little"), "big"))
    data = MESSAGE[: CUSTOM_COUNTER_BLOCKS * BLOCK_BYTES]
    expected_blocks = [
        (start + index).to_bytes(BLOCK_BYTES, "little") for index in range(CUSTOM_COUNTER_BLOCKS)
    ]
    mode = AESModeOfOperationCTR(KEY, counter)
    assert mode.encrypt(data) == xor_with_counter_blocks(KEY, expected_blocks, data)


class SteppingCounter:
    step = 3

    def __init__(self, start: int) -> None:
        self.number = start

    @property
    def value(self) -> bytes:
        return self.number.to_bytes(BLOCK_BYTES, "big")

    def increment(self) -> None:
        self.number += self.step


def test_any_object_with_value_and_increment_is_a_counter() -> None:
    data = MESSAGE[: CUSTOM_COUNTER_BLOCKS * BLOCK_BYTES]
    expected_blocks = [
        (SteppingCounter.step * index).to_bytes(BLOCK_BYTES, "big")
        for index in range(CUSTOM_COUNTER_BLOCKS)
    ]
    mode = AESModeOfOperationCTR(KEY, SteppingCounter(0))
    assert mode.encrypt(data) == xor_with_counter_blocks(KEY, expected_blocks, data)


def count_in_twos(counter: Counter) -> None:
    counter._advance(2)


@pytest.mark.parametrize("replace_on", ["object", "class"])
def test_an_increment_that_was_replaced_is_used(
    replace_on: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    counter = Counter(0)
    if replace_on == "object":
        monkeypatch.setattr(counter, "increment", MethodType(count_in_twos, counter))
    else:
        monkeypatch.setattr(Counter, "increment", count_in_twos)
    data = MESSAGE[: 3 * BLOCK_BYTES]
    expected_blocks = [number.to_bytes(BLOCK_BYTES, "big") for number in (0, 2, 4)]
    mode = AESModeOfOperationCTR(KEY, counter)
    assert mode.encrypt(data) == xor_with_counter_blocks(KEY, expected_blocks, data)


class NumberCounter:
    # bytes(16) would be a counter block of zeros, the same one every time.
    value: Any = BLOCK_BYTES

    def increment(self) -> None:
        pass


def test_a_counter_whose_value_is_a_number_is_a_type_error() -> None:
    with pytest.raises(TypeError):
        AESModeOfOperationCTR(KEY, NumberCounter()).encrypt(b"data")


class LimitedCounter(SteppingCounter):
    step = 1

    def __init__(self, limit: int) -> None:
        super().__init__(0)
        self.limit = limit

    @property
    def value(self) -> bytes:
        if self.number == self.limit:
            raise OverflowError
        return super().value


def test_blocks_from_a_counter_that_ran_out_are_not_lost() -> None:
    counter = LimitedCounter(2)
    mode = AESModeOfOperationCTR(KEY, counter)
    data = MESSAGE[: 3 * BLOCK_BYTES]
    with pytest.raises(OverflowError):
        mode.encrypt(data)
    counter.limit = 3
    assert mode.encrypt(data) == reference_ctr(KEY, bytes(BLOCK_BYTES), data)

"""Ctrl-C in the middle of a call must not spoil the next one."""

from typing import Any, Iterator, List

import pytest

from pyaesng import (
    CBC,
    CFB,
    CTR,
    OFB,
    AESModeOfOperationCTR,
    AESModeOfOperationOFB,
    Counter,
    _engine,
)
from support import BLOCK_BYTES, COUNTER_START, IV, KEY, seeded_bytes

FIRST = seeded_bytes(1, BLOCK_BYTES)
NEXT = seeded_bytes(2, 3 * BLOCK_BYTES)


def interrupted_once(mode: Any, state: str) -> Any:
    """Derive a mode where Ctrl-C comes the first time that a call moves the state on."""

    class Interrupted(mode):  # type: ignore[misc]
        interrupted = False

        def __setattr__(self, name: str, value: object) -> None:
            if name == state and hasattr(self, state) and not self.interrupted:
                self.interrupted = True
                raise KeyboardInterrupt
            super().__setattr__(name, value)

    return Interrupted


@pytest.mark.parametrize(
    ("mode", "state"),
    [(CTR, "_state"), (OFB, "_state"), (AESModeOfOperationOFB, "_last_output_block")],
)
def test_an_interrupted_call_leaves_no_keystream_for_a_second_use(mode: Any, state: str) -> None:
    cipher = interrupted_once(mode, state)(KEY, IV)
    with pytest.raises(KeyboardInterrupt):
        cipher.encrypt(FIRST)
    assert cipher.encrypt(NEXT) == mode(KEY, IV).encrypt(NEXT)


def test_the_same_with_a_counter_of_pyaes(monkeypatch: pytest.MonkeyPatch) -> None:
    counter = Counter(COUNTER_START)
    cipher = AESModeOfOperationCTR(KEY, counter)

    def interrupt(_: int) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(counter, "_advance", interrupt)
    with pytest.raises(KeyboardInterrupt):
        cipher.encrypt(FIRST)
    monkeypatch.undo()
    fresh = AESModeOfOperationCTR(KEY, Counter(COUNTER_START))
    assert cipher.encrypt(NEXT) == fresh.encrypt(NEXT)


@pytest.mark.parametrize("method", ["encrypt", "decrypt"])
def test_a_cbc_call_that_was_interrupted_half_way_can_be_repeated(
    method: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted_parts(data: bytes) -> Iterator[bytes]:
        yield data[:BLOCK_BYTES]
        raise KeyboardInterrupt

    data = seeded_bytes(3, _engine.PART_BYTES + BLOCK_BYTES)
    cipher = CBC(KEY, IV)
    monkeypatch.setattr(_engine, "parts", interrupted_parts)
    with pytest.raises(KeyboardInterrupt):
        getattr(cipher, method)(data)
    monkeypatch.undo()
    assert getattr(cipher, method)(data) == getattr(CBC(KEY, IV), method)(data)


@pytest.mark.parametrize("segment_bytes", [1, 5, BLOCK_BYTES])
@pytest.mark.parametrize("method", ["encrypt", "decrypt"])
def test_an_interrupted_cfb_call_can_be_repeated(method: str, segment_bytes: int) -> None:
    data = NEXT[:-1]
    cipher = interrupted_once(CFB, "_state")(KEY, IV, segment_bytes=segment_bytes)
    with pytest.raises(KeyboardInterrupt):
        getattr(cipher, method)(data)
    fresh = CFB(KEY, IV, segment_bytes=segment_bytes)
    assert getattr(cipher, method)(data) == getattr(fresh, method)(data)


def test_a_cfb_call_moves_its_state_in_one_step() -> None:
    assigned: List[str] = []

    class WatchedCFB(CFB):
        def __setattr__(self, name: str, value: object) -> None:
            assigned.append(name)
            super().__setattr__(name, value)

    cipher = WatchedCFB(KEY, IV, segment_bytes=5)
    assigned.clear()
    cipher.encrypt(NEXT[:-1])
    assert assigned == ["_direction", "_state"]

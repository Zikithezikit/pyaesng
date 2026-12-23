import contextlib
import copy
import io
import random
from functools import partial
from types import ModuleType
from typing import Any, Callable, Dict, List, Optional, Tuple, Type

import pyaes
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import pyaesng
from support import BLOCK_BYTES, COUNTER_LIMIT, KEY_SIZES, random_bytes

MODE_KEYS = ("ecb", "cbc", "cfb", "ofb", "ctr")
# One below, at and above each batch the engine takes: 64, 256 and 1,024 blocks.
BATCH_EDGES = (63, 64, 65, 255, 256, 257, 1023, 1024, 1025)
MAX_SMALL_LENGTH = 100
MAX_LENGTH = (max(BATCH_EDGES) + 1) * BLOCK_BYTES
MAX_STREAM_LENGTH = 3000
MAX_STREAM_CHUNK = 64
MAX_CALLS = 6
MAX_FEEDS = 8
INPUT_KINDS = ("bytes", "str", "bytearray", "memoryview")
KEY_KINDS = (bytes, bytearray, memoryview)
COUNTER_KINDS = ("counter", "little-endian subclass", "counting down")
BOGUS_PADDING = "bogus"
FILLER = b"\xaa"
PADDINGS = (pyaes.PADDING_DEFAULT, pyaes.PADDING_NONE, BOGUS_PADDING)
PYAES_BLOCK_MODES = (pyaes.AESModeOfOperationECB, pyaes.AESModeOfOperationCBC)
FEEDERS = {"encrypt": "Encrypter", "decrypt": "Decrypter"}

# pyaes runs at about 0.5 MB/s, so the examples are bounded; derandomize makes
# every run, local or in CI, test the same examples.
PARITY = settings(derandomize=True, database=None, deadline=None, max_examples=150)

Outcome = Tuple[Type[Any], Any]

keys = st.sampled_from(KEY_SIZES).flatmap(lambda size: st.binary(min_size=size, max_size=size))
ivs = st.binary(min_size=BLOCK_BYTES, max_size=BLOCK_BYTES)
edge_lengths = st.builds(
    lambda blocks, offset: blocks * BLOCK_BYTES + offset,
    st.sampled_from(BATCH_EDGES),
    st.integers(1 - BLOCK_BYTES, BLOCK_BYTES - 1),
)
lengths = st.one_of(st.integers(0, MAX_SMALL_LENGTH), edge_lengths)
counter_starts = st.one_of(
    st.integers(-COUNTER_LIMIT, 2 * COUNTER_LIMIT),
    st.integers(COUNTER_LIMIT - 2 * max(BATCH_EDGES), COUNTER_LIMIT - 1),
)
directions = st.sampled_from(("encrypt", "decrypt"))
seeds = st.integers(min_value=0)


class CountingDownCounter:
    def __init__(self, start: int) -> None:
        self.number = start % COUNTER_LIMIT

    @property
    def value(self) -> bytes:
        return self.number.to_bytes(BLOCK_BYTES, "big")

    def increment(self) -> None:
        self.number = (self.number - 1) % COUNTER_LIMIT


def increment_little_endian(counter: Any) -> None:
    for index, byte in enumerate(counter._counter):
        counter._counter[index] = (byte + 1) % 256
        if counter._counter[index]:
            break


def make_counter(library: ModuleType, kind: str, start: int) -> Any:
    if kind == "counter":
        return library.Counter(start)
    if kind == "little-endian subclass":
        subclass = type(
            "LittleEndianCounter", (library.Counter,), {"increment": increment_little_endian}
        )
        return subclass(start)
    return CountingDownCounter(start)


def mode_from_table(
    library: ModuleType, name: str, key: Any, iv: Any, segment_size: int, counter: Any
) -> Any:
    mode_class = library.AESModesOfOperation[name]
    if name == "ecb":
        return mode_class(key)
    if name == "cfb":
        return mode_class(key, iv=iv, segment_size=segment_size)
    if name == "ctr":
        return mode_class(key, counter=counter)
    return mode_class(key, iv=iv)


def as_input(data: bytes, kind: str) -> Any:
    if kind == "str":
        return data.decode("latin-1")
    if kind == "bytearray":
        return bytearray(data)
    if kind == "memoryview":
        return memoryview(data)
    return data


def as_pyaes_input(data: bytes, kind: str) -> Any:
    """Return the input pyaes gets: bytearray and memoryview are pyaesng extensions."""
    return as_input(data, kind if kind == "str" else "bytes")


def outcome(call: Callable[[], Any]) -> Outcome:
    try:
        result = call()
    except Exception as error:  # noqa: BLE001 -- the error is the result being compared
        return type(error), str(error)
    return type(result), result


def pyaes_outcome(call: Callable[[], Any]) -> Outcome:
    """Return what pyaesng must give: pyaes's bare Exception becomes a ValueError."""
    result_type, result = outcome(call)
    if result_type is Exception:
        return ValueError, result
    return result_type, result


def pyaes_mode_call(mode: Any, method: str, data: Any) -> Any:
    """Call pyaes, splitting a multi-block ECB or CBC call into the 16-byte calls it takes."""
    run = getattr(mode, method)
    multi_block = len(data) > BLOCK_BYTES and len(data) % BLOCK_BYTES == 0
    if multi_block and isinstance(mode, PYAES_BLOCK_MODES):
        return b"".join(
            run(data[start : start + BLOCK_BYTES]) for start in range(0, len(data), BLOCK_BYTES)
        )
    return run(data)


@PARITY
@given(
    name=st.sampled_from(MODE_KEYS),
    key=keys,
    key_kind=st.sampled_from(KEY_KINDS),
    iv=ivs,
    iv_kind=st.sampled_from(("bytes", "str")),
    segment_size=st.integers(0, BLOCK_BYTES),
    counter_kind=st.sampled_from(COUNTER_KINDS),
    counter_start=counter_starts,
    calls=st.lists(
        st.tuples(directions, lengths, st.sampled_from(INPUT_KINDS)), min_size=1, max_size=MAX_CALLS
    ),
    seed=seeds,
)
def test_every_mode_call_returns_what_pyaes_returns(
    name: str,
    key: bytes,
    key_kind: Callable[[bytes], Any],
    iv: bytes,
    iv_kind: str,
    segment_size: int,
    counter_kind: str,
    counter_start: int,
    calls: List[Tuple[str, int, str]],
    seed: int,
) -> None:
    # pyaes cannot use a str CFB iv at all, so only CBC and OFB get one.
    iv_argument = as_input(iv, iv_kind) if name in ("cbc", "ofb") else iv
    reference_counter = make_counter(pyaes, counter_kind, counter_start)
    counter = make_counter(pyaesng, counter_kind, counter_start)
    reference = mode_from_table(
        pyaes, name, key_kind(key), iv_argument, segment_size, reference_counter
    )
    mode = mode_from_table(pyaesng, name, key_kind(key), iv_argument, segment_size, counter)
    rng = random.Random(seed)
    for direction, length, kind in calls:
        data = random_bytes(rng, length)
        expected = pyaes_outcome(
            partial(pyaes_mode_call, reference, direction, as_pyaes_input(data, kind))
        )
        assert outcome(partial(getattr(mode, direction), as_input(data, kind))) == expected
        assert list(counter.value) == list(reference_counter.value)


@PARITY
@given(
    name=st.sampled_from(MODE_KEYS),
    key=keys,
    iv=ivs,
    segment_size=st.integers(0, BLOCK_BYTES),
    counter_start=counter_starts,
    direction=directions,
    padding=st.sampled_from(PADDINGS),
    length=lengths,
    cuts=st.lists(st.integers(0, MAX_LENGTH), max_size=MAX_FEEDS),
    ciphertext=st.sampled_from(("random", "encrypted")),
    seed=seeds,
)
def test_feeders_return_what_pyaes_returns_after_every_feed(
    name: str,
    key: bytes,
    iv: bytes,
    segment_size: int,
    counter_start: int,
    direction: str,
    padding: str,
    length: int,
    cuts: List[int],
    ciphertext: str,
    seed: int,
) -> None:
    def fresh_mode(library: ModuleType) -> Any:
        return mode_from_table(library, name, key, iv, segment_size, library.Counter(counter_start))

    rng = random.Random(seed)
    data = random_bytes(rng, length)
    if direction == "decrypt" and ciphertext == "encrypted":
        encrypter = pyaes.Encrypter(fresh_mode(pyaes), padding=padding)
        # Where the padding option cannot encrypt this data, the data stays random.
        with contextlib.suppress(Exception):
            data = encrypter.feed(data) + encrypter.feed()

    reference_mode = fresh_mode(pyaes)
    mode = fresh_mode(pyaesng)
    reference = getattr(pyaes, FEEDERS[direction])(reference_mode, padding=padding)
    feeder = getattr(pyaesng, FEEDERS[direction])(mode, padding=padding)

    bounds = [0, *sorted(cut % (len(data) + 1) for cut in cuts), len(data)]
    for start, end in zip(bounds, bounds[1:]):
        kind = rng.choice(INPUT_KINDS)
        chunk = data[start:end]
        expected = pyaes_outcome(partial(reference.feed, as_pyaes_input(chunk, kind)))
        assert outcome(partial(feeder.feed, as_input(chunk, kind))) == expected

    # A deliberate change: where the last byte is 0, pyaes returns nothing and pyaesng raises.
    last_block: Optional[bytes] = None
    if (
        direction == "decrypt"
        and padding == pyaes.PADDING_DEFAULT
        and isinstance(reference_mode, PYAES_BLOCK_MODES)
    ):
        with contextlib.suppress(ValueError):
            last_block = copy.deepcopy(reference_mode).decrypt(reference._buffer)
    expected = pyaes_outcome(reference.feed)
    if last_block is not None and last_block[-1] == 0:
        expected = (ValueError, "invalid padding byte")
    assert outcome(feeder.feed) == expected

    if expected[0] is bytes:
        assert outcome(feeder.feed) == pyaes_outcome(reference.feed)
        tail = random_bytes(rng, BLOCK_BYTES)
        assert outcome(partial(mode.encrypt, tail)) == pyaes_outcome(
            partial(reference_mode.encrypt, tail)
        )


@PARITY
@given(
    name=st.sampled_from(MODE_KEYS),
    key=keys,
    iv=ivs,
    segment_size=st.integers(0, BLOCK_BYTES),
    padding=st.sampled_from(PADDINGS),
    length=st.integers(0, MAX_STREAM_LENGTH),
    block_size=st.one_of(st.none(), st.integers(1, MAX_STREAM_CHUNK)),
    seed=seeds,
)
def test_stream_helpers_write_what_pyaes_writes(
    name: str,
    key: bytes,
    iv: bytes,
    segment_size: int,
    padding: str,
    length: int,
    block_size: Optional[int],
    seed: int,
) -> None:
    rng = random.Random(seed)
    counter_start = rng.getrandbits(8 * BLOCK_BYTES)
    options: Dict[str, Any] = {"padding": padding}
    if block_size is not None:
        options["block_size"] = block_size

    def run(library: ModuleType, function: str, data: bytes) -> bytes:
        mode = mode_from_table(library, name, key, iv, segment_size, library.Counter(counter_start))
        output = io.BytesIO()
        getattr(library, function)(mode, io.BytesIO(data), output, **options)
        return output.getvalue()

    plaintext = random_bytes(rng, length)
    expected = pyaes_outcome(partial(run, pyaes, "encrypt_stream", plaintext))
    assert outcome(partial(run, pyaesng, "encrypt_stream", plaintext)) == expected

    if expected[0] is bytes:
        encrypted = expected[1]
        assert outcome(partial(run, pyaesng, "decrypt_stream", encrypted)) == pyaes_outcome(
            partial(run, pyaes, "decrypt_stream", encrypted)
        )


@PARITY
@given(
    key=keys,
    values=st.one_of(
        st.lists(st.integers(0, 255), min_size=BLOCK_BYTES, max_size=BLOCK_BYTES),
        st.lists(st.integers(0, 255), max_size=2 * BLOCK_BYTES),
    ),
    container=st.sampled_from((list, tuple, bytes, bytearray)),
    direction=directions,
)
def test_the_aes_block_calls_return_what_pyaes_returns(
    key: bytes, values: List[int], container: Callable[[List[int]], Any], direction: str
) -> None:
    run = getattr(pyaesng.AES(key), direction)
    expected = pyaes_outcome(partial(getattr(pyaes.AES(key), direction), container(values)))
    assert outcome(partial(run, container(values))) == expected

    if expected[0] is list:
        first = run(container(values))
        second = run(container(values))
        first[0] ^= 1
        assert second == expected[1]
        assert run(container(values)) == expected[1]


@pytest.mark.filterwarnings("ignore:.* without a:RuntimeWarning")
@pytest.mark.parametrize("feeder", FEEDERS.values())
@pytest.mark.parametrize("name", ["cbc", "ofb", "ctr"])
def test_a_missing_iv_or_counter_is_what_it_is_in_pyaes(name: str, feeder: str) -> None:
    key = bytes(range(BLOCK_BYTES))
    ciphertext = FILLER * BLOCK_BYTES + bytes(BLOCK_BYTES)

    def run(library: ModuleType) -> object:
        mode = library.AESModesOfOperation[name](key)
        ours = getattr(library, feeder)(mode, padding=pyaes.PADDING_NONE)
        return ours.feed(ciphertext) + ours.feed()

    assert outcome(partial(run, pyaesng)) == pyaes_outcome(partial(run, pyaes))


@pytest.mark.parametrize("name", ["ecb", "cbc"])
@pytest.mark.parametrize(
    "last_block",
    [FILLER * (BLOCK_BYTES - 1) + bytes([pad]) for pad in range(BLOCK_BYTES + 2)]
    + [FILLER * (BLOCK_BYTES - pad) + bytes([pad]) * pad for pad in range(2, BLOCK_BYTES + 1)],
)
def test_decrypters_differ_from_pyaes_only_on_a_last_byte_of_0(
    name: str, last_block: bytes
) -> None:
    key = bytes(range(BLOCK_BYTES))
    iv = bytes(reversed(key))
    plaintext = FILLER * BLOCK_BYTES + last_block
    ciphertext = pyaes_mode_call(
        mode_from_table(pyaes, name, key, iv, 1, None), "encrypt", plaintext
    )

    def decrypt(library: ModuleType) -> object:
        decrypter = library.Decrypter(mode_from_table(library, name, key, iv, 1, None))
        return decrypter.feed(ciphertext) + decrypter.feed()

    expected = pyaes_outcome(partial(decrypt, pyaes))
    if last_block[-1] == 0:
        expected = (ValueError, "invalid padding byte")
    assert outcome(partial(decrypt, pyaesng)) == expected


@pytest.mark.parametrize("name", MODE_KEYS)
@pytest.mark.parametrize("key_length", [0, 15, 16, 17, 33])
@pytest.mark.parametrize("iv_length", [0, 15, 16, 17])
def test_constructors_raise_what_pyaes_raises(name: str, key_length: int, iv_length: int) -> None:
    key = bytes(key_length)
    iv = bytes(iv_length)
    expected_type, expected = pyaes_outcome(
        partial(mode_from_table, pyaes, name, key, iv, 1, pyaes.Counter())
    )
    actual_type, actual = outcome(
        partial(mode_from_table, pyaesng, name, key, iv, 1, pyaesng.Counter())
    )
    assert actual_type.__name__ == expected_type.__name__
    if issubclass(expected_type, Exception):
        assert actual == expected

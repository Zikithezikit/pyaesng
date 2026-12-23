import copy
import pickle
import traceback
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Tuple

import pytest

import pyaesng
from pyaesng import (
    AESError,
    InvalidInputError,
    InvalidKeyError,
    InvalidTag,
    InvalidTypeError,
)
from support import (
    BLOCK_BYTES,
    GCM_NONCE_BYTES,
    KEY_ADVICE,
    KEY_SIZES,
    PACKAGE,
    TAG_BYTES,
    WRONG_TAG,
    reference_ecb,
    seeded_bytes,
)

KEY = seeded_bytes(1, 32)
HEX_KEY = KEY.hex()
NONCE = seeded_bytes(3, GCM_NONCE_BYTES)
DATA = seeded_bytes(4, 3 * BLOCK_BYTES)
SEALED = pyaesng.encrypt(DATA, KEY)
ENCODE = "Use text.encode()"
DECODE = "Decode it first, for example with base64.b64decode()"

ERROR_BASES: Dict[str, Tuple[type, ...]] = {
    "AESError": (Exception,),
    "InvalidTypeError": (AESError, TypeError),
    "InvalidInputError": (AESError, ValueError),
    "InvalidKeyError": (InvalidInputError,),
    "InvalidTag": (AESError,),
}


class Case(NamedTuple):
    """A call of the new API with arguments that work, and what it tells people who pass a str."""

    call: Callable[..., bytes]
    arguments: Dict[str, bytes]
    str_advice: str


def gcm_call(method: str) -> Callable[..., bytes]:
    def call(key: Any, nonce: Any, data: Any, associated_data: Any) -> bytes:
        return bytes(getattr(pyaesng.AESGCM(key), method)(nonce, data, associated_data))

    return call


def cases() -> Iterator[Tuple[str, Case]]:
    yield "encrypt", Case(pyaesng.encrypt, {"data": DATA, "key": KEY}, ENCODE)
    yield "decrypt", Case(pyaesng.decrypt, {"sealed": SEALED, "key": KEY}, DECODE)
    arguments = {"key": KEY, "nonce": NONCE, "data": DATA, "associated_data": b"header"}
    sealed = pyaesng.AESGCM(KEY).encrypt(NONCE, DATA, b"header")
    yield "AESGCM.encrypt", Case(gcm_call("encrypt"), arguments, ENCODE)
    yield "AESGCM.decrypt", Case(gcm_call("decrypt"), {**arguments, "data": sealed}, DECODE)


CASES = dict(cases())
ARGUMENTS = [(name, argument) for name, case in CASES.items() for argument in case.arguments]


def names_with(argument: str) -> List[str]:
    return [name for name, case in CASES.items() if argument in case.arguments]


def raised_by(call: Callable[[], object]) -> BaseException:
    with pytest.raises(Exception) as caught:  # noqa: PT011 -- the callers look at the class
        call()
    return caught.value


def raised_with(name: str, **changes: Any) -> Tuple[type, str]:
    case = CASES[name]
    error = raised_by(partial(case.call, **{**case.arguments, **changes}))
    return type(error), str(error)


@pytest.mark.parametrize("name", ERROR_BASES)
def test_the_errors_have_these_bases_and_the_name_to_import(name: str) -> None:
    error = getattr(pyaesng, name)
    assert error.__bases__ == ERROR_BASES[name]
    assert traceback.format_exception_only(error, error("why")) == [f"pyaesng.{name}: why\n"]
    assert type(pickle.loads(pickle.dumps(error("why")))) is error  # noqa: S301


@pytest.mark.parametrize(
    ("name", "argument", "value"),
    [
        (name, argument, value)
        for name, argument in ARGUMENTS
        for value in (5, [1, 2, 3], None)
        if (argument, value) != ("associated_data", None)
    ],
)
def test_an_argument_that_is_not_bytes_is_a_type_error(
    name: str, argument: str, value: Any
) -> None:
    message = f"{argument} must be bytes, not {type(value).__name__}"
    assert raised_with(name, **{argument: value}) == (InvalidTypeError, message)


@pytest.mark.parametrize(("name", "argument"), ARGUMENTS)
def test_a_str_gets_advice(name: str, argument: str) -> None:
    advice = {
        "data": CASES[name].str_advice,
        "sealed": DECODE,
        "key": KEY_ADVICE,
        "nonce": "Use bytes.fromhex(nonce) for hex, or nonce.encode()",
        "associated_data": "Use associated_data.encode()",
    }[argument]
    message = f"{argument} must be bytes, not str. {advice}"
    assert raised_with(name, **{argument: "some text"}) == (InvalidTypeError, message)


@pytest.mark.parametrize("size", [0, 5, 15, 17, 33])
@pytest.mark.parametrize("name", names_with("key"))
def test_a_key_of_another_size_is_refused(name: str, size: int) -> None:
    message = f"key must be 16, 24 or 32 bytes, not {size}. {KEY_ADVICE}"
    assert raised_with(name, key=bytes(size)) == (InvalidKeyError, message)


@pytest.mark.parametrize("digits", [32, 48, 64])
@pytest.mark.parametrize("name", names_with("key"))
def test_a_key_in_hex_gets_advice(name: str, digits: int) -> None:
    text = HEX_KEY[:digits]
    message = "key must be bytes, not str. It looks like hex, use bytes.fromhex(key)"
    assert raised_with(name, key=text) == (InvalidTypeError, message)
    if digits not in KEY_SIZES:
        message = (
            f"key must be 16, 24 or 32 bytes, not {digits}. It looks like hex, use "
            "bytes.fromhex(key.decode())"
        )
        assert raised_with(name, key=text.encode()) == (InvalidKeyError, message)


@pytest.mark.parametrize(
    ("call", "error", "message"),
    [
        (
            partial(pyaesng.AESGCM.generate_key, 100),
            InvalidInputError,
            "bit_length must be 128, 192 or 256, not 100",
        ),
        (
            partial(pyaesng.AESGCM.generate_key, "128"),  # type: ignore[arg-type]
            InvalidTypeError,
            "bit_length must be int, not str",
        ),
        (
            partial(pyaesng.decrypt, SEALED[:-1], KEY),
            InvalidTag,
            "wrong key, or the data was changed",
        ),
        (partial(pyaesng.AESGCM(KEY).decrypt, NONCE, DATA, None), InvalidTag, WRONG_TAG),
    ],
)
def test_the_message_says_what_is_wrong(
    call: Callable[[], object], error: type, message: str
) -> None:
    actual = raised_by(call)
    assert (type(actual), str(actual)) == (error, message)


def backwards(data: bytes) -> memoryview:
    return memoryview(data[::-1])[::-1]


@pytest.mark.parametrize("buffer", [bytearray, memoryview, backwards])
@pytest.mark.parametrize("name", [name for name in CASES if name != "encrypt"])
def test_every_buffer_gives_the_same_result_as_bytes(
    name: str, buffer: Callable[[bytes], Any]
) -> None:
    call, arguments, _ = CASES[name]
    result = call(**{argument: buffer(value) for argument, value in arguments.items()})
    assert type(result) is bytes
    assert result == call(**arguments)


@pytest.mark.parametrize(
    "duplicate",
    [
        copy.copy,
        copy.deepcopy,
        *[partial(pickle.dumps, protocol=n) for n in range(pickle.HIGHEST_PROTOCOL + 1)],
    ],
)
def test_an_object_that_holds_a_key_cannot_be_copied_or_pickled(
    duplicate: Callable[[Any], Any],
) -> None:
    message = "AESGCM objects hold a key and cannot be copied or pickled. Make a new one"
    error = raised_by(partial(duplicate, pyaesng.AESGCM(KEY)))
    assert (type(error), str(error)) == (InvalidTypeError, message)


def local_values(call: Callable[[], object]) -> List[Any]:
    """The local variables of the package that a tool would log with the error of the call."""
    values = [
        value
        for frame, _ in traceback.walk_tb(raised_by(call).__traceback__)
        if Path(frame.f_code.co_filename).resolve().parent == PACKAGE
        for value in frame.f_locals.values()
    ]
    assert values
    return values


def test_a_wrong_tag_leaves_no_secrets_in_the_traceback() -> None:
    first_counter_block = SEALED[:GCM_NONCE_BYTES] + b"\0\0\0\1"
    secrets = [
        KEY,
        SEALED[-TAG_BYTES:],
        first_counter_block,
        int.from_bytes(first_counter_block, "big"),
        reference_ecb(KEY, first_counter_block),
        reference_ecb(KEY, bytes(BLOCK_BYTES)),
    ]
    changed = SEALED[:-1] + bytes([SEALED[-1] ^ 1])
    values = local_values(partial(pyaesng.decrypt, changed, KEY))
    assert not [value for value in values if value in secrets]

import copy
import pickle
import traceback
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Tuple

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import pyaesng
from pyaesng import (
    AESError,
    InvalidInputError,
    InvalidKeyError,
    InvalidPaddingError,
    InvalidTag,
    InvalidTypeError,
)
from support import (
    BLOCK_BYTES,
    CFB_SEGMENT_BYTES,
    CUT_OFF_ADVICE,
    GCM_NONCE_BYTES,
    IV,
    KEY_ADVICE,
    KEY_SIZES,
    PACKAGE,
    TAG_BYTES,
    WRONG_PADDING,
    WRONG_TAG,
    reference_ecb,
    seeded_bytes,
)

KEY = seeded_bytes(1, 32)
HEX_KEY = KEY.hex()
IGE_IV = seeded_bytes(2, 2 * BLOCK_BYTES)
NONCE = seeded_bytes(3, GCM_NONCE_BYTES)
DATA = seeded_bytes(4, 3 * BLOCK_BYTES)
SEALED = pyaesng.encrypt(DATA, KEY)
ENCODE = "Use text.encode()"
DECODE = "Decode it first, with bytes.fromhex() or base64.b64decode()"

ERROR_BASES: Dict[str, Tuple[type, ...]] = {
    "AESError": (Exception,),
    "InvalidTypeError": (AESError, TypeError),
    "InvalidInputError": (AESError, ValueError),
    "InvalidKeyError": (InvalidInputError,),
    "InvalidPaddingError": (AESError, ValueError),
    "InvalidTag": (AESError,),
    "PyaesDeprecationWarning": (DeprecationWarning,),
}
CLASSES: Dict[str, Callable[..., Any]] = {
    "ECB": pyaesng.ECB,
    "CBC": pyaesng.CBC,
    "CTR": pyaesng.CTR,
    "OFB": pyaesng.OFB,
    "CFB": partial(pyaesng.CFB, segment_bytes=CFB_SEGMENT_BYTES),
}


class Case(NamedTuple):
    """A call of the new API with arguments that work, and what it tells people who pass a str."""

    call: Callable[..., bytes]
    arguments: Dict[str, bytes]
    str_advice: str


def class_call(name: str, method: str) -> Callable[..., bytes]:
    def call(data: Any, **arguments: Any) -> bytes:
        return bytes(getattr(CLASSES[name](**arguments), method)(data))

    return call


def gcm_call(method: str) -> Callable[..., bytes]:
    def call(key: Any, nonce: Any, data: Any, associated_data: Any) -> bytes:
        return bytes(getattr(pyaesng.AESGCM(key), method)(nonce, data, associated_data))

    return call


def cases() -> Iterator[Tuple[str, Case]]:
    yield "encrypt", Case(pyaesng.encrypt, {"data": DATA, "key": KEY}, ENCODE)
    yield "decrypt", Case(pyaesng.decrypt, {"sealed": SEALED, "key": KEY}, DECODE)
    yield "pad", Case(pyaesng.pad, {"data": DATA}, ENCODE)
    yield "unpad", Case(pyaesng.unpad, {"data": pyaesng.pad(DATA)}, DECODE)
    for mode, iv in (("cbc", IV), ("ctr", IV), ("ige", IGE_IV)):
        arguments = {"data": DATA, "key": KEY, "iv": iv}
        encrypt, decrypt = (getattr(pyaesng, f"{way}_{mode}") for way in ("encrypt", "decrypt"))
        yield f"encrypt_{mode}", Case(encrypt, arguments, ENCODE)
        ciphertext = encrypt(**arguments)
        yield f"decrypt_{mode}", Case(decrypt, {**arguments, "data": ciphertext}, DECODE)
    for name in CLASSES:
        arguments = {"data": DATA, "key": KEY, **({} if name == "ECB" else {"iv": IV})}
        yield f"{name}.encrypt", Case(class_call(name, "encrypt"), arguments, ENCODE)
        yield f"{name}.decrypt", Case(class_call(name, "decrypt"), arguments, DECODE)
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
        "iv": "Use bytes.fromhex(iv) for hex, or iv.encode()",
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


@pytest.mark.parametrize("name", names_with("iv"))
def test_an_iv_of_another_size_is_refused(name: str) -> None:
    mode = name.partition(".")[0].rpartition("_")[2].upper()
    size = len(CASES[name].arguments["iv"])
    for wrong_size in (0, size - 1, size + 1, 3 * BLOCK_BYTES):
        message = f"iv must be {size} bytes for {mode}, not {wrong_size}"
        assert raised_with(name, iv=bytes(wrong_size)) == (InvalidInputError, message)


@pytest.mark.parametrize(
    ("name", "error"),
    [
        ("ECB.encrypt", InvalidInputError),
        ("ECB.decrypt", InvalidInputError),
        ("CBC.encrypt", InvalidInputError),
        ("CBC.decrypt", InvalidInputError),
        ("encrypt_ige", InvalidInputError),
        ("decrypt_ige", InvalidInputError),
        ("decrypt_cbc", InvalidPaddingError),
    ],
)
def test_part_of_a_block_is_refused(name: str, error: type) -> None:
    mode = name.partition(".")[0].rpartition("_")[2].upper()
    advice = "Use pad() before encrypting" if "encrypt" in name else CUT_OFF_ADVICE
    message = f"data must be a multiple of 16 bytes for {mode}, not 20. {advice}"
    assert raised_with(name, data=DATA[:20]) == (error, message)


@pytest.mark.parametrize(
    ("call", "error", "message"),
    [
        (
            partial(pyaesng.CFB, KEY, IV, segment_bytes=17),
            InvalidInputError,
            "segment_bytes must be from 1 to 16, not 17",
        ),
        (
            partial(pyaesng.CFB, KEY, IV, segment_bytes=0),
            InvalidInputError,
            "segment_bytes must be from 1 to 16, not 0",
        ),
        (
            partial(pyaesng.CFB, KEY, IV, segment_bytes=2.0),  # type: ignore[arg-type]
            InvalidTypeError,
            "segment_bytes must be int, not float",
        ),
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
        (partial(pyaesng.unpad, DATA[:20]), InvalidPaddingError, WRONG_PADDING),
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


@pytest.mark.parametrize(
    "call",
    [partial(pyaesng.decrypt, SEALED[:-1], KEY), partial(pyaesng.decrypt_cbc, DATA[:20], KEY, IV)],
    ids=["decrypt", "decrypt_cbc"],
)
def test_the_traceback_has_no_second_error(call: Callable[[], object]) -> None:
    assert raised_by(call).__suppress_context__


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
@pytest.mark.parametrize("name", [*CLASSES, "AESGCM"])
def test_an_object_that_holds_a_key_cannot_be_copied_or_pickled(
    name: str, duplicate: Callable[[Any], Any]
) -> None:
    make = {**CLASSES, "AESGCM": pyaesng.AESGCM}[name]
    cipher = make(KEY) if name in ("ECB", "AESGCM") else make(KEY, IV)
    message = f"{name} objects hold a key and cannot be copied or pickled. Make a new one"
    error = raised_by(partial(duplicate, cipher))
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


def cbc_ciphertext(decrypted: bytes) -> bytes:
    return Cipher(algorithms.AES(KEY), modes.CBC(IV)).encryptor().update(decrypted)


def ecb_ciphertext(decrypted: bytes) -> bytes:
    return reference_ecb(KEY, decrypted)


@pytest.mark.parametrize("last_byte", [0, 12, 0xA7])
@pytest.mark.parametrize(
    "decrypt",
    [
        lambda decrypted: pyaesng.decrypt_cbc(cbc_ciphertext(decrypted), KEY, IV),
        lambda decrypted: pyaesng.unpad(pyaesng.ECB(KEY).decrypt(ecb_ciphertext(decrypted))),
    ],
    ids=["decrypt_cbc", "unpad"],
)
def test_a_wrong_padding_leaves_no_secrets_in_the_traceback(
    decrypt: Callable[[bytes], bytes], last_byte: int
) -> None:
    decrypted = DATA[:-1] + bytes([last_byte])
    for value in local_values(partial(decrypt, decrypted)):
        assert value not in (KEY, last_byte)
        assert not isinstance(value, bytes) or decrypted[-BLOCK_BYTES:] not in value


@pytest.mark.parametrize("last_byte", [0, 0xA7])
def test_a_wrong_padding_in_a_feeder_of_pyaes_leaves_no_secrets_either(last_byte: int) -> None:
    decrypted = DATA[:-1] + bytes([last_byte])
    decrypter = pyaesng.Decrypter(pyaesng.AESModeOfOperationCBC(KEY, IV))
    decrypter.feed(cbc_ciphertext(decrypted))
    for value in local_values(decrypter.feed):
        assert value not in (KEY, last_byte)
        assert not isinstance(value, bytes) or decrypted[-BLOCK_BYTES:] not in value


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


@pytest.mark.parametrize(
    "call",
    [
        partial(pyaesng.decrypt_cbc, DATA, KEY, IV[:8]),
        partial(pyaesng.decrypt_ctr, DATA, KEY, IV[:8]),
        partial(pyaesng.decrypt_ige, DATA, KEY, IV[:8]),
        partial(pyaesng.decrypt_ige, DATA[:20], KEY, IGE_IV),
        *[partial(make, KEY, IV[:8]) for name, make in CLASSES.items() if name != "ECB"],
    ],
)
def test_a_received_iv_or_a_cut_message_leaves_no_key_in_the_traceback(
    call: Callable[[], object],
) -> None:
    assert KEY not in local_values(call)

"""AES in pure Python, a faster replacement for pyaes with the same names and the same output."""

from . import aes, blockfeeder, util
from ._errors import (
    AESError,
    InvalidInputError,
    InvalidKeyError,
    InvalidTag,
    InvalidTypeError,
)
from ._gcm import AESGCM, decrypt, encrypt, generate_key
from ._modes import CBC, CFB, CTR, ECB, OFB
from .aes import (
    AES,
    AESModeOfOperationCBC,
    AESModeOfOperationCFB,
    AESModeOfOperationCTR,
    AESModeOfOperationECB,
    AESModeOfOperationOFB,
    AESModesOfOperation,
    Counter,
)
from .blockfeeder import (
    PADDING_DEFAULT,
    PADDING_NONE,
    Decrypter,
    Encrypter,
    decrypt_stream,
    encrypt_stream,
)

__all__ = [
    "AES",
    "AESGCM",
    "CBC",
    "CFB",
    "CTR",
    "ECB",
    "OFB",
    "PADDING_DEFAULT",
    "PADDING_NONE",
    "VERSION",
    "AESError",
    "AESModeOfOperationCBC",
    "AESModeOfOperationCFB",
    "AESModeOfOperationCTR",
    "AESModeOfOperationECB",
    "AESModeOfOperationOFB",
    "AESModesOfOperation",
    "Counter",
    "Decrypter",
    "Encrypter",
    "InvalidInputError",
    "InvalidKeyError",
    "InvalidTag",
    "InvalidTypeError",
    "aes",
    "blockfeeder",
    "decrypt",
    "decrypt_stream",
    "encrypt",
    "encrypt_stream",
    "generate_key",
    "util",
]

__version__ = "0.1.0"
VERSION = [0, 1, 0]

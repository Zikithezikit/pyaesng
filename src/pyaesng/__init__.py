"""AES in pure Python.

``encrypt`` and ``decrypt`` are the ones to start with. The names of pyaes, such as ``AES`` and
``Encrypter``, are deprecated and stay for code that was written for pyaes.
"""

from . import aes, blockfeeder, util
from ._errors import (
    AESError,
    InvalidInputError,
    InvalidKeyError,
    InvalidPaddingError,
    InvalidTag,
    InvalidTypeError,
)
from ._gcm import AESGCM, decrypt, encrypt, generate_key
from ._modes import (
    CBC,
    CFB,
    CTR,
    ECB,
    OFB,
    decrypt_cbc,
    decrypt_ctr,
    decrypt_ige,
    encrypt_cbc,
    encrypt_ctr,
    encrypt_ige,
    pad,
    unpad,
)
from ._warn import PyaesDeprecationWarning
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
    "InvalidPaddingError",
    "InvalidTag",
    "InvalidTypeError",
    "PyaesDeprecationWarning",
    "aes",
    "blockfeeder",
    "decrypt",
    "decrypt_cbc",
    "decrypt_ctr",
    "decrypt_ige",
    "decrypt_stream",
    "encrypt",
    "encrypt_cbc",
    "encrypt_ctr",
    "encrypt_ige",
    "encrypt_stream",
    "generate_key",
    "pad",
    "unpad",
    "util",
]

__version__ = "0.2.2"
VERSION = [0, 2, 2]

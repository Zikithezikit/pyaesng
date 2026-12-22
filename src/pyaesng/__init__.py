"""AES in pure Python, a faster replacement for pyaes with the same names and the same output."""

import sys

from . import aes, blockfeeder, util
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
    "PADDING_DEFAULT",
    "PADDING_NONE",
    "VERSION",
    "AESModeOfOperationCBC",
    "AESModeOfOperationCFB",
    "AESModeOfOperationCTR",
    "AESModeOfOperationECB",
    "AESModeOfOperationOFB",
    "AESModesOfOperation",
    "Counter",
    "Decrypter",
    "Encrypter",
    "aes",
    "blockfeeder",
    "decrypt_stream",
    "encrypt_stream",
    "install_as_pyaes",
    "util",
]

__version__ = "0.1.0"
VERSION = [0, 1, 0]


def install_as_pyaes() -> None:
    """Make ``import pyaes`` give pyaesng, for libraries that import pyaes themselves.

    This has to run before anything imports pyaes.

    Raises:
        RuntimeError: The real pyaes is already imported.
    """
    package = sys.modules[__name__]
    if sys.modules.get("pyaes", package) is not package:
        raise RuntimeError("pyaes is already imported; call install_as_pyaes() before that")
    sys.modules.update(
        {
            "pyaes": package,
            "pyaes.aes": aes,
            "pyaes.blockfeeder": blockfeeder,
            "pyaes.util": util,
        }
    )

"""AES in pure Python, a faster replacement for pyaes with the same names and the same output."""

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

__all__ = [
    "AES",
    "AESModeOfOperationCBC",
    "AESModeOfOperationCFB",
    "AESModeOfOperationCTR",
    "AESModeOfOperationECB",
    "AESModeOfOperationOFB",
    "AESModesOfOperation",
    "Counter",
]

__version__ = "0.1.0"

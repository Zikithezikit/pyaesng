"""AES in pure Python, a faster replacement for pyaes with the same names and the same output."""

from .aes import (
    AES,
    AESModeOfOperationCBC,
    AESModeOfOperationCTR,
    AESModeOfOperationECB,
    Counter,
)

__all__ = [
    "AES",
    "AESModeOfOperationCBC",
    "AESModeOfOperationCTR",
    "AESModeOfOperationECB",
    "Counter",
]

__version__ = "0.1.0"

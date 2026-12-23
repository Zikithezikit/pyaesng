"""Encrypt a message in IGE mode, as Telegram does.

pyaes has no IGE, so people wrote the loop themselves.
"""

import os

import pyaesng

BLOCK_BYTES = 16


def encrypt_ige_old(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Written for pyaes. Only the word pyaes was replaced."""
    aes = pyaesng.AES(key)
    last_ciphertext, last_plaintext = iv[:BLOCK_BYTES], iv[BLOCK_BYTES:]
    result = b""
    for start in range(0, len(data), BLOCK_BYTES):
        plaintext = data[start : start + BLOCK_BYTES]
        mixed = [a ^ b for a, b in zip(plaintext, last_ciphertext)]
        last_ciphertext = bytes(a ^ b for a, b in zip(aes.encrypt(mixed), last_plaintext))
        last_plaintext = plaintext
        result += last_ciphertext
    return result


def encrypt_ige(data: bytes, key: bytes, iv: bytes) -> bytes:
    return pyaesng.encrypt_ige(data, key, iv)


if __name__ == "__main__":
    key, iv = os.urandom(32), os.urandom(32)
    message = b"hi from Telegram".ljust(1024)
    print("same result:", encrypt_ige(message, key, iv) == encrypt_ige_old(message, key, iv))

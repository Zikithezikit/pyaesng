"""Encrypt a text in CTR mode, the way tutorials for pyaes do it."""

import os

import pyaesng


def encrypt_text_old(text: str, key: bytes, iv: bytes) -> bytes:
    """Written for pyaes. Only the word pyaes was replaced."""
    counter = pyaesng.Counter(int.from_bytes(iv, "big"))
    return pyaesng.AESModeOfOperationCTR(key, counter).encrypt(text)


def encrypt_text(text: str, key: bytes, iv: bytes) -> bytes:
    # pyaes writes text as Latin-1.
    return pyaesng.encrypt_ctr(text.encode("latin-1"), key, iv)


if __name__ == "__main__":
    text = "attack at dawn"
    key, iv = pyaesng.generate_key(), os.urandom(16)
    print("same result:", encrypt_text(text, key, iv) == encrypt_text_old(text, key, iv))

    # If you are free to change the format, this is even easier. It picks a new iv every time, and
    # decrypt() notices when somebody changed the message.
    sealed = pyaesng.encrypt(text.encode(), key)
    print(pyaesng.decrypt(sealed, key).decode())

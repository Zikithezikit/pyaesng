"""The mistakes everybody makes once, and what pyaesng says to them."""

import os

import pyaesng

key = pyaesng.generate_key()
iv = os.urandom(16)
sealed = pyaesng.encrypt(b"attack at dawn", key)

MISTAKES = {
    "text instead of bytes": lambda: pyaesng.encrypt("attack at dawn", key),
    "a password as the key": lambda: pyaesng.encrypt(b"attack at dawn", b"hunter2"),
    "a key that is still hex": lambda: pyaesng.encrypt(b"attack at dawn", key.hex()),
    "a message that is still hex": lambda: pyaesng.decrypt(sealed.hex(), key),
    "the wrong key": lambda: pyaesng.decrypt(sealed, pyaesng.generate_key()),
    "a message that lost its end": lambda: pyaesng.decrypt(sealed[:-1], key),
    "CBC without padding": lambda: pyaesng.CBC(key, iv).encrypt(b"attack at dawn"),
    "an iv that is too short": lambda: pyaesng.encrypt_ctr(b"attack at dawn", key, iv[:8]),
}

if __name__ == "__main__":
    for mistake, make_it in MISTAKES.items():
        try:
            make_it()
        except pyaesng.AESError as error:
            print(f"{mistake}\n    {type(error).__name__}: {error}\n")

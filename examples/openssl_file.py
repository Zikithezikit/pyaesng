"""Read and write the files of the openssl command.

openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -in diary.txt -out diary.enc
"""

import base64
import hashlib
import os
from typing import Tuple

import pyaesng

MAGIC = b"Salted__"
SALT_BYTES = 8
KEY_BYTES = 32
IV_BYTES = 16
# What OWASP recommends. Files that were made without -iter need 10_000.
ITERATIONS = 600_000


def key_and_iv(password: str, salt: bytes) -> Tuple[bytes, bytes]:
    both = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt, ITERATIONS, dklen=KEY_BYTES + IV_BYTES
    )
    return both[:KEY_BYTES], both[KEY_BYTES:]


def encrypt(data: bytes, password: str) -> bytes:
    salt = os.urandom(SALT_BYTES)
    return MAGIC + salt + pyaesng.encrypt_cbc(data, *key_and_iv(password, salt))


def decrypt(data: bytes, password: str) -> bytes:
    """Decrypt what ``openssl enc`` wrote.

    A wrong password nearly always raises ``InvalidPaddingError``. About one in 256 gives garbage,
    because this format has no tag that would tell. ``pyaesng.encrypt`` adds one.
    """
    if not data.startswith(MAGIC):
        raise ValueError("this file is not from openssl enc")
    salt_end = len(MAGIC) + SALT_BYTES
    salt, ciphertext = data[len(MAGIC) : salt_end], data[salt_end:]
    return pyaesng.decrypt_cbc(ciphertext, *key_and_iv(password, salt))


if __name__ == "__main__":
    # What the command above wrote for "attack at dawn", with the password "correct horse".
    secret = base64.b64decode("U2FsdGVkX1/g6B7K4l4uQAuP6IS0hQNLiOTMRxTaaN0=")
    print(decrypt(secret, "correct horse"))
    try:
        print(decrypt(secret, "battery staple"))
    except pyaesng.InvalidPaddingError as error:
        print("wrong password:", error)

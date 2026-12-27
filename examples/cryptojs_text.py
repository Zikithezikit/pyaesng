"""Read what CryptoJS and openssl without -pbkdf2 wrote.

CryptoJS.AES.encrypt("attack at dawn", "correct horse").toString()
openssl enc -aes-256-cbc -md md5 -base64 -in message.txt

The key is nothing but a few rounds of MD5 over the password, and a graphics card does billions of
those per second. So this only decrypts. For new files take password_file.py.
"""

import base64
import hashlib
from typing import Tuple

import pyaesng

MAGIC = b"Salted__"
SALT_BYTES = 8
KEY_BYTES = 32
IV_BYTES = 16


def key_and_iv(password: str, salt: bytes, digest: str) -> Tuple[bytes, bytes]:
    """Do what ``EVP_BytesToKey`` in OpenSSL does."""
    both = block = b""
    while len(both) < KEY_BYTES + IV_BYTES:
        block = hashlib.new(digest, block + password.encode() + salt).digest()
        both += block
    return both[:KEY_BYTES], both[KEY_BYTES : KEY_BYTES + IV_BYTES]


def decrypt(data: bytes, password: str, digest: str = "md5") -> bytes:
    """Decrypt a file, or a text after ``base64.b64decode``.

    CryptoJS and openssl before 1.1.0 use MD5. Since then it's SHA-256, unless there was a ``-md``.
    A wrong password or digest nearly always raises ``InvalidPaddingError``.
    """
    if not data.startswith(MAGIC):
        raise ValueError("this is not from CryptoJS or openssl enc")
    salt_end = len(MAGIC) + SALT_BYTES
    salt, ciphertext = data[len(MAGIC) : salt_end], data[salt_end:]
    return pyaesng.decrypt_cbc(ciphertext, *key_and_iv(password, salt, digest))


if __name__ == "__main__":
    # What the command above wrote for "attack at dawn", with the password "correct horse".
    text = "U2FsdGVkX1+vpafeVp39wb/zrSQbfQ4Ja5Ohx183nTQ="
    print(decrypt(base64.b64decode(text), "correct horse"))

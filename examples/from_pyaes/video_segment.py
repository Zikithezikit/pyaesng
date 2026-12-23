"""Decrypt a piece of an HLS video stream. That is AES-128 in CBC mode.

When the playlist names no iv, it is the number of the segment.
"""

import pyaesng


def decrypt_segment_old(segment: bytes, key: bytes, number: int) -> bytes:
    """Written for pyaes. Only the word pyaes was replaced."""
    mode = pyaesng.AESModeOfOperationCBC(key, iv=number.to_bytes(16, "big"))
    decrypter = pyaesng.Decrypter(mode)
    video = decrypter.feed(segment)
    video += decrypter.feed()
    return video


def decrypt_segment(segment: bytes, key: bytes, number: int) -> bytes:
    return pyaesng.decrypt_cbc(segment, key, iv=number.to_bytes(16, "big"))


if __name__ == "__main__":
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    segment = pyaesng.encrypt_cbc(b"a few frames", key, iv=(7).to_bytes(16, "big"))
    print(decrypt_segment_old(segment, key, number=7))
    print(decrypt_segment(segment, key, number=7))

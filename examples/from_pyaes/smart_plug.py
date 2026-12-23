"""Talk to a smart plug. Many of them take JSON that is encrypted with AES in ECB mode."""

import json

import pyaesng


def switch_old(key: bytes, *, on: bool) -> bytes:
    """Written for pyaes. Only the word pyaes was replaced."""
    encrypter = pyaesng.Encrypter(pyaesng.AESModeOfOperationECB(key))
    command = encrypter.feed(json.dumps({"on": on}))
    command += encrypter.feed()
    return command


def switch(key: bytes, *, on: bool) -> bytes:
    command = json.dumps({"on": on}).encode()
    return pyaesng.ECB(key).encrypt(pyaesng.pad(command))


def is_on(answer: bytes, key: bytes) -> bool:
    """Read the answer of the plug."""
    try:
        state = json.loads(pyaesng.unpad(pyaesng.ECB(key).decrypt(answer)))
    except ValueError:
        # The padding is wrong, or what came out is not JSON. ECB has no better way to tell.
        raise ConnectionError("this is not our plug, or it has a new key") from None
    return bool(state["on"])


if __name__ == "__main__":
    key = b"0123456789abcdef"
    print(switch_old(key, on=True).hex())
    print(switch(key, on=True).hex())
    # A real plug would answer something like this.
    print("on:", is_on(switch(key, on=True), key))

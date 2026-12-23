"""Lock a file with a password, and unlock it again.

python password_file.py lock diary.txt
python password_file.py unlock diary.txt.locked
"""

import argparse
import getpass
import hashlib
import os
from pathlib import Path

import pyaesng

SALT_BYTES = 16


def key_from_password(password: str, salt: bytes) -> bytes:
    """Turn a password into a key. This is slow on purpose, so that guessing is slow too."""
    # What OWASP recommends for scrypt. It needs 128 MB, more than Python allows by default.
    return hashlib.scrypt(password.encode(), salt=salt, n=2**17, r=8, p=1, maxmem=2**28, dklen=32)


def lock(path: Path, password: str) -> Path:
    """Write a locked copy next to the file."""
    salt = os.urandom(SALT_BYTES)
    sealed = pyaesng.encrypt(path.read_bytes(), key_from_password(password, salt))
    return write_new(path.with_name(f"{path.name}.locked"), salt + sealed)


def unlock(path: Path, password: str) -> Path:
    """Write the original file back."""
    locked = path.read_bytes()
    salt, sealed = locked[:SALT_BYTES], locked[SALT_BYTES:]
    data = pyaesng.decrypt(sealed, key_from_password(password, salt))
    return write_new(path.with_suffix(""), data)


def write_new(path: Path, data: bytes) -> Path:
    """Write a file, but never over one that is already there."""
    with path.open("xb") as file:
        file.write(data)
    return path


def main() -> None:
    parser = argparse.ArgumentParser(description="Lock a file with a password.")
    parser.add_argument("action", choices=["lock", "unlock"])
    parser.add_argument("path", type=Path)
    arguments = parser.parse_args()
    password = getpass.getpass()
    if arguments.action == "lock" and getpass.getpass("Once more: ") != password:
        raise SystemExit("the passwords are not the same")
    action = lock if arguments.action == "lock" else unlock
    try:
        print("wrote", action(arguments.path, password))
    except pyaesng.InvalidTag:
        raise SystemExit("wrong password, or the file was changed") from None
    except OSError as error:
        raise SystemExit(str(error)) from None


if __name__ == "__main__":
    main()

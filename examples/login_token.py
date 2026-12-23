"""A login token for a cookie. The user can carry it around, but can't read or change it."""

import base64
import json
import time

import pyaesng

LIFETIME_SECONDS = 60 * 60


class TokenError(Exception):
    """This token doesn't let anybody in."""


def make_token(user: str, key: bytes) -> str:
    """Make a token. Use the key for nothing else, or other data could pass as a token."""
    login = json.dumps({"user": user, "expires": time.time() + LIFETIME_SECONDS})
    return base64.urlsafe_b64encode(pyaesng.encrypt(login.encode(), key)).decode()


def read_token(token: str, key: bytes) -> str:
    """Return the user the token was made for, or raise ``TokenError``."""
    try:
        sealed = base64.urlsafe_b64decode(token)
    except ValueError:
        raise TokenError("this is not a token") from None
    try:
        login = json.loads(pyaesng.decrypt(sealed, key))
    except pyaesng.InvalidTag:
        raise TokenError("we didn't make this token, or somebody changed it") from None
    if login["expires"] < time.time():
        raise TokenError("this token is too old")
    return str(login["user"])


if __name__ == "__main__":
    key = pyaesng.generate_key()
    token = make_token("dana", key)
    print("cookie:", token)
    print("logged in:", read_token(token, key))

    forged = make_token("admin", pyaesng.generate_key())
    for bad_token in ("hello", forged):
        try:
            read_token(bad_token, key)
        except TokenError as error:
            print("refused:", error)

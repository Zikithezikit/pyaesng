"""The base class of the cipher classes of the new API."""

from typing import NoReturn

from ._checks import Buffer, checked_key
from ._engine import Engine
from ._errors import InvalidTypeError


class Cipher:
    """An object that holds a key."""

    def __init__(self, key: Buffer) -> None:
        self._engine = Engine(checked_key(key))

    def __reduce__(self) -> NoReturn:
        """Refuse to be pickled or copied.

        A pickle would hold the key. A copy of a mode with a state would encrypt other data with the
        same keystream.
        """
        raise InvalidTypeError(
            f"{type(self).__name__} objects hold a key and cannot be copied or pickled. "
            "Make a new one"
        )

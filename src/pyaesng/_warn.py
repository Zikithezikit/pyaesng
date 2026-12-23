"""The warnings for code that uses the names of pyaes."""

import sys
import warnings
from typing import Type

_MESSAGE = (
    "the pyaes names (AES, AESModeOfOperationCBC, Encrypter, ...) keep working in pyaesng, but "
    "they are deprecated. The new names read and write the same data: "
    "https://github.com/Zikithezikit/pyaesng/blob/main/docs/migration.md"
)

_warned = False


class PyaesDeprecationWarning(DeprecationWarning):
    """Something used the names of pyaes. ``docs/migration.md`` has the new ones."""


PyaesDeprecationWarning.__module__ = __package__


def warn_about_pyaes_names() -> None:
    """Give the ``PyaesDeprecationWarning``, once per process."""
    global _warned  # noqa: PLW0603
    if _warned:
        return
    warn_caller(_MESSAGE, PyaesDeprecationWarning)
    # Not before: where a filter makes the warning an error, every use of a pyaes name raises it.
    _warned = True


def warn_caller(message: str, category: Type[Warning]) -> None:
    """Warn at the line outside this package that led here."""
    # warnings.warn can skip the frames of a package by itself only since Python 3.12.
    frame = sys._getframe()  # noqa: SLF001
    stacklevel = 1
    while frame.f_back and frame.f_globals.get("__package__") == __package__:
        frame = frame.f_back
        stacklevel += 1
    warnings.warn(message, category, stacklevel=stacklevel)

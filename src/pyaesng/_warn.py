"""The warnings for code that uses the names of pyaes."""

import sys
import warnings
from typing import Type


def warn_caller(message: str, category: Type[Warning]) -> None:
    """Warn at the line outside this package that led here."""
    # warnings.warn can skip the frames of a package by itself only since Python 3.12.
    frame = sys._getframe()  # noqa: SLF001
    stacklevel = 1
    while frame.f_back and frame.f_globals.get("__package__") == __package__:
        frame = frame.f_back
        stacklevel += 1
    warnings.warn(message, category, stacklevel=stacklevel)

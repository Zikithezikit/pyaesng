from importlib import metadata
from pathlib import Path

import pyaesng


def test_version_is_the_installed_version() -> None:
    assert metadata.version("pyaesng") == pyaesng.__version__


def test_the_package_is_marked_as_typed() -> None:
    assert (Path(pyaesng.__file__).parent / "py.typed").is_file()

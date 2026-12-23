"""The errors of the new API. The pyaes names raise what pyaes raises."""


class AESError(Exception):
    """Base class of every error the new API raises."""


class InvalidTypeError(AESError, TypeError):
    """An argument has the wrong type."""


class InvalidInputError(AESError, ValueError):
    """An argument has the wrong size or value."""


class InvalidKeyError(InvalidInputError):
    """This cannot be an AES key."""


class InvalidTag(AESError):  # noqa: N818 -- the name cryptography has for it
    """The key, the nonce or the associated data is not the right one, or the data was changed."""


# Tracebacks show the name to import, pyaesng.InvalidTag, and not this module.
for _error in (
    AESError,
    InvalidTypeError,
    InvalidInputError,
    InvalidKeyError,
    InvalidTag,
):
    _error.__module__ = __package__

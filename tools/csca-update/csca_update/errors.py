"""The one error type of the tool: something was refused, and the message says why."""


class CscaUpdateError(Exception):
    """A list, a certificate, a setting or a file was refused."""

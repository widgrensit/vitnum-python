class VitnumError(Exception):
    """A send that did not produce a receipt."""


class Unauthorized(VitnumError):
    """The server refused the key (401)."""

    def __str__(self) -> str:
        return "unauthorized"


class EventIdConflict(VitnumError):
    """The event id is already stored for a different event (409)."""

    def __str__(self) -> str:
        return "event id conflict"


class InvalidEvent(VitnumError):
    """The server refused one field of the event (400)."""

    def __init__(self, field: str, code: str) -> None:
        super().__init__(field, code)
        self.field = field
        self.code = code

    def __str__(self) -> str:
        return f"invalid event: {self.field}: {self.code}"


class Refused(VitnumError):
    """Any other answer that retrying cannot change, redirects included.

    `code` is the body's `"error"` string, or `"unknown"`, such as
    `source_closed` for a 409 other than a reused event id.
    """

    def __init__(self, status: int, code: str) -> None:
        super().__init__(status, code)
        self.status = status
        self.code = code

    def __str__(self) -> str:
        return f"refused: {self.status} {self.code}"


class Unavailable(VitnumError):
    """No receipt could be had.

    `reason` is one of `status_429`, `status_502`, `status_503`,
    `status_504`, `timeout`, `connection` (DNS failures included), `tls`,
    `config`, `malformed_receipt`, `key_unavailable` or `source_closed`.
    For a transport failure the original exception is the `__cause__`,
    without its traceback.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason

    def __str__(self) -> str:
        return f"unavailable: {self.reason}"

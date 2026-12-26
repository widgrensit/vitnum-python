"""Client for the Vitnum evidence API."""

from ._client import VERSION, AsyncClient, Client, Receipt
from ._errors import (
    EventIdConflict,
    InvalidEvent,
    Refused,
    Unauthorized,
    Unavailable,
    VitnumError,
)
from ._jcs import canonical, commitment, commitment_of, new_event_id
from ._source import AsyncSource, Source

__version__ = VERSION

__all__ = [
    "AsyncClient",
    "AsyncSource",
    "Client",
    "EventIdConflict",
    "InvalidEvent",
    "Receipt",
    "Refused",
    "Source",
    "Unauthorized",
    "Unavailable",
    "VitnumError",
    "__version__",
    "canonical",
    "commitment",
    "commitment_of",
    "new_event_id",
]

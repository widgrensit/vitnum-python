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

__version__ = VERSION

__all__ = [
    "AsyncClient",
    "Client",
    "EventIdConflict",
    "InvalidEvent",
    "Receipt",
    "Refused",
    "Unauthorized",
    "Unavailable",
    "VitnumError",
    "__version__",
    "canonical",
    "commitment",
    "commitment_of",
    "new_event_id",
]

"""Two-party dead-drop messaging over public Nostr relays.

Also the shared transport core for Binkmaster's reference applications:
Hermes/Mercury (Bitcoin address service) and Janus (SSH transport).
"""

from . import crypto, identity, nip44, protocol
from .client import DeadDropClient
from .relay import RelayPool
from .server import DeadDropServer, echo_handler
from .stream import StreamEndpoint

__all__ = [
    "DeadDropClient",
    "DeadDropServer",
    "RelayPool",
    "StreamEndpoint",
    "crypto",
    "echo_handler",
    "identity",
    "nip44",
    "protocol",
]
__version__ = "0.3.0"

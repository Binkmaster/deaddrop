"""Example custom handler for DeadDropServer.

Run with::

    ./venv/bin/python server.py --handler examples.echo_handler:handle
"""


def handle(payload: str, meta: dict) -> str:
    """Return an uppercase echo plus the request UUID."""
    return f"echo[{meta['uuid']}]: {payload.upper()}"

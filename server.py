#!/usr/bin/env python3
"""DeadDropServer CLI.

Runs the responder daemon. By default it echoes each request payload back;
pass ``--handler mymodule:function`` to plug in your own message handler.

Handler contract::

    def handler(payload: str, meta: dict) -> str | bytes | None

Return None to send no reply. ``meta["uuid"]`` is stable across retries and
is the idempotency key a side-effecting handler should key on.
"""

from deaddrop.cli import main

if __name__ == "__main__":
    main()

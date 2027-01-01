#!/usr/bin/env python3
"""DeadDropServer CLI.

Runs the responder daemon. By default it echoes each request payload back;
pass ``--handler mymodule:function`` to plug in your own message handler.

Handler contract::

    def handler(payload: str, meta: dict) -> str | bytes | None

Return None to send no reply.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib

from deaddrop.server import (
    DEFAULT_CONFIG_FILE,
    DEFAULT_DATA_FILE,
    DEFAULT_ENV_FILE,
    DeadDropServer,
    debug_print,
)


def load_handler(spec: str | None):
    if not spec:
        return None
    module_name, sep, func_name = spec.partition(":")
    if not sep or not module_name or not func_name:
        raise SystemExit("--handler must look like module.path:function")
    module = importlib.import_module(module_name)
    try:
        return getattr(module, func_name)
    except AttributeError:
        raise SystemExit(f"{module_name} has no attribute {func_name}") from None


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="DeadDropServer — dead-drop responder")
    parser.add_argument("--env", default=str(DEFAULT_ENV_FILE))
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_FILE))
    parser.add_argument("--data", default=str(DEFAULT_DATA_FILE))
    parser.add_argument("--handler", default=None, help="module:function handler")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    try:
        server = DeadDropServer(
            env_file=args.env,
            config_file=args.config,
            data_file=args.data,
            handler=load_handler(args.handler),
            debug=False if args.quiet else None,
        )
    except (ValueError, FileNotFoundError) as exc:
        print(f"Error: {exc}")
        raise SystemExit(1)
    try:
        asyncio.run(server.run())
    except KeyboardInterrupt:
        debug_print("Shutting down DeadDropServer")


if __name__ == "__main__":
    main()

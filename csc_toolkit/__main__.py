"""Run with python -m csc_toolkit from the repository root."""

import argparse
import json
import sys

from . import decode, files, flags, handoff, logs, packets, restore
from .core import preview, visible


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m csc_toolkit", description="Local CSC evidence tools.")
    parser.add_argument("--json", action="store_true", help="emit compact JSON")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, module, help_text in (
        ("triage", files, "identify files and inspect selected metadata, ZIP members, or printable text"),
        ("capture", packets, "summarise or look up HTTP exchanges in a saved capture"),
        ("flag", flags, "check an exact flag format and optional evidence pointer"),
        ("logs", logs, "correlate saved JSON Lines by session or request ID"),
        ("decode", decode, "replay explicit encoding transforms and show each step"),
        ("handoff", handoff, "produce a short teammate handoff"),
        ("restore-check", restore, "compare restored bytes and run optional named tests"),
    ):
        command = commands.add_parser(name, help=help_text, description=help_text)
        command.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                             help="emit compact JSON")
        module.register(command)

    args = parser.parse_args(argv)
    try:
        result = args.action(args)
    except (OSError, ValueError) as error:
        message = preview(error, 400)
        if args.json:
            print(json.dumps({"error": message}, separators=(",", ":")))
        else:
            print(visible(f"Error: {message}"), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result.data, separators=(",", ":")))
    else:
        for line in result.lines:
            print(visible(line))
    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main())

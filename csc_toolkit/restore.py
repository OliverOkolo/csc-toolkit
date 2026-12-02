"""Verify restored bytes and optionally run named tests from a trusted checkout."""

import hashlib
import os
import re
import sys
from pathlib import Path

from .core import Result, open_regular, positive_int, run_tool


def fingerprint(path):
    checksum = hashlib.sha256()
    total = 0
    with open_regular(path) as (stream, initial):
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
            total += len(chunk)
        final = os.fstat(stream.fileno())
    if total != initial.st_size or final.st_size != total or initial.st_mtime_ns != final.st_mtime_ns:
        raise ValueError(f"{path}: file changed while hashing")
    return {"file": str(path), "bytes": total, "sha256": checksum.hexdigest()}


def restore_check(args):
    if args.timeout > 120:
        raise ValueError("--timeout must be at most 120 seconds")
    if len(args.unittest) > 8:
        raise ValueError("pass at most eight unittest modules or test names")
    for name in args.unittest:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_][A-Za-z_0-9]*)*", name):
            raise ValueError("--unittest needs a dotted test name in the trusted working directory")
    backup, restored = fingerprint(args.backup), fingerprint(args.restored)
    matches = (backup["bytes"], backup["sha256"]) == (restored["bytes"], restored["sha256"])
    lines = ["Restored bytes match." if matches else "Restored bytes differ."]
    for item in (backup, restored):
        lines.append(f"  {item['sha256']}  {item['bytes']:>10,} bytes  {item['file']}")
    tests = None
    if args.unittest and matches:
        tests = {"names": args.unittest}
        try:
            output = run_tool([sys.executable, "-B", "-m", "unittest", *args.unittest],
                              timeout=args.timeout, output_limit=2048)
        except (ValueError, OSError) as error:
            tests["error"] = str(error)
            lines.append(f"  unittest could not finish: {error}")
        else:
            tests.update(exit_code=output.exit_code, stdout_preview=output.stdout.decode("utf-8", "replace"),
                         stderr_preview=output.stderr.decode("utf-8", "replace"),
                         stdout_truncated=output.truncated)
            lines.append(f"  unittest exit code {output.exit_code}")
            lines.extend(f"    {line}" for line in tests["stderr_preview"].splitlines())
            lines.extend(f"    {line}" for line in tests["stdout_preview"].splitlines())
            if tests["stdout_truncated"]:
                lines.append("    stdout preview clipped")
    elif args.unittest:
        lines.append("  Tests skipped because the byte comparison failed.")
    passed = matches and (tests is None or tests.get("exit_code") == 0)
    return Result({"match": matches, "backup": backup, "restored": restored,
                   "tests": tests, "check_passed": passed}, lines, 0 if passed else 1)


def register(parser):
    parser.add_argument("backup", type=Path, help="known backup file")
    parser.add_argument("restored", type=Path, help="restored working file")
    parser.add_argument("--unittest", action="append", default=[], metavar="NAME",
                        help="run an explicitly named test from the trusted checkout (repeatable)")
    parser.add_argument("--timeout", type=positive_int, default=15, help="test timeout in seconds, 1 to 120 (default 15)")
    parser.set_defaults(action=restore_check)

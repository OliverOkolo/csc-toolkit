"""Check a candidate's exact format and, optionally, its text source."""

import re
from pathlib import Path

from .core import Result, positive_int, preview, read_small


def flag(args):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", args.prefix):
        raise ValueError("--prefix needs 1 to 64 letters, digits, underscores or hyphens")
    if (args.value is None) == (args.file is None):
        raise ValueError("provide one candidate argument or --file")
    if args.line is not None and args.source is None:
        raise ValueError("--line requires --source")
    if args.pointer is not None and args.source is not None:
        raise ValueError("use --pointer or --source")
    if args.pointer is not None and not 1 <= len(args.pointer.strip()) <= 240:
        raise ValueError("--pointer needs 1 to 240 characters")
    candidate = args.value if args.file is None else read_small(args.file, 4096).decode("utf-8")
    if len(candidate) > 4096:
        raise ValueError("candidate exceeds 4096 characters")

    problems = []
    if not candidate.startswith(args.prefix + "{"):
        problems.append("prefix or opening brace does not match exactly")
    if not candidate.endswith("}"):
        problems.append("exact closing brace is required at the end")
    body = candidate[len(args.prefix) + 1:-1]
    if not re.fullmatch(r"[!-~]+", body) or "{" in body or "}" in body:
        problems.append("body must contain printable ASCII with no spaces or braces")
    if any(char.isspace() for char in candidate):
        problems.append("candidate contains whitespace")
    if args.body_case == "lower" and body != body.lower():
        problems.append("body must be lowercase")
    if args.body_case == "upper" and body != body.upper():
        problems.append("body must be uppercase")

    evidence = None
    if args.source is not None:
        lines = read_small(args.source, 1024 * 1024).decode("utf-8").splitlines()
        hits = [number for number, line in enumerate(lines, start=1)
                if candidate and candidate in line and (args.line is None or args.line == number)]
        evidence = {"file": str(args.source), "checked": True, "literal_present": bool(hits),
                    "match_count": len(hits), "lines": hits[:20]}
    elif args.pointer is not None:
        evidence = {"pointer": args.pointer, "checked": False}

    outcome = not problems and (evidence is None or evidence.get("literal_present", True))
    lines = ["Format passes." if not problems else "Format check failed."]
    lines.extend(f"  {problem}" for problem in problems)
    if evidence and evidence["checked"]:
        locations = ", ".join(map(str, evidence["lines"]))
        if locations:
            lines.append(f"Literal present in {args.source} at line(s) {locations}.")
        else:
            lines.append(f"Literal absent from the selected text in {args.source}.")
    elif evidence:
        lines.append(f"Evidence pointer for teammate review: {preview(args.pointer, 240)}")
    return Result({"format_ok": not problems, "errors": problems, "evidence": evidence,
                   "check_passed": outcome}, lines, 0 if outcome else 1)


def register(parser):
    parser.add_argument("value", nargs="?", help="exact candidate, including braces")
    parser.add_argument("--file", type=Path, help="read exact candidate bytes from a UTF-8 file")
    parser.add_argument("--prefix", required=True, help="expected prefix before the braces")
    parser.add_argument("--body-case", choices=("any", "lower", "upper"), default="any")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--source", type=Path, help="find the exact literal in a local UTF-8 source file")
    source.add_argument("--pointer", help="record a field, frame or member for manual review")
    parser.add_argument("--line", type=positive_int, help="check only this source line")
    parser.set_defaults(action=flag)

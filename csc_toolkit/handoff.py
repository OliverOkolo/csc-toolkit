"""Create a three-line handoff and optionally save it to a new local file."""

from pathlib import Path

from .core import Result, visible

NEXT_STEPS = {"verified": "done", "candidate": "verify the evidence", "blocked": "resolve the blocker"}


def handoff(args):
    next_step = args.next_step or NEXT_STEPS[args.status]
    fields = {"task": args.task, "status": args.status, "finding": args.finding,
              "source": args.source, "check": args.check, "next": next_step}
    for key, value in fields.items():
        if not value.strip() or len(value) > 320:
            raise ValueError(f"{key} needs 1 to 320 characters")
    lines = [
        f"{args.task} | {args.status} | {args.finding}",
        f"Evidence: {args.source} | {args.check}",
        f"Next: {next_step}",
    ]
    if args.out:
        with args.out.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write("\n".join(map(visible, lines)) + "\n")
        fields["saved_to"] = str(args.out)
    return Result(fields, lines)


def register(parser):
    parser.add_argument("task", help="task identifier or short title")
    parser.add_argument("--status", choices=("verified", "candidate", "blocked"), required=True)
    parser.add_argument("--finding", required=True, help="answer or best supported finding")
    parser.add_argument("--source", required=True, help="evidence pointer, such as a frame or line")
    parser.add_argument("--check", required=True, help="reproducible check or reason the result is pending")
    parser.add_argument("--next", dest="next_step", help="one next action (defaults to a status-based action)")
    parser.add_argument("--out", type=Path, help="save to a new local file without overwriting")
    parser.set_defaults(action=handoff)

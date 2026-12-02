"""Correlate time-ordered events in saved JSON Lines by stable IDs."""

import json
from datetime import date, datetime
from pathlib import Path

from .core import Result, preview, read_small, row_limit


def timestamp(value, assumed_date=None):
    if not isinstance(value, str):
        raise ValueError("expected a full ISO 8601 timestamp")
    if "T" not in value:
        if not assumed_date or ":" not in value:
            raise ValueError("use an ISO 8601 timestamp or supply --date for times of day")
        value = f"{assumed_date}T{value}"
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("ISO 8601 timestamps need a timezone or Z")
    return parsed


def project(row, number, id_field):
    identity = row.get(id_field)
    if isinstance(identity, bool) or not isinstance(identity, (str, int)) or identity == "":
        return None
    result = {"line": number, "id": identity, "time": row.get("time", row.get("timestamp"))}
    for label, options in (("account", ("account", "user")), ("event", ("event", "action")),
                           ("result", ("result", "status")), ("file", ("file", "object"))):
        for key in options:
            value = row.get(key)
            if isinstance(value, str):
                result[label] = value
                break
    return result


def successful_login(event):
    name = event.get("event", "").casefold()
    return name == "login_success" or (name == "login" and event.get("result", "").casefold() == "success")


def correlate(args):
    if not any((args.account, args.session, args.start, args.end)):
        raise ValueError("give --account, --session, --from or --to to select evidence")
    start = timestamp(args.start, args.date) if args.start else None
    end = timestamp(args.end, args.date) if args.end else None
    if start and end and start > end:
        raise ValueError("--from must be at or before --to")
    content = read_small(args.log, 8 * 1024 * 1024)
    events = []
    for number, line in enumerate(content.split(b"\n"), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("expected an object")
            event = project(row, number, args.id_field)
            if event is None or (args.session is not None and str(event["id"]) != args.session):
                continue
            when = timestamp(event["time"], args.date)
        except (ValueError, RecursionError) as error:
            raise ValueError(f"line {number}: {preview(error)}") from error
        if (start and when < start) or (end and when > end):
            continue
        events.append((when, number, event))
    events.sort(key=lambda item: item[:2])

    seeds = {}
    for when, number, event in events:
        if args.account is not None and event.get("account") != args.account:
            continue
        if args.successful_login and not successful_login(event):
            continue
        seeds.setdefault(event["id"], (when, number))
    matches = [event for when, number, event in events if event["id"] in seeds
               and (not args.successful_login or (when, number) >= seeds[event["id"]])]
    shown = [{key: preview(value) if isinstance(value, str) else value for key, value in event.items()}
             for event in matches[:args.limit]]
    lines = [f"{len(shown)}/{len(matches)} events shown across {len(seeds)} matching IDs"]
    for event in shown:
        action = " ".join(event[key] for key in ("account", "event", "result", "file") if key in event)
        lines.append(f"  line {event['line']}  {event['time']}  {event['id']}  {action}")
    return Result({"log": str(args.log), "id_field": args.id_field, "matched_events": len(matches),
                   "matched_ids": len(seeds), "events": shown}, lines, 0 if matches else 1)


def register(parser):
    parser.add_argument("log", type=Path, metavar="JSONL")
    parser.add_argument("--account", help="seed IDs from this exact account or user")
    parser.add_argument("--session", help="select an exact ID")
    parser.add_argument("--id-field", default="session", help="JSON key for the ID (default session)")
    parser.add_argument("--from", dest="start", help="inclusive ISO 8601 start")
    parser.add_argument("--to", dest="end", help="inclusive ISO 8601 end")
    parser.add_argument("--date", type=date.fromisoformat, help="date to use for timestamps that contain only a time")
    parser.add_argument("--successful-login", action="store_true", help="start each ID at its first matching successful login")
    parser.add_argument("--limit", type=row_limit, default=10, help="maximum displayed events (default 10)")
    parser.set_defaults(action=correlate)

"""Read saved HTTP, DNS, credential, TCP stream, and USB HID packet evidence through TShark."""

from __future__ import annotations

import csv
import io
import os
from pathlib import Path

from .core import Result, executable, inspect_file, positive_int, preview, preview_bytes, row_limit, run_tool

DEFAULT_SCAN = 100_000
FIELDS = ("frame.number", "tcp.stream", "http.request.method", "http.request.uri",
          "http.response.code", "http.request_in")
DNS_FIELDS = ("frame.number", "dns.flags.response", "dns.qry.name", "dns.txt", "dns.a", "dns.cname")
CRED_FIELDS = (
    "frame.number",
    "tcp.stream",
    "http.authorization",
    "http.cookie",
    "ftp.request.command",
    "ftp.request.arg",
    "smtp.auth.username",
    "imap.request",
)
STREAM_FIELDS = ("tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport")
HID_FIELDS = ("frame.number", "usb.capdata", "usbhid.data")

_HID_MAP = {
    **{0x04 + i: (chr(97 + i), chr(65 + i)) for i in range(26)},
    0x1E: ("1", "!"),
    0x1F: ("2", "@"),
    0x20: ("3", "#"),
    0x21: ("4", "$"),
    0x22: ("5", "%"),
    0x23: ("6", "^"),
    0x24: ("7", "&"),
    0x25: ("8", "*"),
    0x26: ("9", "("),
    0x27: ("0", ")"),
    0x2D: ("-", "_"),
    0x2E: ("=", "+"),
    0x2F: ("[", "{"),
    0x30: ("]", "}"),
    0x31: ("\\", "|"),
    0x32: ("#", "~"),
    0x33: (";", ":"),
    0x34: ("'", '"'),
    0x35: ("`", "~"),
    0x36: (",", "<"),
    0x37: (".", ">"),
    0x38: ("/", "?"),
}


def tshark_fields(path, override, display_filter, fields, scan, output_limit):
    tool = executable("tshark", override, "Wireshark/tshark.exe")
    argv = [tool, "-n", "-r", os.path.abspath(path), "-c", str(scan), "-Y", display_filter,
            "-T", "fields", "-E", "quote=d", "-E", "occurrence=f"]
    for field in fields:
        argv.extend(("-e", field))
    output = run_tool(argv, output_limit=output_limit)
    if output.exit_code:
        raise ValueError(f"TShark failed: {preview(output.stderr.decode('utf-8', 'replace').strip(), 240)}")
    return output


def _validate_capture(path: Path) -> None:
    info = inspect_file(path)
    if info["type_hint"] not in ("pcap", "pcapng"):
        raise ValueError("expected a saved PCAP or PCAPNG file")
    if info["size_bytes"] > 512 * 1024 * 1024:
        raise ValueError("capture exceeds the 512 MiB limit")


def _tshark_csv_rows(path, override, display_filter, fields, scan, output_limit=2 * 1024 * 1024):
    output = tshark_fields(path, override, display_filter, fields, scan, output_limit)
    data = output.stdout.rpartition(b"\n")[0] if output.truncated else output.stdout
    rows = csv.reader(io.StringIO(data.decode("utf-8", "replace")), delimiter="\t")
    return rows, output.truncated


def http_records(path, override=None, scan=DEFAULT_SCAN):
    _validate_capture(path)
    try:
        rows, clipped = _tshark_csv_rows(path, override, "http.request || http.response", FIELDS, scan)
        return parse_rows(rows), clipped
    except csv.Error as error:
        raise ValueError(f"TShark fields could not be parsed: {error}") from error


def parse_rows(rows):
    records = []
    for row in rows:
        if len(row) != len(FIELDS):
            continue
        frame, stream, method, uri, status, request_frame = row
        if not frame.isdecimal():
            continue
        record = {"frame": int(frame), "stream": int(stream) if stream.isdecimal() else None}
        if method:
            record.update(method=preview(method, 16), path=preview(uri.partition("?")[0], 512))
        if status.isdecimal():
            record["status"] = int(status)
            if request_frame.isdecimal():
                record["request_frame"] = int(request_frame)
        records.append(record)
    return records


def describe(record):
    source = f"frame {record['frame']}  stream {record['stream']}"
    if "method" in record:
        return f"{source}  {record['method']} {record['path']}"
    request = f"  request frame {record['request_frame']}" if "request_frame" in record else ""
    return f"{source}  HTTP {record.get('status', '?')}{request}"


def body_preview(path, override, frame, scan):
    output = tshark_fields(path, override, f"http.response && frame.number == {frame}",
                           ("http.file_data",), scan, 2052)
    raw = output.stdout.strip().strip(b'"')
    if not raw:
        return None
    try:
        sample = bytes.fromhex(raw[:2048].decode("ascii"))
    except ValueError as error:
        raise ValueError("TShark did not provide a usable response body field") from error
    if not sample:
        return None
    body = preview_bytes(sample, 1024)
    body["sample_bytes"] = body.pop("bytes")
    body["truncated"] = output.truncated or len(raw) > 2048
    body["frame"] = frame
    return body


def _capture_dns(args) -> Result:
    _validate_capture(args.capture)
    rows, clipped = _tshark_csv_rows(args.capture, args.tshark, "dns", DNS_FIELDS, args.scan)
    records = []
    for row in rows:
        if len(row) != len(DNS_FIELDS):
            continue
        frame, is_resp, qname, txt, a_rec, cname = row
        if not frame.isdecimal():
            continue
        item = {
            "frame": int(frame),
            "kind": "response" if is_resp in ("1", "True", "true") else "query",
            "name": preview(qname, 256),
        }
        if a_rec:
            item["a"] = preview(a_rec, 128)
        if cname:
            item["cname"] = preview(cname, 256)
        if txt:
            item["txt"] = preview(txt, 256)
        records.append(item)

    shown = records[:args.limit]
    lines = [f"{len(shown)}/{len(records)} DNS records shown (scan limit {args.scan:,} frames)"]
    for rec in shown:
        answers = " ".join(f"{k}={rec[k]}" for k in ("a", "cname", "txt") if k in rec)
        suffix = f"  {answers}" if answers else ""
        lines.append(f"  frame {rec['frame']}  {rec['kind']:<8}  {rec['name']}{suffix}")
    return Result(
        {"capture": str(args.capture), "mode": "dns", "scan_limit": args.scan,
         "matched_records": len(records), "record_output_truncated": clipped, "records": shown},
        lines,
        0 if records else 1,
    )


def _capture_credentials(args) -> Result:
    _validate_capture(args.capture)
    filt = (
        'http.authorization || http.cookie || '
        'ftp.request.command == "USER" || ftp.request.command == "PASS" || '
        'smtp.auth.username || imap.request'
    )
    rows, clipped = _tshark_csv_rows(args.capture, args.tshark, filt, CRED_FIELDS, args.scan)
    records = []
    for row in rows:
        if len(row) != len(CRED_FIELDS):
            continue
        frame, stream, auth, cookie, ftp_cmd, ftp_arg, smtp_user, imap_req = row
        if not frame.isdecimal():
            continue
        stream_no = int(stream) if stream.isdecimal() else None
        candidates = (
            ("http.authorization", auth),
            ("http.cookie", cookie),
            (f"ftp.{ftp_cmd.lower()}" if ftp_cmd else "ftp", ftp_arg),
            ("smtp.auth.username", smtp_user),
            ("imap.request", imap_req),
        )
        for field_name, val in candidates:
            if val:
                records.append({
                    "frame": int(frame),
                    "stream": stream_no,
                    "field": field_name,
                    "value": preview(val, 200),
                })

    shown = records[:args.limit]
    lines = [f"{len(shown)}/{len(records)} credential/auth records shown (scan limit {args.scan:,} frames)"]
    for rec in shown:
        lines.append(f"  frame {rec['frame']}  stream {rec['stream']}  {rec['field']}  {rec['value']}")
    return Result(
        {"capture": str(args.capture), "mode": "credentials", "scan_limit": args.scan,
         "matched_records": len(records), "record_output_truncated": clipped, "records": shown},
        lines,
        0 if records else 1,
    )


def _capture_streams(args) -> Result:
    _validate_capture(args.capture)
    if args.stream is not None:
        tool = executable("tshark", args.tshark, "Wireshark/tshark.exe")
        argv = [tool, "-n", "-r", os.path.abspath(args.capture), "-q", "-z", f"follow,tcp,raw,{args.stream}"]
        output = run_tool(argv, output_limit=262144)
        if output.exit_code:
            raise ValueError(f"TShark failed: {preview(output.stderr.decode('utf-8', 'replace').strip(), 240)}")
        raw_buf = bytearray()
        for line in output.stdout.decode("utf-8", "replace").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("=") or stripped.startswith("Follow:") or stripped.startswith("Filter:") or stripped.startswith("Node "):
                continue
            if all(ch in "0123456789abcdefABCDEF" for ch in stripped) and len(stripped) % 2 == 0:
                raw_buf.extend(bytes.fromhex(stripped))
                if len(raw_buf) > 4096:
                    break
        if not raw_buf:
            lines = [f"No payload bytes found in TCP stream {args.stream}."]
            return Result({"capture": str(args.capture), "mode": "streams", "stream": args.stream, "payload": None}, lines, 1)
        payload = preview_bytes(bytes(raw_buf[:1024]), 1024)
        payload["sample_bytes"] = payload.pop("bytes")
        payload["truncated"] = payload["truncated"] or len(raw_buf) > 1024 or output.truncated
        lines = [
            f"TCP stream {args.stream} ({payload['sample_bytes']} bytes, {payload['encoding']}"
            + (", clipped)" if payload["truncated"] else ")"),
            f"  {payload['preview']}",
        ]
        return Result({"capture": str(args.capture), "mode": "streams", "stream": args.stream, "payload": payload}, lines, 0)

    rows, clipped = _tshark_csv_rows(args.capture, args.tshark, "tcp", STREAM_FIELDS, args.scan)
    streams: dict[int, dict] = {}
    for row in rows:
        if len(row) != len(STREAM_FIELDS):
            continue
        stream_s, ip_src, sport, ip_dst, dport = row
        if not stream_s.isdecimal():
            continue
        sid = int(stream_s)
        entry = streams.get(sid)
        if entry is None:
            streams[sid] = {
                "stream": sid,
                "src": f"{ip_src}:{sport}" if ip_src else sport,
                "dst": f"{ip_dst}:{dport}" if ip_dst else dport,
                "packets": 1,
            }
        else:
            entry["packets"] += 1

    ordered = [streams[k] for k in sorted(streams)]
    shown = ordered[:args.limit]
    lines = [f"{len(shown)}/{len(ordered)} TCP streams shown (scan limit {args.scan:,} frames)"]
    for s in shown:
        lines.append(f"  stream {s['stream']:<4}  {s['packets']:>5} pkts  {s['src']} <-> {s['dst']}")
    return Result(
        {"capture": str(args.capture), "mode": "streams", "scan_limit": args.scan,
         "matched_streams": len(ordered), "record_output_truncated": clipped, "streams": shown},
        lines,
        0 if ordered else 1,
    )


def decode_usb_hid_reports(hex_lines) -> dict:
    """Decode 8-byte USB HID boot keyboard reports into raw keys and text."""
    text_buf: list[str] = []
    raw_keys: list[str] = []
    prev_pressed: set[int] = set()
    caps_lock = False
    reports = 0

    for line in hex_lines:
        cleaned = "".join(ch for ch in line.strip() if ch in "0123456789abcdefABCDEF")
        if len(cleaned) < 16:
            continue
        raw = bytes.fromhex(cleaned[:16])
        reports += 1
        modifier = raw[0]
        shift = bool(modifier & 0x22)
        keys = [code for code in raw[2:8] if code > 3]
        curr_pressed = set(keys)

        for code in keys:
            if code in prev_pressed:
                continue
            if code == 0x39:
                caps_lock = not caps_lock
                raw_keys.append("<CAPS>")
            elif code == 0x2A:
                raw_keys.append("<BS>")
                if text_buf:
                    text_buf.pop()
            elif code == 0x28:
                raw_keys.append("<ENTER>")
                text_buf.append("\n")
            elif code == 0x2B:
                raw_keys.append("<TAB>")
                text_buf.append("\t")
            elif code == 0x2C:
                raw_keys.append(" ")
                text_buf.append(" ")
            elif code in _HID_MAP:
                normal, shifted = _HID_MAP[code]
                if 0x04 <= code <= 0x1D:
                    ch = shifted if (shift ^ caps_lock) else normal
                else:
                    ch = shifted if shift else normal
                raw_keys.append(ch)
                text_buf.append(ch)

        prev_pressed = curr_pressed

    return {
        "reports": reports,
        "text": "".join(text_buf),
        "raw_keys": "".join(raw_keys),
    }


def _capture_usb_hid(args) -> Result:
    _validate_capture(args.capture)
    rows, clipped = _tshark_csv_rows(args.capture, args.tshark, "usb.capdata || usbhid.data", HID_FIELDS, args.scan)
    hex_lines = []
    for row in rows:
        if len(row) != len(HID_FIELDS):
            continue
        _frame, capdata, hiddata = row
        payload = hiddata or capdata
        if payload:
            hex_lines.append(payload)
    decoded = decode_usb_hid_reports(hex_lines)
    lines = [
        f"USB HID reports: {decoded['reports']} (scan limit {args.scan:,} frames)",
        f"  Text      {preview(decoded['text'], 300)}",
        f"  Raw keys  {preview(decoded['raw_keys'], 300)}",
    ]
    return Result(
        {"capture": str(args.capture), "mode": "usb-hid", "scan_limit": args.scan,
         "record_output_truncated": clipped, **decoded},
        lines,
        0 if decoded["reports"] > 0 else 1,
    )


def capture(args):
    if args.scan > 1_000_000:
        raise ValueError("--scan must be at most 1000000 frames")
    if args.mode != "http" and any((args.path is not None, args.frame is not None, args.body)):
        raise ValueError("--path, --frame and --body apply only to --mode http")
    if args.stream is not None:
        if args.mode != "streams":
            raise ValueError("--stream applies only to --mode streams")
        if args.stream < 0:
            raise ValueError("--stream must be 0 or greater")

    if args.mode == "dns":
        return _capture_dns(args)
    if args.mode == "credentials":
        return _capture_credentials(args)
    if args.mode == "streams":
        return _capture_streams(args)
    if args.mode == "usb-hid":
        return _capture_usb_hid(args)

    if args.body and args.frame is None:
        raise ValueError("--body uses --frame with a specific response frame")
    if args.path and len(args.path) > 512:
        raise ValueError("--path must be at most 512 characters")
    records, clipped = http_records(args.capture, args.tshark, args.scan)
    matches = records
    if args.frame is not None:
        selected = [row for row in records if row["frame"] == args.frame]
        request_numbers = {row.get("request_frame", row["frame"]) for row in selected}
        matches = [row for row in records if row.get("request_frame", row["frame"]) in request_numbers]
    elif args.path is not None:
        request_numbers = {row["frame"] for row in records if row.get("path") == args.path}
        matches = [row for row in records if row.get("request_frame", row["frame"]) in request_numbers]
    shown = matches[:args.limit]
    data = {"capture": str(args.capture), "scan_limit": args.scan, "matched_records": len(matches),
            "record_output_truncated": clipped, "records": shown}
    lines = [f"{len(shown)}/{len(matches)} HTTP records shown (scan limit {args.scan:,} frames)"]
    if clipped:
        lines.append("  TShark output reached the read limit. The results are partial.")
    lines.extend(f"  {describe(record)}" for record in shown)
    if args.body:
        response = next((row for row in matches if row["frame"] == args.frame and "status" in row), None)
        if response is None:
            lines.append("  Select the response frame number to read its body.")
            return Result(data, lines, 1)
        data["body"] = body_preview(args.capture, args.tshark, args.frame, args.scan)
        if data["body"] is None:
            lines.append("  No HTTP response body field was available for this frame.")
            return Result(data, lines, 1)
        body = data["body"]
        suffix = " (clipped)" if body["truncated"] else ""
        lines.append(f"  Body from frame {body['frame']} ({body['sample_bytes']} bytes, {body['encoding']}){suffix}")
        lines.append(f"  {body['preview']}")
    return Result(data, lines, 0 if matches else 1)


def register(parser):
    parser.add_argument("capture", type=Path, metavar="PCAP")
    parser.add_argument("--mode", choices=("http", "dns", "credentials", "streams", "usb-hid"),
                        default="http", help="capture inspection mode (default http)")
    selector = parser.add_mutually_exclusive_group()
    selector.add_argument("--path", help="match an HTTP request path (omit the query)")
    selector.add_argument("--frame", type=positive_int, help="match a request or response frame number")
    parser.add_argument("--body", action="store_true", help="show up to 1024 bytes from the selected response frame")
    parser.add_argument("--stream", type=int, help="read bounded payload bytes for a TCP stream (--mode streams)")
    parser.add_argument("--scan", type=positive_int, default=DEFAULT_SCAN, help="input frame limit (default 100000)")
    parser.add_argument("--limit", type=row_limit, default=10, help="maximum displayed records (default 10)")
    parser.add_argument("--tshark", type=Path, help="path to TShark")
    parser.set_defaults(action=capture)

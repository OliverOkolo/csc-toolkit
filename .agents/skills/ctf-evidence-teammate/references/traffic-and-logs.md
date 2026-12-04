# Saved traffic, logs and SQLite

Select the record that answers the question before reading payload or message text. Preserve the source filename and stable identifiers through every projection.

## Saved packets

Use `-n` to disable name resolution and `-r` to read the supplied capture. Prefer `csc-toolkit capture` for bounded views:
- **HTTP:** `csc-toolkit capture "$pcap" --mode http [--path /note | --frame N --body]`
- **DNS:** `csc-toolkit capture "$pcap" --mode dns` (extracts query/response names, `A`, `CNAME`, and `TXT` records)
- **Credentials / auth:** `csc-toolkit capture "$pcap" --mode credentials` (HTTP `Authorization`/`Cookie`, FTP `USER`/`PASS`, SMTP/IMAP auth)
- **TCP streams:** `csc-toolkit capture "$pcap" --mode streams [--stream N]` (lists distinct streams or previews up to 1,024 payload bytes)
- **USB HID keyboard:** `csc-toolkit capture "$pcap" --mode usb-hid` (deduplicates held keys, applies Shift/CapsLock/Backspace)

```bash
tshark -n -r "$pcap" -Y 'http.request || http.response' -T fields \
  -e frame.number -e tcp.stream -e http.request.method \
  -e http.response.code -e http.request_in | head -n 20
```

Use the response's `http.request_in` frame reference when present. Within a stream, more than one request can match the same server. If the question needs a full body, open the relevant exchange in Wireshark or use `tshark -n -q -r "$pcap" -z "follow,tcp,ascii,$stream"`. Keep full streams in scratch space or the GUI and return only the answering field. If the capture shows encrypted traffic, report what its visible metadata establishes and keep the body unknown. [Wireshark stream following](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvFollowStreamSection.html)

## Logs

Confirm the format, field names and clock. For JSON lines, project the smallest useful fields (`csc-toolkit logs "$log" --account sam --successful-login`). Find the relevant successful event, then join on a stable request or session ID. Confirm ordering and preserve the original timestamp and timezone. An account name or IP alone may join unrelated events.

```bash
jq -c --arg session "$session" \
  'select(.session == $session) | {time,event,result,file}' "$log" | head -n 20
```

## SQLite

Start with the schema and named columns using read-only mode:
- **Schema & row counts:** `csc-toolkit sqlite "$db"`
- **Table preview:** `csc-toolkit sqlite "$db" --table TABLE --limit 10`
- **Cross-table search:** `csc-toolkit sqlite "$db" --find NEEDLE --limit 10`

Or use the SQLite CLI directly (`sqlite3 -safe -readonly "$db"`). If the supplied snapshot includes a WAL and SHM, keep the set together and work on a copy if the reader needs scratch writes. Include the table, row ID and filter in the handoff. Reject a confident conclusion based only on clipped output. [SQLite CLI](https://sqlite.org/cli.html), [SQLite WAL](https://sqlite.org/wal.html)

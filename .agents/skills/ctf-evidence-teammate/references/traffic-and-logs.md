# Saved traffic, logs and SQLite

Select the record that answers the question before reading payload or message text. Preserve the source filename and stable identifiers through every projection.

## Saved packets

Use `-n` to disable name resolution and `-r` to read the supplied capture. For HTTP/1.x, start with frame, stream and response metadata. Add request paths only if needed. Paths and payloads may contain sensitive values. [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html)

```bash
tshark -n -r "$pcap" -Y 'http.request || http.response' -T fields \
  -e frame.number -e tcp.stream -e http.request.method \
  -e http.response.code -e http.request_in | head -n 20
```

Use the response's `http.request_in` frame reference when present. Within a stream, more than one request can match the same server. If the question needs a body, open the relevant exchange in Wireshark or use `tshark -n -q -r "$pcap" -z "follow,tcp,ascii,$stream"` after replacing `stream` with the observed integer. Keep full streams in scratch space or the GUI and return only the answering field. Wireshark follow views have separate directions. If the capture shows encrypted traffic, report what its visible metadata establishes and keep the body unknown. [Wireshark stream following](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvFollowStreamSection.html)

## Logs

Confirm the format, field names and clock. For JSON lines, project the smallest useful fields. Find the relevant successful event, then join on a stable request or session ID. Confirm ordering and preserve the original timestamp and timezone. An account name or IP alone may join unrelated events.

```bash
jq -c --arg session "$session" \
  'select(.session == $session) | {time,event,result,file}' "$log" | head -n 20
```

Use explicit field names from the evidence. If records are missing or there are multiple viable matches, state that before attributing the event. [jq manual](https://jqlang.org/manual/), [NIST forensic guidance](https://www.nist.gov/publications/guide-integrating-forensic-techniques-incident-response)

## SQLite

Start with the schema and named columns. Use the CLI's read-only and safe modes with a maintained version. If the supplied snapshot includes a WAL and SHM, keep the set together and work on a copy if the reader needs scratch writes. Save a query that another teammate can rerun. [SQLite CLI](https://sqlite.org/cli.html), [SQLite WAL](https://sqlite.org/wal.html)

```bash
sqlite3 -safe -readonly "$db" \
  "SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name LIMIT 12;"
```

Use an explicit `ORDER BY` before limiting query rows when order matters. Include the table, row ID and filter in the handoff. Reject a confident conclusion based only on clipped output.

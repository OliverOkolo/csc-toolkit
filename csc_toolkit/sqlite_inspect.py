"""Read-only SQLite schema, table preview, and cross-table substring search."""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from .core import Result, open_regular, preview, preview_bytes, row_limit

DB_SIZE_LIMIT = 256 * 1024 * 1024
COUNT_CAP = 100_000
SEARCH_ROW_CAP = 20_000
MAX_PROGRESS_TICKS = 200
_ALLOWED_ACTIONS = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _stat_key(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _wal_stat(path: Path):
    try:
        return _stat_key(path.lstat())
    except FileNotFoundError:
        return None


def _stage_file(stream, target: Path, expected_size: int) -> None:
    remaining = expected_size
    with target.open("xb") as output:
        while remaining:
            chunk = stream.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise ValueError("SQLite evidence changed while creating a scratch snapshot")
            output.write(chunk)
            remaining -= len(chunk)


@contextmanager
def _database_path(path: Path):
    with open_regular(path) as (stream, info):
        header = stream.read(20)
        if len(header) != 20 or not header.startswith(b"SQLite format 3\x00"):
            raise ValueError("expected a valid SQLite 3 database file")
        if info.st_size > DB_SIZE_LIMIT:
            raise ValueError(f"database exceeds the {DB_SIZE_LIMIT // (1024 * 1024)} MiB limit")
        if 2 not in header[18:20]:
            yield path
            return

        # Opening a WAL database can create or update sidecars even with mode=ro.
        wal = path.with_name(f"{path.name}-wal")
        wal_before = _wal_stat(wal)
        with TemporaryDirectory(prefix="csc-sqlite-") as directory:
            staged = Path(directory) / "evidence.sqlite"
            stream.seek(0)
            _stage_file(stream, staged, info.st_size)
            if wal_before is not None:
                with open_regular(wal) as (wal_stream, wal_info):
                    if wal_info.st_size > DB_SIZE_LIMIT:
                        raise ValueError(f"WAL exceeds the {DB_SIZE_LIMIT // (1024 * 1024)} MiB limit")
                    _stage_file(wal_stream, staged.with_suffix(".sqlite-wal"), wal_info.st_size)
            if _stat_key(path.lstat()) != _stat_key(info) or _wal_stat(wal) != wal_before:
                raise ValueError("SQLite evidence changed while creating a scratch snapshot")
            yield staged


def _open_readonly(path: Path) -> sqlite3.Connection:
    uri = Path(os.path.abspath(path)).as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    ticks = [0]

    def authorizer(action, _arg1, _arg2, _db_name, _trigger):
        return sqlite3.SQLITE_OK if action in _ALLOWED_ACTIONS else sqlite3.SQLITE_DENY

    def progress():
        ticks[0] += 1
        return 1 if ticks[0] > MAX_PROGRESS_TICKS else 0

    conn.set_authorizer(authorizer)
    conn.set_progress_handler(progress, 1000)
    return conn


def _cell_value(value):
    if value is None or isinstance(value, (int, float)):
        return value
    if isinstance(value, bytes):
        info = preview_bytes(value, 80)
        return f"<{info['bytes']}B {info['encoding']}: {info['preview']}>"
    return preview(str(value), 160)


def _cell_search_text(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return value.decode("latin-1", "replace")
    return str(value)


def _list_objects(conn: sqlite3.Connection) -> list[tuple[str, str]]:
    rows = conn.execute(
        "SELECT name, type FROM sqlite_schema "
        "WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' "
        "ORDER BY name LIMIT 100"
    ).fetchall()
    return [(str(name), str(kind)) for name, kind in rows]


def inspect_sqlite(args) -> Result:
    if args.find is not None and not 1 <= len(args.find) <= 200:
        raise ValueError("--find needs 1 to 200 characters")

    try:
        with _database_path(args.db) as path, closing(_open_readonly(path)) as conn:
            return _query(args, conn)
    except sqlite3.Error as error:
        raise ValueError(f"SQLite query failed: {preview(error, 240)}") from error


def _query(args, conn) -> Result:
    objects = _list_objects(conn)
    object_map = dict(objects)

    if args.table is not None:
        if args.table not in object_map:
            raise ValueError(f"table or view not found: {preview(args.table, 80)}")
        cur = conn.execute(f"SELECT * FROM {_quote_ident(args.table)} LIMIT ?", (args.limit,))
        columns = [desc[0] for desc in (cur.description or ())]
        raw_rows = cur.fetchall()
        rows = [{col: _cell_value(val) for col, val in zip(columns, r)} for r in raw_rows]
        lines = [f"Table {args.table} ({len(rows)} row(s) shown, columns: {', '.join(columns)})"]
        for idx, row in enumerate(rows, start=1):
            summary = " | ".join(f"{k}={v}" for k, v in row.items())
            lines.append(f"  {idx}. {preview(summary, 200)}")
        return Result(
            {"database": str(args.db), "mode": "table", "table": args.table,
             "columns": columns, "rows": rows},
            lines,
            0 if rows else 1,
        )

    if args.find is not None:
        needle_cf = args.find.casefold()
        hits = []
        for name, _kind in objects:
            cur = conn.execute(f"SELECT * FROM {_quote_ident(name)} LIMIT ?", (SEARCH_ROW_CAP,))
            columns = [desc[0] for desc in (cur.description or ())]
            for row_idx, row in enumerate(cur, start=1):
                for col, val in zip(columns, row):
                    text = _cell_search_text(val)
                    if text is not None and needle_cf in text.casefold():
                        hits.append({
                            "table": name,
                            "row_index": row_idx,
                            "column": col,
                            "preview": preview(text, 160),
                        })
                        if len(hits) >= args.limit:
                            break
                if len(hits) >= args.limit:
                    break
            if len(hits) >= args.limit:
                break
        lines = [f"{len(hits)} match(es) for {args.find!r} in {args.db}"]
        for hit in hits:
            lines.append(
                f"  {hit['table']}[{hit['row_index']}].{hit['column']}  {hit['preview']}"
            )
        return Result(
            {"database": str(args.db), "mode": "find", "query": args.find, "hits": hits},
            lines,
            0 if hits else 1,
        )

    tables = []
    for name, kind in objects[:args.limit]:
        col_cur = conn.execute(f"SELECT * FROM {_quote_ident(name)} LIMIT 0")
        columns = [desc[0] for desc in (col_cur.description or ())]
        (count,) = conn.execute(
            f"SELECT COUNT(*) FROM (SELECT 1 FROM {_quote_ident(name)} LIMIT {COUNT_CAP + 1})"
        ).fetchone()
        tables.append({
            "name": name,
            "type": kind,
            "columns": columns,
            "row_count": min(count, COUNT_CAP),
            "row_count_capped": count > COUNT_CAP,
        })
    lines = [f"{len(tables)}/{len(objects)} SQLite table(s)/view(s) shown in {args.db}"]
    for tbl in tables:
        plus = "+" if tbl["row_count_capped"] else ""
        lines.append(
            f"  {tbl['name']} ({tbl['type']}, {tbl['row_count']}{plus} rows): {', '.join(tbl['columns'])}"
        )
    return Result(
        {"database": str(args.db), "mode": "schema", "total_objects": len(objects), "tables": tables},
        lines,
        0 if tables else 1,
    )


def register(parser):
    parser.add_argument("db", type=Path, metavar="SQLITE_DB")
    selector = parser.add_mutually_exclusive_group()
    selector.add_argument("--table", metavar="NAME", help="preview rows from a named table or view")
    selector.add_argument("--find", metavar="TEXT", help="search all tables for a substring")
    parser.add_argument("--limit", type=row_limit, default=10, help="maximum rows, tables, or hits (default 10)")
    parser.set_defaults(action=inspect_sqlite)

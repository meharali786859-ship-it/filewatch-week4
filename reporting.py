"""
FileWatch Reporting, Log Parsing & SQLite Event Store (Week 4)
==============================================================
Parses structured ``filewatch.log`` entries into typed event records and
pandas DataFrames, persists/queries them in SQLite (stretch goal), and
generates self-contained HTML and Markdown integrity reports.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime
import hashlib
import html
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterable, Sequence

import pandas as pd

DEFAULT_DB_FILE = Path("filewatch_events.db")
DEFAULT_REPORTS_DIR = Path("reports")
DEFAULT_SAMPLE_LOG = Path("sample_filewatch.log")

CHANGE_EVENT_TYPES: tuple[str, ...] = ("ADDED", "MODIFIED", "DELETED")
ERROR_EVENT_TYPES: tuple[str, ...] = (
    "BASELINE_TAMPERED",
    "PERMISSION_ERROR",
    "DISAPPEARED",
    "SCAN_ERROR",
    "FOLDER_SCAN_ERROR",
)
SECURITY_EVENT_TYPES: tuple[str, ...] = CHANGE_EVENT_TYPES + ERROR_EVENT_TYPES
SYSTEM_EVENT_TYPES: tuple[str, ...] = ("START", "STOP")
ALL_EVENT_TYPES: tuple[str, ...] = SECURITY_EVENT_TYPES + SYSTEM_EVENT_TYPES

EVENT_COLUMNS: tuple[str, ...] = (
    "timestamp",
    "level",
    "event_type",
    "path",
    "old_hash",
    "new_hash",
    "details",
    "raw",
)

# Matches: 2026-12-18 18:52:10 | WARNING  | MODIFIED | config/settings.ini | old=... | new=...
LOG_LINE_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s*\|\s*"
    r"(?P<level>[A-Z]+)\s*\|\s*(?P<message>.+)$"
)

# Shared security limitations & mitigations used across reports and dashboard.
LIMITATIONS_AND_MITIGATIONS: tuple[tuple[str, str], ...] = (
    (
        "Attacker edits or replaces the baseline (baseline.json)",
        "Sign baselines with HMAC-SHA256 using an off-host key, store a read-only/WORM copy "
        "outside the monitored host, and alert immediately on signature mismatch.",
    ),
    (
        "Local HMAC key or log file tampering (filewatch.key, filewatch.log)",
        "Keep signing keys in a secrets manager/KMS or separate server, restrict ACLs, and "
        "stream logs/events to a centralized append-only SIEM or remote syslog collector.",
    ),
    (
        "Polling blind spots (fast edit-and-revert between scans)",
        "Prefer event-driven --watchdog mode for lower latency and pair with OS-level audit "
        "frameworks (Linux auditd, Windows Sysmon/ETW) or kernel-level FIM agents.",
    ),
    (
        "Detection only (cannot block changes or identify the actor)",
        "Combine FileWatch with least-privilege file permissions, EDR, OS audit logs for "
        "user/process attribution, and tested offline backups for recovery.",
    ),
    (
        "Alert fatigue and ignore-rule abuse",
        "Tune fnmatch patterns carefully, monitor filewatch.config.json itself for changes, "
        "and group/prioritize alerts for high-value paths (configs, keys, executables).",
    ),
    (
        "Unauthenticated local dashboard or stopped monitor process",
        "Bind the Streamlit dashboard to 127.0.0.1, place any remote access behind TLS and "
        "authentication, and run the watcher as a supervised service with heartbeat alerts.",
    ),
)


@dataclass(frozen=True)
class LogEvent:
    """Single parsed record from ``filewatch.log`` or SQLite storage."""

    timestamp: str
    level: str
    event_type: str
    path: str = ""
    old_hash: str = ""
    new_hash: str = ""
    details: str = ""
    raw: str = ""

    def fingerprint(self) -> str:
        """Return a deterministic SHA-256 fingerprint for idempotent DB inserts."""
        payload = "\x1f".join(
            (
                self.timestamp,
                self.level,
                self.event_type,
                self.path,
                self.old_hash,
                self.new_hash,
                self.details,
                self.raw,
            )
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, str]:
        """Return a plain dictionary matching ``EVENT_COLUMNS``."""
        return {
            "timestamp": self.timestamp,
            "level": self.level,
            "event_type": self.event_type,
            "path": self.path,
            "old_hash": self.old_hash,
            "new_hash": self.new_hash,
            "details": self.details,
            "raw": self.raw,
        }


def _parse_kv_fields(parts: Sequence[str]) -> dict[str, str]:
    """Extract simple ``key=value`` segments from split log fields."""
    fields: dict[str, str] = {}
    for part in parts:
        if "=" in part:
            key, value = part.split("=", 1)
            fields[key.strip()] = value.strip()
    return fields


def parse_log_line(line: str) -> LogEvent | None:
    """
    Parse one structured ``filewatch.log`` line into a ``LogEvent``.

    Returns ``None`` for blank or malformed lines so callers stay resilient.
    """
    raw = line.strip()
    if not raw:
        return None

    match = LOG_LINE_RE.match(raw)
    if not match:
        return None

    timestamp = match.group("timestamp")
    level = match.group("level").strip().upper()
    message = match.group("message").strip()
    parts = [segment.strip() for segment in message.split("|")]
    event_type = parts[0].upper() if parts else "UNKNOWN"
    rest = parts[1:]

    path = ""
    old_hash = ""
    new_hash = ""
    details = ""

    if event_type == "ADDED":
        path = rest[0] if rest else ""
        kv = _parse_kv_fields(rest[1:])
        new_hash = kv.get("sha256", "")
        details = f"sha256={new_hash[:16]}" if new_hash else " | ".join(rest[1:])
    elif event_type == "MODIFIED":
        path = rest[0] if rest else ""
        kv = _parse_kv_fields(rest[1:])
        old_hash = kv.get("old", "")
        new_hash = kv.get("new", "")
        if old_hash or new_hash:
            details = f"{old_hash[:16]} -> {new_hash[:16]}"
        else:
            details = " | ".join(rest[1:])
    elif event_type == "DELETED":
        path = rest[0] if rest else ""
        details = " | ".join(rest[1:]) if len(rest) > 1 else "File removed"
    elif event_type in ("PERMISSION_ERROR", "DISAPPEARED", "SCAN_ERROR", "FOLDER_SCAN_ERROR"):
        path = rest[0] if rest else ""
        details = " | ".join(rest[1:])
    elif event_type == "BASELINE_TAMPERED":
        details = " | ".join(rest)
    elif event_type in ("START", "STOP"):
        details = " | ".join(rest)
    else:
        details = " | ".join(rest)

    return LogEvent(
        timestamp=timestamp,
        level=level,
        event_type=event_type,
        path=path,
        old_hash=old_hash,
        new_hash=new_hash,
        details=details,
        raw=raw,
    )


def parse_log_text(text: str) -> list[LogEvent]:
    """Parse structured log text into a list of ``LogEvent`` objects."""
    events: list[LogEvent] = []
    for line in text.splitlines():
        parsed = parse_log_line(line)
        if parsed is not None:
            events.append(parsed)
    return events


def parse_log_file(log_path: str | Path) -> list[LogEvent]:
    """Read and parse ``log_path``, returning an empty list if missing."""
    target = Path(log_path)
    if not target.is_file():
        return []
    return parse_log_text(target.read_text(encoding="utf-8", errors="replace"))


def empty_events_dataframe() -> pd.DataFrame:
    """Return an empty DataFrame with the canonical FileWatch event schema."""
    return pd.DataFrame(
        {
            "timestamp": pd.Series(dtype="datetime64[ns]"),
            "level": pd.Series(dtype="str"),
            "event_type": pd.Series(dtype="str"),
            "path": pd.Series(dtype="str"),
            "old_hash": pd.Series(dtype="str"),
            "new_hash": pd.Series(dtype="str"),
            "details": pd.Series(dtype="str"),
            "raw": pd.Series(dtype="str"),
        }
    )


def events_to_dataframe(events: Iterable[LogEvent]) -> pd.DataFrame:
    """Convert an iterable of ``LogEvent`` items into a sorted pandas DataFrame."""
    rows = [event.to_dict() for event in events]
    if not rows:
        return empty_events_dataframe()

    df = pd.DataFrame(rows, columns=EVENT_COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"], format="%Y-%m-%d %H:%M:%S", errors="coerce")
    df = df.dropna(subset=["timestamp"]).copy()
    if df.empty:
        return empty_events_dataframe()

    for col in EVENT_COLUMNS[1:]:
        df[col] = df[col].fillna("").astype(str)

    df = df.sort_values("timestamp", ascending=True, kind="stable").reset_index(drop=True)
    return df


def load_log_dataframe(log_path: str | Path) -> pd.DataFrame:
    """Parse ``log_path`` directly into a canonical pandas DataFrame."""
    return events_to_dataframe(parse_log_file(log_path))


# ---------------------------------------------------------------------------
# SQLite Event Store (Stretch Goal)
# ---------------------------------------------------------------------------


def init_db(db_path: str | Path = DEFAULT_DB_FILE) -> Path:
    """Create the SQLite events table and indexes if they do not yet exist."""
    target = Path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(target) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                level TEXT NOT NULL,
                event_type TEXT NOT NULL,
                path TEXT NOT NULL DEFAULT '',
                old_hash TEXT NOT NULL DEFAULT '',
                new_hash TEXT NOT NULL DEFAULT '',
                details TEXT NOT NULL DEFAULT '',
                raw TEXT NOT NULL DEFAULT '',
                fingerprint TEXT NOT NULL UNIQUE
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type)"
        )
        conn.commit()
    return target


def record_events(
    db_path: str | Path,
    events: Iterable[LogEvent],
) -> int:
    """Insert events into SQLite using parameterized queries and return inserted count."""
    target = init_db(db_path)
    payload = [
        (
            ev.timestamp,
            ev.level,
            ev.event_type,
            ev.path,
            ev.old_hash,
            ev.new_hash,
            ev.details,
            ev.raw,
            ev.fingerprint(),
        )
        for ev in events
    ]
    if not payload:
        return 0

    with sqlite3.connect(target) as conn:
        before = conn.total_changes
        conn.executemany(
            """
            INSERT OR IGNORE INTO events (
                timestamp, level, event_type, path, old_hash, new_hash,
                details, raw, fingerprint
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            payload,
        )
        conn.commit()
        return conn.total_changes - before


def record_event(
    db_path: str | Path,
    *,
    event_type: str,
    level: str = "WARNING",
    path: str = "",
    old_hash: str = "",
    new_hash: str = "",
    details: str = "",
    timestamp: str | None = None,
    raw: str = "",
) -> bool:
    """Persist a single event in SQLite; returns True if newly inserted."""
    ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    level_norm = level.upper()
    type_norm = event_type.upper()
    raw_line = raw or " | ".join(
        part for part in (ts, f"{level_norm:<8}", type_norm, path, details) if part
    )
    event = LogEvent(
        timestamp=ts,
        level=level_norm,
        event_type=type_norm,
        path=path,
        old_hash=old_hash,
        new_hash=new_hash,
        details=details,
        raw=raw_line,
    )
    return record_events(db_path, (event,)) > 0


def sync_log_to_db(
    log_path: str | Path,
    db_path: str | Path = DEFAULT_DB_FILE,
) -> tuple[int, int]:
    """
    Parse ``log_path`` and import new events into SQLite idempotently.

    Returns ``(parsed_count, newly_inserted_count)``.
    """
    init_db(db_path)
    events = parse_log_file(log_path)
    inserted = record_events(db_path, events)
    return len(events), inserted


def query_events_dataframe(
    db_path: str | Path = DEFAULT_DB_FILE,
    *,
    start_date: date | str | None = None,
    end_date: date | str | None = None,
    event_types: Sequence[str] | None = None,
    search: str | None = None,
    include_system: bool = True,
) -> pd.DataFrame:
    """Query events from SQLite with safe parameterized filtering."""
    target = Path(db_path)
    if not target.is_file():
        return empty_events_dataframe()

    clauses: list[str] = []
    params: list[Any] = []

    if start_date is not None:
        start_str = start_date.isoformat() if isinstance(start_date, date) else str(start_date)
        if len(start_str) == 10:
            start_str = f"{start_str} 00:00:00"
        clauses.append("timestamp >= ?")
        params.append(start_str)

    if end_date is not None:
        end_str = end_date.isoformat() if isinstance(end_date, date) else str(end_date)
        if len(end_str) == 10:
            end_str = f"{end_str} 23:59:59"
        clauses.append("timestamp <= ?")
        params.append(end_str)

    if event_types is not None:
        normalized_types = [t.upper() for t in event_types if t]
        if not normalized_types:
            return empty_events_dataframe()
        placeholders = ",".join("?" for _ in normalized_types)
        clauses.append(f"event_type IN ({placeholders})")
        params.extend(normalized_types)

    if not include_system:
        placeholders = ",".join("?" for _ in SYSTEM_EVENT_TYPES)
        clauses.append(f"event_type NOT IN ({placeholders})")
        params.extend(SYSTEM_EVENT_TYPES)

    if search and search.strip():
        like = f"%{search.strip()}%"
        clauses.append("(path LIKE ? OR details LIKE ? OR raw LIKE ?)")
        params.extend([like, like, like])

    sql = (
        "SELECT timestamp, level, event_type, path, old_hash, new_hash, details, raw "
        "FROM events"
    )
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY timestamp ASC, id ASC"

    with sqlite3.connect(target) as conn:
        rows = conn.execute(sql, params).fetchall()

    events = [LogEvent(*row) for row in rows]
    return events_to_dataframe(events)


# ---------------------------------------------------------------------------
# Filtering & Aggregation Helpers
# ---------------------------------------------------------------------------


def filter_events_dataframe(
    df: pd.DataFrame,
    *,
    start_date: date | str | None = None,
    end_date: date | str | None = None,
    event_types: Sequence[str] | None = None,
    search: str | None = None,
    include_system: bool = False,
) -> pd.DataFrame:
    """Filter an events DataFrame in memory using the same rules as SQLite queries."""
    if df.empty:
        return empty_events_dataframe()

    mask = pd.Series(True, index=df.index)

    if start_date is not None:
        start_ts = pd.Timestamp(start_date)
        mask &= df["timestamp"] >= start_ts

    if end_date is not None:
        end_ts = pd.Timestamp(end_date)
        if len(str(end_date)) == 10 or (isinstance(end_date, date) and not isinstance(end_date, datetime)):
            end_ts = end_ts + pd.Timedelta(hours=23, minutes=59, seconds=59)
        mask &= df["timestamp"] <= end_ts

    if event_types is not None:
        allowed = {t.upper() for t in event_types if t}
        mask &= df["event_type"].str.upper().isin(allowed)

    if not include_system:
        mask &= ~df["event_type"].str.upper().isin(SYSTEM_EVENT_TYPES)

    if search and search.strip():
        needle = search.strip().lower()
        mask &= (
            df["path"].str.lower().str.contains(needle, regex=False)
            | df["details"].str.lower().str.contains(needle, regex=False)
            | df["raw"].str.lower().str.contains(needle, regex=False)
        )

    return df.loc[mask].copy().reset_index(drop=True)


def counts_by_type(df: pd.DataFrame) -> pd.DataFrame:
    """Return event counts grouped by ``event_type`` sorted descending."""
    if df.empty:
        return pd.DataFrame(
            {
                "event_type": pd.Series(dtype="str"),
                "count": pd.Series(dtype="int64"),
            }
        )
    grouped = (
        df.groupby("event_type", as_index=False)
        .size()
        .rename(columns={"size": "count"})
        .sort_values(["count", "event_type"], ascending=[False, True])
        .reset_index(drop=True)
    )
    return grouped


def timeline_by_period(df: pd.DataFrame, *, freq: str = "h") -> pd.DataFrame:
    """
    Aggregate event counts by time bucket and ``event_type``.

    ``freq`` accepts pandas floor aliases such as ``"min"``, ``"h"``, or ``"D"``.
    """
    if df.empty:
        return pd.DataFrame(
            {
                "bucket": pd.Series(dtype="datetime64[ns]"),
                "event_type": pd.Series(dtype="str"),
                "count": pd.Series(dtype="int64"),
            }
        )
    working = df.copy()
    working["bucket"] = working["timestamp"].dt.floor(freq)
    grouped = (
        working.groupby(["bucket", "event_type"], as_index=False)
        .size()
        .rename(columns={"size": "count"})
        .sort_values(["bucket", "event_type"])
        .reset_index(drop=True)
    )
    return grouped


def top_affected_files(df: pd.DataFrame, *, limit: int = 10) -> pd.DataFrame:
    """Return the most frequently changed/affected file paths."""
    if df.empty:
        return pd.DataFrame(
            {
                "path": pd.Series(dtype="str"),
                "events": pd.Series(dtype="int64"),
                "last_seen": pd.Series(dtype="datetime64[ns]"),
            }
        )
    scoped = df[df["path"].astype(str).str.len() > 0].copy()
    if scoped.empty:
        return pd.DataFrame(
            {
                "path": pd.Series(dtype="str"),
                "events": pd.Series(dtype="int64"),
                "last_seen": pd.Series(dtype="datetime64[ns]"),
            }
        )
    grouped = (
        scoped.groupby("path", as_index=False)
        .agg(events=("event_type", "size"), last_seen=("timestamp", "max"))
        .sort_values(["events", "last_seen"], ascending=[False, False])
        .head(limit)
        .reset_index(drop=True)
    )
    return grouped


def summarize_events(df: pd.DataFrame) -> dict[str, Any]:
    """Compute summary metrics for dashboards and generated reports."""
    type_counts: dict[str, int] = {}
    if not df.empty:
        for row in counts_by_type(df).itertuples(index=False):
            type_counts[str(row.event_type)] = int(row.count)

    added = type_counts.get("ADDED", 0)
    modified = type_counts.get("MODIFIED", 0)
    deleted = type_counts.get("DELETED", 0)
    tampered = type_counts.get("BASELINE_TAMPERED", 0)
    errors = sum(type_counts.get(t, 0) for t in ERROR_EVENT_TYPES if t != "BASELINE_TAMPERED")
    security_total = added + modified + deleted + tampered + errors

    return {
        "total_rows": int(len(df)),
        "change_total": added + modified + deleted,
        "security_total": security_total,
        "added": added,
        "modified": modified,
        "deleted": deleted,
        "baseline_tampered": tampered,
        "errors": errors,
        "unique_files": int(df.loc[df["path"].str.len() > 0, "path"].nunique()) if not df.empty else 0,
        "first_event": df["timestamp"].min().strftime("%Y-%m-%d %H:%M:%S") if not df.empty else "N/A",
        "last_event": df["timestamp"].max().strftime("%Y-%m-%d %H:%M:%S") if not df.empty else "N/A",
        "counts_by_type": type_counts,
    }


# ---------------------------------------------------------------------------
# Report Generation (Markdown & Self-Contained HTML)
# ---------------------------------------------------------------------------


def _md_cell(value: object) -> str:
    """Escape pipe characters and newlines for safe Markdown table cells."""
    return str(value).replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def generate_markdown_report(
    df: pd.DataFrame,
    *,
    title: str = "FileWatch Integrity Report",
    source_label: str = "filewatch.log",
    baseline_label: str = "baseline.json",
    generated_at: datetime | None = None,
) -> str:
    """Render a structured Markdown file integrity report from an events DataFrame."""
    ts = (generated_at or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
    security_df = (
        df[~df["event_type"].isin(SYSTEM_EVENT_TYPES)].copy()
        if not df.empty
        else empty_events_dataframe()
    )
    summary = summarize_events(security_df)
    type_df = counts_by_type(security_df)
    hourly_df = timeline_by_period(security_df, freq="h")
    top_df = top_affected_files(security_df, limit=10)

    lines: list[str] = [
        f"# {title}",
        "",
        "> **Ethical & Legal Notice:** Only monitor folders and systems you own or have explicit written authorization to test.",
        "",
        "## Report Metadata",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Generated | `{ts}` |",
        f"| Event source | `{_md_cell(source_label)}` |",
        f"| Baseline | `{_md_cell(baseline_label)}` |",
        f"| First event | `{summary['first_event']}` |",
        f"| Latest event | `{summary['last_event']}` |",
        f"| Unique affected paths | `{summary['unique_files']}` |",
        "",
        "## Executive Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Total security events | {summary['security_total']} |",
        f"| File changes (Added / Modified / Deleted) | {summary['change_total']} |",
        f"| ADDED | {summary['added']} |",
        f"| MODIFIED | {summary['modified']} |",
        f"| DELETED | {summary['deleted']} |",
        f"| BASELINE_TAMPERED | {summary['baseline_tampered']} |",
        f"| Scan / Access Errors | {summary['errors']} |",
        "",
        "## Event Counts by Type",
        "",
    ]

    if type_df.empty:
        lines.append("_No security events recorded in the selected window._")
    else:
        lines.extend(["| Event Type | Count |", "| --- | ---: |"])
        for row in type_df.itertuples(index=False):
            lines.append(f"| `{_md_cell(row.event_type)}` | {row.count} |")

    lines.extend(["", "## Hourly Activity Summary", ""])
    if hourly_df.empty:
        lines.append("_No hourly activity to report._")
    else:
        pivot = (
            hourly_df.pivot(index="bucket", columns="event_type", values="count")
            .fillna(0)
            .astype(int)
            .sort_index(ascending=False)
        )
        cols = list(pivot.columns)
        header = "| Hour | " + " | ".join(_md_cell(c) for c in cols) + " | Total |"
        sep = "| --- | " + " | ".join("---:" for _ in cols) + " | ---: |"
        lines.extend([header, sep])
        for bucket, values in pivot.iterrows():
            row_vals = [str(int(values[c])) for c in cols]
            total = int(values.sum())
            lines.append(f"| `{bucket.strftime('%Y-%m-%d %H:%M')}` | " + " | ".join(row_vals) + f" | {total} |")

    lines.extend(["", "## Most Affected Files", ""])
    if top_df.empty:
        lines.append("_No affected file paths recorded._")
    else:
        lines.extend(["| Path | Events | Last Seen |", "| --- | ---: | --- |"])
        for row in top_df.itertuples(index=False):
            lines.append(
                f"| `{_md_cell(row.path)}` | {row.events} | `{row.last_seen.strftime('%Y-%m-%d %H:%M:%S')}` |"
            )

    lines.extend(["", "## Change & Alert History (Latest First)", ""])
    if security_df.empty:
        lines.append("_No file integrity changes or alerts found._")
    else:
        ordered = security_df.sort_values("timestamp", ascending=False)
        lines.extend(
            [
                "| Timestamp | Level | Event Type | Path | Details |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for row in ordered.itertuples(index=False):
            path_val = f"`{_md_cell(row.path)}`" if row.path else "-"
            lines.append(
                f"| `{row.timestamp.strftime('%Y-%m-%d %H:%M:%S')}` | `{_md_cell(row.level)}` | "
                f"`{_md_cell(row.event_type)}` | {path_val} | {_md_cell(row.details)} |"
            )

    lines.extend(
        [
            "",
            "## Known Limitations & How to Reduce Them",
            "",
            "| Limitation | Mitigation |",
            "| --- | --- |",
        ]
    )
    for limitation, mitigation in LIMITATIONS_AND_MITIGATIONS:
        lines.append(f"| {_md_cell(limitation)} | {_md_cell(mitigation)} |")

    lines.extend(
        [
            "",
            "---",
            "_Generated by **FileWatch** (Python File Integrity Monitor)._",
            "",
        ]
    )
    return "\n".join(lines)


def _badge_class(event_type: str) -> str:
    """Map event type to a CSS class name for the HTML report."""
    mapping = {
        "ADDED": "badge-added",
        "MODIFIED": "badge-modified",
        "DELETED": "badge-deleted",
        "BASELINE_TAMPERED": "badge-critical",
        "PERMISSION_ERROR": "badge-error",
        "SCAN_ERROR": "badge-error",
        "FOLDER_SCAN_ERROR": "badge-error",
        "DISAPPEARED": "badge-warn",
    }
    return mapping.get(event_type.upper(), "badge-system")


def _bar_color(event_type: str) -> str:
    """Map event type to a hex color for inline report bars."""
    mapping = {
        "ADDED": "#10b981",
        "MODIFIED": "#f59e0b",
        "DELETED": "#ef4444",
        "BASELINE_TAMPERED": "#be123c",
        "PERMISSION_ERROR": "#a855f7",
        "SCAN_ERROR": "#a855f7",
        "FOLDER_SCAN_ERROR": "#a855f7",
        "DISAPPEARED": "#3b82f6",
    }
    return mapping.get(event_type.upper(), "#64748b")


def generate_html_report(
    df: pd.DataFrame,
    *,
    title: str = "FileWatch Integrity Report",
    source_label: str = "filewatch.log",
    baseline_label: str = "baseline.json",
    generated_at: datetime | None = None,
) -> str:
    """Render a self-contained, XSS-safe HTML5 integrity report."""
    esc = lambda value: html.escape(str(value), quote=True)
    ts = (generated_at or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
    security_df = (
        df[~df["event_type"].isin(SYSTEM_EVENT_TYPES)].copy()
        if not df.empty
        else empty_events_dataframe()
    )
    summary = summarize_events(security_df)
    type_df = counts_by_type(security_df)
    hourly_df = timeline_by_period(security_df, freq="h")
    top_df = top_affected_files(security_df, limit=10)

    status_label = (
        "CRITICAL — BASELINE TAMPERING DETECTED"
        if summary["baseline_tampered"] > 0
        else ("CHANGES DETECTED" if summary["security_total"] > 0 else "CLEAN — NO CHANGES")
    )
    status_class = (
        "status-critical"
        if summary["baseline_tampered"] > 0
        else ("status-warn" if summary["security_total"] > 0 else "status-clean")
    )

    # Counts by type bar visualization
    if type_df.empty:
        type_section_html = '<p class="empty">No security events recorded in the selected window.</p>'
    else:
        max_count = max(int(type_df["count"].max()), 1)
        bars: list[str] = []
        for row in type_df.itertuples(index=False):
            pct = (int(row.count) / max_count) * 100
            color = _bar_color(str(row.event_type))
            bars.append(
                f"""
                <div class="bar-row">
                  <div class="bar-label"><span class="badge {_badge_class(str(row.event_type))}">{esc(row.event_type)}</span></div>
                  <div class="bar-track"><div class="bar-fill" style="width:{pct:.1f}%;background:{color};"></div></div>
                  <div class="bar-value">{int(row.count)}</div>
                </div>"""
            )
        type_section_html = "\n".join(bars)

    # Hourly breakdown table
    if hourly_df.empty:
        hourly_section_html = '<p class="empty">No hourly activity to report.</p>'
    else:
        pivot = (
            hourly_df.pivot(index="bucket", columns="event_type", values="count")
            .fillna(0)
            .astype(int)
            .sort_index(ascending=False)
        )
        cols = list(pivot.columns)
        head_cells = "".join(f"<th class='num'>{esc(c)}</th>" for c in cols)
        body_rows: list[str] = []
        for bucket, values in pivot.iterrows():
            cells = "".join(f"<td class='num'>{int(values[c])}</td>" for c in cols)
            body_rows.append(
                f"<tr><td class='nowrap'><code>{esc(bucket.strftime('%Y-%m-%d %H:%M'))}</code></td>"
                f"{cells}<td class='num'><strong>{int(values.sum())}</strong></td></tr>"
            )
        hourly_section_html = (
            f"<table><thead><tr><th>Hour</th>{head_cells}<th class='num'>Total</th></tr></thead>"
            f"<tbody>{''.join(body_rows)}</tbody></table>"
        )

    # Top affected files
    if top_df.empty:
        top_section_html = '<p class="empty">No affected file paths recorded.</p>'
    else:
        rows_html = "".join(
            f"<tr><td><code>{esc(row.path)}</code></td>"
            f"<td class='num'>{int(row.events)}</td>"
            f"<td><code>{esc(row.last_seen.strftime('%Y-%m-%d %H:%M:%S'))}</code></td></tr>"
            for row in top_df.itertuples(index=False)
        )
        top_section_html = (
            "<table><thead><tr><th>File Path</th><th class='num'>Events</th><th>Last Seen</th></tr></thead>"
            f"<tbody>{rows_html}</tbody></table>"
        )

    # Full event log table
    if security_df.empty:
        events_section_html = '<p class="empty">No file integrity changes or alerts found.</p>'
    else:
        ordered = security_df.sort_values("timestamp", ascending=False)
        event_rows = "".join(
            f"<tr>"
            f"<td class='nowrap'><code>{esc(row.timestamp.strftime('%Y-%m-%d %H:%M:%S'))}</code></td>"
            f"<td><span class='badge {_badge_class(str(row.event_type))}'>{esc(row.event_type)}</span></td>"
            f"<td>{f'<code>{esc(row.path)}</code>' if row.path else '-'}</td>"
            f"<td class='details'>{esc(row.details)}</td>"
            f"</tr>"
            for row in ordered.itertuples(index=False)
        )
        events_section_html = (
            "<table><thead><tr><th>Timestamp</th><th>Event Type</th><th>Path</th><th>Details</th></tr></thead>"
            f"<tbody>{event_rows}</tbody></table>"
        )

    limitations_rows = "".join(
        f"<tr><td><strong>{esc(lim)}</strong></td><td>{esc(mit)}</td></tr>"
        for lim, mit in LIMITATIONS_AND_MITIGATIONS
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{esc(title)}</title>
  <style>
    :root {{
      --bg: #0f172a;
      --surface: #1e293b;
      --surface-alt: #162033;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      padding: 28px 18px 48px;
    }}
    .container {{ max-width: 1080px; margin: 0 auto; }}
    header {{
      background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 24px 28px;
      margin-bottom: 20px;
    }}
    .header-top {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
    }}
    h1 {{ margin: 0; font-size: 1.65rem; letter-spacing: -0.02em; }}
    h2 {{ margin: 0 0 14px; font-size: 1.1rem; color: #e2e8f0; }}
    .meta {{
      margin-top: 12px;
      display: flex;
      flex-wrap: wrap;
      gap: 18px;
      color: var(--muted);
      font-size: 0.9rem;
    }}
    .status-pill {{
      padding: 6px 12px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
      letter-spacing: 0.04em;
    }}
    .status-clean {{ background: rgba(16,185,129,0.18); color: #6ee7b7; border: 1px solid rgba(16,185,129,0.4); }}
    .status-warn {{ background: rgba(245,158,11,0.18); color: #fcd34d; border: 1px solid rgba(245,158,11,0.4); }}
    .status-critical {{ background: rgba(225,29,72,0.22); color: #fda4af; border: 1px solid rgba(225,29,72,0.5); }}
    .notice {{
      background: rgba(56,189,248,0.1);
      border: 1px solid rgba(56,189,248,0.3);
      border-radius: 10px;
      padding: 10px 14px;
      font-size: 0.88rem;
      color: #bae6fd;
      margin-bottom: 20px;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }}
    .kpi {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
    }}
    .kpi .label {{ font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi .value {{ font-size: 1.85rem; font-weight: 700; margin-top: 4px; }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px 22px;
      margin-bottom: 18px;
      overflow-x: auto;
    }}
    .two-col {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: 18px;
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
    th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ color: var(--muted); font-weight: 600; background: var(--surface-alt); white-space: nowrap; }}
    tr:last-child td {{ border-bottom: none; }}
    .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
    .nowrap {{ white-space: nowrap; }}
    .details {{ color: #cbd5e1; word-break: break-word; }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.83rem;
      color: #e2e8f0;
    }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 0.74rem;
      font-weight: 700;
      letter-spacing: 0.03em;
      white-space: nowrap;
    }}
    .badge-added {{ background: rgba(16,185,129,0.18); color: #6ee7b7; }}
    .badge-modified {{ background: rgba(245,158,11,0.18); color: #fcd34d; }}
    .badge-deleted {{ background: rgba(239,68,68,0.18); color: #fca5a5; }}
    .badge-critical {{ background: rgba(225,29,72,0.28); color: #fda4af; }}
    .badge-error {{ background: rgba(168,85,247,0.22); color: #d8b4fe; }}
    .badge-warn {{ background: rgba(59,130,246,0.22); color: #93c5fd; }}
    .badge-system {{ background: rgba(148,163,184,0.2); color: #cbd5e1; }}
    .bar-row {{
      display: grid;
      grid-template-columns: 165px 1fr 48px;
      align-items: center;
      gap: 12px;
      margin-bottom: 10px;
    }}
    .bar-track {{
      height: 12px;
      background: #0f172a;
      border-radius: 999px;
      overflow: hidden;
      border: 1px solid var(--border);
    }}
    .bar-fill {{ height: 100%; border-radius: 999px; }}
    .bar-value {{ text-align: right; font-weight: 700; font-variant-numeric: tabular-nums; }}
    .empty {{ color: var(--muted); font-style: italic; margin: 4px 0; }}
    footer {{ text-align: center; color: var(--muted); font-size: 0.82rem; margin-top: 24px; }}
    @media print {{
      body {{ background: #ffffff; color: #0f172a; padding: 0; }}
      header, .card, .kpi {{ background: #ffffff; border-color: #cbd5e1; color: #0f172a; }}
      code, .details, h2, th {{ color: #0f172a; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="header-top">
        <h1>{esc(title)}</h1>
        <span class="status-pill {status_class}">{esc(status_label)}</span>
      </div>
      <div class="meta">
        <span><strong>Generated:</strong> {esc(ts)}</span>
        <span><strong>Source:</strong> <code>{esc(source_label)}</code></span>
        <span><strong>Baseline:</strong> <code>{esc(baseline_label)}</code></span>
        <span><strong>Window:</strong> {esc(summary['first_event'])} &rarr; {esc(summary['last_event'])}</span>
      </div>
    </header>

    <div class="notice">
      <strong>Ethical &amp; Legal Notice:</strong> Only monitor folders and systems you own or have explicit written authorization to test.
    </div>

    <div class="kpi-grid">
      <div class="kpi"><div class="label">Security Events</div><div class="value">{summary['security_total']}</div></div>
      <div class="kpi"><div class="label">Added</div><div class="value" style="color:#34d399;">{summary['added']}</div></div>
      <div class="kpi"><div class="label">Modified</div><div class="value" style="color:#fbbf24;">{summary['modified']}</div></div>
      <div class="kpi"><div class="label">Deleted</div><div class="value" style="color:#f87171;">{summary['deleted']}</div></div>
      <div class="kpi"><div class="label">Baseline Tampered</div><div class="value" style="color:#fb7185;">{summary['baseline_tampered']}</div></div>
      <div class="kpi"><div class="label">Scan Errors</div><div class="value" style="color:#c084fc;">{summary['errors']}</div></div>
    </div>

    <div class="two-col">
      <div class="card">
        <h2>Counts by Event Type</h2>
        {type_section_html}
      </div>
      <div class="card">
        <h2>Most Affected Files</h2>
        {top_section_html}
      </div>
    </div>

    <div class="card">
      <h2>Hourly Activity Breakdown</h2>
      {hourly_section_html}
    </div>

    <div class="card">
      <h2>Change &amp; Alert History (Latest First)</h2>
      {events_section_html}
    </div>

    <div class="card">
      <h2>Known Limitations &amp; Mitigations</h2>
      <table>
        <thead><tr><th>Limitation</th><th>How to Reduce Risk</th></tr></thead>
        <tbody>{limitations_rows}</tbody>
      </table>
    </div>

    <footer>Generated by FileWatch &mdash; Python File Integrity Monitor (Week 4)</footer>
  </div>
</body>
</html>
"""


def generate_report_content(
    df: pd.DataFrame,
    *,
    fmt: str = "html",
    title: str = "FileWatch Integrity Report",
    source_label: str = "filewatch.log",
    baseline_label: str = "baseline.json",
    generated_at: datetime | None = None,
) -> str:
    """Generate a report in ``'html'`` or ``'md'``/``'markdown'`` format."""
    normalized = fmt.lower().strip()
    if normalized == "html":
        return generate_html_report(
            df,
            title=title,
            source_label=source_label,
            baseline_label=baseline_label,
            generated_at=generated_at,
        )
    if normalized in ("md", "markdown"):
        return generate_markdown_report(
            df,
            title=title,
            source_label=source_label,
            baseline_label=baseline_label,
            generated_at=generated_at,
        )
    raise ValueError(f"Unsupported report format: {fmt!r}. Use 'html' or 'md'.")


def save_report(content: str, output_path: str | Path) -> Path:
    """Write report content as UTF-8 text, creating parent directories if needed."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target

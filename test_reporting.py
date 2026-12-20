"""Pytest suite for FileWatch Week 4: log parsing, SQLite store, reports, CLI, and dashboard."""

from __future__ import annotations

from datetime import date
from pathlib import Path
import threading
import time

from streamlit.testing.v1 import AppTest

import filewatch as fw
import reporting

SAMPLE_LOG_TEXT = """\
2026-12-19 09:00:00 | INFO     | START | folder='test_folder' | baseline='baseline.json' | mode='polling every 2s' | hmac=verified
2026-12-19 09:10:00 | WARNING  | ADDED | alpha.txt | sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
2026-12-19 09:20:00 | WARNING  | MODIFIED | config/settings.ini | old=1111111111111111 | new=2222222222222222
2026-12-19 10:05:00 | WARNING  | DELETED | old.log
2026-12-19 10:15:00 | ERROR    | PERMISSION_ERROR | secret.env | Access denied
2026-12-19 10:25:00 | WARNING  | DISAPPEARED | race.tmp | File vanished during scan
2026-12-20 11:00:00 | CRITICAL | BASELINE_TAMPERED | HMAC mismatch detected!
2026-12-20 11:05:00 | WARNING  | MODIFIED | config/settings.ini | old=2222222222222222 | new=3333333333333333
not a valid log line at all

2026-12-20 11:10:00 | INFO     | STOP | Monitor stopped cleanly by user (Ctrl+C) | checks=10 | alerts=6 | errors=2
"""


def test_parse_log_text_handles_all_event_types_and_ignores_malformed() -> None:
    events = reporting.parse_log_text(SAMPLE_LOG_TEXT)
    assert len(events) == 9
    assert [e.event_type for e in events] == [
        "START",
        "ADDED",
        "MODIFIED",
        "DELETED",
        "PERMISSION_ERROR",
        "DISAPPEARED",
        "BASELINE_TAMPERED",
        "MODIFIED",
        "STOP",
    ]
    assert events[1].path == "alpha.txt"
    assert events[1].new_hash == "a" * 64
    assert events[2].old_hash == "1" * 16
    assert events[2].new_hash == "2" * 16
    assert events[6].level == "CRITICAL"


def test_load_missing_log_returns_empty_canonical_dataframe(tmp_path: Path) -> None:
    df = reporting.load_log_dataframe(tmp_path / "does_not_exist.log")
    assert df.empty
    assert tuple(df.columns) == reporting.EVENT_COLUMNS


def test_counts_timeline_and_top_files_aggregation() -> None:
    df = reporting.events_to_dataframe(reporting.parse_log_text(SAMPLE_LOG_TEXT))
    sec_df = reporting.filter_events_dataframe(df, include_system=False)
    assert len(sec_df) == 7

    counts = reporting.counts_by_type(sec_df)
    count_map = dict(zip(counts["event_type"], counts["count"]))
    assert count_map["MODIFIED"] == 2
    assert count_map["ADDED"] == 1
    assert count_map["DELETED"] == 1
    assert count_map["BASELINE_TAMPERED"] == 1

    hourly = reporting.timeline_by_period(sec_df, freq="h")
    assert int(hourly["count"].sum()) == 7

    top = reporting.top_affected_files(sec_df, limit=3)
    assert top.iloc[0]["path"] == "config/settings.ini"
    assert int(top.iloc[0]["events"]) == 2


def test_sqlite_sync_is_idempotent_and_filters_safely(tmp_path: Path) -> None:
    log_path = tmp_path / "filewatch.log"
    db_path = tmp_path / "events.db"
    log_path.write_text(SAMPLE_LOG_TEXT, encoding="utf-8")

    parsed_1, inserted_1 = reporting.sync_log_to_db(log_path, db_path)
    parsed_2, inserted_2 = reporting.sync_log_to_db(log_path, db_path)
    assert parsed_1 == 9 and inserted_1 == 9
    assert parsed_2 == 9 and inserted_2 == 0  # Deduplicated on re-sync

    day2 = reporting.query_events_dataframe(
        db_path,
        start_date=date(2026, 12, 20),
        end_date=date(2026, 12, 20),
        include_system=False,
    )
    assert len(day2) == 2
    assert set(day2["event_type"]) == {"BASELINE_TAMPERED", "MODIFIED"}

    only_changes = reporting.query_events_dataframe(
        db_path,
        event_types=("ADDED", "DELETED"),
        include_system=False,
    )
    assert len(only_changes) == 2

    sqli_attempt = reporting.query_events_dataframe(
        db_path,
        search="' OR 1=1 --",
        include_system=True,
    )
    assert sqli_attempt.empty


def test_reports_include_sections_and_escape_html_xss(tmp_path: Path) -> None:
    xss_log = (
        "2026-12-20 12:00:00 | WARNING  | ADDED | "
        "<script>alert('xss')</script>.txt | sha256=deadbeef\n"
    )
    df = reporting.events_to_dataframe(reporting.parse_log_text(xss_log))

    html_out = reporting.generate_html_report(df, title="<b>Test</b> Report")
    assert "<script>alert" not in html_out
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;.txt" in html_out
    assert "&lt;b&gt;Test&lt;/b&gt; Report" in html_out
    assert "Known Limitations &amp; Mitigations" in html_out

    md_out = reporting.generate_markdown_report(df, title="Weekly Audit")
    assert "# Weekly Audit" in md_out
    assert "## Known Limitations & How to Reduce Them" in md_out
    assert "BASELINE_TAMPERED" in md_out

    saved = reporting.save_report(html_out, tmp_path / "nested" / "report.html")
    assert saved.is_file()


def test_cli_sync_db_and_report_commands(tmp_path: Path) -> None:
    log_path = tmp_path / "filewatch.log"
    db_path = tmp_path / "filewatch_events.db"
    html_report = tmp_path / "out" / "report.html"
    md_report = tmp_path / "out" / "report.md"
    log_path.write_text(SAMPLE_LOG_TEXT, encoding="utf-8")

    assert (
        fw.main(["sync-db", "--log-file", str(log_path), "--db-file", str(db_path)]) == 0
    )
    assert db_path.is_file()

    assert (
        fw.main(
            [
                "report",
                "--source",
                "log",
                "--log-file",
                str(log_path),
                "--format",
                "html",
                "--output",
                str(html_report),
            ]
        )
        == 0
    )
    assert html_report.is_file()
    assert "config/settings.ini" in html_report.read_text(encoding="utf-8")

    assert (
        fw.main(
            [
                "report",
                "--source",
                "sqlite",
                "--db-file",
                str(db_path),
                "--start-date",
                "2026-12-20",
                "--types",
                "MODIFIED",
                "--format",
                "md",
                "--output",
                str(md_report),
            ]
        )
        == 0
    )
    md_text = md_report.read_text(encoding="utf-8")
    assert "config/settings.ini" in md_text
    assert "alpha.txt" not in md_text


def test_watch_persists_events_to_sqlite(tmp_path: Path) -> None:
    folder = tmp_path / "monitored"
    folder.mkdir()
    (folder / "doc.txt").write_text("initial\n", encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    log_path = tmp_path / "filewatch.log"
    db_path = tmp_path / "events.db"

    fw.save_baseline(folder, baseline)
    stop_event = threading.Event()

    def _edit_then_stop() -> None:
        time.sleep(0.1)
        (folder / "doc.txt").write_text("changed\n", encoding="utf-8")
        (folder / "added.txt").write_text("new\n", encoding="utf-8")
        time.sleep(0.25)
        stop_event.set()

    worker = threading.Thread(target=_edit_then_stop, daemon=True)
    worker.start()
    fw.watch_folder(
        folder,
        baseline,
        interval=0.05,
        log_file=log_path,
        db_file=db_path,
        no_color=True,
        stop_event=stop_event,
        out=lambda _line: None,
    )
    worker.join(timeout=2.0)

    df = reporting.query_events_dataframe(db_path, include_system=False)
    assert "MODIFIED" in set(df["event_type"])
    assert "ADDED" in set(df["event_type"])


def test_streamlit_dashboard_renders_and_switches_views(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent
    dashboard_path = repo_root / "dashboard.py"
    at = AppTest.from_file(str(dashboard_path), default_timeout=10).run()

    assert not at.exception
    assert len(at.metric) == 5

    # Switch to Report generator view and save a report to tmp_path
    at.segmented_control(key="active_view").set_value("Report generator").run()
    assert not at.exception
    target_report = tmp_path / "ui_report.html"
    at.text_input(key="report_output_html").set_value(str(target_report)).run()
    at.button(key="btn_save_report").click().run()
    assert not at.exception
    assert target_report.is_file()
    assert "FileWatch Integrity Report" in target_report.read_text(encoding="utf-8")

    # Switch to Security & limitations view
    at.segmented_control(key="active_view").set_value("Security & limitations").run()
    assert not at.exception
    assert len(at.table) >= 1

    # Switch to Live baseline check view
    at.segmented_control(key="active_view").set_value("Live baseline check").run()
    assert not at.exception

"""
FileWatch Security Dashboard (Streamlit)
========================================
Interactive dashboard for inspecting ``filewatch.log`` or SQLite integrity
events, viewing counts by type and activity timelines, running a quick
read-only baseline check, and exporting HTML/Markdown integrity reports.

Run:
    streamlit run dashboard.py
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

import filewatch as fw
import reporting

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_LOG_PATH = REPO_ROOT / fw.DEFAULT_LOG_FILE
DEFAULT_SAMPLE_LOG_PATH = REPO_ROOT / reporting.DEFAULT_SAMPLE_LOG
DEFAULT_DB_PATH = REPO_ROOT / reporting.DEFAULT_DB_FILE
DEFAULT_BASELINE_PATH = REPO_ROOT / fw.DEFAULT_BASELINE
DEFAULT_FOLDER_PATH = REPO_ROOT / fw.DEFAULT_FOLDER
DEFAULT_REPORTS_DIR = REPO_ROOT / reporting.DEFAULT_REPORTS_DIR

EVENT_COLOR_SCALE = {
    "ADDED": "#10b981",
    "MODIFIED": "#f59e0b",
    "DELETED": "#ef4444",
    "BASELINE_TAMPERED": "#e11d48",
    "PERMISSION_ERROR": "#a855f7",
    "SCAN_ERROR": "#9333ea",
    "FOLDER_SCAN_ERROR": "#7e22ce",
    "DISAPPEARED": "#3b82f6",
    "START": "#64748b",
    "STOP": "#475569",
}

EVENT_BADGE_COLORS = {
    "ADDED": "background-color: rgba(16, 185, 129, 0.16); color: #10b981; font-weight: 600;",
    "MODIFIED": "background-color: rgba(245, 158, 11, 0.16); color: #d97706; font-weight: 600;",
    "DELETED": "background-color: rgba(239, 68, 68, 0.16); color: #ef4444; font-weight: 600;",
    "BASELINE_TAMPERED": "background-color: rgba(225, 29, 72, 0.22); color: #e11d48; font-weight: 700;",
    "PERMISSION_ERROR": "background-color: rgba(168, 85, 247, 0.16); color: #a855f7; font-weight: 600;",
    "SCAN_ERROR": "background-color: rgba(168, 85, 247, 0.16); color: #a855f7; font-weight: 600;",
    "FOLDER_SCAN_ERROR": "background-color: rgba(168, 85, 247, 0.16); color: #a855f7; font-weight: 600;",
    "DISAPPEARED": "background-color: rgba(59, 130, 246, 0.16); color: #3b82f6; font-weight: 600;",
    "START": "background-color: rgba(100, 116, 139, 0.14); color: #64748b;",
    "STOP": "background-color: rgba(100, 116, 139, 0.14); color: #64748b;",
}

GRANULARITY_MAP = {
    "Minute": "min",
    "Hour": "h",
    "Day": "D",
}


def _color_event_type(val: object) -> str:
    return EVENT_BADGE_COLORS.get(str(val).upper(), "")


def _file_mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


@st.cache_data(ttl=60, show_spinner=False)
def load_log_cached(path_str: str, mtime: float) -> pd.DataFrame:
    _ = mtime  # Cache invalidation key based on file modification time.
    return reporting.load_log_dataframe(path_str)


@st.cache_data(ttl=60, show_spinner=False)
def load_sqlite_cached(path_str: str, mtime: float) -> pd.DataFrame:
    _ = mtime
    return reporting.query_events_dataframe(path_str, include_system=True)


def _baseline_hmac_status(baseline_path: Path) -> tuple[str, str]:
    if not baseline_path.exists():
        return ("Missing baseline", "red")
    sig_path = fw.signature_path_for(baseline_path)
    if sig_path.exists():
        return ("HMAC signature present", "green")
    return ("Unsigned baseline", "orange")


def _build_counts_chart(counts_df: pd.DataFrame) -> alt.Chart:
    present = [str(t) for t in counts_df["event_type"].tolist()]
    domain = [t for t in EVENT_COLOR_SCALE if t in present]
    colors = [EVENT_COLOR_SCALE[t] for t in domain]
    return (
        alt.Chart(counts_df)
        .mark_bar(cornerRadiusEnd=6)
        .encode(
            x=alt.X("count:Q", title="Events", axis=alt.Axis(tickMinStep=1)),
            y=alt.Y(
                "event_type:N",
                sort="-x",
                title=None,
                axis=alt.Axis(labelLimit=180),
            ),
            color=alt.Color(
                "event_type:N",
                scale=alt.Scale(domain=domain, range=colors),
                legend=None,
            ),
            tooltip=[
                alt.Tooltip("event_type:N", title="Event type"),
                alt.Tooltip("count:Q", title="Count"),
            ],
        )
        .properties(height=280)
    )


def _build_timeline_chart(timeline_df: pd.DataFrame, granularity: str) -> alt.Chart:
    present = sorted(set(timeline_df["event_type"].astype(str).tolist()))
    domain = [t for t in EVENT_COLOR_SCALE if t in present]
    colors = [EVENT_COLOR_SCALE[t] for t in domain]
    time_fmt = "%Y-%m-%d %H:%M" if granularity != "Day" else "%Y-%m-%d"
    plot_df = timeline_df.copy()
    plot_df["bucket_label"] = plot_df["bucket"].dt.strftime(time_fmt)
    return (
        alt.Chart(plot_df)
        .mark_bar(cornerRadiusTopLeft=3, cornerRadiusTopRight=3)
        .encode(
            x=alt.X(
                "bucket_label:O",
                title=f"Time ({granularity.lower()})",
                axis=alt.Axis(labelAngle=-25, labelLimit=140),
            ),
            y=alt.Y("count:Q", title="Events", axis=alt.Axis(tickMinStep=1)),
            color=alt.Color(
                "event_type:N",
                scale=alt.Scale(domain=domain, range=colors),
                legend=alt.Legend(
                    title=None,
                    orient="bottom",
                    columns=2,
                    labelLimit=160,
                    columnPadding=20,
                ),
            ),
            tooltip=[
                alt.Tooltip("bucket_label:O", title="Time"),
                alt.Tooltip("event_type:N", title="Event type"),
                alt.Tooltip("count:Q", title="Count"),
            ],
        )
        .properties(height=280)
    )


# ---------------------------------------------------------------------------
# Page Setup
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="FileWatch Security Dashboard",
    page_icon=":material/shield:",
    layout="wide",
)

# ---------------------------------------------------------------------------
# Sidebar Controls
# ---------------------------------------------------------------------------

with st.sidebar:
    st.markdown("### :material/shield: FileWatch")
    st.caption("File integrity monitor dashboard — Week 4")

    source_mode = st.segmented_control(
        "Event source",
        options=["Log file", "SQLite DB", "Upload log"],
        default="Log file",
        key="source_mode",
        width="stretch",
    )
    if source_mode is None:
        source_mode = "Log file"

    raw_df = reporting.empty_events_dataframe()
    source_label = ""
    active_log_path: Path | None = None
    active_db_path = Path(DEFAULT_DB_PATH)

    if source_mode == "Log file":
        default_log = str(
            DEFAULT_LOG_PATH if DEFAULT_LOG_PATH.exists() else DEFAULT_SAMPLE_LOG_PATH
        )
        log_input = st.text_input(
            "Log file path",
            value=default_log,
            key="log_path_input",
            help="Path to filewatch.log (or sample_filewatch.log for preview).",
        )
        active_log_path = Path(log_input.strip()) if log_input.strip() else DEFAULT_LOG_PATH
        source_label = active_log_path.name
        if active_log_path.is_file():
            raw_df = load_log_cached(str(active_log_path), _file_mtime(active_log_path))
        elif DEFAULT_SAMPLE_LOG_PATH.is_file():
            st.caption("Tip: sample_filewatch.log is available for preview.")
            if st.button(
                "Load sample log",
                icon=":material/description:",
                width="stretch",
                key="btn_load_sample",
            ):
                active_log_path = DEFAULT_SAMPLE_LOG_PATH
                raw_df = load_log_cached(str(active_log_path), _file_mtime(active_log_path))
                source_label = active_log_path.name

    elif source_mode == "SQLite DB":
        db_input = st.text_input(
            "SQLite database path",
            value=str(DEFAULT_DB_PATH),
            key="db_path_input",
            help="SQLite file created by `sync-db` or `watch --db-file`.",
        )
        active_db_path = Path(db_input.strip()) if db_input.strip() else DEFAULT_DB_PATH
        source_label = active_db_path.name
        if active_db_path.is_file():
            raw_df = load_sqlite_cached(str(active_db_path), _file_mtime(active_db_path))

    else:
        uploaded = st.file_uploader(
            "Upload a filewatch.log file",
            type=["log", "txt"],
            key="uploaded_log",
        )
        if uploaded is not None:
            text = uploaded.getvalue().decode("utf-8", errors="replace")
            raw_df = reporting.events_to_dataframe(reporting.parse_log_text(text))
            source_label = uploaded.name
        else:
            source_label = "No file uploaded"

    st.space("small")
    st.markdown("**Filters**")

    available_types = list(reporting.SECURITY_EVENT_TYPES)
    if not raw_df.empty:
        extra_types = [
            t
            for t in sorted(raw_df["event_type"].unique())
            if t not in reporting.SECURITY_EVENT_TYPES and t not in reporting.SYSTEM_EVENT_TYPES
        ]
        available_types.extend(extra_types)

    default_types = [
        t
        for t in ("ADDED", "MODIFIED", "DELETED", "BASELINE_TAMPERED", "PERMISSION_ERROR", "DISAPPEARED", "SCAN_ERROR")
        if t in available_types
    ]
    selected_types = st.pills(
        "Change & alert types",
        options=available_types,
        default=default_types,
        selection_mode="multi",
        key="filter_event_types",
    )

    include_system = st.toggle(
        "Include START/STOP events",
        value=False,
        key="toggle_system_events",
    )

    start_date_filter = None
    end_date_filter = None
    if not raw_df.empty:
        min_d = raw_df["timestamp"].min().date()
        max_d = raw_df["timestamp"].max().date()
        picked = st.date_input(
            "Date range",
            value=(min_d, max_d),
            min_value=min_d,
            max_value=max_d,
            key="filter_date_range",
        )
        if isinstance(picked, tuple) and len(picked) == 2:
            start_date_filter, end_date_filter = picked
        elif isinstance(picked, tuple) and len(picked) == 1:
            start_date_filter = picked[0]
            end_date_filter = picked[0]
        else:
            start_date_filter = picked
            end_date_filter = picked

    search_query = st.text_input(
        "Search path or details",
        placeholder="e.g. settings.ini",
        key="filter_search",
    )

    granularity = st.segmented_control(
        "Timeline interval",
        options=["Minute", "Hour", "Day"],
        default="Hour",
        key="timeline_granularity",
        width="stretch",
    )
    if granularity is None:
        granularity = "Hour"

    st.space("small")
    action_col1, action_col2 = st.columns(2)
    with action_col1:
        if st.button("Refresh", icon=":material/refresh:", width="stretch", key="btn_refresh"):
            st.cache_data.clear()
            st.rerun()
    with action_col2:
        sync_disabled = active_log_path is None or not active_log_path.is_file()
        if st.button(
            "Sync DB",
            icon=":material/database:",
            width="stretch",
            disabled=sync_disabled,
            key="btn_sync_db",
            help="Import current log file into SQLite idempotently.",
        ):
            parsed, inserted = reporting.sync_log_to_db(active_log_path, active_db_path)
            st.cache_data.clear()
            st.toast(f"Synced to SQLite: {inserted} new of {parsed} parsed.", icon=":material/check_circle:")

    st.caption(
        ":material/gavel: Authorized systems only. Only monitor folders you own or have written permission to test."
    )

# ---------------------------------------------------------------------------
# Filter Data
# ---------------------------------------------------------------------------

effective_types: list[str] | None
if selected_types is None:
    effective_types = None
else:
    effective_types = list(selected_types)
    if include_system:
        effective_types.extend(reporting.SYSTEM_EVENT_TYPES)

if source_mode == "SQLite DB" and active_db_path.is_file():
    filtered_df = reporting.query_events_dataframe(
        active_db_path,
        start_date=start_date_filter,
        end_date=end_date_filter,
        event_types=effective_types,
        search=search_query,
        include_system=include_system,
    )
else:
    filtered_df = reporting.filter_events_dataframe(
        raw_df,
        start_date=start_date_filter,
        end_date=end_date_filter,
        event_types=effective_types,
        search=search_query,
        include_system=include_system,
    )

summary = reporting.summarize_events(filtered_df)
baseline_label, baseline_color = _baseline_hmac_status(DEFAULT_BASELINE_PATH)

# ---------------------------------------------------------------------------
# Header & Status Row
# ---------------------------------------------------------------------------

st.title("FileWatch security dashboard", icon=":material/shield:")
st.caption(
    f"Source: `{source_label or 'none'}` · Window: {summary['first_event']} to {summary['last_event']}"
)

with st.container(horizontal=True):
    st.badge(
        f"Source: {source_mode}",
        icon=":material/source:",
        color="blue",
    )
    st.badge(
        baseline_label,
        icon=":material/verified_user:" if baseline_color == "green" else ":material/warning:",
        color=baseline_color,
    )
    st.badge(
        f"{summary['unique_files']} unique path(s)",
        icon=":material/folder:",
        color="gray",
    )

if summary["baseline_tampered"] > 0:
    st.error(
        f"{summary['baseline_tampered']} critical baseline tampering event(s) detected in the selected window. "
        "Verify baseline.json against an offline signed copy immediately.",
        title="Baseline integrity alert",
        icon=":material/gpp_bad:",
    )

if raw_df.empty:
    st.info(
        "No events loaded yet. Run `python filewatch.py watch` to generate `filewatch.log`, "
        "switch to **Log file** and point at `sample_filewatch.log`, or upload a log file in the sidebar.",
        title="Waiting for FileWatch events",
        icon=":material/monitoring:",
    )

# ---------------------------------------------------------------------------
# KPI Row
# ---------------------------------------------------------------------------

with st.container(horizontal=True):
    st.metric(
        "Security events",
        f"{summary['security_total']}",
        border=True,
        help="Total integrity changes, tamper alerts, and scan errors matching active filters.",
    )
    st.metric(
        "Added",
        f"{summary['added']}",
        border=True,
        help="Files created inside the monitored directory.",
    )
    st.metric(
        "Modified",
        f"{summary['modified']}",
        border=True,
        help="Tracked files whose SHA-256 hash changed.",
    )
    st.metric(
        "Deleted",
        f"{summary['deleted']}",
        border=True,
        help="Baseline files no longer found on disk.",
    )
    st.metric(
        "Critical / errors",
        f"{summary['baseline_tampered'] + summary['errors']}",
        border=True,
        help="HMAC tamper alerts plus permission, disappeared, or scan errors.",
    )

# ---------------------------------------------------------------------------
# Charts Row
# ---------------------------------------------------------------------------

chart_col1, chart_col2 = st.columns(2)
with chart_col1:
    with st.container(border=True):
        st.subheader("Counts by event type", icon=":material/bar_chart:")
        counts_df = reporting.counts_by_type(filtered_df)
        if counts_df.empty:
            st.caption("No events match the current filters.")
        else:
            st.altair_chart(
                _build_counts_chart(counts_df),
                alt="Bar chart showing FileWatch event counts grouped by event type",
            )

with chart_col2:
    with st.container(border=True):
        st.subheader(f"Event timeline ({granularity.lower()})", icon=":material/timeline:")
        freq = GRANULARITY_MAP[granularity]
        timeline_df = reporting.timeline_by_period(filtered_df, freq=freq)
        if timeline_df.empty:
            st.caption("No timeline activity matches the current filters.")
        else:
            st.altair_chart(
                _build_timeline_chart(timeline_df, granularity),
                alt=f"Stacked bar chart of FileWatch events over time grouped by {granularity.lower()}",
            )

# ---------------------------------------------------------------------------
# Secondary Views
# ---------------------------------------------------------------------------

active_view = st.segmented_control(
    "View",
    options=[
        "Change history",
        "Report generator",
        "Live baseline check",
        "Security & limitations",
    ],
    default="Change history",
    key="active_view",
    label_visibility="collapsed",
)
if active_view is None:
    active_view = "Change history"

if active_view == "Change history":
    with st.container(border=True):
        st.subheader("Latest change events", icon=":material/history:")
        if filtered_df.empty:
            st.caption("No change events to display for the active filters.")
        else:
            display_df = (
                filtered_df.sort_values("timestamp", ascending=False)
                .loc[:, ["timestamp", "event_type", "level", "path", "details"]]
                .reset_index(drop=True)
            )
            styled = display_df.style.map(_color_event_type, subset=["event_type"])
            st.dataframe(
                styled,
                column_config={
                    "timestamp": st.column_config.DatetimeColumn(
                        "Timestamp",
                        format="YYYY-MM-DD HH:mm:ss",
                    ),
                    "event_type": st.column_config.TextColumn("Type"),
                    "level": st.column_config.TextColumn("Level"),
                    "path": st.column_config.TextColumn("Path"),
                    "details": st.column_config.TextColumn("Details"),
                },
                hide_index=True,
                alt="Table of latest FileWatch integrity change events sorted newest first",
            )

    with st.container(border=True):
        st.subheader("Most affected files", icon=":material/analytics:")
        top_df = reporting.top_affected_files(filtered_df, limit=10)
        if top_df.empty:
            st.caption("No affected file paths in the current view.")
        else:
            st.dataframe(
                top_df,
                column_config={
                    "path": st.column_config.TextColumn("Path"),
                    "events": st.column_config.NumberColumn("Events"),
                    "last_seen": st.column_config.DatetimeColumn(
                        "Last seen",
                        format="YYYY-MM-DD HH:mm:ss",
                    ),
                },
                hide_index=True,
                alt="Table of most frequently affected file paths",
            )

    raw_expander = st.expander(
        "Inspect raw log lines",
        icon=":material/terminal:",
        on_change="rerun",
        key="raw_log_expander",
    )
    if raw_expander.open:
        with raw_expander:
            if filtered_df.empty:
                st.caption("No raw lines to show.")
            else:
                raw_text = "\n".join(
                    filtered_df.sort_values("timestamp", ascending=False)["raw"].head(100).tolist()
                )
                st.code(raw_text, language="log")

elif active_view == "Report generator":
    with st.container(border=True):
        st.subheader("Generate integrity report", icon=":material/description:")
        st.caption(
            "Creates a report from the currently filtered events in either self-contained HTML or Markdown."
        )
        ctrl_col1, ctrl_col2 = st.columns([1, 2])
        with ctrl_col1:
            report_format = st.segmented_control(
                "Report format",
                options=["HTML", "Markdown"],
                default="HTML",
                key="report_format",
                width="stretch",
            )
            if report_format is None:
                report_format = "HTML"
        with ctrl_col2:
            report_title = st.text_input(
                "Report title",
                value="FileWatch Integrity Report",
                key="report_title",
            )

        ext = "html" if report_format == "HTML" else "md"
        mime = "text/html" if ext == "html" else "text/markdown"
        output_filename = st.text_input(
            "Output file path",
            value=str(DEFAULT_REPORTS_DIR / f"integrity_report.{ext}"),
            key=f"report_output_{ext}",
        )

        report_content = reporting.generate_report_content(
            filtered_df,
            fmt=ext,
            title=report_title.strip() or "FileWatch Integrity Report",
            source_label=source_label or "filewatch.log",
            baseline_label=str(DEFAULT_BASELINE_PATH.name),
            generated_at=datetime.now(),
        )

        btn_col1, btn_col2 = st.columns(2)
        with btn_col1:
            if st.button(
                f"Save {report_format} report",
                type="primary",
                icon=":material/save:",
                width="stretch",
                key="btn_save_report",
            ):
                saved_path = reporting.save_report(report_content, output_filename)
                st.success(f"Saved report to `{saved_path}`", icon=":material/check_circle:")
        with btn_col2:
            st.download_button(
                label=f"Download {report_format}",
                data=report_content.encode("utf-8"),
                file_name=f"filewatch_report.{ext}",
                mime=mime,
                icon=":material/download:",
                width="stretch",
                key="btn_download_report",
            )

    preview_exp = st.expander(
        f"Preview {report_format} report",
        icon=":material/visibility:",
        on_change="rerun",
        key="report_preview_expander",
    )
    if preview_exp.open:
        with preview_exp:
            if ext == "html":
                st.iframe(
                    report_content,
                    height=620,
                    alt="Rendered preview of the generated FileWatch HTML integrity report",
                )
            else:
                st.markdown(report_content)

elif active_view == "Live baseline check":
    with st.container(border=True):
        st.subheader("One-time read-only baseline check", icon=":material/fact_check:")
        st.caption("Compare a folder right now against its saved SHA-256 baseline without modifying anything.")

        chk_col1, chk_col2 = st.columns(2)
        with chk_col1:
            check_folder_input = st.text_input(
                "Folder to verify",
                value=str(DEFAULT_FOLDER_PATH),
                key="check_folder_input",
            )
        with chk_col2:
            check_baseline_input = st.text_input(
                "Baseline JSON file",
                value=str(DEFAULT_BASELINE_PATH),
                key="check_baseline_input",
            )

        if st.button(
            "Run integrity check",
            type="primary",
            icon=":material/play_arrow:",
            key="btn_run_check",
        ):
            try:
                result = fw.check_folder(
                    Path(check_folder_input),
                    Path(check_baseline_input),
                    ignore_patterns=fw.DEFAULT_IGNORE_PATTERNS,
                )
                if not result.has_changes:
                    st.success(
                        f"All {len(result.unchanged)} file(s) match the baseline.",
                        title="Integrity verified",
                        icon=":material/check_circle:",
                    )
                else:
                    st.warning(
                        f"{len(result.added)} added, {len(result.modified)} modified, "
                        f"{len(result.deleted)} deleted.",
                        title="Changes detected",
                        icon=":material/warning:",
                    )
                st.code(fw.format_report(result), language="text")
            except Exception as exc:
                st.error(str(exc), title="Check failed", icon=":material/error:")

else:
    with st.container(border=True):
        st.subheader("Where FileWatch fits in real defense", icon=":material/security:")
        st.markdown(
            "File Integrity Monitoring (FIM) is a **detective control** inside defense-in-depth. "
            "In production security programs (aligned with **NIST CSF DE.CM**, **PCI DSS 11.5**, and "
            "**CIS Control 3/8**), FIM watches sensitive configs, binaries, and logs so defenders spot "
            "unauthorized modifications, persistence drops, or web-shell uploads quickly."
        )
        st.markdown(
            "It works best when paired with **preventive controls** (least-privilege ACLs, MFA, patch "
            "management), **visibility tools** (OS audit logs, EDR, centralized SIEM), and **recovery "
            "controls** (immutable offline backups)."
        )

    with st.container(border=True):
        st.subheader("Known limitations & how to reduce them", icon=":material/warning:")
        lim_df = pd.DataFrame(
            reporting.LIMITATIONS_AND_MITIGATIONS,
            columns=["Limitation", "How to reduce risk"],
        )
        st.table(
            lim_df,
            border="horizontal",
            alt="Table of FileWatch security limitations and recommended mitigations",
        )

    st.info(
        "Only monitor folders, servers, and files you own or have explicit written authorization to test. "
        "This tool is intended for defensive learning and authorized integrity auditing.",
        title="Ethical & legal notice",
        icon=":material/gavel:",
    )

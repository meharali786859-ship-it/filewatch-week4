"""
FileWatch: Continuous File Integrity Monitor (Week 4)
====================================================
Builds on Week 2 & Week 3's SHA-256 baseline checker and continuous `watch`
monitor with:
- Structured log parsing into event tables (`reporting.py`)
- Interactive Streamlit monitoring dashboard (`dashboard.py`)
- Self-contained HTML & Markdown integrity reports (`report` subcommand)
- Optional SQLite event persistence & date/type filtering (`sync-db` & `--db-file`)
- Continuous `watch` command (interval polling or optional `watchdog` events)
- Config-driven ignore rules using `fnmatch` (`filewatch.config.json`)
- Resilient scanning that logs PermissionError / disappeared files without stopping
- Coloured terminal alerts (with optional Windows desktop notifications)
- Clean Ctrl+C shutdown without tracebacks
- HMAC-SHA256 signing & verification of `baseline.json`
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime
import fnmatch
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path, PurePosixPath
import secrets
import subprocess
import sys
import threading
import time
from typing import Callable, Sequence

try:
    from watchdog.events import FileSystemEvent, FileSystemEventHandler
    from watchdog.observers import Observer

    WATCHDOG_AVAILABLE = True
except ImportError:  # pragma: no cover - optional runtime enhancement
    WATCHDOG_AVAILABLE = False

CHUNK_SIZE = 4096
DEFAULT_FOLDER = Path("test_folder")
DEFAULT_BASELINE = Path("baseline.json")
DEFAULT_CONFIG = Path("filewatch.config.json")
DEFAULT_LOG_FILE = Path("filewatch.log")
DEFAULT_DB_FILE = Path("filewatch_events.db")
DEFAULT_HMAC_KEY_FILE = Path("filewatch.key")
DEFAULT_INTERVAL = 2.0
HMAC_ENV_VAR = "FILEWATCH_HMAC_KEY"

DEFAULT_IGNORE_PATTERNS: tuple[str, ...] = (
    "*.tmp",
    "*.swp",
    "*.swx",
    "*~",
    ".git",
    ".git/*",
    "__pycache__",
    "__pycache__/*",
    "*.pyc",
    ".DS_Store",
    "Thumbs.db",
)

# ANSI styling codes for terminal alerts
ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"
ANSI_RED = "\033[91m"
ANSI_GREEN = "\033[92m"
ANSI_YELLOW = "\033[93m"
ANSI_CYAN = "\033[96m"
ANSI_MAGENTA = "\033[95m"


class BaselineTamperedError(ValueError):
    """Raised when baseline HMAC verification fails or signature is invalid."""


@dataclass(frozen=True)
class CheckResult:
    """Structured result of comparing a current snapshot against a baseline."""

    added: list[str]
    modified: list[tuple[str, str, str]]
    deleted: list[str]
    unchanged: list[str]

    @property
    def has_changes(self) -> bool:
        """Return True if any added, modified, or deleted files were detected."""
        return bool(self.added or self.modified or self.deleted)


@dataclass(frozen=True)
class ScanResult:
    """Result of a resilient folder scan including non-fatal access errors."""

    snapshot: dict[str, str]
    permission_errors: dict[str, str] = field(default_factory=dict)
    disappeared: list[str] = field(default_factory=list)
    other_errors: dict[str, str] = field(default_factory=dict)

    @property
    def unreadable_paths(self) -> set[str]:
        """Return paths that existed or failed during scan and must not be marked deleted."""
        return (
            set(self.permission_errors.keys())
            | set(self.disappeared)
            | set(self.other_errors.keys())
        )


@dataclass(frozen=True)
class WatchConfig:
    """Runtime configuration loaded from filewatch.config.json or defaults."""

    interval: float = DEFAULT_INTERVAL
    log_file: Path = DEFAULT_LOG_FILE
    ignore_patterns: tuple[str, ...] = DEFAULT_IGNORE_PATTERNS
    notify: bool = False
    hmac_key_file: Path = DEFAULT_HMAC_KEY_FILE
    db_file: Path | None = None


@dataclass(frozen=True)
class WatchStats:
    """Summary counters returned when the continuous monitor stops."""

    checks_run: int
    alerts_triggered: int
    errors_logged: int
    stopped_by_user: bool


def _enable_windows_ansi() -> bool:
    """Enable ANSI escape processing on Windows consoles when supported."""
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        if handle in (0, -1):
            return False
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_vt = 0x0004  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        if not (mode.value & enable_vt):
            return bool(kernel32.SetConsoleMode(handle, mode.value | enable_vt))
        return True
    except Exception:
        return False


def _supports_color(no_color: bool = False) -> bool:
    """Return True if coloured terminal output should be used."""
    if no_color or os.environ.get("NO_COLOR") is not None:
        return False
    if not sys.stdout.isatty():
        return False
    return _enable_windows_ansi()


def _style(text: str, *codes: str, use_color: bool) -> str:
    """Wrap text in ANSI codes when use_color is enabled."""
    if not use_color or not codes:
        return text
    return f"{''.join(codes)}{text}{ANSI_RESET}"


def hash_file(file_path: Path) -> str:
    """Return the SHA-256 hex digest for a file read in binary chunks."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            hasher.update(chunk)
    return hasher.hexdigest()


def _validate_folder(folder: Path) -> Path:
    """Validate that folder exists and is a directory."""
    if not folder.exists():
        raise FileNotFoundError(f"Target folder does not exist: {folder}")
    if not folder.is_dir():
        raise NotADirectoryError(f"Target path is not a folder: {folder}")
    return folder


def is_ignored(rel_posix_path: str, patterns: Sequence[str]) -> bool:
    """
    Return True if rel_posix_path matches any fnmatch ignore pattern.

    Checks the full relative POSIX path, the basename, and every parent path
    component so patterns like '*.tmp' and '.git' work for nested files too.
    """
    if not patterns:
        return False
    normalized = rel_posix_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.lstrip("/")
    if not normalized:
        return False
    parts = PurePosixPath(normalized).parts
    basename = parts[-1] if parts else normalized

    for raw_pattern in patterns:
        pattern = raw_pattern.replace("\\", "/").strip()
        if not pattern:
            continue
        if fnmatch.fnmatch(normalized, pattern):
            return True
        if fnmatch.fnmatch(basename, pattern):
            return True
        if any(fnmatch.fnmatch(part, pattern) for part in parts):
            return True
    return False


def _resolve_excluded_paths(paths: Sequence[str | Path | None]) -> set[Path]:
    """Resolve non-None paths safely for self-exclusion during folder walks."""
    resolved: set[Path] = set()
    for item in paths:
        if item is None:
            continue
        try:
            resolved.add(Path(item).resolve())
        except OSError:
            resolved.add(Path(item).absolute())
    return resolved


def _is_excluded_path(candidate: Path, excluded: set[Path]) -> bool:
    """Return True if candidate matches any resolved path in excluded."""
    if not excluded:
        return False
    try:
        return candidate.resolve() in excluded
    except OSError:
        return candidate.absolute() in excluded


def scan_folder(
    folder: str | Path = DEFAULT_FOLDER,
    *,
    exclude_paths: Sequence[str | Path | None] = (),
    ignore_patterns: Sequence[str] = (),
) -> ScanResult:
    """
    Recursively walk folder, apply ignore patterns, and hash readable files.

    Permission errors, disappeared files, and directory access errors are
    captured in ScanResult instead of aborting the scan.
    """
    root = _validate_folder(Path(folder))
    excluded = _resolve_excluded_paths(exclude_paths)

    snapshot: dict[str, str] = {}
    permission_errors: dict[str, str] = {}
    disappeared: list[str] = []
    other_errors: dict[str, str] = {}

    def _on_walk_error(exc: OSError) -> None:
        bad_path = Path(exc.filename) if exc.filename else root
        try:
            rel_err = bad_path.relative_to(root).as_posix() or "."
        except ValueError:
            rel_err = str(bad_path)
        if rel_err != "." and is_ignored(rel_err, ignore_patterns):
            return
        if isinstance(exc, PermissionError):
            permission_errors[rel_err] = str(exc)
        elif isinstance(exc, FileNotFoundError):
            disappeared.append(rel_err)
        else:
            other_errors[rel_err] = str(exc)

    for current_root, dirnames, filenames in os.walk(
        root, followlinks=False, onerror=_on_walk_error
    ):
        root_path = Path(current_root)

        # Prune ignored directories before os.walk descends into them.
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            dir_full = root_path / dirname
            rel_dir = dir_full.relative_to(root).as_posix()
            if is_ignored(rel_dir, ignore_patterns):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            full_path = root_path / filename
            if _is_excluded_path(full_path, excluded):
                continue
            rel_path = full_path.relative_to(root).as_posix()
            if is_ignored(rel_path, ignore_patterns):
                continue

            try:
                snapshot[rel_path] = hash_file(full_path)
            except PermissionError as exc:
                permission_errors[rel_path] = str(exc)
            except FileNotFoundError:
                disappeared.append(rel_path)
            except OSError as exc:
                other_errors[rel_path] = str(exc)

    return ScanResult(
        snapshot=dict(sorted(snapshot.items())),
        permission_errors=dict(sorted(permission_errors.items())),
        disappeared=sorted(disappeared),
        other_errors=dict(sorted(other_errors.items())),
    )


def build_snapshot(
    folder: str | Path = DEFAULT_FOLDER,
    exclude_file: str | Path | None = None,
    ignore_patterns: Sequence[str] = (),
) -> dict[str, str]:
    """
    Recursively walk folder (including subfolders) and return a dictionary
    mapping relative POSIX file paths to their SHA-256 hashes.
    """
    result = scan_folder(
        folder,
        exclude_paths=(exclude_file,),
        ignore_patterns=ignore_patterns,
    )
    return result.snapshot


def load_config(config_path: str | Path | None = None) -> WatchConfig:
    """
    Load WatchConfig from JSON if provided or if default config exists.

    Raises FileNotFoundError if an explicit config_path does not exist.
    """
    explicit = config_path is not None
    target = Path(config_path) if config_path is not None else DEFAULT_CONFIG

    if not target.exists():
        if explicit:
            raise FileNotFoundError(f"Config file not found: {target}")
        return WatchConfig()

    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Config file '{target}' contains invalid JSON: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(f"Config file '{target}' must contain a JSON object.")

    interval = raw.get("interval", DEFAULT_INTERVAL)
    if not isinstance(interval, (int, float)) or isinstance(interval, bool) or interval <= 0:
        raise ValueError(f"Config 'interval' must be a positive number, got: {interval!r}")

    log_file = raw.get("log_file", str(DEFAULT_LOG_FILE))
    if not isinstance(log_file, str) or not log_file.strip():
        raise ValueError("Config 'log_file' must be a non-empty string.")

    patterns = raw.get("ignore_patterns", list(DEFAULT_IGNORE_PATTERNS))
    if not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns):
        raise ValueError("Config 'ignore_patterns' must be a list of strings.")

    notify = raw.get("notify", False)
    if not isinstance(notify, bool):
        raise ValueError("Config 'notify' must be a boolean.")

    hmac_key_file = raw.get("hmac_key_file", str(DEFAULT_HMAC_KEY_FILE))
    if not isinstance(hmac_key_file, str) or not hmac_key_file.strip():
        raise ValueError("Config 'hmac_key_file' must be a non-empty string.")

    raw_db_file = raw.get("db_file")
    if raw_db_file is None or (isinstance(raw_db_file, str) and not raw_db_file.strip()):
        db_file: Path | None = None
    elif isinstance(raw_db_file, str):
        db_file = Path(raw_db_file)
    else:
        raise ValueError("Config 'db_file' must be a non-empty string or null.")

    return WatchConfig(
        interval=float(interval),
        log_file=Path(log_file),
        ignore_patterns=tuple(patterns),
        notify=notify,
        hmac_key_file=Path(hmac_key_file),
        db_file=db_file,
    )


def signature_path_for(baseline_path: str | Path) -> Path:
    """Return the sidecar HMAC signature file path for a baseline JSON file."""
    target = Path(baseline_path)
    return Path(f"{target}.sig")


def compute_hmac_hex(data: bytes, key: bytes) -> str:
    """Compute lowercase hex HMAC-SHA256 digest for raw bytes."""
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def resolve_hmac_key(
    *,
    hmac_key: str | bytes | None = None,
    hmac_key_file: str | Path | None = None,
    create_if_missing: bool = False,
) -> bytes | None:
    """
    Resolve an HMAC key from explicit value, env var, or key file.

    When create_if_missing is True and no key source exists yet, generates a
    256-bit random hex key and stores it at hmac_key_file (or DEFAULT_HMAC_KEY_FILE).
    """
    if hmac_key is not None:
        key_bytes = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else hmac_key
        if not key_bytes:
            raise ValueError("HMAC key must not be empty.")
        return key_bytes

    env_key = os.environ.get(HMAC_ENV_VAR)
    if env_key:
        return env_key.encode("utf-8")

    key_path = Path(hmac_key_file) if hmac_key_file is not None else DEFAULT_HMAC_KEY_FILE
    if key_path.exists():
        content = key_path.read_text(encoding="utf-8").strip()
        if not content:
            raise ValueError(f"HMAC key file '{key_path}' is empty.")
        return content.encode("utf-8")

    if create_if_missing:
        generated = secrets.token_hex(32)
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_text(generated + "\n", encoding="utf-8")
        return generated.encode("utf-8")

    return None


def sign_baseline(
    baseline_path: str | Path = DEFAULT_BASELINE,
    key: bytes | str | None = None,
    *,
    hmac_key_file: str | Path | None = None,
) -> Path:
    """Create or overwrite the HMAC-SHA256 signature file for baseline_path."""
    target = Path(baseline_path)
    if not target.is_file():
        raise FileNotFoundError(f"Cannot sign missing baseline file: {target}")

    resolved_key = resolve_hmac_key(
        hmac_key=key,
        hmac_key_file=hmac_key_file,
        create_if_missing=True,
    )
    assert resolved_key is not None
    digest = compute_hmac_hex(target.read_bytes(), resolved_key)
    sig_path = signature_path_for(target)
    payload = {
        "algorithm": "HMAC-SHA256",
        "baseline": target.name,
        "signature": digest,
    }
    sig_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return sig_path


def verify_baseline_hmac(
    baseline_path: str | Path = DEFAULT_BASELINE,
    *,
    hmac_key: str | bytes | None = None,
    hmac_key_file: str | Path | None = None,
    require_signature: bool = False,
) -> bool:
    """
    Verify baseline_path against its sidecar .sig file if present or required.

    Returns True if verified, False if no signature and not required.
    Raises BaselineTamperedError if signature is missing when required or mismatches.
    """
    target = Path(baseline_path)
    sig_path = signature_path_for(target)
    key_bytes = resolve_hmac_key(
        hmac_key=hmac_key,
        hmac_key_file=hmac_key_file,
        create_if_missing=False,
    )

    if not sig_path.exists():
        if require_signature or hmac_key is not None or os.environ.get(HMAC_ENV_VAR):
            raise BaselineTamperedError(
                f"Missing HMAC signature file '{sig_path}' for '{target}'."
            )
        return False

    if key_bytes is None:
        raise BaselineTamperedError(
            f"Signature '{sig_path}' exists, but no HMAC key was provided "
            f"(pass --hmac-key, --hmac-key-file, or set {HMAC_ENV_VAR})."
        )

    try:
        sig_data = json.loads(sig_path.read_text(encoding="utf-8"))
        recorded_sig = sig_data["signature"]
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise BaselineTamperedError(
            f"Invalid HMAC signature file '{sig_path}': {exc}"
        ) from exc

    if not isinstance(recorded_sig, str) or not recorded_sig:
        raise BaselineTamperedError(f"Empty or malformed signature in '{sig_path}'.")

    expected_sig = compute_hmac_hex(target.read_bytes(), key_bytes)
    if not hmac.compare_digest(expected_sig, recorded_sig):
        raise BaselineTamperedError(
            f"Baseline integrity check failed (HMAC mismatch): '{target}' may have been tampered with!"
        )
    return True


def save_baseline(
    folder: str | Path = DEFAULT_FOLDER,
    baseline_path: str | Path = DEFAULT_BASELINE,
    *,
    ignore_patterns: Sequence[str] = (),
    exclude_paths: Sequence[str | Path | None] = (),
    sign: bool = False,
    hmac_key: str | bytes | None = None,
    hmac_key_file: str | Path | None = None,
) -> dict[str, str]:
    """Build a snapshot of folder and write it as JSON to baseline_path."""
    target = Path(baseline_path)
    sig_path = signature_path_for(target)
    all_excludes = (target, sig_path, *exclude_paths)
    snapshot = scan_folder(
        folder,
        exclude_paths=all_excludes,
        ignore_patterns=ignore_patterns,
    ).snapshot

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")

    should_sign = sign or hmac_key is not None or bool(os.environ.get(HMAC_ENV_VAR))
    if should_sign:
        sign_baseline(target, key=hmac_key, hmac_key_file=hmac_key_file)

    return snapshot


def load_baseline(
    baseline_path: str | Path = DEFAULT_BASELINE,
    *,
    hmac_key: str | bytes | None = None,
    hmac_key_file: str | Path | None = None,
    require_signature: bool = False,
) -> dict[str, str]:
    """Load, optionally HMAC-verify, and validate a saved baseline JSON dictionary."""
    target = Path(baseline_path)
    if not target.exists():
        raise FileNotFoundError(
            f"Baseline file '{target}' not found. Run 'baseline' first."
        )

    verify_baseline_hmac(
        target,
        hmac_key=hmac_key,
        hmac_key_file=hmac_key_file,
        require_signature=require_signature,
    )

    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Baseline file '{target}' contains invalid JSON: {exc}") from exc

    if not isinstance(data, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in data.items()
    ):
        raise ValueError(
            f"Baseline file '{target}' must map relative file paths to hash strings."
        )
    return data


def compare_snapshots(
    baseline: dict[str, str],
    current: dict[str, str],
) -> CheckResult:
    """Compare baseline and current snapshots using set operations on keys."""
    baseline_paths = set(baseline.keys())
    current_paths = set(current.keys())

    added = sorted(current_paths - baseline_paths)
    deleted = sorted(baseline_paths - current_paths)
    common = sorted(baseline_paths & current_paths)

    modified: list[tuple[str, str, str]] = []
    unchanged: list[str] = []
    for path in common:
        if baseline[path] != current[path]:
            modified.append((path, baseline[path], current[path]))
        else:
            unchanged.append(path)

    return CheckResult(
        added=added,
        modified=modified,
        deleted=deleted,
        unchanged=unchanged,
    )


def check_folder(
    folder: str | Path = DEFAULT_FOLDER,
    baseline_path: str | Path = DEFAULT_BASELINE,
    *,
    ignore_patterns: Sequence[str] = (),
    exclude_paths: Sequence[str | Path | None] = (),
    hmac_key: str | bytes | None = None,
    hmac_key_file: str | Path | None = None,
    require_signature: bool = False,
) -> CheckResult:
    """Load baseline_path, snapshot folder, and return their comparison."""
    baseline = load_baseline(
        baseline_path,
        hmac_key=hmac_key,
        hmac_key_file=hmac_key_file,
        require_signature=require_signature,
    )
    target = Path(baseline_path)
    scan = scan_folder(
        folder,
        exclude_paths=(target, signature_path_for(target), *exclude_paths),
        ignore_patterns=ignore_patterns,
    )
    return compare_snapshots(baseline, scan.snapshot)


def format_report(result: CheckResult) -> str:
    """Format a human-readable integrity report with separate change sections."""
    if not result.has_changes:
        return (
            f"No changes detected. All {len(result.unchanged)} file(s) "
            "match the baseline."
        )

    lines: list[str] = []

    lines.append(f"=== ADDED FILES ({len(result.added)}) ===")
    if result.added:
        lines.extend(f"  + {path}" for path in result.added)
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append(f"=== MODIFIED FILES ({len(result.modified)}) ===")
    if result.modified:
        for path, old_hash, new_hash in result.modified:
            lines.append(f"  ~ {path}")
            lines.append(f"      baseline: {old_hash}")
            lines.append(f"      current : {new_hash}")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append(f"=== DELETED FILES ({len(result.deleted)}) ===")
    if result.deleted:
        lines.extend(f"  - {path}" for path in result.deleted)
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append(
        f"Summary: {len(result.unchanged)} unchanged, "
        f"{len(result.added)} added, "
        f"{len(result.modified)} modified, "
        f"{len(result.deleted)} deleted."
    )
    return "\n".join(lines)


def configure_logger(
    log_file: str | Path = DEFAULT_LOG_FILE,
    *,
    logger_name: str = "filewatch",
) -> logging.Logger:
    """Configure a structured file logger writing timestamped entries to log_file."""
    target = Path(log_file)
    target.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(logger_name)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    # Close existing handlers cleanly before attaching a fresh FileHandler.
    for handler in list(logger.handlers):
        handler.close()
        logger.removeHandler(handler)

    file_handler = logging.FileHandler(target, mode="a", encoding="utf-8")
    file_handler.setLevel(logging.INFO)
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    return logger


def close_logger(logger: logging.Logger) -> None:
    """Flush and close all handlers attached to logger."""
    for handler in list(logger.handlers):
        handler.flush()
        handler.close()
        logger.removeHandler(handler)


def send_desktop_notification(title: str, message: str) -> None:
    """Send a best-effort desktop notification on Windows without blocking/crashing."""
    if os.name != "nt":
        return
    try:
        safe_title = title.replace("'", "''")
        safe_msg = message.replace("'", "''")
        ps_script = (
            "Add-Type -AssemblyName System.Windows.Forms; "
            "$n = New-Object System.Windows.Forms.NotifyIcon; "
            "$n.Icon = [System.Drawing.SystemIcons]::Warning; "
            "$n.Visible = $true; "
            f"$n.ShowBalloonTip(4000, '{safe_title}', '{safe_msg}', "
            "[System.Windows.Forms.ToolTipIcon]::Warning); "
            "Start-Sleep -Milliseconds 300; $n.Dispose()"
        )
        subprocess.Popen(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def _print_colored_alert(
    result: CheckResult,
    *,
    snapshot: dict[str, str],
    use_color: bool,
    out: Callable[[str], None] = print,
) -> None:
    """Render a prominent coloured terminal alert for detected changes."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total = len(result.added) + len(result.modified) + len(result.deleted)
    header = f"[ALERT {timestamp}] {total} file integrity change(s) detected!"
    out("")
    out(_style(header, ANSI_BOLD, ANSI_RED, use_color=use_color))

    for path in result.added:
        digest = snapshot.get(path, "")[:12]
        out(_style(f"  + ADDED    {path} (sha256={digest}...)", ANSI_GREEN, use_color=use_color))

    for path, old_hash, new_hash in result.modified:
        out(
            _style(
                f"  ~ MODIFIED {path} ({old_hash[:12]}... -> {new_hash[:12]}...)",
                ANSI_YELLOW,
                use_color=use_color,
            )
        )

    for path in result.deleted:
        out(_style(f"  - DELETED  {path}", ANSI_RED, use_color=use_color))


def _record_db_event(
    db_file: Path | None,
    *,
    event_type: str,
    level: str,
    path: str = "",
    old_hash: str = "",
    new_hash: str = "",
    details: str = "",
) -> None:
    """Best-effort SQLite event write when ``db_file`` is enabled."""
    if db_file is None:
        return
    try:
        import reporting

        reporting.record_event(
            db_file,
            event_type=event_type,
            level=level,
            path=path,
            old_hash=old_hash,
            new_hash=new_hash,
            details=details,
        )
    except Exception:
        # Never let optional DB persistence crash live file integrity monitoring.
        pass


def _log_changes(
    logger: logging.Logger,
    result: CheckResult,
    snapshot: dict[str, str],
    db_file: Path | None = None,
) -> None:
    """Write one structured timestamped log line for each detected file change."""
    for path in result.added:
        digest = snapshot.get(path, "")
        logger.warning("ADDED | %s | sha256=%s", path, digest)
        _record_db_event(
            db_file,
            event_type="ADDED",
            level="WARNING",
            path=path,
            new_hash=digest,
            details=f"sha256={digest[:16]}" if digest else "",
        )
    for path, old_hash, new_hash in result.modified:
        logger.warning(
            "MODIFIED | %s | old=%s | new=%s",
            path,
            old_hash[:16],
            new_hash[:16],
        )
        _record_db_event(
            db_file,
            event_type="MODIFIED",
            level="WARNING",
            path=path,
            old_hash=old_hash[:16],
            new_hash=new_hash[:16],
            details=f"{old_hash[:16]} -> {new_hash[:16]}",
        )
    for path in result.deleted:
        logger.warning("DELETED | %s", path)
        _record_db_event(
            db_file,
            event_type="DELETED",
            level="WARNING",
            path=path,
            details="File removed",
        )


def _log_scan_errors(
    logger: logging.Logger,
    scan: ScanResult,
    *,
    use_color: bool,
    db_file: Path | None = None,
    out: Callable[[str], None] = print,
) -> int:
    """Log permission errors and transient scan warnings, returning error count."""
    count = 0
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    for rel_path, err in scan.permission_errors.items():
        logger.error("PERMISSION_ERROR | %s | %s", rel_path, err)
        _record_db_event(
            db_file,
            event_type="PERMISSION_ERROR",
            level="ERROR",
            path=rel_path,
            details=err,
        )
        out(
            _style(
                f"[WARN  {timestamp}] Permission denied reading '{rel_path}' — continuing.",
                ANSI_MAGENTA,
                use_color=use_color,
            )
        )
        count += 1

    for rel_path in scan.disappeared:
        logger.warning("DISAPPEARED | %s | File vanished during scan", rel_path)
        _record_db_event(
            db_file,
            event_type="DISAPPEARED",
            level="WARNING",
            path=rel_path,
            details="File vanished during scan",
        )
        count += 1

    for rel_path, err in scan.other_errors.items():
        logger.error("SCAN_ERROR | %s | %s", rel_path, err)
        _record_db_event(
            db_file,
            event_type="SCAN_ERROR",
            level="ERROR",
            path=rel_path,
            details=err,
        )
        out(
            _style(
                f"[WARN  {timestamp}] Error reading '{rel_path}': {err}",
                ANSI_MAGENTA,
                use_color=use_color,
            )
        )
        count += 1

    return count


def _build_effective_snapshot(
    previous_snapshot: dict[str, str],
    scan: ScanResult,
) -> dict[str, str]:
    """
    Merge current readable hashes with previous hashes for unreadable paths.

    This ensures a locked file (PermissionError) or file that vanished mid-scan
    is not falsely reported as DELETED.
    """
    effective = dict(scan.snapshot)
    for unreadable in scan.unreadable_paths:
        if unreadable in previous_snapshot:
            effective[unreadable] = previous_snapshot[unreadable]
    return effective


def _run_watch_cycle(
    *,
    folder: Path,
    baseline_path: Path,
    known_snapshot: dict[str, str],
    exclude_paths: Sequence[Path],
    ignore_patterns: Sequence[str],
    logger: logging.Logger,
    use_color: bool,
    notify: bool,
    hmac_key: str | bytes | None,
    hmac_key_file: Path | None,
    hmac_active: bool,
    tamper_alerted: bool,
    db_file: Path | None = None,
    out: Callable[[str], None],
) -> tuple[dict[str, str], int, int, bool]:
    """Execute one integrity check cycle and return updated state and counters."""
    alerts = 0
    errors = 0

    if hmac_active:
        try:
            verify_baseline_hmac(
                baseline_path,
                hmac_key=hmac_key,
                hmac_key_file=hmac_key_file,
                require_signature=True,
            )
            tamper_alerted = False
        except BaselineTamperedError as exc:
            errors += 1
            if not tamper_alerted:
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                logger.critical("BASELINE_TAMPERED | %s", exc)
                _record_db_event(
                    db_file,
                    event_type="BASELINE_TAMPERED",
                    level="CRITICAL",
                    details=str(exc),
                )
                out(
                    _style(
                        f"[CRITICAL {timestamp}] {exc}",
                        ANSI_BOLD,
                        ANSI_RED,
                        use_color=use_color,
                    )
                )
                if notify:
                    send_desktop_notification("FileWatch CRITICAL Alert", str(exc))
                alerts += 1
                tamper_alerted = True

    try:
        scan = scan_folder(
            folder,
            exclude_paths=exclude_paths,
            ignore_patterns=ignore_patterns,
        )
    except (FileNotFoundError, NotADirectoryError, PermissionError, OSError) as exc:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        logger.error("FOLDER_SCAN_ERROR | %s | %s", folder, exc)
        _record_db_event(
            db_file,
            event_type="FOLDER_SCAN_ERROR",
            level="ERROR",
            path=str(folder),
            details=str(exc),
        )
        out(
            _style(
                f"[WARN  {timestamp}] Unable to scan '{folder}': {exc}",
                ANSI_MAGENTA,
                use_color=use_color,
            )
        )
        return known_snapshot, alerts, errors + 1, tamper_alerted

    errors += _log_scan_errors(logger, scan, use_color=use_color, db_file=db_file, out=out)
    effective_snapshot = _build_effective_snapshot(known_snapshot, scan)
    diff = compare_snapshots(known_snapshot, effective_snapshot)

    if diff.has_changes:
        _log_changes(logger, diff, effective_snapshot, db_file=db_file)
        _print_colored_alert(diff, snapshot=effective_snapshot, use_color=use_color, out=out)
        if notify:
            summary = (
                f"+{len(diff.added)} added, "
                f"~{len(diff.modified)} modified, "
                f"-{len(diff.deleted)} deleted"
            )
            send_desktop_notification("FileWatch Integrity Alert", summary)
        alerts += 1
        known_snapshot = effective_snapshot

    return known_snapshot, alerts, errors, tamper_alerted


def _start_watchdog_observer(
    folder: Path,
    ignore_patterns: Sequence[str],
    exclude_paths: set[Path],
    change_event: threading.Event,
) -> "Observer":
    """Start a watchdog Observer that signals change_event on non-ignored file events."""

    class _WatchHandler(FileSystemEventHandler):
        def on_any_event(self, event: "FileSystemEvent") -> None:
            if event.is_directory and event.event_type not in ("deleted", "moved"):
                return
            src = Path(event.src_path)
            if _is_excluded_path(src, exclude_paths):
                return
            try:
                rel = src.relative_to(folder).as_posix()
            except ValueError:
                rel = src.name
            if is_ignored(rel, ignore_patterns):
                return
            dest_path = getattr(event, "dest_path", "")
            if dest_path:
                dest = Path(dest_path)
                try:
                    dest_rel = dest.relative_to(folder).as_posix()
                except ValueError:
                    dest_rel = dest.name
                if is_ignored(dest_rel, ignore_patterns) and is_ignored(rel, ignore_patterns):
                    return
            change_event.set()

    observer = Observer()
    observer.schedule(_WatchHandler(), str(folder), recursive=True)
    observer.start()
    return observer


def _flush_print(text: str = "") -> None:
    """Print line immediately with flush=True for responsive live alerts."""
    print(text, flush=True)


def watch_folder(
    folder: str | Path = DEFAULT_FOLDER,
    baseline_path: str | Path = DEFAULT_BASELINE,
    *,
    interval: float = DEFAULT_INTERVAL,
    log_file: str | Path = DEFAULT_LOG_FILE,
    ignore_patterns: Sequence[str] = DEFAULT_IGNORE_PATTERNS,
    config_path: str | Path | None = None,
    notify: bool = False,
    use_watchdog: bool = False,
    no_color: bool = False,
    hmac_key: str | bytes | None = None,
    hmac_key_file: str | Path | None = None,
    db_file: str | Path | None = None,
    stop_event: threading.Event | None = None,
    max_checks: int | None = None,
    out: Callable[[str], None] = _flush_print,
) -> WatchStats:
    """
    Continuously monitor folder for changes against baseline_path.

    Logs changes and errors with timestamps to log_file, prints coloured alerts,
    and exits cleanly on Ctrl+C (KeyboardInterrupt) or when stop_event is set.
    """
    if interval <= 0:
        raise ValueError(f"Watch interval must be positive, got: {interval}")
    if use_watchdog and not WATCHDOG_AVAILABLE:
        raise RuntimeError(
            "The 'watchdog' library is not installed. Run without --watchdog or install watchdog."
        )

    target_folder = _validate_folder(Path(folder))
    target_baseline = Path(baseline_path)
    target_log = Path(log_file)
    resolved_db = Path(db_file) if db_file is not None else None
    resolved_key_file = Path(hmac_key_file) if hmac_key_file is not None else None
    sig_path = signature_path_for(target_baseline)
    hmac_active = sig_path.exists() or hmac_key is not None or bool(os.environ.get(HMAC_ENV_VAR))

    known_snapshot = load_baseline(
        target_baseline,
        hmac_key=hmac_key,
        hmac_key_file=resolved_key_file,
        require_signature=hmac_active,
    )

    use_color = _supports_color(no_color=no_color)
    logger = configure_logger(target_log)
    effective_config = Path(config_path) if config_path is not None else (
        DEFAULT_CONFIG if DEFAULT_CONFIG.exists() else None
    )
    exclude_list = [
        target_baseline,
        sig_path,
        target_log,
        resolved_db,
        effective_config,
        resolved_key_file,
    ]
    exclude_set = _resolve_excluded_paths(exclude_list)

    mode_label = "watchdog" if use_watchdog else f"polling every {interval:g}s"
    logger.info(
        "START | folder='%s' | baseline='%s' | mode='%s' | hmac=%s | ignore=%s",
        target_folder,
        target_baseline,
        mode_label,
        "verified" if hmac_active else "disabled",
        list(ignore_patterns),
    )
    _record_db_event(
        resolved_db,
        event_type="START",
        level="INFO",
        details=(
            f"folder='{target_folder}' | baseline='{target_baseline}' | "
            f"mode='{mode_label}' | hmac={'verified' if hmac_active else 'disabled'}"
        ),
    )

    out(_style("FileWatch Continuous Monitor Started", ANSI_BOLD, ANSI_CYAN, use_color=use_color))
    out(f"  Folder   : {target_folder}")
    out(f"  Baseline : {target_baseline} ({len(known_snapshot)} file(s), HMAC={'ON' if hmac_active else 'OFF'})")
    out(f"  Mode     : {mode_label}")
    out(f"  Log file : {target_log}")
    if resolved_db is not None:
        out(f"  SQLite DB: {resolved_db}")
    out(f"  Ignoring : {', '.join(ignore_patterns) if ignore_patterns else '(none)'}")
    out(_style("  Press Ctrl+C to stop cleanly.", ANSI_DIM, use_color=use_color))

    checks_run = 0
    alerts_triggered = 0
    errors_logged = 0
    stopped_by_user = False
    tamper_alerted = False
    observer = None
    change_event = threading.Event()
    local_stop = stop_event or threading.Event()

    try:
        # Initial check catches drift present when watch starts.
        known_snapshot, delta_alerts, delta_errors, tamper_alerted = _run_watch_cycle(
            folder=target_folder,
            baseline_path=target_baseline,
            known_snapshot=known_snapshot,
            exclude_paths=tuple(exclude_set),
            ignore_patterns=ignore_patterns,
            logger=logger,
            use_color=use_color,
            notify=notify,
            hmac_key=hmac_key,
            hmac_key_file=resolved_key_file,
            hmac_active=hmac_active,
            tamper_alerted=tamper_alerted,
            db_file=resolved_db,
            out=out,
        )
        checks_run += 1
        alerts_triggered += delta_alerts
        errors_logged += delta_errors

        if use_watchdog:
            observer = _start_watchdog_observer(
                target_folder, ignore_patterns, exclude_set, change_event
            )

        while not local_stop.is_set():
            if max_checks is not None and checks_run >= max_checks:
                break

            if use_watchdog:
                triggered = change_event.wait(timeout=0.25)
                if not triggered:
                    continue
                # Brief debounce so multi-step editor saves settle before hashing.
                if local_stop.wait(timeout=min(0.2, interval)):
                    break
                change_event.clear()
            else:
                if local_stop.wait(timeout=interval):
                    break

            known_snapshot, delta_alerts, delta_errors, tamper_alerted = _run_watch_cycle(
                folder=target_folder,
                baseline_path=target_baseline,
                known_snapshot=known_snapshot,
                exclude_paths=tuple(exclude_set),
                ignore_patterns=ignore_patterns,
                logger=logger,
                use_color=use_color,
                notify=notify,
                hmac_key=hmac_key,
                hmac_key_file=resolved_key_file,
                hmac_active=hmac_active,
                tamper_alerted=tamper_alerted,
                db_file=resolved_db,
                out=out,
            )
            checks_run += 1
            alerts_triggered += delta_alerts
            errors_logged += delta_errors
    except KeyboardInterrupt:
        stopped_by_user = True
        logger.info(
            "STOP | Monitor stopped cleanly by user (Ctrl+C) | checks=%d | alerts=%d | errors=%d",
            checks_run,
            alerts_triggered,
            errors_logged,
        )
        _record_db_event(
            resolved_db,
            event_type="STOP",
            level="INFO",
            details=(
                f"Monitor stopped cleanly by user (Ctrl+C) | "
                f"checks={checks_run} | alerts={alerts_triggered} | errors={errors_logged}"
            ),
        )
        out("")
        out(
            _style(
                f"FileWatch stopped cleanly (checks={checks_run}, alerts={alerts_triggered}, errors={errors_logged}).",
                ANSI_CYAN,
                use_color=use_color,
            )
        )
    finally:
        if observer is not None:
            observer.stop()
            observer.join(timeout=2.0)
        if not stopped_by_user:
            logger.info(
                "STOP | Monitor exited | checks=%d | alerts=%d | errors=%d",
                checks_run,
                alerts_triggered,
                errors_logged,
            )
            _record_db_event(
                resolved_db,
                event_type="STOP",
                level="INFO",
                details=(
                    f"Monitor exited | checks={checks_run} | "
                    f"alerts={alerts_triggered} | errors={errors_logged}"
                ),
            )
        close_logger(logger)

    return WatchStats(
        checks_run=checks_run,
        alerts_triggered=alerts_triggered,
        errors_logged=errors_logged,
        stopped_by_user=stopped_by_user,
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for baseline, check, and watch commands."""
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--folder",
        type=Path,
        default=DEFAULT_FOLDER,
        help="Folder to monitor (default: test_folder).",
    )
    common.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE,
        help="Baseline JSON file path (default: baseline.json).",
    )
    common.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to JSON config file (default: filewatch.config.json if present).",
    )
    common.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="Extra fnmatch ignore pattern (can be repeated, e.g. --ignore '*.bak').",
    )
    common.add_argument(
        "--hmac-key",
        default=None,
        help=f"HMAC secret key for signing/verifying baseline (or set {HMAC_ENV_VAR}).",
    )
    common.add_argument(
        "--hmac-key-file",
        type=Path,
        default=None,
        help="Path to HMAC key file (default from config or filewatch.key).",
    )

    parser = argparse.ArgumentParser(
        prog="filewatch",
        description="FileWatch: File Integrity Monitor, Reporter & Dashboard Tool (Week 4).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    baseline_parser = subparsers.add_parser(
        "baseline",
        parents=[common],
        help="Walk folder recursively and save hashes to baseline.json.",
    )
    baseline_parser.add_argument(
        "--sign",
        action="store_true",
        help="Sign baseline.json with HMAC-SHA256 (writes baseline.json.sig).",
    )

    check_parser = subparsers.add_parser(
        "check",
        parents=[common],
        help="Compare current folder snapshot against baseline.json.",
    )
    check_parser.add_argument(
        "--verify-hmac",
        action="store_true",
        help="Require a valid HMAC signature sidecar (baseline.json.sig).",
    )

    watch_parser = subparsers.add_parser(
        "watch",
        parents=[common],
        help="Continuously monitor folder, log changes to filewatch.log, and alert.",
    )
    watch_parser.add_argument(
        "--interval",
        type=float,
        default=None,
        help=f"Polling interval in seconds (default from config or {DEFAULT_INTERVAL}).",
    )
    watch_parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        help=f"Log file path (default from config or {DEFAULT_LOG_FILE}).",
    )
    watch_parser.add_argument(
        "--watchdog",
        action="store_true",
        help="Use the watchdog library for filesystem event monitoring.",
    )
    watch_parser.add_argument(
        "--notify",
        action="store_true",
        help="Show Windows desktop toast/balloon notifications on changes.",
    )
    watch_parser.add_argument(
        "--db-file",
        type=Path,
        default=None,
        help="Optional SQLite database file to also record events (stretch goal).",
    )
    watch_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable coloured terminal alerts.",
    )

    report_parser = subparsers.add_parser(
        "report",
        parents=[common],
        help="Generate an HTML or Markdown integrity report from filewatch.log or SQLite.",
    )
    report_parser.add_argument(
        "--source",
        choices=("log", "sqlite"),
        default="log",
        help="Read events from 'log' (default) or 'sqlite' database.",
    )
    report_parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        help=f"Log file path (default from config or {DEFAULT_LOG_FILE}).",
    )
    report_parser.add_argument(
        "--db-file",
        type=Path,
        default=None,
        help=f"SQLite DB path (default from config or {DEFAULT_DB_FILE}).",
    )
    report_parser.add_argument(
        "--format",
        choices=("html", "md"),
        default="html",
        help="Output report format: 'html' (default) or 'md'.",
    )
    report_parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output path (default: reports/integrity_report.<format>).",
    )
    report_parser.add_argument(
        "--title",
        default="FileWatch Integrity Report",
        help="Report heading title.",
    )
    report_parser.add_argument(
        "--start-date",
        default=None,
        help="Include events on or after YYYY-MM-DD.",
    )
    report_parser.add_argument(
        "--end-date",
        default=None,
        help="Include events on or before YYYY-MM-DD.",
    )
    report_parser.add_argument(
        "--types",
        default=None,
        help="Comma-separated event types to include (e.g. ADDED,MODIFIED,DELETED).",
    )

    sync_parser = subparsers.add_parser(
        "sync-db",
        parents=[common],
        help="Import filewatch.log entries into SQLite idempotently (stretch goal).",
    )
    sync_parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        help=f"Log file path (default from config or {DEFAULT_LOG_FILE}).",
    )
    sync_parser.add_argument(
        "--db-file",
        type=Path,
        default=None,
        help=f"SQLite DB path (default from config or {DEFAULT_DB_FILE}).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning 0 when clean/stopped and 1 on changes or errors."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
        ignore_patterns = tuple(config.ignore_patterns) + tuple(args.ignore)
        key_file = args.hmac_key_file if args.hmac_key_file is not None else config.hmac_key_file

        if args.command == "baseline":
            snapshot = save_baseline(
                args.folder,
                args.baseline,
                ignore_patterns=ignore_patterns,
                exclude_paths=(config.log_file, args.config, key_file),
                sign=args.sign,
                hmac_key=args.hmac_key,
                hmac_key_file=key_file,
            )
            msg = (
                f"Baseline saved for {len(snapshot)} file(s) "
                f"in '{args.folder}' -> '{args.baseline}'."
            )
            if args.sign or args.hmac_key is not None or os.environ.get(HMAC_ENV_VAR):
                msg += f" Signed -> '{signature_path_for(args.baseline)}'."
            print(msg)
            return 0

        if args.command == "check":
            result = check_folder(
                args.folder,
                args.baseline,
                ignore_patterns=ignore_patterns,
                exclude_paths=(config.log_file, args.config, key_file),
                hmac_key=args.hmac_key,
                hmac_key_file=key_file,
                require_signature=args.verify_hmac,
            )
            print(format_report(result))
            return 1 if result.has_changes else 0

        if args.command == "watch":
            interval = args.interval if args.interval is not None else config.interval
            log_file = args.log_file if args.log_file is not None else config.log_file
            db_file = args.db_file if args.db_file is not None else config.db_file
            notify = args.notify or config.notify
            watch_folder(
                args.folder,
                args.baseline,
                interval=interval,
                log_file=log_file,
                ignore_patterns=ignore_patterns,
                config_path=args.config,
                notify=notify,
                use_watchdog=args.watchdog,
                no_color=args.no_color,
                hmac_key=args.hmac_key,
                hmac_key_file=key_file,
                db_file=db_file,
            )
            return 0

        if args.command == "report":
            import reporting

            log_file = args.log_file if args.log_file is not None else config.log_file
            db_file = args.db_file if args.db_file is not None else (config.db_file or DEFAULT_DB_FILE)
            event_types = (
                [t.strip().upper() for t in args.types.split(",") if t.strip()]
                if args.types
                else None
            )

            if args.source == "sqlite":
                df = reporting.query_events_dataframe(
                    db_file,
                    start_date=args.start_date,
                    end_date=args.end_date,
                    event_types=event_types,
                    include_system=False,
                )
                source_label = str(db_file)
            else:
                raw_df = reporting.load_log_dataframe(log_file)
                df = reporting.filter_events_dataframe(
                    raw_df,
                    start_date=args.start_date,
                    end_date=args.end_date,
                    event_types=event_types,
                    include_system=False,
                )
                source_label = str(log_file)

            output_path = args.output or (Path("reports") / f"integrity_report.{args.format}")
            content = reporting.generate_report_content(
                df,
                fmt=args.format,
                title=args.title,
                source_label=source_label,
                baseline_label=str(args.baseline),
            )
            saved = reporting.save_report(content, output_path)
            print(
                f"Report generated ({args.format.upper()}, {len(df)} event(s)) -> '{saved}'."
            )
            return 0

        if args.command == "sync-db":
            import reporting

            log_file = args.log_file if args.log_file is not None else config.log_file
            db_file = args.db_file if args.db_file is not None else (config.db_file or DEFAULT_DB_FILE)
            if not Path(log_file).is_file():
                raise FileNotFoundError(f"Log file not found: {log_file}")
            parsed_count, inserted_count = reporting.sync_log_to_db(log_file, db_file)
            print(
                f"Synced '{log_file}' -> '{db_file}': "
                f"{parsed_count} parsed, {inserted_count} new event(s) inserted."
            )
            return 0
    except KeyboardInterrupt:
        print("\nFileWatch stopped cleanly.")
        return 0
    except (
        FileNotFoundError,
        NotADirectoryError,
        BaselineTamperedError,
        ValueError,
        RuntimeError,
        OSError,
    ) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

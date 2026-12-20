# FileWatch (Week 4): File Integrity Monitor, Reporter & Security Dashboard

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-FF4B4B?logo=streamlit&logoColor=white)
![SQLite](https://img.shields.io/badge/Storage-Log%20%2B%20SQLite-003B57?logo=sqlite&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-8%20passed%20(pytest)-10B981)
![License](https://img.shields.io/badge/License-MIT-blue.svg)

**FileWatch (Week 4)** is a standalone Python **File Integrity Monitor (FIM)** security tool. It tracks SHA-256 file snapshots, continuously monitors directories for unauthorized changes, logs structured timestamped events (and optionally persists them in SQLite), visualizes change history in an interactive **Streamlit dashboard**, and generates **self-contained HTML and Markdown integrity reports**.

> **Ethical & Legal Notice**  
> Only monitor folders, files, and systems you own or have explicit written authorization to test. FileWatch is intended for defensive monitoring, auditing, and educational use only.

---

## Key Features

- **SHA-256 Baseline & Check (`baseline`, `check`):** Recursively hashes files inside a target folder into portable relative POSIX paths (`baseline.json`) and separates `ADDED`, `MODIFIED`, and `DELETED` findings.
- **Continuous Monitoring (`watch`):** Polls on a configurable interval (`--interval`, default `2.0s`) or uses event-driven filesystem notifications (`--watchdog`). Includes `fnmatch` ignore rules, coloured terminal alerts, optional Windows notifications (`--notify`), error resilience for locked/vanished files, and clean `Ctrl+C` shutdown.
- **HMAC-SHA256 Baseline Signing (`--sign`, `--verify-hmac`):** Detects unauthorized modification of `baseline.json` before checks and live during monitoring.
- **Structured Log Parsing (`reporting.py`):** Parses `filewatch.log` entries (`ADDED`, `MODIFIED`, `DELETED`, `BASELINE_TAMPERED`, `PERMISSION_ERROR`, `DISAPPEARED`, `SCAN_ERROR`, `START`, `STOP`) into typed records and pandas DataFrames.
- **Interactive Streamlit Dashboard (`dashboard.py`):** Displays KPI cards, counts by event type, timeline charts (minute/hour/day), searchable change-history table, most-affected files, one-click report export/preview, live read-only baseline checks, and a built-in security & limitations view. Supports both light and dark modes.
- **HTML & Markdown Integrity Reports (`report`):** Generates styled, XSS-safe, self-contained HTML5 reports (offline-ready and print-to-PDF friendly) and clean GitHub-flavored Markdown reports from either `filewatch.log` or SQLite.
- **Stretch Goal — SQLite Event Storage (`sync-db`, `--db-file`):** Persists events idempotently using SHA-256 fingerprints and parameterized SQL queries, supporting filtering by date range, event type, and search term without duplicate rows.

---

## Where File Integrity Monitoring Fits in Real Defense

File Integrity Monitoring (FIM) is a **detective security control** inside a defense-in-depth architecture—not a standalone firewall or antivirus.

In real security teams and compliance frameworks (such as **NIST CSF `DE.CM`**, **PCI DSS 11.5**, and **CIS Controls 3 & 8**), FIM watches high-value files—configuration files, system binaries, web roots, SSH keys, and log files—so defenders can quickly spot:
- Unauthorized config drift (e.g., enabling SSH password auth or weakening permissions)
- Persistence mechanisms, scripts, or web shells dropped onto a server
- Tampering with logs or security tooling to cover tracks

Because FIM only *reports* that bytes changed, real-world deployments pair it with:
1. **Preventive controls:** Least-privilege file ACLs, hardening, MFA, and change-management approvals.
2. **Attribution & detection:** OS audit logs (`auditd`, Windows Sysmon/ETW), EDR, and centralized SIEM alerting so responders know *which user and process* made the change.
3. **Recovery controls:** Verified, immutable offline backups to restore known-good state after an incident.

---

## Known Limitations & How to Reduce Them

| Limitation | Risk | How to Reduce It |
| --- | --- | --- |
| **Attacker edits or replaces `baseline.json`** | Malicious file edits become the "trusted" baseline, hiding future alerts. | Sign baselines with HMAC-SHA256 (`--sign`), store the key and a read-only/WORM backup copy **off-host**, and alert immediately on signature mismatch. |
| **Local HMAC key or `filewatch.log` tampering** | An attacker with local write access can erase alerts or re-sign a fake baseline. | Store signing keys in a KMS/secrets manager outside the monitored host, enforce strict OS ACLs, and stream logs/events to a centralized append-only SIEM or remote syslog server. |
| **Polling blind spots (TOCTOU)** | A file modified and reverted between two polling intervals may never be noticed. | Use event-driven `--watchdog` mode for low latency, and pair with kernel/OS-level audit hooks (`auditd`, Sysmon/ETW) or enterprise FIM agents. |
| **Detection only (no blocking or actor attribution)** | FileWatch detects *what* changed and *when*, not *who/which process* changed it, and cannot stop writes. | Combine with least-privilege permissions, EDR, OS file-access auditing, and tested immutable backups. |
| **Alert fatigue & ignore-rule abuse** | Noisy temp files hide real attacks, or editing `filewatch.config.json` could blind monitoring. | Tune `fnmatch` ignore patterns carefully, include `filewatch.config.json` under integrity monitoring itself, and prioritize alerts on critical paths. |
| **Unauthenticated local dashboard or killed monitor** | Anyone who can reach the dashboard port can inspect history; stopping the watcher halts detection. | Keep Streamlit bound to `127.0.0.1` (use TLS + auth proxy if remote), run `watch` as a supervised OS service, and add heartbeat monitoring for silent stoppages. |

---

## Project Structure

```text
.
├── .streamlit/
│   └── config.toml                      # Dual-mode (light/dark) Streamlit theme
├── reports/
│   ├── integrity_report.html            # Sample self-contained HTML report
│   └── integrity_report.md              # Sample Markdown report
├── screenshots/
│   ├── 01_dashboard_overview.png        # Streamlit dashboard (light mode)
│   ├── 02_html_integrity_report.png     # Generated HTML integrity report
│   ├── 03_cli_and_tests.png             # CLI check, sync-db, report & pytest
│   └── 04_dashboard_dark_mode.png       # Streamlit dashboard (dark mode)
├── test_folder/                         # Sample directory tree with nested subfolders
├── dashboard.py                         # Interactive Streamlit security dashboard
├── filewatch.py                         # Main CLI (baseline, check, watch, report, sync-db)
├── reporting.py                         # Log parser, SQLite event store & report generator
├── sample_filewatch.log                 # Realistic sample log for instant dashboard preview
├── baseline.json                        # Saved SHA-256 baseline snapshot of test_folder
├── test_reporting.py                    # Automated parser, SQLite, report, CLI & AppTest suite
├── Weak 4 project.mp4                   # Recorded project demo video
├── requirements.txt                     # watchdog, pandas, streamlit, altair, pytest
├── LICENSE                              # MIT License
├── .gitignore                           # Ignores runtime logs, SQLite DB, keys, signatures
└── README.md
```

---

## Setup & Installation

```bash
git clone https://github.com/meharali786859-ship-it/filewatch-week4.git
cd filewatch-week4
python -m pip install -r requirements.txt
```

> **Note:** Core `baseline`, `check`, polling `watch`, `fnmatch`, HMAC, and SQLite features use only the **Python Standard Library**. `pandas`, `streamlit`, and `altair` power the reporting module and dashboard, while `watchdog` enables event-driven monitoring.

---

## Usage

### 1. Create a baseline & run checks

```bash
# Save SHA-256 baseline
python filewatch.py baseline

# Save and sign with HMAC-SHA256
python filewatch.py baseline --sign

# One-time comparison against baseline
python filewatch.py check
python filewatch.py check --verify-hmac
```

### 2. Continuous monitoring (`watch`)

```bash
# Polling mode (default every 2s), writes structured events to filewatch.log
python filewatch.py watch --interval 2

# Event-driven mode with desktop notifications and SQLite persistence (Stretch Goal)
python filewatch.py watch --watchdog --notify --db-file filewatch_events.db
```

Press **Ctrl+C** to stop cleanly without a traceback.

### 3. Sync `filewatch.log` into SQLite (Stretch Goal)

```bash
python filewatch.py sync-db --log-file filewatch.log --db-file filewatch_events.db
```

### 4. Generate HTML or Markdown integrity reports (`report`)

```bash
# HTML report from filewatch.log (default)
python filewatch.py report --format html --output reports/integrity_report.html

# Markdown report from SQLite filtered by date and change type
python filewatch.py report --source sqlite --db-file filewatch_events.db \
  --start-date 2026-12-19 --end-date 2026-12-20 \
  --types ADDED,MODIFIED,DELETED,BASELINE_TAMPERED \
  --format md --output reports/integrity_report.md
```

### 5. Launch the Streamlit dashboard

```bash
streamlit run dashboard.py
```

By default, Streamlit binds locally at `http://localhost:8501`.
- If `filewatch.log` does not exist yet, the dashboard automatically points to `sample_filewatch.log` so you can preview every chart and report immediately.
- Switch between **Log file**, **SQLite DB**, and **Upload log** in the sidebar.
- Use **Sync DB** in the sidebar to import the active log file into SQLite with one click.
- Use **Report generator** to preview, save, or download HTML and Markdown reports.

---

## Configuration (`filewatch.config.json`)

```json
{
  "interval": 2.0,
  "log_file": "filewatch.log",
  "ignore_patterns": [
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
    "Thumbs.db"
  ],
  "notify": false,
  "hmac_key_file": "filewatch.key"
}
```

You can also add `"db_file": "filewatch_events.db"` to persist events to SQLite automatically whenever `watch` runs, or pass `--db-file` on the CLI.

---

## Screenshots

### 1. Streamlit Security Dashboard — Light Mode (KPIs, Charts & Change History)
![FileWatch Streamlit dashboard in light mode](screenshots/01_dashboard_overview.png)

### 2. Streamlit Security Dashboard — Dark Mode
![FileWatch Streamlit dashboard in dark mode](screenshots/04_dashboard_dark_mode.png)

### 3. Self-Contained HTML Integrity Report
![FileWatch generated HTML integrity report](screenshots/02_html_integrity_report.png)

### 4. CLI Workflow (`check`, `sync-db`, `report`) & Automated `pytest` Suite
![FileWatch CLI and pytest results](screenshots/03_cli_and_tests.png)

> **Demo Video:** A recorded walkthrough is included in the repository as [`Weak 4 project.mp4`](Weak%204%20project.mp4).

---

## 60-Second Demo Checklist (for LinkedIn Submission)

1. **0–10s:** Start `python filewatch.py watch --interval 1 --db-file filewatch_events.db` in one terminal.
2. **10–25s:** Edit `test_folder/config/settings.ini`, create `test_folder/new_demo.txt`, and delete a test file — show the live coloured alerts appearing in the terminal.
3. **25–45s:** Switch to `streamlit run dashboard.py` (`http://localhost:8501`), hit **Refresh**, show KPI counts, **Counts by event type**, **Event timeline**, and filter by `MODIFIED`/`ADDED`.
4. **45–60s:** Open **Report generator**, save and preview the **HTML integrity report**, and briefly mention the **Security & limitations** tab (e.g., baseline tampering + HMAC mitigation).

---

## Automated Tests

Run the automated test suite covering log parsing, aggregations, SQLite idempotency & SQL-injection safety, HTML/XSS escaping, CLI `report` / `sync-db` / `watch --db-file`, and headless Streamlit `AppTest` UI checks:

```bash
python -m pytest -v
```

*(Earlier Week 2 & Week 3 core regression tests live in the companion repository [`filewatch-week2`](https://github.com/meharali786859-ship-it/filewatch-week2).)*

---

## License

This project is licensed under the [MIT License](LICENSE).

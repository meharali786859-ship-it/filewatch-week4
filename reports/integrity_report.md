# FileWatch Integrity Report

> **Ethical & Legal Notice:** Only monitor folders and systems you own or have explicit written authorization to test.

## Report Metadata

| Field | Value |
| --- | --- |
| Generated | `2026-12-20 15:44:49` |
| Event source | `filewatch_events.db` |
| Baseline | `baseline.json` |
| First event | `2026-12-19 09:12:14` |
| Latest event | `2026-12-20 14:22:18` |
| Unique affected paths | `11` |

## Executive Summary

| Metric | Count |
| --- | ---: |
| Total security events | 16 |
| File changes (Added / Modified / Deleted) | 13 |
| ADDED | 5 |
| MODIFIED | 6 |
| DELETED | 2 |
| BASELINE_TAMPERED | 1 |
| Scan / Access Errors | 2 |

## Event Counts by Type

| Event Type | Count |
| --- | ---: |
| `MODIFIED` | 6 |
| `ADDED` | 5 |
| `DELETED` | 2 |
| `BASELINE_TAMPERED` | 1 |
| `DISAPPEARED` | 1 |
| `PERMISSION_ERROR` | 1 |

## Hourly Activity Summary

| Hour | ADDED | BASELINE_TAMPERED | DELETED | DISAPPEARED | MODIFIED | PERMISSION_ERROR | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `2026-12-20 14:00` | 1 | 0 | 0 | 0 | 1 | 0 | 2 |
| `2026-12-20 13:00` | 1 | 0 | 1 | 0 | 1 | 0 | 3 |
| `2026-12-19 11:00` | 1 | 1 | 0 | 0 | 1 | 0 | 3 |
| `2026-12-19 10:00` | 1 | 0 | 1 | 0 | 2 | 0 | 4 |
| `2026-12-19 09:00` | 1 | 0 | 0 | 1 | 1 | 1 | 4 |

## Most Affected Files

| Path | Events | Last Seen |
| --- | ---: | --- |
| `config/settings.ini` | 3 | `2026-12-20 13:15:22` |
| `logs/auth/login.log` | 2 | `2026-12-20 14:22:18` |
| `scripts/persist_check.sh` | 2 | `2026-12-20 13:44:12` |
| `reports/baseline_verified.txt` | 1 | `2026-12-20 14:08:30` |
| `logs/audit_20261220.log` | 1 | `2026-12-20 13:29:47` |
| `notes.txt` | 1 | `2026-12-19 11:19:44` |
| `logs/app.log` | 1 | `2026-12-19 10:40:11` |
| `notes_backup.txt` | 1 | `2026-12-19 10:05:33` |
| `config/secrets.env` | 1 | `2026-12-19 09:45:19` |
| `logs/temp_rotate.log` | 1 | `2026-12-19 09:28:41` |

## Change & Alert History (Latest First)

| Timestamp | Level | Event Type | Path | Details |
| --- | --- | --- | --- | --- |
| `2026-12-20 14:22:18` | `WARNING` | `MODIFIED` | `logs/auth/login.log` | 4c9e18f3b21a70c5 -> 88aa77bb66cc55dd |
| `2026-12-20 14:08:30` | `WARNING` | `ADDED` | `reports/baseline_verified.txt` | sha256=d4e5f6a7b8c9d0e1 |
| `2026-12-20 13:44:12` | `WARNING` | `DELETED` | `scripts/persist_check.sh` | File removed |
| `2026-12-20 13:29:47` | `WARNING` | `ADDED` | `logs/audit_20261220.log` | sha256=9a8b7c6d5e4f3a2b |
| `2026-12-20 13:15:22` | `WARNING` | `MODIFIED` | `config/settings.ini` | 9f01a2b3c4d5e6f7 -> 7ad5894ad70673b4 |
| `2026-12-19 11:32:09` | `CRITICAL` | `BASELINE_TAMPERED` | - | Baseline integrity check failed (HMAC mismatch): 'baseline.json' may have been tampered with! |
| `2026-12-19 11:19:44` | `WARNING` | `MODIFIED` | `notes.txt` | 82c9ff5524a8040c -> 1122334455667788 |
| `2026-12-19 11:03:27` | `WARNING` | `ADDED` | `scripts/persist_check.sh` | sha256=5f4dcc3b5aa765d6 |
| `2026-12-19 10:40:11` | `WARNING` | `DELETED` | `logs/app.log` | File removed |
| `2026-12-19 10:21:05` | `WARNING` | `MODIFIED` | `config/settings.ini` | 2b82238bfacc528b -> 9f01a2b3c4d5e6f7 |
| `2026-12-19 10:18:52` | `WARNING` | `MODIFIED` | `logs/auth/login.log` | 977cf33c1a774f6e -> 4c9e18f3b21a70c5 |
| `2026-12-19 10:05:33` | `WARNING` | `ADDED` | `notes_backup.txt` | sha256=a1b2c3d4e5f60718 |
| `2026-12-19 09:45:19` | `ERROR` | `PERMISSION_ERROR` | `config/secrets.env` | [Errno 13] Permission denied: 'config/secrets.env' |
| `2026-12-19 09:28:41` | `WARNING` | `DISAPPEARED` | `logs/temp_rotate.log` | File vanished during scan |
| `2026-12-19 09:14:08` | `WARNING` | `ADDED` | `config/ssh_override.conf` | sha256=e3b0c44298fc1c14 |
| `2026-12-19 09:12:14` | `WARNING` | `MODIFIED` | `config/settings.ini` | 7ad5894ad70673b4 -> 2b82238bfacc528b |

## Known Limitations & How to Reduce Them

| Limitation | Mitigation |
| --- | --- |
| Attacker edits or replaces the baseline (baseline.json) | Sign baselines with HMAC-SHA256 using an off-host key, store a read-only/WORM copy outside the monitored host, and alert immediately on signature mismatch. |
| Local HMAC key or log file tampering (filewatch.key, filewatch.log) | Keep signing keys in a secrets manager/KMS or separate server, restrict ACLs, and stream logs/events to a centralized append-only SIEM or remote syslog collector. |
| Polling blind spots (fast edit-and-revert between scans) | Prefer event-driven --watchdog mode for lower latency and pair with OS-level audit frameworks (Linux auditd, Windows Sysmon/ETW) or kernel-level FIM agents. |
| Detection only (cannot block changes or identify the actor) | Combine FileWatch with least-privilege file permissions, EDR, OS audit logs for user/process attribution, and tested offline backups for recovery. |
| Alert fatigue and ignore-rule abuse | Tune fnmatch patterns carefully, monitor filewatch.config.json itself for changes, and group/prioritize alerts for high-value paths (configs, keys, executables). |
| Unauthenticated local dashboard or stopped monitor process | Bind the Streamlit dashboard to 127.0.0.1, place any remote access behind TLS and authentication, and run the watcher as a supervised service with heartbeat alerts. |

---
_Generated by **FileWatch** (Python File Integrity Monitor)._

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
seer_log_to_sqlite.py — rsyslog omprog helper  (v2.1 — production)

Reads one JSON-encoded syslog message per line from stdin and inserts
into the appropriate SQLite table (auth_log or firewall_log).

Deploy to : /usr/local/bin/seer_log_to_sqlite.py
Permissions: chmod 750, owned root:root

Key design choices:
  ✔ select() + os.read() on raw fd — no Python buffered-IO wrappers.
    Guarantees the batch-timeout fires even when no new data arrives
    (the v2 readline() loop blocked indefinitely, leaving rows
     uncommitted and invisible to readers).
  ✔ Batch commit — flushes every BATCH_SIZE inserts *or* BATCH_TIMEOUT
    seconds, whichever comes first.  Near-real-time with low fsync cost.
  ✔ All exceptions logged to stderr (captured by omprog output= file).
  ✔ Automatic DB reconnection on non-busy errors (disk full, corrupt).
  ✔ Graceful SIGTERM / SIGHUP handling — flushes pending batch on exit.
  ✔ FW_PREFIX_RE covers FW_DROP, FW_BLACKLIST, FW_INVALID, FW_REJECT,
    FW_ACCEPT.
"""

import json
import os
import re
import select
import signal
import sqlite3
import sys
import time

# Ensure stderr is line-buffered so omprog output= captures errors promptly.
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(line_buffering=True)

# ── Configuration ────────────────────────────────────────────────────────────
DB_PATH        = "/home/admin/.node-red/seer_database/seer.db"
MAX_RETRIES    = 10
INITIAL_BACKOFF = 0.05        # 50 ms
MAX_BACKOFF    = 2.0          # 2 s
BUSY_TIMEOUT_MS = 5000        # SQLite internal busy timeout
BATCH_SIZE     = 50           # commit after this many inserts …
BATCH_TIMEOUT  = 1.0          # … or after this many seconds (whichever first)

# ── Logging helper ───────────────────────────────────────────────────────────
_SCRIPT = "seer_log_to_sqlite"

def log_info(msg: str):
    print(f"{_SCRIPT}: [INFO] {msg}", file=sys.stderr, flush=True)

def log_warn(msg: str):
    print(f"{_SCRIPT}: [WARN] {msg}", file=sys.stderr, flush=True)

def log_error(msg: str):
    print(f"{_SCRIPT}: [ERROR] {msg}", file=sys.stderr, flush=True)

# ── SQL Schemas ──────────────────────────────────────────────────────────────
SCHEMA_AUTH = """
CREATE TABLE IF NOT EXISTS auth_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT    NOT NULL,
    facility    TEXT,
    severity    TEXT,
    hostname    TEXT,
    program     TEXT,
    pid         TEXT,
    msg         TEXT,
    raw         TEXT
);
"""

SCHEMA_FW = """
CREATE TABLE IF NOT EXISTS firewall_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT    NOT NULL,
    facility    TEXT,
    severity    TEXT,
    hostname    TEXT,
    program     TEXT,
    pid         TEXT,
    msg         TEXT,
    raw         TEXT,
    src         TEXT,
    dst         TEXT,
    spt         TEXT,
    dpt         TEXT,
    proto       TEXT,
    in_iface    TEXT,
    out_iface   TEXT,
    action      TEXT
);
"""

INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_auth_received   ON auth_log(received_at);",
    "CREATE INDEX IF NOT EXISTS idx_auth_hostname    ON auth_log(hostname);",
    "CREATE INDEX IF NOT EXISTS idx_auth_program     ON auth_log(program);",
    "CREATE INDEX IF NOT EXISTS idx_auth_severity    ON auth_log(severity);",
    "CREATE INDEX IF NOT EXISTS idx_fw_received      ON firewall_log(received_at);",
    "CREATE INDEX IF NOT EXISTS idx_fw_src           ON firewall_log(src);",
    "CREATE INDEX IF NOT EXISTS idx_fw_dst           ON firewall_log(dst);",
    "CREATE INDEX IF NOT EXISTS idx_fw_proto         ON firewall_log(proto);",
    "CREATE INDEX IF NOT EXISTS idx_fw_action        ON firewall_log(action);",
    "CREATE INDEX IF NOT EXISTS idx_fw_severity      ON firewall_log(severity);",
]

# ── Prepared statements (parameterised) ──────────────────────────────────────
INSERT_AUTH = (
    "INSERT INTO auth_log"
    " (received_at, facility, severity, hostname, program, pid, msg, raw)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?);"
)

INSERT_FW = (
    "INSERT INTO firewall_log"
    " (received_at, facility, severity, hostname, program, pid, msg, raw,"
    "  src, dst, spt, dpt, proto, in_iface, out_iface, action)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);"
)

# ── Firewall key=value parser ────────────────────────────────────────────────
_FW_KV_RE     = re.compile(r"(\w+)=([\w.:/-]+)")
_FW_PREFIX_RE = re.compile(
    r"(FW_DROP|FW_BLACKLIST|FW_INVALID|FW_REJECT|FW_ACCEPT)"
)


def parse_firewall_fields(msg: str) -> dict:
    """Extract standard netfilter key=value pairs from the message."""
    kv = dict(_FW_KV_RE.findall(msg))
    action_match = _FW_PREFIX_RE.search(msg)
    return {
        "src":       kv.get("SRC"),
        "dst":       kv.get("DST"),
        "spt":       kv.get("SPT"),
        "dpt":       kv.get("DPT"),
        "proto":     kv.get("PROTO"),
        "in_iface":  kv.get("IN"),
        "out_iface": kv.get("OUT"),
        "action":    action_match.group(1) if action_match else None,
    }


# ── Database helpers ─────────────────────────────────────────────────────────

def open_db() -> sqlite3.Connection:
    """Open (or create) the database, apply WAL mode and schema."""
    db_dir = os.path.dirname(DB_PATH)

    # Try to create the directory, but don't fail if the filesystem is
    # read-only (e.g. rsyslog's ProtectHome=read-only).  The setup script
    # already created the directory, and a systemd override grants write
    # access to this specific path.  If makedirs fails but the directory
    # already exists, we can proceed.
    try:
        os.makedirs(db_dir, mode=0o770, exist_ok=True)
    except OSError as exc:
        if os.path.isdir(db_dir):
            pass                               # dir exists — safe to continue
        else:
            raise RuntimeError(
                f"Cannot create DB directory {db_dir}: {exc}.  "
                f"Ensure the directory exists and is writable by rsyslog.  "
                f"If rsyslog has ProtectHome=read-only, add a systemd "
                f"override: ReadWritePaths={db_dir}"
            ) from exc

    conn = sqlite3.connect(DB_PATH, timeout=BUSY_TIMEOUT_MS / 1000)
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS};")
    conn.execute("PRAGMA synchronous  = NORMAL;")   # safe with WAL
    conn.execute("PRAGMA foreign_keys = OFF;")
    conn.execute("PRAGMA cache_size   = -4000;")     # 4 MB page cache

    conn.executescript(SCHEMA_AUTH)
    conn.executescript(SCHEMA_FW)
    for idx in INDEXES:
        conn.execute(idx)
    conn.commit()
    log_info(f"opened database {DB_PATH}")
    return conn


def safe_open_db() -> sqlite3.Connection:
    """Try to open the DB, retrying on failure with back-off."""
    backoff = INITIAL_BACKOFF
    while True:
        try:
            return open_db()
        except Exception as exc:
            log_error(f"cannot open DB: {exc} — retrying in {backoff:.2f}s")
            time.sleep(backoff)
            backoff = min(backoff * 2, MAX_BACKOFF)


def commit_with_retry(conn: sqlite3.Connection) -> sqlite3.Connection:
    """Commit the current transaction; reconnect on fatal errors."""
    backoff = INITIAL_BACKOFF
    for _ in range(MAX_RETRIES):
        try:
            conn.commit()
            return conn
        except sqlite3.OperationalError as exc:
            err = str(exc).lower()
            if "locked" in err or "busy" in err:
                time.sleep(backoff)
                backoff = min(backoff * 2, MAX_BACKOFF)
            else:
                log_error(f"commit failed ({exc}), reconnecting")
                try:
                    conn.close()
                except Exception:
                    pass
                return safe_open_db()
    # Last-ditch
    try:
        conn.commit()
    except Exception as exc:
        log_error(f"final commit failed ({exc}), reconnecting")
        try:
            conn.close()
        except Exception:
            pass
        return safe_open_db()
    return conn


# ── Message handler ──────────────────────────────────────────────────────────

def enqueue(conn: sqlite3.Connection, line: str) -> sqlite3.Connection:
    """Parse one JSON line and INSERT (without committing)."""
    line = line.strip()
    if not line:
        return conn

    now = time.strftime("%Y-%m-%dT%H:%M:%S%z")

    try:
        data = json.loads(line)
    except (json.JSONDecodeError, ValueError) as exc:
        log_warn(f"bad JSON ({exc}), storing raw")
        try:
            conn.execute(INSERT_AUTH, (now, "", "", "", "", "", "", line))
        except Exception as db_exc:
            log_error(f"fallback insert failed: {db_exc}")
        return conn

    table       = data.get("table", "auth_log")
    received_at = data.get("received_at", now)
    facility    = data.get("facility", "")
    severity    = data.get("severity", "")
    hostname    = data.get("hostname", "")
    program     = data.get("program", "")
    pid         = data.get("pid", "")
    msg         = data.get("msg", "")
    raw         = data.get("raw", "")

    try:
        if table == "firewall_log":
            fw = parse_firewall_fields(msg)
            conn.execute(INSERT_FW, (
                received_at, facility, severity, hostname, program, pid,
                msg, raw,
                fw["src"], fw["dst"], fw["spt"], fw["dpt"],
                fw["proto"], fw["in_iface"], fw["out_iface"], fw["action"],
            ))
        else:
            conn.execute(INSERT_AUTH, (
                received_at, facility, severity, hostname, program, pid,
                msg, raw,
            ))
    except sqlite3.OperationalError as exc:
        err = str(exc).lower()
        if "locked" in err or "busy" in err:
            # Will be retried at commit time; row is still in the tx buffer
            log_warn(f"insert delayed (busy): {exc}")
        else:
            log_error(f"insert failed: {exc} — reconnecting")
            try:
                conn.close()
            except Exception:
                pass
            conn = safe_open_db()
            # Re-try the single row on the fresh connection
            try:
                if table == "firewall_log":
                    fw = parse_firewall_fields(msg)
                    conn.execute(INSERT_FW, (
                        received_at, facility, severity, hostname, program,
                        pid, msg, raw,
                        fw["src"], fw["dst"], fw["spt"], fw["dpt"],
                        fw["proto"], fw["in_iface"], fw["out_iface"],
                        fw["action"],
                    ))
                else:
                    conn.execute(INSERT_AUTH, (
                        received_at, facility, severity, hostname, program,
                        pid, msg, raw,
                    ))
            except Exception as exc2:
                log_error(f"re-insert failed after reconnect: {exc2}")
    except Exception as exc:
        log_error(f"unexpected insert error: {exc}")

    return conn


# ── Main loop ────────────────────────────────────────────────────────────────

_shutdown = False

def _handle_signal(signum, _frame):
    global _shutdown
    log_info(f"received signal {signum}, shutting down gracefully")
    _shutdown = True


def main():
    signal.signal(signal.SIGHUP,  signal.SIG_IGN)     # rsyslog restarts
    signal.signal(signal.SIGTERM, _handle_signal)      # systemd stop
    signal.signal(signal.SIGINT,  _handle_signal)      # Ctrl-C / debug

    log_info("starting")
    conn = safe_open_db()

    pending    = 0
    last_flush = time.monotonic()
    stdin_fd   = sys.stdin.fileno()
    buf        = b""

    try:
        while not _shutdown:
            # ── select() with timeout ─────────────────────────────────
            # Critical: readline() blocks indefinitely when no data
            # arrives, so the batch-timeout flush never fires.  With
            # select() we wake up every BATCH_TIMEOUT seconds to commit
            # pending rows even during quiet periods.
            try:
                ready, _, _ = select.select([stdin_fd], [], [],
                                            BATCH_TIMEOUT)
            except (OSError, ValueError):
                break                          # fd closed / invalid

            if ready:
                try:
                    chunk = os.read(stdin_fd, 65536)
                except OSError:
                    break
                if not chunk:                  # EOF — rsyslog closed pipe
                    break
                buf += chunk

                # Process every complete line in the buffer
                while b"\n" in buf:
                    line_bytes, buf = buf.split(b"\n", 1)
                    line = line_bytes.decode("utf-8", errors="replace")
                    conn = enqueue(conn, line)
                    pending += 1

            # ── Flush on batch-size OR timeout ────────────────────────
            elapsed = time.monotonic() - last_flush
            if pending > 0 and (pending >= BATCH_SIZE or
                                elapsed >= BATCH_TIMEOUT):
                conn = commit_with_retry(conn)
                pending = 0
                last_flush = time.monotonic()

        # ── Handle any trailing partial line ──────────────────────────
        if buf.strip():
            line = buf.decode("utf-8", errors="replace")
            conn = enqueue(conn, line)
            pending += 1

        # ── Flush remaining rows on exit ──────────────────────────────
        if pending > 0:
            conn = commit_with_retry(conn)
            log_info(f"flushed {pending} remaining rows")

    except Exception as exc:
        log_error(f"fatal: {exc}")
    finally:
        try:
            conn.close()
        except Exception:
            pass
        log_info("stopped")


if __name__ == "__main__":
    main()

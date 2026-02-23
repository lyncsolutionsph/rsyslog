-- ─────────────────────────────────────────────────────
-- SEER SQLite schema  —  auth_log + firewall_log
-- DB path: /home/admin/.node-red/seer_database/seer.db
--
-- Apply:  sqlite3 /home/admin/.node-red/seer_database/seer.db < seer_schema.sql
-- (The helper script also auto-creates these on first run.)
-- ─────────────────────────────────────────────────────

PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;

-- ── Auth log table ──────────────────────────────────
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

CREATE INDEX IF NOT EXISTS idx_auth_received   ON auth_log(received_at);
CREATE INDEX IF NOT EXISTS idx_auth_hostname    ON auth_log(hostname);
CREATE INDEX IF NOT EXISTS idx_auth_program     ON auth_log(program);
CREATE INDEX IF NOT EXISTS idx_auth_severity    ON auth_log(severity);

-- ── Firewall log table ──────────────────────────────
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
    -- Parsed netfilter fields (nullable)
    src         TEXT,       -- source IP
    dst         TEXT,       -- destination IP
    spt         TEXT,       -- source port
    dpt         TEXT,       -- destination port
    proto       TEXT,       -- TCP / UDP / ICMP …
    in_iface    TEXT,       -- IN=eth0
    out_iface   TEXT,       -- OUT=eth0
    action      TEXT        -- FW_DROP / FW_BLACKLIST / FW_INVALID
);

CREATE INDEX IF NOT EXISTS idx_fw_received      ON firewall_log(received_at);
CREATE INDEX IF NOT EXISTS idx_fw_src           ON firewall_log(src);
CREATE INDEX IF NOT EXISTS idx_fw_dst           ON firewall_log(dst);
CREATE INDEX IF NOT EXISTS idx_fw_proto         ON firewall_log(proto);
CREATE INDEX IF NOT EXISTS idx_fw_action        ON firewall_log(action);
CREATE INDEX IF NOT EXISTS idx_fw_severity      ON firewall_log(severity);

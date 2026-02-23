#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# seer_setup.sh — Idempotent SEER rsyslog-to-SQLite deployment
#
# Safe to run repeatedly on any Debian/Ubuntu/Raspberry Pi device.
# Exits non-zero on the first error so you never get a half-deployed state.
#
# Usage:
#   sudo bash seer_setup.sh              # deploy from current directory
#   sudo bash seer_setup.sh --uninstall  # remove everything
#   sudo bash seer_setup.sh --test-only  # just run smoke tests
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail
IFS=$'\n\t'

# ── Configurable paths ──────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

RSYSLOG_CONF_DIR="/etc/rsyslog.d"
HELPER_BIN="/usr/local/bin/seer_log_to_sqlite.py"
DB_DIR="/home/admin/.node-red/seer_database"
DB_PATH="${DB_DIR}/seer.db"
LOG_DIR="/var/log/seer"
ADMIN_USER="admin"            # user that also reads the DB (Node-RED)
RSYSLOG_CFG_GROUP="rsyslogcfg"
# Source files (expected in the same directory as this script)
SRC_MODULES="${SCRIPT_DIR}/00-seer-modules.conf"
SRC_AUTH="${SCRIPT_DIR}/10-seer-auth.conf"
SRC_FW="${SCRIPT_DIR}/20-seer-firewall.conf"
SRC_HELPER="${SCRIPT_DIR}/seer_log_to_sqlite.py"
SRC_SCHEMA="${SCRIPT_DIR}/seer_schema.sql"

# Colour helpers (safe on dumb terminals)
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { printf "${GREEN}[✔]${NC} %s\n" "$*"; }
warn() { printf "${YELLOW}[!]${NC} %s\n" "$*"; }
fail() { printf "${RED}[✘]${NC} %s\n" "$*"; exit 1; }
info() { printf "    %s\n" "$*"; }

# ── Pre-flight checks ───────────────────────────────────────────────────────

preflight() {
    echo "──── Pre-flight checks ────"

    [[ $EUID -eq 0 ]] || fail "Must run as root (sudo)"

    # rsyslog installed?
    command -v rsyslogd >/dev/null 2>&1 || fail "rsyslogd not found. Install: apt install rsyslog"
    ok "rsyslogd found: $(rsyslogd -v 2>&1 | head -1)"

    # python3 ≥ 3.7 ?
    command -v python3 >/dev/null 2>&1 || fail "python3 not found. Install: apt install python3"
    PY_VER=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
    python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,7) else 1)' \
        || fail "Python ${PY_VER} too old — need ≥ 3.7"
    ok "python3 ${PY_VER}"

    # sqlite3 CLI (for schema + testing)
    command -v sqlite3 >/dev/null 2>&1 || warn "sqlite3 CLI not found (optional — schema will be auto-created by helper)"
    ok "sqlite3 CLI: $(sqlite3 --version 2>/dev/null || echo 'not installed')"

    # Source files present?
    for f in "$SRC_MODULES" "$SRC_AUTH" "$SRC_FW" "$SRC_HELPER"; do
        [[ -f "$f" ]] || fail "Missing source file: $f"
    done
    ok "All source files found in ${SCRIPT_DIR}"

    # Check for CRLF line endings (common when source is cloned on Windows)
    if file "$SRC_HELPER" 2>/dev/null | grep -qi "CRLF\|CR line"; then
        warn "Source files have Windows CRLF line endings — will auto-convert during install"
    fi

    # admin user exists?
    if id "$ADMIN_USER" >/dev/null 2>&1; then
        ok "User '${ADMIN_USER}' exists"
    else
        warn "User '${ADMIN_USER}' not found — DB directory will be root-only"
    fi

    echo ""
}
ensure_rsyslog_conf_rw() {
    echo "──── Step 0: /etc/rsyslog.d permissions (group RW) ────"

    # Create group (idempotent)
    if ! getent group "$RSYSLOG_CFG_GROUP" >/dev/null 2>&1; then
        groupadd "$RSYSLOG_CFG_GROUP"
        ok "Created group: ${RSYSLOG_CFG_GROUP}"
    else
        ok "Group exists: ${RSYSLOG_CFG_GROUP}"
    fi

    # Add admin to group (idempotent)
    if id "$ADMIN_USER" >/dev/null 2>&1; then
        if id -nG "$ADMIN_USER" | tr ' ' '\n' | grep -qx "$RSYSLOG_CFG_GROUP"; then
            ok "User '${ADMIN_USER}' already in ${RSYSLOG_CFG_GROUP}"
        else
            usermod -aG "$RSYSLOG_CFG_GROUP" "$ADMIN_USER"
            ok "Added '${ADMIN_USER}' to ${RSYSLOG_CFG_GROUP}"
            warn "User '${ADMIN_USER}' must re-login (or run: newgrp ${RSYSLOG_CFG_GROUP}) for group to apply"
        fi
    else
        warn "User '${ADMIN_USER}' not found — skipping usermod"
    fi

    # Make /etc/rsyslog.d group-writable, preserve group on new files/dirs
    chown root:"$RSYSLOG_CFG_GROUP" "$RSYSLOG_CONF_DIR"
    chmod 2775 "$RSYSLOG_CONF_DIR"
    ok "${RSYSLOG_CONF_DIR} set to root:${RSYSLOG_CFG_GROUP} with 2775 (setgid)"

    # Install ACL tool if missing and apply default ACLs (Debian/Ubuntu/RPi)
    if ! command -v setfacl >/dev/null 2>&1; then
        warn "setfacl not found; installing 'acl' package (Debian/Ubuntu/RPi)"
        if command -v apt >/dev/null 2>&1; then
            apt update
            apt install -y acl
            ok "Installed acl package"
        else
            warn "No apt found; cannot auto-install ACL tools. Skipping default ACL setup."
            echo ""
            return 0
        fi
    fi

    # Apply ACLs so new files/dirs under /etc/rsyslog.d remain group-writable
    setfacl -m "g:${RSYSLOG_CFG_GROUP}:rwx" "$RSYSLOG_CONF_DIR"
    setfacl -d -m "g:${RSYSLOG_CFG_GROUP}:rwx" "$RSYSLOG_CONF_DIR"
    ok "Default ACLs set on ${RSYSLOG_CONF_DIR} for group ${RSYSLOG_CFG_GROUP}"

    echo ""
}
# ── Uninstall ────────────────────────────────────────────────────────────────

do_uninstall() {
    echo "──── Uninstalling SEER rsyslog-to-SQLite ────"

    rm -f "${RSYSLOG_CONF_DIR}/00-seer-modules.conf"
    rm -f "${RSYSLOG_CONF_DIR}/10-seer-auth.conf"
    rm -f "${RSYSLOG_CONF_DIR}/20-seer-firewall.conf"
    rm -f "${RSYSLOG_CONF_DIR}/10-seer.conf"
    ok "Removed rsyslog configs"

    rm -f "${HELPER_BIN}"
    ok "Removed helper script"

    # Remove systemd override
    OVERRIDE_FILE="/etc/systemd/system/rsyslog.service.d/seer-home-access.conf"
    if [[ -f "$OVERRIDE_FILE" ]]; then
        rm -f "$OVERRIDE_FILE"
        rmdir "/etc/systemd/system/rsyslog.service.d" 2>/dev/null || true
        systemctl daemon-reload
        ok "Removed systemd override"
    fi

    systemctl restart rsyslog 2>/dev/null || true
    ok "Restarted rsyslog"

    warn "Database NOT removed: ${DB_PATH}"
    warn "Log directory NOT removed: ${LOG_DIR}"
    info "To remove everything:  rm -rf ${DB_DIR} ${LOG_DIR}"
    echo ""
    exit 0
}

# ── Install / Update ─────────────────────────────────────────────────────────

do_install() {
    echo "──── Step 1: Create directories ────"

    # Set up /etc/rsyslog.d group permissions + ACLs first,
    # so configs deployed in Step 4 inherit the right group/perms.
    ensure_rsyslog_conf_rw

    # Database directory
    mkdir -p "$DB_DIR"
    if id "$ADMIN_USER" >/dev/null 2>&1; then
        chown "root:${ADMIN_USER}" "$DB_DIR"
        chmod 770 "$DB_DIR"
        info "${DB_DIR}  →  root:${ADMIN_USER} 770"
    else
        chown root:root "$DB_DIR"
        chmod 750 "$DB_DIR"
        info "${DB_DIR}  →  root:root 750"
    fi
    ok "Database directory ready"

    # Omprog stderr log directory
    mkdir -p "$LOG_DIR"
    chown root:root "$LOG_DIR"
    chmod 750 "$LOG_DIR"
    ok "Log directory ${LOG_DIR} ready"
    echo ""

    # ──────────────────────────────────────────────────────────────────────────
    echo "──── Step 2: Deploy helper script ────"

    cp -f "$SRC_HELPER" "$HELPER_BIN"

    # CRITICAL: strip Windows CRLF line endings (\r\n → \n).
    # If the repo is cloned or edited on Windows the shebang becomes
    # #!/usr/bin/env python3\r  →  kernel looks for 'python3\r'  →  crash.
    sed -i 's/\r$//' "$HELPER_BIN"

    chown root:root "$HELPER_BIN"
    chmod 750 "$HELPER_BIN"

    # Verify shebang points to a real python3 (no stray \r)
    SHEBANG=$(head -1 "$HELPER_BIN")
    if printf '%s' "$SHEBANG" | grep -q $'\r'; then
        fail "Shebang still contains \\r after sed — cannot execute"
    fi
    echo "$SHEBANG" | grep -q 'python3' \
        || fail "Helper script missing python3 shebang"
    ok "Installed ${HELPER_BIN} (750 root:root, LF line endings)"
    echo ""

    # ──────────────────────────────────────────────────────────────────────────
    echo "──── Step 3: Initialise SQLite database ────"

    if command -v sqlite3 >/dev/null 2>&1 && [[ -f "$SRC_SCHEMA" ]]; then
        # Feed schema through sed to strip any CRLF before sqlite3 reads it
        sed 's/\r$//' "$SRC_SCHEMA" | sqlite3 "$DB_PATH"
        ok "Schema applied from ${SRC_SCHEMA}"
    else
        info "sqlite3 CLI not available or schema file missing — helper will auto-create tables on first run"
    fi

    # Fix DB file ownership so both root and admin can use it
    if [[ -f "$DB_PATH" ]]; then
        if id "$ADMIN_USER" >/dev/null 2>&1; then
            chown "root:${ADMIN_USER}" "$DB_PATH"
            chmod 660 "$DB_PATH"
            info "${DB_PATH}  →  root:${ADMIN_USER} 660"
        else
            chmod 640 "$DB_PATH"
        fi
        # Also fix WAL and SHM sidecar files if they exist
        for ext in -wal -shm; do
            if [[ -f "${DB_PATH}${ext}" ]]; then
                if id "$ADMIN_USER" >/dev/null 2>&1; then
                    chown "root:${ADMIN_USER}" "${DB_PATH}${ext}"
                    chmod 660 "${DB_PATH}${ext}"
                fi
            fi
        done
        ok "Database permissions set"
    fi

    # Purge non-SSH noise that accumulated before the SSH-only scope change.
    # Only sshd / sshd-session rows belong in auth_log now.
    if command -v sqlite3 >/dev/null 2>&1 && [[ -f "$DB_PATH" ]]; then
        PURGED=$(sqlite3 "$DB_PATH" \
            "DELETE FROM auth_log WHERE program NOT IN ('sshd','sshd-session');
             SELECT changes();" 2>/dev/null || echo "0")
        if [[ "$PURGED" -gt 0 ]]; then
            ok "Purged ${PURGED} non-SSH rows from auth_log (sudo, su, etc.)"
        else
            ok "auth_log clean — no non-SSH rows to purge"
        fi
    fi
    echo ""

    # ──────────────────────────────────────────────────────────────────────────
    echo "──── Step 4: Deploy rsyslog configs ────"

    # Remove legacy flat-file config
    if [[ -f "${RSYSLOG_CONF_DIR}/10-seer.conf" ]]; then
        rm -f "${RSYSLOG_CONF_DIR}/10-seer.conf"
        ok "Removed legacy 10-seer.conf (flat-file rules)"
    fi

    cp -f "$SRC_MODULES" "${RSYSLOG_CONF_DIR}/00-seer-modules.conf"
    cp -f "$SRC_AUTH"     "${RSYSLOG_CONF_DIR}/10-seer-auth.conf"
    cp -f "$SRC_FW"       "${RSYSLOG_CONF_DIR}/20-seer-firewall.conf"

    # Strip any Windows CRLF from config files too
    sed -i 's/\r$//' "${RSYSLOG_CONF_DIR}/00-seer-modules.conf" \
                      "${RSYSLOG_CONF_DIR}/10-seer-auth.conf" \
                      "${RSYSLOG_CONF_DIR}/20-seer-firewall.conf"

    chmod 664 "${RSYSLOG_CONF_DIR}/"*seer*.conf
    chown root:"$RSYSLOG_CFG_GROUP" "${RSYSLOG_CONF_DIR}/"*seer*.conf 2>/dev/null || true

    ok "Deployed configs to ${RSYSLOG_CONF_DIR}/ (LF line endings)"
    info "  00-seer-modules.conf   (omprog module load)"
    info "  10-seer-auth.conf      (auth → SQLite)"
    info "  20-seer-firewall.conf  (firewall → SQLite)"
    echo ""

    # ──────────────────────────────────────────────────────────────────────────
    echo "──── Step 5: Systemd override (ProtectHome) ────"

    # Debian/Ubuntu rsyslog.service sets ProtectHome=read-only, which blocks
    # writes to /home/admin/.node-red/seer_database/ from omprog children.
    # We add a drop-in override to grant write access to just our DB path.
    OVERRIDE_DIR="/etc/systemd/system/rsyslog.service.d"
    OVERRIDE_FILE="${OVERRIDE_DIR}/seer-home-access.conf"

    mkdir -p "$OVERRIDE_DIR"
    cat > "$OVERRIDE_FILE" <<'UNIT'
# Allow rsyslog omprog helpers to write to the SEER SQLite database.
# Without this, ProtectHome=read-only blocks writes under /home/.
[Service]
ReadWritePaths=/home/admin/.node-red/seer_database
UNIT

    chmod 644 "$OVERRIDE_FILE"
    systemctl daemon-reload
    ok "Systemd override installed: ${OVERRIDE_FILE}"
    info "  ReadWritePaths=/home/admin/.node-red/seer_database"
    echo ""

    # ──────────────────────────────────────────────────────────────────────────
    echo "──── Step 6: Truncate old omprog logs ────"

    # Clear stale error messages from previous (broken) runs so they don't
    # pollute the smoke-test diagnostics.
    for logfile in "${LOG_DIR}/omprog-auth.log" "${LOG_DIR}/omprog-firewall.log"; do
        if [[ -f "$logfile" ]]; then
            : > "$logfile"
        fi
    done
    ok "Cleared old omprog logs"
    echo ""

    # ──────────────────────────────────────────────────────────────────────────
    echo "──── Step 7: Validate rsyslog config ────"

    if rsyslogd -N1 2>&1; then
        ok "rsyslogd -N1 passed"
    else
        fail "rsyslogd -N1 FAILED — fix config errors above before restarting"
    fi
    echo ""

    # ──────────────────────────────────────────────────────────────────────────
    echo "──── Step 8: Restart rsyslog ────"

    systemctl restart rsyslog
    sleep 2        # extra second for omprog children to start + open DB

    if systemctl is-active --quiet rsyslog; then
        ok "rsyslog restarted and running"
    else
        fail "rsyslog failed to start — check: journalctl -xeu rsyslog"
    fi
    echo ""
}

# ── Smoke tests ──────────────────────────────────────────────────────────────

do_tests() {
    echo "──── Step 9: Diagnostics & Smoke tests ────"

    ERRORS=0

    # ── 7a: Helper script basics ─────────────────────────────────────────────
    if [[ -x "$HELPER_BIN" ]]; then
        ok "Helper script executable"
    else
        warn "Helper script not executable at ${HELPER_BIN}"
        ((ERRORS++)) || true
    fi

    # Verify omprog.so module exists on disk
    OMPROG_SO=$(find /usr/lib/rsyslog/ /usr/lib/*/rsyslog/ -name "omprog.so" 2>/dev/null | head -1)
    if [[ -n "$OMPROG_SO" ]]; then
        ok "omprog module found: ${OMPROG_SO}"
    else
        warn "omprog.so not found — install rsyslog-omprog or rsyslog-contrib"
        ((ERRORS++)) || true
    fi

    # ── 7b: Direct pipe test (bypasses rsyslog entirely) ─────────────────────
    # This isolates helper-script bugs from rsyslog routing problems.
    echo ""
    info "── Direct pipe test (bypass rsyslog) ──"

    DIRECT_MARKER="direct-pipe-$$-$(date +%s)"
    BEFORE_AUTH=$(sqlite3 "$DB_PATH" "SELECT COUNT(*) FROM auth_log;" 2>/dev/null || echo "0")

    echo "{\"table\":\"auth_log\",\"received_at\":\"$(date -Iseconds)\",\"facility\":\"auth\",\"severity\":\"warning\",\"hostname\":\"$(hostname)\",\"program\":\"seer_setup\",\"pid\":\"$$\",\"msg\":\"${DIRECT_MARKER}\",\"raw\":\"${DIRECT_MARKER}\"}" \
        | timeout 10 python3 "$HELPER_BIN" 2>/tmp/seer_direct_test.log

    HELPER_RC=$?
    AFTER_AUTH=$(sqlite3 "$DB_PATH" "SELECT COUNT(*) FROM auth_log;" 2>/dev/null || echo "0")

    if [[ $HELPER_RC -ne 0 ]]; then
        warn "Helper exited with code ${HELPER_RC}. Stderr:"
        cat /tmp/seer_direct_test.log 2>/dev/null
        ((ERRORS++)) || true
    elif [[ "$AFTER_AUTH" -gt "$BEFORE_AUTH" ]]; then
        ok "Direct pipe test PASSED — row inserted (${BEFORE_AUTH} → ${AFTER_AUTH})"
    else
        warn "Direct pipe test FAILED — helper ran but no row inserted. Stderr:"
        cat /tmp/seer_direct_test.log 2>/dev/null
        ((ERRORS++)) || true
    fi

    # Also test firewall path
    BEFORE_FW=$(sqlite3 "$DB_PATH" "SELECT COUNT(*) FROM firewall_log;" 2>/dev/null || echo "0")

    echo "{\"table\":\"firewall_log\",\"received_at\":\"$(date -Iseconds)\",\"facility\":\"kern\",\"severity\":\"warning\",\"hostname\":\"$(hostname)\",\"program\":\"kernel\",\"pid\":\"0\",\"msg\":\"FW_DROP: IN=lo OUT= SRC=127.0.0.77 DST=127.0.0.1 PROTO=TCP SPT=1 DPT=2\",\"raw\":\"pipe-test\"}" \
        | timeout 10 python3 "$HELPER_BIN" 2>/tmp/seer_direct_fw_test.log

    AFTER_FW=$(sqlite3 "$DB_PATH" "SELECT COUNT(*) FROM firewall_log;" 2>/dev/null || echo "0")

    if [[ "$AFTER_FW" -gt "$BEFORE_FW" ]]; then
        ok "Direct pipe firewall test PASSED (${BEFORE_FW} → ${AFTER_FW})"
    else
        warn "Direct pipe firewall test FAILED. Stderr:"
        cat /tmp/seer_direct_fw_test.log 2>/dev/null
        ((ERRORS++)) || true
    fi

    # ── 7c: Rsyslog routing test (end-to-end through rsyslog) ────────────────
    echo ""
    info "── Rsyslog end-to-end test ──"

    if ! systemctl is-active --quiet rsyslog 2>/dev/null; then
        warn "rsyslog is not running — skipping end-to-end test"
        ((ERRORS++)) || true
    else
        BEFORE_AUTH=$(sqlite3 "$DB_PATH" "SELECT COUNT(*) FROM auth_log;" 2>/dev/null || echo "0")
        BEFORE_FW=$(sqlite3 "$DB_PATH" "SELECT COUNT(*) FROM firewall_log;" 2>/dev/null || echo "0")

        info "Sending test auth message via logger..."
        logger -p auth.warning -t sshd-session "Failed password for testuser from 10.99.99.99 port 55555 ssh2"

        info "Sending test firewall message via logger..."
        logger -p kern.warning -t kernel "FW_DROP: IN=eth0 OUT= SRC=203.0.113.99 DST=192.168.1.99 PROTO=TCP SPT=44444 DPT=2222"

        # Poll for up to 8 seconds (batch timeout is 1 s, account for startup)
        info "Waiting for rows to appear (up to 8 seconds)..."
        AUTH_OK=0
        FW_OK=0
        for i in $(seq 1 16); do
            sleep 0.5
            AFTER_AUTH=$(sqlite3 "$DB_PATH" "SELECT COUNT(*) FROM auth_log;" 2>/dev/null || echo "0")
            AFTER_FW=$(sqlite3 "$DB_PATH" "SELECT COUNT(*) FROM firewall_log;" 2>/dev/null || echo "0")
            [[ "$AFTER_AUTH" -gt "$BEFORE_AUTH" ]] && AUTH_OK=1
            [[ "$AFTER_FW"   -gt "$BEFORE_FW"  ]] && FW_OK=1
            [[ $AUTH_OK -eq 1 && $FW_OK -eq 1 ]] && break
        done

        if [[ $AUTH_OK -eq 1 ]]; then
            ok "Auth message reached SQLite via rsyslog"
        else
            warn "Auth message NOT found in auth_log after 8 s"
            ((ERRORS++)) || true
        fi

        if [[ $FW_OK -eq 1 ]]; then
            ok "Firewall message reached SQLite via rsyslog"
        else
            warn "Firewall message NOT found in firewall_log after 8 s"
            ((ERRORS++)) || true
        fi
    fi

    # ── 7d: Omprog log inspection ────────────────────────────────────────────
    echo ""
    info "── Omprog helper logs ──"

    for logfile in "${LOG_DIR}/omprog-auth.log" "${LOG_DIR}/omprog-firewall.log"; do
        if [[ ! -f "$logfile" ]]; then
            warn "${logfile} does not exist (omprog may not have started a child yet)"
            continue
        fi
        FILESIZE=$(stat -c%s "$logfile" 2>/dev/null || echo "0")
        if [[ "$FILESIZE" -eq 0 ]]; then
            warn "${logfile} is empty (helper never started — no messages matched rule?)"
            ((ERRORS++)) || true
        elif grep -qi "traceback\|exception\|\[ERROR\]" "$logfile" 2>/dev/null; then
            warn "Errors found in ${logfile}:"
            tail -20 "$logfile"
            ((ERRORS++)) || true
        elif grep -qi "\[INFO\] starting" "$logfile" 2>/dev/null; then
            ok "${logfile}: helper started"
        else
            info "${logfile} (${FILESIZE} bytes):"
            tail -5 "$logfile"
        fi
    done

    # ── 7e: Rsyslog journal (recent errors) ──────────────────────────────────
    echo ""
    info "── Recent rsyslog journal entries ──"
    JOURNAL_ERRORS=$(journalctl -u rsyslog --since "5 min ago" --no-pager -p err 2>/dev/null | grep -v "^--" | head -10)
    if [[ -n "$JOURNAL_ERRORS" ]]; then
        warn "rsyslog errors in journal:"
        echo "$JOURNAL_ERRORS"
        ((ERRORS++)) || true
    else
        ok "No rsyslog errors in journal (last 5 min)"
    fi

    # ── 7f: WAL mode check ───────────────────────────────────────────────────
    if command -v sqlite3 >/dev/null 2>&1 && [[ -f "$DB_PATH" ]]; then
        WAL=$(sqlite3 "$DB_PATH" "PRAGMA journal_mode;" 2>/dev/null || echo "unknown")
        if [[ "$WAL" == "wal" ]]; then
            ok "SQLite journal_mode = WAL"
        else
            warn "journal_mode = ${WAL} (expected 'wal')"
            ((ERRORS++)) || true
        fi
    fi

    # ── Result ───────────────────────────────────────────────────────────────
    echo ""
    if [[ $ERRORS -eq 0 ]]; then
        ok "All smoke tests passed"
    else
        warn "${ERRORS} test(s) had warnings — review output above"
        echo ""
        info "Troubleshooting tips:"
        info "  1. If direct pipe test passed but rsyslog test failed:"
        info "       → rsyslog rules are not matching.  Run:"
        info "         journalctl -u rsyslog --since '5 min ago' --no-pager"
        info "         cat /var/log/seer/omprog-auth.log"
        info "       → Check if another config in /etc/rsyslog.d/ has '& stop'"
        info "         that eats messages before our rules run:"
        info "         grep -rn 'stop' /etc/rsyslog.d/ /etc/rsyslog.conf"
        info "  2. If direct pipe test also failed:"
        info "       → Python or DB issue.  Run manually:"
        info "         echo '{\"table\":\"auth_log\",\"msg\":\"test\"}' | python3 ${HELPER_BIN}"
        info "  3. If omprog logs are empty or don't exist:"
        info "       → omprog never started a child process (no messages matched)"
        info "       → Verify module is loaded: grep omprog /etc/rsyslog.d/*.conf"
    fi

    # ── Summary ──────────────────────────────────────────────────────────────
    echo ""
    echo "──── Summary ────"
    if command -v sqlite3 >/dev/null 2>&1 && [[ -f "$DB_PATH" ]]; then
        echo ""
        sqlite3 "$DB_PATH" \
            "SELECT 'auth_log' AS tbl, COUNT(*) AS rows FROM auth_log
             UNION ALL
             SELECT 'firewall_log', COUNT(*) FROM firewall_log;" \
            -header -column 2>/dev/null || true
        echo ""
        info "Latest auth rows:"
        sqlite3 "$DB_PATH" \
            "SELECT id, received_at, program, severity, substr(msg,1,60) AS msg_preview
             FROM auth_log ORDER BY id DESC LIMIT 3;" \
            -header -column 2>/dev/null || true
        echo ""
        info "Latest firewall rows:"
        sqlite3 "$DB_PATH" \
            "SELECT id, received_at, action, src, dst, dpt, proto
             FROM firewall_log ORDER BY id DESC LIMIT 3;" \
            -header -column 2>/dev/null || true
    fi
    echo ""
}

# ── main ─────────────────────────────────────────────────────────────────────

main() {
    echo ""
    echo "╔══════════════════════════════════════════════╗"
    echo "║   SEER rsyslog → SQLite  Setup  (v2.2)      ║"
    echo "╚══════════════════════════════════════════════╝"
    echo ""

    case "${1:-}" in
        --uninstall)
            do_uninstall
            ;;
        --test-only)
            do_tests
            ;;
        *)
            preflight
            do_install
            do_tests
            ;;
    esac
}

main "$@"

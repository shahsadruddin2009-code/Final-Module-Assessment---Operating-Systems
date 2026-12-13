#!/usr/bin/env bash
# ==============================================================================
# Script Name : scheduler_manager.sh
# Module      : Extended Script 6 - Automated Cron & Maintenance Schedule Manager
# Author      : Shahzad Sadruddin (2513806)
# Platform    : Ubuntu Linux / Raspberry Pi OS (Bash 4+)
# ==============================================================================
# PURPOSE & OS AUTOMATION DESIGN NOTES:
#   Real-world Linux & headless Raspberry Pi administration relies on unattended,
#   idempotent job scheduling via cron / systemd-timers rather than purely manual
#   CLI execution. This script manages user-scoped cron schedules safely:
#     1. preview : Generates exact, tagged crontab lines (# OS_ADMIN_SUITE_MANAGED)
#                  without mutating the host crontab (safe default).
#     2. status  : Inspects active user crontab entries and cron/systemd daemon
#                  availability on Ubuntu / Raspberry Pi.
#     3. install : Backs up existing user crontab first, removes stale managed
#                  lines (idempotent update), and installs the automated schedule.
#     4. remove  : Cleanly removes only # OS_ADMIN_SUITE_MANAGED entries while
#                  leaving unrelated user cron jobs completely intact.
#
# USAGE:
#   ./scheduler_manager.sh {preview|status|install|remove}
#                          [--profile standard|frequent] [--report-dir <dir>]
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

ACTION="${1:-preview}"
[[ $# -gt 0 ]] && shift

PROFILE="standard"
REPORT_DIR="${PROJECT_ROOT}/reports"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile|-p)
            PROFILE="${2:-standard}"
            shift 2
            ;;
        --report-dir|-r)
            REPORT_DIR="${2:-}"
            shift 2
            ;;
        --help|-h)
            echo "Usage: $0 {preview|status|install|remove} [--profile standard|frequent] [--report-dir <dir>]"
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "$PROFILE" != "standard" && "$PROFILE" != "frequent" ]]; then
    echo "[ERROR] Invalid schedule profile '${PROFILE}'. Choose 'standard' or 'frequent'." >&2
    exit 2
fi

mkdir -p "$REPORT_DIR"
RUN_TIMESTAMP="$(date '+%Y-%m-%d %H:%M:%S')"
FILE_TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"
TAG="# OS_ADMIN_SUITE_MANAGED"

PYTHON_BIN="$(command -v python3 || command -v python || echo '/usr/bin/python3')"

generate_managed_cron_block() {
    if [[ "$PROFILE" == "frequent" ]]; then
        cat <<EOF
*/5 * * * * cd "${PROJECT_ROOT}" && "${PYTHON_BIN}" main.py --monitor-resources >/dev/null 2>&1 ${TAG}
0 */6 * * * cd "${PROJECT_ROOT}" && "${PYTHON_BIN}" main.py --audit-permissions >/dev/null 2>&1 ${TAG}
30 */6 * * * cd "${PROJECT_ROOT}" && "${PYTHON_BIN}" main.py --backup-now >/dev/null 2>&1 ${TAG}
0 3 * * * cd "${PROJECT_ROOT}" && "${PYTHON_BIN}" main.py --security-scan >/dev/null 2>&1 ${TAG}
EOF
    else
        cat <<EOF
*/15 * * * * cd "${PROJECT_ROOT}" && "${PYTHON_BIN}" main.py --monitor-resources >/dev/null 2>&1 ${TAG}
0 2 * * * cd "${PROJECT_ROOT}" && "${PYTHON_BIN}" main.py --audit-permissions >/dev/null 2>&1 ${TAG}
30 2 * * * cd "${PROJECT_ROOT}" && "${PYTHON_BIN}" main.py --backup-now >/dev/null 2>&1 ${TAG}
0 3 * * 0 cd "${PROJECT_ROOT}" && "${PYTHON_BIN}" main.py --security-scan >/dev/null 2>&1 ${TAG}
EOF
    fi
}

check_scheduler_daemons() {
    local cron_state="Not detected"
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active --quiet cron 2>/dev/null || systemctl is-active --quiet crond 2>/dev/null; then
            cron_state="ACTIVE (systemd cron service running)"
        else
            cron_state="INSTALLED (systemctl available; cron daemon inactive or unprivileged)"
        fi
    elif command -v pgrep >/dev/null 2>&1 && pgrep -x cron >/dev/null 2>&1; then
        cron_state="ACTIVE (cron daemon PID running)"
    fi
    echo "$cron_state"
}

REPORT_FILE="${REPORT_DIR}/scheduler_${ACTION}_${FILE_TIMESTAMP}.txt"

case "$ACTION" in
    preview)
        {
            echo "=============================================================================="
            echo " AUTOMATED OS MAINTENANCE CRON SCHEDULE PREVIEW"
            echo "=============================================================================="
            echo " Run Date & Time   : ${RUN_TIMESTAMP}"
            echo " Schedule Profile  : ${PROFILE}"
            echo " Daemon Status     : $(check_scheduler_daemons)"
            echo " Mode              : SAFE DRY-RUN PREVIEW (No host crontab changes made)"
            echo "------------------------------------------------------------------------------"
            echo " Generated Managed Crontab Entries:"
            echo "------------------------------------------------------------------------------"
            generate_managed_cron_block | sed 's/^/  /'
            echo "=============================================================================="
            echo " Saved Report Path : ${REPORT_FILE}"
            echo "=============================================================================="
        } | tee "$REPORT_FILE"
        ;;

    status)
        {
            echo "=============================================================================="
            echo " SCHEDULED AUTOMATION & CRONTAB STATUS REPORT"
            echo "=============================================================================="
            echo " Run Date & Time   : ${RUN_TIMESTAMP}"
            echo " Cron Daemon State : $(check_scheduler_daemons)"
            echo "------------------------------------------------------------------------------"
            if command -v crontab >/dev/null 2>&1; then
                MANAGED_LINES="$(crontab -l 2>/dev/null | grep -F "$TAG" || true)"
                if [[ -n "$MANAGED_LINES" ]]; then
                    echo " [ACTIVE] Installed OS Admin Suite Cron Jobs:"
                    echo "$MANAGED_LINES" | sed 's/^/  /'
                else
                    echo " [NONE] No managed OS Admin Suite cron jobs currently installed."
                fi
            else
                echo " [INFO] 'crontab' utility is not installed in this environment (Ubuntu/Pi: sudo apt install cron)."
            fi
            echo "=============================================================================="
            echo " Saved Report Path : ${REPORT_FILE}"
            echo "=============================================================================="
        } | tee "$REPORT_FILE"
        ;;

    install)
        if ! command -v crontab >/dev/null 2>&1; then
            echo "[ERROR] 'crontab' command is not available on this host. Use 'preview' mode or run on Ubuntu/Raspberry Pi." >&2
            exit 1
        fi
        EXISTING_CRON="$(crontab -l 2>/dev/null || true)"
        if [[ -n "$EXISTING_CRON" ]]; then
            printf "%s\n" "$EXISTING_CRON" > "${REPORT_DIR}/crontab_backup_${FILE_TIMESTAMP}.txt"
        fi
        CLEANED_CRON="$(printf "%s\n" "$EXISTING_CRON" | grep -Fv "$TAG" || true)"
        NEW_BLOCK="$(generate_managed_cron_block)"
        {
            [[ -n "$CLEANED_CRON" ]] && printf "%s\n" "$CLEANED_CRON"
            printf "%s\n" "$NEW_BLOCK"
        } | crontab -

        {
            echo "=============================================================================="
            echo " CRONTAB AUTOMATION SCHEDULE INSTALLED (${RUN_TIMESTAMP})"
            echo "=============================================================================="
            echo " Profile Installed : ${PROFILE}"
            echo " Active Managed Jobs:"
            crontab -l 2>/dev/null | grep -F "$TAG" | sed 's/^/  /'
            echo "=============================================================================="
        } | tee "$REPORT_FILE"
        ;;

    remove)
        if ! command -v crontab >/dev/null 2>&1; then
            echo "[INFO] 'crontab' utility not installed; nothing to remove."
            exit 0
        fi
        EXISTING_CRON="$(crontab -l 2>/dev/null || true)"
        CLEANED_CRON="$(printf "%s\n" "$EXISTING_CRON" | grep -Fv "$TAG" || true)"
        if [[ -n "$CLEANED_CRON" ]]; then
            printf "%s\n" "$CLEANED_CRON" | crontab -
        else
            crontab -r 2>/dev/null || true
        fi
        echo "[${RUN_TIMESTAMP}] [OK] Removed all '${TAG}' scheduled cron entries." | tee "$REPORT_FILE"
        ;;

    *)
        echo "Usage: $0 {preview|status|install|remove} [--profile standard|frequent] [--report-dir <dir>]" >&2
        exit 2
        ;;
esac

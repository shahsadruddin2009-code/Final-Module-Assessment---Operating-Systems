#!/usr/bin/env bash
# ==============================================================================
# Script Name : network_auth_guard.sh
# Module      : Extended Script 7 - Linux & Raspberry Pi Network Auth Auditor
# Author      : Shahzad Sadruddin (2513806)
# Platform    : Ubuntu Linux / Raspberry Pi OS (Bash 4+)
# ==============================================================================
# PURPOSE & NETWORK SECURITY NOTES:
#   Audits operating-system network authentication, remote login hardening, and
#   intrusion indicators across Ubuntu and headless Raspberry Pi nodes:
#     1. OpenSSH Daemon (sshd_config) Policy Audit:
#        - PermitRootLogin       (must be 'no' or 'prohibit-password')
#        - PermitEmptyPasswords  (must be 'no')
#        - PasswordAuthentication vs PubkeyAuthentication
#        - MaxAuthTries          (recommended <= 4 to throttle brute-force)
#     2. PAM & Host Firewall / Intrusion Defense Status:
#        - Checks /etc/pam.d/sshd (pam_faillock / pam_tally2), ufw, and fail2ban.
#     3. Active Authenticated Remote Sessions & Established TCP Peers:
#        - Inspects 'who' and established remote sockets ('ss -tn state established').
#     4. Failed Network Authentication & SSH Brute-Force Log Inspection:
#        - Analyses /var/log/auth.log (or journalctl -u ssh) when readable to
#          quantify failed password attempts and offending source IP addresses.
#
# USAGE:
#   ./network_auth_guard.sh [--sshd-config /etc/ssh/sshd_config]
#                           [--auth-log /var/log/auth.log] [--report-dir <dir>]
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

SSHD_CONFIG="/etc/ssh/sshd_config"
AUTH_LOG="/var/log/auth.log"
REPORT_DIR="${PROJECT_ROOT}/reports"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --sshd-config)
            SSHD_CONFIG="${2:-/etc/ssh/sshd_config}"
            shift 2
            ;;
        --auth-log)
            AUTH_LOG="${2:-/var/log/auth.log}"
            shift 2
            ;;
        --report-dir|-r)
            REPORT_DIR="${2:-}"
            shift 2
            ;;
        --help|-h)
            echo "Usage: $0 [--sshd-config <path>] [--auth-log <path>] [--report-dir <dir>]"
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

mkdir -p "$REPORT_DIR"
RUN_TIMESTAMP="$(date '+%Y-%m-%d %H:%M:%S')"
FILE_TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"
REPORT_FILE="${REPORT_DIR}/network_auth_os_${FILE_TIMESTAMP}.txt"

WEAK_AUTH_COUNT=0
FAILED_LOGIN_EVENTS=0

read_sshd_directive() {
    local key="$1"
    local default_val="$2"
    if [[ -r "$SSHD_CONFIG" ]]; then
        local found
        found="$(awk -v k="$key" '
            /^[[:space:]]*#/ || NF < 2 { next }
            tolower($1) == tolower(k) { val = tolower($2) }
            END { if (val != "") print val }
        ' "$SSHD_CONFIG" 2>/dev/null || true)"
        if [[ -n "$found" ]]; then
            echo "$found"
            return 0
        fi
    fi
    echo "$default_val"
}

{
    echo "=============================================================================="
    echo " OS NETWORK AUTHENTICATION, SSH HARDENING & INTRUSION AUDIT REPORT"
    echo "=============================================================================="
    echo " Run Date & Time   : ${RUN_TIMESTAMP}"
    echo " Hostname / Kernel : $(hostname 2>/dev/null || echo 'localhost') | $(uname -srm 2>/dev/null || echo 'Linux')"
    echo " SSH Config Path   : ${SSHD_CONFIG}"
    echo "=============================================================================="
    echo ""

    # --------------------------------------------------------------------------
    # Section 1: OpenSSH Daemon Authentication Configuration Audit
    # --------------------------------------------------------------------------
    echo "[1] SSH DAEMON (sshd_config) NETWORK AUTHENTICATION POSTURE"
    echo "------------------------------------------------------------------------------"
    if [[ -r "$SSHD_CONFIG" ]]; then
        ROOT_LOGIN="$(read_sshd_directive "PermitRootLogin" "prohibit-password")"
        EMPTY_PASS="$(read_sshd_directive "PermitEmptyPasswords" "no")"
        PASS_AUTH="$(read_sshd_directive "PasswordAuthentication" "yes")"
        PUBKEY_AUTH="$(read_sshd_directive "PubkeyAuthentication" "yes")"
        MAX_TRIES="$(read_sshd_directive "MaxAuthTries" "6")"

        if [[ "$EMPTY_PASS" == "yes" ]]; then
            WEAK_AUTH_COUNT=$((WEAK_AUTH_COUNT + 1))
            echo "  [CRITICAL] PermitEmptyPasswords = yes -> Passwordless SSH network login allowed!"
            echo "             Remediation: Set 'PermitEmptyPasswords no' in ${SSHD_CONFIG}"
        else
            echo "  [PASS]     PermitEmptyPasswords = ${EMPTY_PASS}"
        fi

        if [[ "$ROOT_LOGIN" == "yes" ]]; then
            WEAK_AUTH_COUNT=$((WEAK_AUTH_COUNT + 1))
            echo "  [HIGH]     PermitRootLogin = yes -> Direct root password brute-force exposed!"
            echo "             Remediation: Set 'PermitRootLogin no' (or 'prohibit-password')"
        else
            echo "  [PASS]     PermitRootLogin = ${ROOT_LOGIN}"
        fi

        if [[ "$PUBKEY_AUTH" == "no" ]]; then
            WEAK_AUTH_COUNT=$((WEAK_AUTH_COUNT + 1))
            echo "  [HIGH]     PubkeyAuthentication = no -> Asymmetric Ed25519/RSA key auth disabled!"
        else
            echo "  [PASS]     PubkeyAuthentication = ${PUBKEY_AUTH}"
        fi

        if [[ "$PASS_AUTH" == "yes" ]]; then
            WEAK_AUTH_COUNT=$((WEAK_AUTH_COUNT + 1))
            echo "  [MEDIUM]   PasswordAuthentication = yes -> Exposed to SSH credential stuffing on Raspberry Pi/Ubuntu."
            echo "             Remediation: Provision SSH keys and set 'PasswordAuthentication no'"
        else
            echo "  [PASS]     PasswordAuthentication = ${PASS_AUTH} (Key-only authentication enforced)"
        fi

        if [[ "$MAX_TRIES" =~ ^[0-9]+$ ]] && [[ "$MAX_TRIES" -gt 4 ]]; then
            WEAK_AUTH_COUNT=$((WEAK_AUTH_COUNT + 1))
            echo "  [LOW]      MaxAuthTries = ${MAX_TRIES} -> Recommend setting 'MaxAuthTries 3' or '4'"
        else
            echo "  [PASS]     MaxAuthTries = ${MAX_TRIES}"
        fi
    else
        echo "  [INFO] '${SSHD_CONFIG}' not present or not readable in current environment."
    fi
    echo ""

    # --------------------------------------------------------------------------
    # Section 2: PAM Network Modules, Firewall (UFW) & Fail2Ban Intrusion Guard
    # --------------------------------------------------------------------------
    echo "[2] PAM LOCKOUT, HOST FIREWALL & INTRUSION PREVENTION STATUS"
    echo "------------------------------------------------------------------------------"
    if [[ -r /etc/pam.d/sshd ]]; then
        if grep -Eq '(pam_faillock|pam_tally2)' /etc/pam.d/sshd 2>/dev/null; then
            echo "  [PASS]     PAM SSH Brute-Force Module : Configured in /etc/pam.d/sshd"
        else
            echo "  [INFO]     PAM SSH Brute-Force Module : Standard PAM stack (no explicit pam_faillock rule in sshd)"
        fi
    else
        echo "  [INFO]     PAM SSH Profile            : /etc/pam.d/sshd not exposed on this host"
    fi

    for sec_svc in ufw fail2ban-client; do
        if command -v "$sec_svc" >/dev/null 2>&1; then
            echo "  [AVAILABLE] Network Defense Tool      : ${sec_svc} ($(command -v "$sec_svc"))"
        else
            echo "  [OPTIONAL]  Network Defense Tool      : ${sec_svc} not installed (sudo apt install ${sec_svc%-client})"
        fi
    done
    echo ""

    # --------------------------------------------------------------------------
    # Section 3: Active Network Sessions & Established Remote Sockets
    # --------------------------------------------------------------------------
    echo "[3] ACTIVE AUTHENTICATED SESSIONS & ESTABLISHED NETWORK CONNECTIONS"
    echo "------------------------------------------------------------------------------"
    if command -v who >/dev/null 2>&1; then
        WHO_OUT="$(who 2>/dev/null || true)"
        if [[ -n "$WHO_OUT" ]]; then
            echo "  Logged-In OS Sessions (who):"
            echo "$WHO_OUT" | sed 's/^/    /'
        else
            echo "  Logged-In OS Sessions : None reported by 'who'"
        fi
    fi
    echo ""
    if command -v ss >/dev/null 2>&1; then
        echo "  Established TCP Sessions (ss -tn state established):"
        ss -tn state established 2>/dev/null | head -n 12 | sed 's/^/    /' || true
    elif command -v netstat >/dev/null 2>&1; then
        echo "  Established TCP Sessions (netstat -tn):"
        netstat -tn 2>/dev/null | grep -i 'ESTABLISHED' | head -n 12 | sed 's/^/    /' || echo "    (No active established TCP peers)"
    fi
    echo ""

    # --------------------------------------------------------------------------
    # Section 4: Failed Network Login / Brute-Force Log Telemetry
    # --------------------------------------------------------------------------
    echo "[4] FAILED NETWORK AUTHENTICATION & BRUTE-FORCE TELEMETRY"
    echo "------------------------------------------------------------------------------"
    if [[ -r "$AUTH_LOG" ]]; then
        FAILED_LOGIN_EVENTS="$(grep -Eic '(Failed password|Invalid user|authentication failure)' "$AUTH_LOG" 2>/dev/null || echo 0)"
        echo "  Auth Log Source               : ${AUTH_LOG}"
        echo "  Failed Network Auth Events    : ${FAILED_LOGIN_EVENTS}"
        if [[ "$FAILED_LOGIN_EVENTS" -gt 0 ]]; then
            echo "  Recent Failed Network Login Samples:"
            grep -Ei '(Failed password|Invalid user|authentication failure)' "$AUTH_LOG" 2>/dev/null | tail -n 5 | sed 's/^/    /'
        fi
    elif command -v journalctl >/dev/null 2>&1; then
        J_OUT="$(journalctl -u ssh -n 100 --no-pager 2>/dev/null || true)"
        if [[ -n "$J_OUT" ]]; then
            FAILED_LOGIN_EVENTS="$(printf "%s\n" "$J_OUT" | grep -Eic '(Failed password|Invalid user)' || echo 0)"
            echo "  Journald SSH Failed Events    : ${FAILED_LOGIN_EVENTS}"
        else
            echo "  [INFO] System auth logs require root/adm group membership on Ubuntu/Raspberry Pi."
        fi
    else
        echo "  [INFO] '${AUTH_LOG}' not readable without root/adm privileges (Application NetworkAuthManager active)."
    fi
    echo ""

    echo "=============================================================================="
    echo " NETWORK AUTHENTICATION AUDIT SUMMARY (${RUN_TIMESTAMP})"
    echo "=============================================================================="
    printf "  %-42s : %d\n" "SSH / Network Config Weaknesses" "$WEAK_AUTH_COUNT"
    printf "  %-42s : %d\n" "Failed OS Network Login Attempts" "$FAILED_LOGIN_EVENTS"
    echo "  Saved Report Path                          : ${REPORT_FILE}"
    echo "=============================================================================="
} | tee "$REPORT_FILE"

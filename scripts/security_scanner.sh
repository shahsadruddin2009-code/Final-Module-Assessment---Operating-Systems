#!/usr/bin/env bash
# ==============================================================================
# Script Name : security_scanner.sh
# Module      : Extended Script 4 - Spyware, Malware & System Health Scanner
# Author      : Shahzad Sadruddin (2513806)
# Platform    : Ubuntu Linux / Raspberry Pi OS (Bash 4+)
# ==============================================================================
# PURPOSE & SECURITY DESIGN NOTES:
#   Performs a multi-layered defensive health & threat scan across both live
#   system runtime indicators and a specified directory tree:
#     1. System Health & 'top' Telemetry : CPU/Memory load, zombie processes,
#        and Raspberry Pi SoC temperature/throttling indicators.
#     2. Spyware / Keylogger / Miner Process Audit : Inspects active process
#        entries for known Linux keyloggers, screen-scrapers, cryptominers, and
#        suspicious binaries running out of /tmp or /dev/shm.
#     3. File & Script Malware Heuristics : Detects hidden executables (.*),
#        masqueraded double extensions (.pdf.sh), LD_PRELOAD hijacks, raw
#        socket backdoors, input-device sniffing hooks, and audit test markers.
#     4. Persistence & Listening Socket Check : Audits user crontab entries and
#        active network listeners via 'ss -tuln' (or 'netstat -tuln').
#     5. Optional ClamAV / Rootkit Hook : Integrates with 'clamscan' when
#        installed on Ubuntu / Raspberry Pi (--use-clamav).
#
# USAGE:
#   ./security_scanner.sh [--target <dir>] [--report-dir <dir>] [--use-clamav]
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TARGET_DIR="${PROJECT_ROOT}/test_environment"
REPORT_DIR="${PROJECT_ROOT}/reports"
USE_CLAMAV=0
SIMULATE_PORTS=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target|-t)
            TARGET_DIR="${2:-}"
            shift 2
            ;;
        --report-dir|-r)
            REPORT_DIR="${2:-}"
            shift 2
            ;;
        --use-clamav)
            USE_CLAMAV=1
            shift
            ;;
        --simulate-ports)
            SIMULATE_PORTS="${2:-}"
            shift 2
            ;;
        --help|-h)
            echo "Usage: $0 [--target <dir>] [--report-dir <dir>] [--use-clamav] [--simulate-ports 23,4444]"
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

mkdir -p "$REPORT_DIR"
RUN_TIMESTAMP="$(date '+%Y-%m-%d %H:%M:%S')"
FILE_TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"
REPORT_FILE="${REPORT_DIR}/security_scan_${FILE_TIMESTAMP}.txt"

SUSPICIOUS_PROC_COUNT=0
HIDDEN_EXEC_COUNT=0
VIRUS_SIG_COUNT=0
HEURISTIC_HIT_COUNT=0
MASQUERADE_COUNT=0
VULN_PORT_COUNT=0
ZOMBIE_COUNT=0

{
    echo "=============================================================================="
    echo " SPYWARE, MALWARE & SYSTEM HEALTH DIAGNOSTIC REPORT"
    echo "=============================================================================="
    echo " Run Date & Time   : ${RUN_TIMESTAMP}"
    echo " Target Workspace  : ${TARGET_DIR}"
    echo " Host Platform     : $(uname -srm 2>/dev/null || echo 'Linux')"
    echo "=============================================================================="
    echo ""

    # --------------------------------------------------------------------------
    # Section 1: Live System Health, Zombie Check & 'top' Snapshot
    # --------------------------------------------------------------------------
    echo "[1] SYSTEM HEALTH & LIVE 'top' USAGE OVERVIEW"
    echo "------------------------------------------------------------------------------"
    if command -v uptime >/dev/null 2>&1; then
        echo "  Uptime & Load     : $(uptime)"
    fi
    if [[ -r /sys/class/thermal/thermal_zone0/temp ]]; then
        RAW_T="$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo 0)"
        awk -v t="$RAW_T" 'BEGIN { printf "  Pi/SoC Temp       : %.1f C\n", t / 1000.0 }'
    fi
    if ps -eo stat >/dev/null 2>&1; then
        ZOMBIE_COUNT="$(ps -eo stat | awk '$1 ~ /^Z/ {c++} END {print c+0}')"
        echo "  Zombie Processes  : ${ZOMBIE_COUNT}"
    fi
    echo ""
    if command -v top >/dev/null 2>&1; then
        echo "  --- top -b -n 1 (Header & Top Tasks) ---"
        COLUMNS=110 top -b -n 1 2>/dev/null | head -n 15 | sed 's/^/  /' || echo "  [INFO] Batch 'top' unavailable."
    else
        echo "  [INFO] 'top' utility not found; falling back to 'ps' snapshot:"
        ps aux 2>/dev/null | head -n 10 | sed 's/^/  /' || true
    fi
    echo ""

    # --------------------------------------------------------------------------
    # Section 2: Active Spyware, Keylogger & Rogue Process Detection
    # --------------------------------------------------------------------------
    echo "[2] ACTIVE PROCESS SCAN (Spyware / Keyloggers / Miners / Temp Execution)"
    echo "------------------------------------------------------------------------------"
    # Known suspicious process names in Linux spyware, keylogging & cryptomining
    SPYWARE_REGEX='(logkeys|uberkey|xspy|pykeylogger|lkl|xmrig|minerd|cryptonight|/dev/shm/|/var/tmp/\.)'
    if ps aux >/dev/null 2>&1; then
        while IFS= read -r proc_line; do
            [[ -z "$proc_line" ]] && continue
            # Exclude our own grep/scanner process
            if echo "$proc_line" | grep -Eq "(security_scanner\.sh|grep -E)"; then
                continue
            fi
            SUSPICIOUS_PROC_COUNT=$((SUSPICIOUS_PROC_COUNT + 1))
            echo "  [ALERT] Suspicious runtime process: ${proc_line}"
        done < <(ps aux 2>/dev/null | grep -Ei "$SPYWARE_REGEX" || true)
    fi
    if [[ "$SUSPICIOUS_PROC_COUNT" -eq 0 ]]; then
        echo "  [CLEAN] No known spyware, keylogger, or RAM-disk rogue processes running."
    fi
    echo ""

    # --------------------------------------------------------------------------
    # Section 3: File & Script Malware / Spyware Heuristic Audit
    # --------------------------------------------------------------------------
    echo "[3] WORKSPACE FILE & HEURISTIC MALWARE / SPYWARE SCAN"
    echo "------------------------------------------------------------------------------"
    if [[ -d "$TARGET_DIR" ]]; then
        RESOLVED_SCAN="$(cd "$TARGET_DIR" && pwd)"

        # 3a. Hidden executable files (dot-files with +x bit)
        while IFS= read -r -d '' hid_exec; do
            HIDDEN_EXEC_COUNT=$((HIDDEN_EXEC_COUNT + 1))
            echo "  [WARN] Hidden executable file detected: ${hid_exec}"
        done < <(find "$RESOLVED_SCAN" -type f -name ".*" -perm /0111 -print0 2>/dev/null)

        # 3b. Double-extension masquerading (e.g. invoice.pdf.sh)
        while IFS= read -r -d '' masq_file; do
            MASQUERADE_COUNT=$((MASQUERADE_COUNT + 1))
            echo "  [HIGH] Masqueraded double-extension file: ${masq_file}"
        done < <(find "$RESOLVED_SCAN" -type f \( \
            -iname "*.pdf.sh" -o -iname "*.doc.sh" -o -iname "*.jpg.sh" \
            -o -iname "*.png.elf" -o -iname "*.txt.bin" \) -print0 2>/dev/null)

        # 3c. Virus, Malware & Spyware Signature / Behaviour Heuristics
        # Split EICAR/virus literals so the scanner script never triggers a self-match
        EICAR_A='EICAR-STANDARD'
        EICAR_B='-ANTIVIRUS-TEST-FILE'
        VIRUS_M='AUDIT_SIMULATED_'
        VIRUS_N='VIRUS_SIGNATURE'
        PATTERN_VIRUS="(${EICAR_A}${EICAR_B}|${VIRUS_M}${VIRUS_N}|base64[[:space:]]+-d[[:space:]]*\\|[[:space:]]*(ba)?sh)"

        PATTERN_SOCKET='[/]dev[/](tcp|udp)[/]'
        PATTERN_INPUT='[/]dev[/]input[/]event'
        PATTERN_XSPY='xinput[[:space:]]+test'
        PATTERN_PRELOAD='LD_PRELOAD='
        PATTERN_MARKER='AUDIT_SIMULATED_SPYWARE_BEACON'
        COMBINED_HEURISTIC="(${PATTERN_SOCKET}|${PATTERN_INPUT}|${PATTERN_XSPY}|${PATTERN_PRELOAD}|${PATTERN_MARKER})"

        while IFS= read -r -d '' candidate; do
            if grep -EIn "$PATTERN_VIRUS" "$candidate" >/dev/null 2>&1; then
                VIRUS_SIG_COUNT=$((VIRUS_SIG_COUNT + 1))
                echo "  [CRITICAL] [VIRUS] Signature/dropper detected in: ${candidate}"
                grep -EIn "$PATTERN_VIRUS" "$candidate" 2>/dev/null | head -n 3 | sed 's/^/         Line /'
            fi
            if grep -EIn "$COMBINED_HEURISTIC" "$candidate" >/dev/null 2>&1; then
                HEURISTIC_HIT_COUNT=$((HEURISTIC_HIT_COUNT + 1))
                echo "  [HIGH] [MALWARE/SPYWARE] Heuristic indicator matched in: ${candidate}"
                grep -EIn "$COMBINED_HEURISTIC" "$candidate" 2>/dev/null | head -n 3 | sed 's/^/         Line /'
            fi
        done < <(find "$RESOLVED_SCAN" -type f -size -2M -print0 2>/dev/null)

        if [[ $((HIDDEN_EXEC_COUNT + MASQUERADE_COUNT + VIRUS_SIG_COUNT + HEURISTIC_HIT_COUNT)) -eq 0 ]]; then
            echo "  [CLEAN] No virus signatures, hidden executables, masqueraded files, or spyware hooks found."
        fi
    else
        echo "  [INFO] Target directory '${TARGET_DIR}' does not exist yet (skipping file scan)."
    fi
    echo ""

    # --------------------------------------------------------------------------
    # Section 4: Persistence (Crontab) & Vulnerable / Backdoor Port Audit
    # --------------------------------------------------------------------------
    echo "[4] PERSISTENCE, LISTENING SOCKETS & VULNERABLE PORT RISK AUDIT"
    echo "------------------------------------------------------------------------------"
    if command -v crontab >/dev/null 2>&1; then
        CRON_OUT="$(crontab -l 2>/dev/null | grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$' || true)"
        if [[ -n "$CRON_OUT" ]]; then
            echo "  Active User Cron Entries:"
            echo "$CRON_OUT" | sed 's/^/    /'
        else
            echo "  User Crontab      : No active scheduled user cron jobs."
        fi
    else
        echo "  User Crontab      : 'crontab' utility not installed."
    fi
    echo ""

    RAW_SOCKETS=""
    if command -v ss >/dev/null 2>&1; then
        echo "  Active Listening Sockets (ss -tulnp):"
        RAW_SOCKETS="$(ss -tulnp 2>/dev/null || ss -tuln 2>/dev/null || true)"
        echo "$RAW_SOCKETS" | head -n 15 | sed 's/^/    /'
    elif command -v netstat >/dev/null 2>&1; then
        echo "  Active Listening Sockets (netstat -tuln):"
        RAW_SOCKETS="$(netstat -tuln 2>/dev/null || true)"
        echo "$RAW_SOCKETS" | head -n 15 | sed 's/^/    /'
    else
        echo "  Listening Sockets : Neither 'ss' nor 'netstat' installed."
    fi
    echo ""

    echo "  --- Vulnerable & Backdoor Port Risk Evaluation ---"
    classify_port_risk() {
        local p="$1"
        case "$p" in
            21)    echo "HIGH|FTP|Cleartext credentials; migrate to SFTP (22) & run 'sudo ufw deny 21/tcp'" ;;
            23)    echo "CRITICAL|Telnet|Unencrypted shell vulnerable to sniffing; stop telnetd & 'sudo ufw deny 23/tcp'" ;;
            25)    echo "MEDIUM|SMTP|Unauthenticated relay risk if wildcard-bound; bind to 127.0.0.1" ;;
            69)    echo "HIGH|TFTP|Zero authentication file transfer; disable tftpd & 'sudo ufw deny 69/udp'" ;;
            110)   echo "MEDIUM|POP3|Cleartext mail login; enforce POP3S (995)" ;;
            135)   echo "HIGH|MS-RPC|RPC lateral-movement vector; block port 135" ;;
            139)   echo "HIGH|NetBIOS|Legacy SMB exposure; restrict Samba & 'sudo ufw deny 139/tcp'" ;;
            143)   echo "MEDIUM|IMAP|Cleartext mail auth; enforce IMAPS (993)" ;;
            445)   echo "CRITICAL|SMB/CIFS|Primary worm/ransomware propagation port; 'sudo ufw deny 445/tcp'" ;;
            1337)  echo "CRITICAL|Backdoor-1337|Common RAT/reverse-shell port; terminate PID & quarantine binary" ;;
            2375)  echo "CRITICAL|Docker-TCP|Unauthenticated root Docker API; disable -H tcp://0.0.0.0:2375" ;;
            3306)  echo "HIGH|MySQL|Database port exposed; set bind-address=127.0.0.1" ;;
            3389)  echo "HIGH|RDP/xrdp|Remote desktop brute-force target; tunnel over SSH/VPN" ;;
            4444)  echo "CRITICAL|Metasploit-C2|Meterpreter/reverse-shell C2 port; terminate rogue PID immediately" ;;
            4445)  echo "CRITICAL|Backdoor-4445|Secondary worm/C2 listener; terminate owning PID" ;;
            5432)  echo "HIGH|PostgreSQL|Database port exposed; set listen_addresses='localhost'" ;;
            5555)  echo "CRITICAL|ADB-Backdoor|IoT botnet/debug backdoor port; stop daemon & block 5555/tcp" ;;
            5900)  echo "HIGH|VNC|Desktop VNC port; require SSH tunnel + strong VNC auth" ;;
            6379)  echo "CRITICAL|Redis|Unauthenticated memory store risk; bind 127.0.0.1 & set requirepass" ;;
            6667)  echo "CRITICAL|IRC-Botnet|Classic IRC C2 channel; terminate rogue PID & block 6667/tcp" ;;
            31337) echo "CRITICAL|Elite-RAT|Known trojan backdoor port; terminate PID & run quarantine" ;;
            *)     echo "" ;;
        esac
    }

    DETECTED_PORTS=()
    if [[ -n "$RAW_SOCKETS" ]]; then
        while IFS= read -r pnum; do
            [[ -n "$pnum" ]] && DETECTED_PORTS+=("$pnum")
        done < <(echo "$RAW_SOCKETS" | awk 'NR>1 {
            for (i=1; i<=NF; i++) {
                if ($i ~ /:[0-9]+$/) {
                    sub(/^.*:/, "", $i);
                    if ($i ~ /^[0-9]+$/) print $i;
                }
            }
        }' | sort -nu)
    fi

    if [[ -n "$SIMULATE_PORTS" ]]; then
        IFS=',' read -ra SIM_ARR <<< "$SIMULATE_PORTS"
        for sp in "${SIM_ARR[@]}"; do
            sp_clean="$(echo "$sp" | tr -d '[:space:]')"
            [[ "$sp_clean" =~ ^[0-9]+$ ]] && DETECTED_PORTS+=("$sp_clean")
        done
    fi

    SEEN_PORTS=" "
    for port_num in "${DETECTED_PORTS[@]:-}"; do
        [[ -z "$port_num" ]] && continue
        if [[ "$SEEN_PORTS" == *" ${port_num} "* ]]; then
            continue
        fi
        SEEN_PORTS="${SEEN_PORTS}${port_num} "
        RISK_META="$(classify_port_risk "$port_num")"
        if [[ -n "$RISK_META" ]]; then
            IFS='|' read -r P_SEV P_SVC P_ADVICE <<< "$RISK_META"
            VULN_PORT_COUNT=$((VULN_PORT_COUNT + 1))
            echo "  [${P_SEV}] [VULN-PORT] Port ${port_num} (${P_SVC}) -> ${P_ADVICE}"
        fi
    done

    if [[ "$VULN_PORT_COUNT" -eq 0 ]]; then
        echo "  [CLEAN] No known vulnerable, unencrypted, or backdoor C2 ports listening."
    fi
    echo ""

    # --------------------------------------------------------------------------
    # Section 5: Native Linux Security Engines (ClamAV / rkhunter / chkrootkit)
    # --------------------------------------------------------------------------
    echo "[5] NATIVE LINUX ANTIVIRUS / ROOTKIT ENGINE STATUS"
    echo "------------------------------------------------------------------------------"
    for tool_name in clamscan rkhunter chkrootkit; do
        if command -v "$tool_name" >/dev/null 2>&1; then
            echo "  [AVAILABLE] ${tool_name} -> $(command -v "$tool_name")"
        else
            echo "  [OPTIONAL]  ${tool_name} not installed (Ubuntu/Pi: sudo apt install ${tool_name})"
        fi
    done

    if [[ "$USE_CLAMAV" -eq 1 ]] && command -v clamscan >/dev/null 2>&1 && [[ -d "$TARGET_DIR" ]]; then
        echo ""
        echo "  Running ClamAV signature scan on '${TARGET_DIR}'..."
        clamscan -r "$TARGET_DIR" 2>&1 | sed 's/^/    /' || true
    fi
    echo ""

    TOTAL_FINDINGS=$((SUSPICIOUS_PROC_COUNT + HIDDEN_EXEC_COUNT + VIRUS_SIG_COUNT + MASQUERADE_COUNT + HEURISTIC_HIT_COUNT + VULN_PORT_COUNT))
    echo "=============================================================================="
    echo " SECURITY, VIRUS/MALWARE/SPYWARE & PORT SCAN SUMMARY (${RUN_TIMESTAMP})"
    echo "=============================================================================="
    printf "  %-42s : %d\n" "Virus / Dropper Signature Matches" "$VIRUS_SIG_COUNT"
    printf "  %-42s : %d\n" "Suspicious Spyware/Miner Processes" "$SUSPICIOUS_PROC_COUNT"
    printf "  %-42s : %d\n" "Hidden Executable Files" "$HIDDEN_EXEC_COUNT"
    printf "  %-42s : %d\n" "Masqueraded Double-Extension Files" "$MASQUERADE_COUNT"
    printf "  %-42s : %d\n" "Malware / Spyware Heuristic Matches" "$HEURISTIC_HIT_COUNT"
    printf "  %-42s : %d\n" "Vulnerable / Backdoor Open Ports" "$VULN_PORT_COUNT"
    printf "  %-42s : %d\n" "Zombie Processes" "$ZOMBIE_COUNT"
    echo "------------------------------------------------------------------------------"
    printf "  %-42s : %d\n" "TOTAL SECURITY INDICATORS FLAGGED" "$TOTAL_FINDINGS"
    if [[ "$TOTAL_FINDINGS" -gt 0 ]]; then
        echo "  ACTION RECOMMENDED                         : RUN AUTOMATED SAFETY & QUARANTINE PROCEDURES"
    fi
    echo "  Saved Report Path                          : ${REPORT_FILE}"
    echo "=============================================================================="
} | tee "$REPORT_FILE"

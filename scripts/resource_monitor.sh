#!/usr/bin/env bash
# ==============================================================================
# Script Name : resource_monitor.sh
# Module      : Core Script 2 - Process, Resource & System Health Monitor
# Author      : Shahzad Sadruddin (2513806)
# Platform    : Ubuntu Linux / Raspberry Pi OS (Bash 4+)
# ==============================================================================
# PURPOSE & OS THEORY NOTES:
#   Monitors real-time Linux kernel telemetry against scenario thresholds:
#     - CPU Utilisation Threshold    : > 80%  (computed from /proc/stat jiffies)
#     - Memory Utilisation Threshold : > 75%  (computed from /proc/meminfo)
#     - Disk Space Threshold         : > 85%  (computed from POSIX df -P)
#
#   Additional Linux & Raspberry Pi capabilities:
#     - Captures a non-interactive 'top -b -n 1' snapshot for live task health.
#     - Reads Raspberry Pi SoC thermal zone (/sys/class/thermal/thermal_zone0/temp)
#       and throttling flags (vcgencmd) when executed on Raspberry Pi hardware.
#     - Identifies high-resource processes sorted by %CPU and %MEM with timestamps.
#     - Supports safe, guarded process termination (--kill-pid <PID>) using
#       graceful SIGTERM (15) first, while strictly blocking PID 1, kernel
#       threads, root/system daemons (UID < 1000), and active shell parents.
#
# USAGE:
#   ./resource_monitor.sh [--cpu-threshold 80] [--mem-threshold 75]
#                         [--disk-threshold 85] [--top-count 10]
#                         [--kill-pid <PID>] [--force] [--report-dir <dir>]
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Scenario Default Thresholds
CPU_THRESHOLD=80
MEM_THRESHOLD=75
DISK_THRESHOLD=85
TOP_COUNT=10
KILL_PID=""
FORCE_KILL=0
SIMULATE_THROTTLED=""
REPORT_DIR="${PROJECT_ROOT}/reports"

# ------------------------------------------------------------------------------
# 1. Parse Command-Line Arguments
# ------------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
    case "$1" in
        --cpu-threshold)
            CPU_THRESHOLD="${2:-80}"
            shift 2
            ;;
        --mem-threshold)
            MEM_THRESHOLD="${2:-75}"
            shift 2
            ;;
        --disk-threshold)
            DISK_THRESHOLD="${2:-85}"
            shift 2
            ;;
        --top-count)
            TOP_COUNT="${2:-10}"
            shift 2
            ;;
        --kill-pid)
            KILL_PID="${2:-}"
            shift 2
            ;;
        --force)
            FORCE_KILL=1
            shift
            ;;
        --simulate-throttled)
            SIMULATE_THROTTLED="${2:-}"
            shift 2
            ;;
        --report-dir)
            REPORT_DIR="${2:-}"
            shift 2
            ;;
        --help|-h)
            echo "Usage: $0 [--cpu-threshold 80] [--mem-threshold 75] [--disk-threshold 85] [--top-count 10] [--kill-pid PID] [--force]"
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
REPORT_FILE="${REPORT_DIR}/resource_monitor_${FILE_TIMESTAMP}.txt"

# ------------------------------------------------------------------------------
# 2. Metric Collection Helpers (Pure Kernel /proc + Standard GNU Tools)
# ------------------------------------------------------------------------------

# Calculate real-time CPU usage % across a 0.25s kernel tick delta in /proc/stat
measure_cpu_percent() {
    if [[ -r /proc/stat ]]; then
        local line1 line2
        line1="$(grep '^cpu ' /proc/stat)"
        sleep 0.25
        line2="$(grep '^cpu ' /proc/stat)"
        awk -v l1="$line1" -v l2="$line2" 'BEGIN {
            split(l1, a, " ");
            split(l2, b, " ");
            idle1 = a[5] + a[6];
            idle2 = b[5] + b[6];
            tot1 = 0; tot2 = 0;
            for (i = 2; i <= 11; i++) { tot1 += a[i]; tot2 += b[i]; }
            dtot = tot2 - tot1;
            didle = idle2 - idle1;
            if (dtot <= 0) { printf "0.0"; }
            else { printf "%.1f", ((dtot - didle) * 100.0) / dtot; }
        }'
    elif command -v top >/dev/null 2>&1; then
        top -bn1 2>/dev/null | awk '/Cpu\(s\)/ {printf "%.1f", 100 - $8; exit}' || echo "0.0"
    else
        echo "0.0"
    fi
}

# Calculate RAM usage % and human-readable MB totals from /proc/meminfo
measure_memory_stats() {
    if [[ -r /proc/meminfo ]]; then
        awk '
            /^MemTotal:/     { total = $2 }
            /^MemAvailable:/ { avail = $2 }
            /^MemFree:/      { free  = $2 }
            /^Buffers:/      { buf   = $2 }
            /^Cached:/       { cache = $2 }
            /^SwapTotal:/    { swapt = $2 }
            /^SwapFree:/     { swapf = $2 }
            END {
                if (total <= 0) { print "0.0|0|0|0|0"; exit }
                if (avail <= 0) { avail = free + buf + cache }
                used = total - avail
                pct = (used * 100.0) / total
                swap_used = swapt - swapf
                printf "%.1f|%d|%d|%d|%d", pct, int(used/1024), int(total/1024), int(swap_used/1024), int(swapt/1024)
            }
        ' /proc/meminfo
    else
        echo "0.0|0|0|0|0"
    fi
}

# Read Raspberry Pi / Linux SoC thermal sensor if exposed by kernel
read_thermal_status() {
    if [[ -r /sys/class/thermal/thermal_zone0/temp ]]; then
        local raw_temp
        raw_temp="$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null || echo 0)"
        awk -v t="$raw_temp" 'BEGIN {
            c = t / 1000.0;
            status = (c >= 80.0) ? "CRITICAL (Throttling)" : ((c >= 70.0) ? "WARM" : "OPTIMAL");
            printf "%.1f C [%s]", c, status;
        }'
    elif command -v vcgencmd >/dev/null 2>&1; then
        vcgencmd measure_temp 2>/dev/null || echo "Unavailable"
    else
        echo "Not exposed (non-Pi / virtualised kernel)"
    fi
}

# Read Linux CPU scaling governor and clock frequency (MHz) when exposed by cpufreq
read_cpu_governor_freq() {
    local gov="N/A"
    local freq_mhz="N/A"
    if [[ -r /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor ]]; then
        gov="$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null | tr -d '[:space:]' || echo 'N/A')"
    fi
    if [[ -r /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq ]]; then
        local khz
        khz="$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null | tr -d '[:space:]' || echo '0')"
        freq_mhz="$(awk -v k="$khz" 'BEGIN { if (k > 0) printf "%.0f MHz", k / 1000.0; else print "N/A" }')"
    fi
    echo "Governor=${gov} | Clock=${freq_mhz}"
}

# Decode Raspberry Pi VideoCore firmware 'vcgencmd get_throttled' hex bitmask:
#   0x1     : Under-voltage currently detected (< 4.63V)
#   0x2     : ARM frequency currently capped
#   0x4     : Currently throttled
#   0x8     : Soft temperature limit active
#   0x10000 : Under-voltage has occurred since boot
#   0x20000 : ARM frequency capping has occurred since boot
#   0x40000 : Throttling has occurred since boot
#   0x80000 : Soft temperature limit has occurred since boot
decode_pi_throttled() {
    local raw_hex=""
    if [[ -n "$SIMULATE_THROTTLED" ]]; then
        raw_hex="$SIMULATE_THROTTLED"
    elif command -v vcgencmd >/dev/null 2>&1; then
        raw_hex="$(vcgencmd get_throttled 2>/dev/null | cut -d'=' -f2 | tr -d '[:space:]' || echo '')"
    fi

    if [[ -z "$raw_hex" ]]; then
        echo "Not applicable (vcgencmd not present on non-Pi host)"
        return 0
    fi

    if [[ ! "$raw_hex" =~ ^0[xX][0-9a-fA-F]+$ ]]; then
        echo "Unrecognised bitmask '${raw_hex}'"
        return 0
    fi

    local mask=$(( raw_hex ))
    if [[ "$mask" -eq 0 ]]; then
        echo "${raw_hex} [HEALTHY - Zero power or thermal throttling events]"
        return 0
    fi

    local flags=()
    (( (mask & 0x1) != 0 ))     && flags+=("UNDER-VOLTAGE-NOW")
    (( (mask & 0x2) != 0 ))     && flags+=("ARM-FREQ-CAPPED-NOW")
    (( (mask & 0x4) != 0 ))     && flags+=("THROTTLED-NOW")
    (( (mask & 0x8) != 0 ))     && flags+=("SOFT-TEMP-LIMIT-NOW")
    (( (mask & 0x10000) != 0 )) && flags+=("PAST-UNDER-VOLTAGE")
    (( (mask & 0x20000) != 0 )) && flags+=("PAST-FREQ-CAPPED")
    (( (mask & 0x40000) != 0 )) && flags+=("PAST-THROTTLED")
    (( (mask & 0x80000) != 0 )) && flags+=("PAST-SOFT-TEMP-LIMIT")

    local joined
    joined="$(IFS=', '; echo "${flags[*]}")"
    echo "${raw_hex} [ALERT: ${joined}]"
}

# Summarise kernel task scheduling states (Running / Sleeping / Disk-Wait / Zombie)
summarise_process_states() {
    if ps -eo stat >/dev/null 2>&1; then
        ps -eo stat | awk '
            NR > 1 {
                s = substr($1, 1, 1)
                if (s == "R") r++
                else if (s == "S" || s == "I") sl++
                else if (s == "D") d++
                else if (s == "Z") z++
                else if (s == "T" || s == "t") t++
                tot++
            }
            END {
                printf "Total=%d | Running(R)=%d | Sleeping(S)=%d | DiskWait(D)=%d | Stopped(T)=%d | Zombie(Z)=%d", tot+0, r+0, sl+0, d+0, t+0, z+0
            }
        '
    else
        echo "Process state breakdown unavailable"
    fi
}

# Safe Process Termination Helper (protects OS/root/session-critical processes)
safe_terminate_process() {
    local target_pid="$1"
    local now_ts
    now_ts="$(date '+%Y-%m-%d %H:%M:%S')"

    if [[ ! "$target_pid" =~ ^[0-9]+$ ]]; then
        echo "  [${now_ts}] [ERROR] Invalid PID '${target_pid}': must be a positive integer."
        return 1
    fi

    if [[ "$target_pid" -le 1 || "$target_pid" -eq "$$" || "$target_pid" -eq "${PPID:-0}" ]]; then
        echo "  [${now_ts}] [BLOCKED] Refusing to terminate protected PID ${target_pid} (init/current shell)."
        return 1
    fi

    if ! kill -0 "$target_pid" 2>/dev/null; then
        echo "  [${now_ts}] [ERROR] Process PID ${target_pid} does not exist or is inaccessible."
        return 1
    fi

    local proc_comm proc_uid
    proc_comm="$(ps -p "$target_pid" -o comm= 2>/dev/null | tr -d ' ' || echo 'unknown')"
    proc_uid="$(ps -p "$target_pid" -o uid= 2>/dev/null | tr -d ' ' || echo '0')"

    # Block critical Linux & Raspberry Pi system services unconditionally
    case "$proc_comm" in
        systemd*|init|kthreadd*|sshd|dbus-daemon|udevd|NetworkManager|wpa_supplicant|Xorg|wayfire|lxpanel|journald)
            echo "  [${now_ts}] [BLOCKED] Safety policy forbids terminating critical OS service '${proc_comm}' (PID ${target_pid})."
            return 1
            ;;
    esac

    # Prevent terminating system-owned accounts (UID < 1000 on Debian/Ubuntu/Pi)
    if [[ "$proc_uid" =~ ^[0-9]+$ ]] && [[ "$proc_uid" -lt 1000 ]] && [[ "$(id -u)" -ne 0 ]]; then
        echo "  [${now_ts}] [BLOCKED] PID ${target_pid} ('${proc_comm}') belongs to system UID ${proc_uid}."
        return 1
    fi

    echo "  [${now_ts}] [ACTION] Sending graceful SIGTERM (15) to PID ${target_pid} (${proc_comm})..."
    if kill -15 "$target_pid" 2>/dev/null; then
        sleep 1
        if ! kill -0 "$target_pid" 2>/dev/null; then
            echo "  [$(date '+%Y-%m-%d %H:%M:%S')] [SUCCESS] PID ${target_pid} (${proc_comm}) terminated cleanly via SIGTERM."
            return 0
        elif [[ "$FORCE_KILL" -eq 1 ]]; then
            echo "  [$(date '+%Y-%m-%d %H:%M:%S')] [WARN] Process still active; escalating to SIGKILL (9)..."
            kill -9 "$target_pid" 2>/dev/null || true
            sleep 0.5
            echo "  [$(date '+%Y-%m-%d %H:%M:%S')] [SUCCESS] PID ${target_pid} forcefully terminated."
            return 0
        else
            echo "  [$(date '+%Y-%m-%d %H:%M:%S')] [INFO] PID ${target_pid} is still shutting down (re-run with --force for SIGKILL)."
            return 0
        fi
    else
        echo "  [${now_ts}] [ERROR] Permission denied when signalling PID ${target_pid}."
        return 1
    fi
}

# ------------------------------------------------------------------------------
# 3. Sample Metrics & Evaluate Scenario Thresholds
# ------------------------------------------------------------------------------
CPU_PCT="$(measure_cpu_percent)"
IFS='|' read -r MEM_PCT MEM_USED_MB MEM_TOTAL_MB SWAP_USED_MB SWAP_TOTAL_MB <<< "$(measure_memory_stats)"
THERMAL_INFO="$(read_thermal_status)"
CPU_GOV_INFO="$(read_cpu_governor_freq)"
PI_THROTTLE_INFO="$(decode_pi_throttled)"
PROC_STATE_SUMMARY="$(summarise_process_states)"
LOAD_AVG="$(awk '{print $1", "$2", "$3}' /proc/loadavg 2>/dev/null || uptime 2>/dev/null || echo 'N/A')"

CPU_ALERT="$(awk -v val="$CPU_PCT" -v thr="$CPU_THRESHOLD" 'BEGIN { print (val > thr) ? "ALERT" : "OK" }')"
MEM_ALERT="$(awk -v val="$MEM_PCT" -v thr="$MEM_THRESHOLD" 'BEGIN { print (val > thr) ? "ALERT" : "OK" }')"

# Check Disk utilisation on the project workspace mount
DISK_LINE="$(df -P "$PROJECT_ROOT" 2>/dev/null | tail -n 1 || echo '')"
if [[ -n "$DISK_LINE" ]]; then
    DISK_PCT_RAW="$(echo "$DISK_LINE" | awk '{gsub(/%/,"",$5); print $5}')"
    DISK_MOUNT="$(echo "$DISK_LINE" | awk '{print $6}')"
    DISK_USED_H="$(df -hP "$PROJECT_ROOT" 2>/dev/null | tail -n 1 | awk '{print $3 " / " $2 " (" $4 " free)"}')"
else
    DISK_PCT_RAW=0
    DISK_MOUNT="/"
    DISK_USED_H="N/A"
fi
DISK_ALERT="$(awk -v val="$DISK_PCT_RAW" -v thr="$DISK_THRESHOLD" 'BEGIN { print (val > thr) ? "ALERT" : "OK" }')"

# ------------------------------------------------------------------------------
# 4. Produce Timestamped Monitoring Report
# ------------------------------------------------------------------------------
{
    echo "=============================================================================="
    echo " SYSTEM RESOURCE, PROCESS & HEALTH MONITOR REPORT"
    echo "=============================================================================="
    echo " Run Date & Time      : ${RUN_TIMESTAMP}"
    echo " Hostname / Kernel    : $(hostname 2>/dev/null || echo 'localhost') | $(uname -srm 2>/dev/null || echo 'Linux')"
    echo " Load Average (1/5/15): ${LOAD_AVG}"
    echo " CPU Thermal Sensor   : ${THERMAL_INFO}"
    echo " CPU Scaling Profile  : ${CPU_GOV_INFO}"
    echo " Pi Throttle Bitmask  : ${PI_THROTTLE_INFO}"
    echo " Kernel Task States   : ${PROC_STATE_SUMMARY}"
    echo " Configured Thresholds: CPU > ${CPU_THRESHOLD}% | Memory > ${MEM_THRESHOLD}% | Disk > ${DISK_THRESHOLD}%"
    echo "=============================================================================="
    echo ""
    echo "[1] THRESHOLD EVALUATION SUMMARY"
    echo "------------------------------------------------------------------------------"
    printf "  %-22s : %6s%%   (Threshold: %2d%%)  --> [%s]\n" "CPU Utilisation" "$CPU_PCT" "$CPU_THRESHOLD" "$CPU_ALERT"
    printf "  %-22s : %6s%%   (Threshold: %2d%%)  --> [%s]  (%s MB / %s MB)\n" "Memory Utilisation" "$MEM_PCT" "$MEM_THRESHOLD" "$MEM_ALERT" "$MEM_USED_MB" "$MEM_TOTAL_MB"
    printf "  %-22s : %6s%%   (Threshold: %2d%%)  --> [%s]  (Mount: %s | %s)\n" "Disk Space Usage" "$DISK_PCT_RAW" "$DISK_THRESHOLD" "$DISK_ALERT" "$DISK_MOUNT" "$DISK_USED_H"
    printf "  %-22s : %s MB / %s MB\n" "Swap Usage" "$SWAP_USED_MB" "$SWAP_TOTAL_MB"
    echo ""

    echo "[2] ALL MOUNTED LOCAL FILESYSTEMS"
    echo "------------------------------------------------------------------------------"
    df -hP 2>/dev/null | awk 'NR==1 || $1 !~ /^(tmpfs|devtmpfs|udev|overlay|none)/ {
        printf "  %-24s %8s %8s %8s %6s  %s\n", $1, $2, $3, $4, $5, $6
    }' || echo "  [INFO] df output unavailable."
    echo ""

    echo "[3] LIVE 'top' SYSTEM HEALTH SNAPSHOT (${RUN_TIMESTAMP})"
    echo "------------------------------------------------------------------------------"
    if command -v top >/dev/null 2>&1; then
        COLUMNS=110 top -b -n 1 2>/dev/null | head -n 18 | sed 's/^/  /' || echo "  [INFO] Batch 'top' unavailable in non-proc environment."
    else
        echo "  [INFO] 'top' command not installed on this host."
    fi
    echo ""

    echo "[4] TOP ${TOP_COUNT} CPU-CONSUMING PROCESSES (Timestamp: ${RUN_TIMESTAMP})"
    echo "------------------------------------------------------------------------------"
    if ps -eo pid,user,pcpu,pmem,etime,comm --sort=-pcpu >/dev/null 2>&1; then
        ps -eo pid,user,pcpu,pmem,etime,comm --sort=-pcpu | head -n "$((TOP_COUNT + 1))" | awk -v cpu_thr="$CPU_THRESHOLD" -v mem_thr="$MEM_THRESHOLD" -v ts="$RUN_TIMESTAMP" '
            NR==1 {
                printf "  %-8s %-14s %7s %7s %-12s %-22s %s\n", "PID", "USER", "%CPU", "%MEM", "ELAPSED", "COMMAND", "STATUS"
                next
            }
            {
                flag = "NORMAL"
                if (($3 + 0) >= cpu_thr || ($4 + 0) >= mem_thr) {
                    flag = "HIGH-RESOURCE [" ts "]"
                } else if (($3 + 0) >= 25.0 || ($4 + 0) >= 25.0) {
                    flag = "ELEVATED"
                }
                printf "  %-8s %-14s %6s%% %6s%% %-12s %-22s %s\n", $1, $2, $3, $4, $5, $6, flag
            }
        '
    else
        ps aux 2>/dev/null | head -n "$((TOP_COUNT + 1))" | sed 's/^/  /' || echo "  [INFO] Process table unavailable."
    fi
    echo ""

    echo "[5] TOP ${TOP_COUNT} MEMORY-CONSUMING PROCESSES (Timestamp: ${RUN_TIMESTAMP})"
    echo "------------------------------------------------------------------------------"
    if ps -eo pid,user,pmem,pcpu,rss,comm --sort=-pmem >/dev/null 2>&1; then
        ps -eo pid,user,pmem,pcpu,rss,comm --sort=-pmem | head -n "$((TOP_COUNT + 1))" | awk '
            NR==1 {
                printf "  %-8s %-14s %7s %7s %10s %-24s\n", "PID", "USER", "%MEM", "%CPU", "RSS_MB", "COMMAND"
                next
            }
            {
                printf "  %-8s %-14s %6s%% %6s%% %8.1fMB %-24s\n", $1, $2, $3, $4, ($5 / 1024.0), $6
            }
        '
    else
        echo "  [INFO] Extended ps memory sorting not supported in current environment."
    fi
    echo ""

    if [[ -n "$KILL_PID" ]]; then
        echo "[6] PROCESS TERMINATION ACTION"
        echo "------------------------------------------------------------------------------"
        safe_terminate_process "$KILL_PID" || true
        echo ""
    fi

    echo "=============================================================================="
    echo " Saved Monitoring Report : ${REPORT_FILE}"
    echo "=============================================================================="
} | tee "$REPORT_FILE"

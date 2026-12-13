#!/usr/bin/env bash
# ==============================================================================
# Script Name : permission_auditor.sh
# Module      : Core Script 1 - Discretionary Access Control (DAC) Auditor
# Author      : Shahzad Sadruddin (2513806)
# Platform    : Ubuntu Linux / Raspberry Pi OS (Bash 4+)
# ==============================================================================
# PURPOSE & OS THEORY NOTES:
#   Scans a user-specified directory tree and evaluates file/directory security
#   against Linux Discretionary Access Control (DAC) principles:
#     1. Principle of Least Privilege (PoLP): 'other' (world) users should never
#        hold write access (mode bit 0002) on operational files.
#     2. Shared Directory Deletion Control: World-writable directories without
#        the Sticky Bit (1000 / +t) allow arbitrary file deletion by any user.
#     3. Privilege Escalation Prevention: SUID (4000) and SGID (2000) bits execute
#        files under the file owner's EUID/EGID rather than the caller's UID/GID.
#     4. Confidentiality of Sensitive Assets: Keys (*.pem, *.key) and sensitive
#        records (*secret*, *password*, *salary*, *budget*) must not be readable
#        or writable by 'other' (and keys must be 0600 owner-only).
#     5. Extended POSIX ACL Hygiene: getfacl inspects hidden access grants that
#        bypass traditional 9-bit rwxrwxrwx visibility (indicated by '+' in ls -l).
#     6. Ownership Accountability: Unowned files (-nouser / -nogroup) indicate
#        deleted accounts whose stale UID/GID could be reassigned to a new user.
#
# USAGE:
#   ./permission_auditor.sh [--target <dir>] [--report-dir <dir>] [--remediate]
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TARGET_DIR="${PROJECT_ROOT}/test_environment"
REPORT_DIR="${PROJECT_ROOT}/reports"
AUTO_REMEDIATE=0

# ------------------------------------------------------------------------------
# 1. CLI Argument Parsing
# ------------------------------------------------------------------------------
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
        --remediate)
            AUTO_REMEDIATE=1
            shift
            ;;
        --help|-h)
            echo "Usage: $0 [--target <dir>] [--report-dir <dir>] [--remediate]"
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

# ------------------------------------------------------------------------------
# 2. Input & System Directory Safety Validation
# ------------------------------------------------------------------------------
if [[ ! -d "$TARGET_DIR" ]]; then
    echo "[ERROR] Target directory does not exist: '$TARGET_DIR'" >&2
    echo "        Hint: Run scripts/setup_test_env.sh first to generate the test folders." >&2
    exit 1
fi

RESOLVED_TARGET="$(cd "$TARGET_DIR" && pwd)"
FORBIDDEN_DIRS=("/" "/bin" "/boot" "/dev" "/etc" "/lib" "/lib64" "/proc" "/root" "/run" "/sbin" "/sys" "/usr" "/var")
for sys_dir in "${FORBIDDEN_DIRS[@]}"; do
    if [[ "$RESOLVED_TARGET" == "$sys_dir" || ( "$sys_dir" != "/" && "$RESOLVED_TARGET" == "${sys_dir}/"* ) ]]; then
        echo "[ERROR] Safety guardrail: Refusing to scan or modify OS system folder '$RESOLVED_TARGET'." >&2
        exit 1
    fi
done

mkdir -p "$REPORT_DIR"
RUN_TIMESTAMP="$(date '+%Y-%m-%d %H:%M:%S')"
FILE_TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"
REPORT_FILE="${REPORT_DIR}/permission_audit_${FILE_TIMESTAMP}.txt"

# Helper to inspect octal mode portably across GNU coreutils on Ubuntu/Pi
get_file_meta() {
    local f="$1"
    if stat -c "%a (%A) %U:%G" "$f" >/dev/null 2>&1; then
        stat -c "%a (%A) %U:%G" "$f"
    else
        ls -ld "$f" | awk '{print $1, $3":"$4}'
    fi
}

# Counters for executive summary
TOTAL_SCANNED="$(find "$RESOLVED_TARGET" | wc -l | tr -d ' ')"
COUNT_WORLD_WRITABLE_FILES=0
COUNT_WORLD_WRITABLE_DIRS=0
COUNT_SUID_SGID=0
COUNT_SENSITIVE_EXPOSED=0
COUNT_WEAK_ACLS=0
COUNT_UNOWNED=0
REMEDIATED_COUNT=0

# ------------------------------------------------------------------------------
# 3. Execute Multi-Stage DAC Audit & Generate Timestamped Report
# ------------------------------------------------------------------------------
{
    echo "=============================================================================="
    echo " DISCRETIONARY ACCESS CONTROL (DAC) PERMISSION AUDIT REPORT"
    echo "=============================================================================="
    echo " Run Date & Time   : ${RUN_TIMESTAMP}"
    echo " Target Directory  : ${RESOLVED_TARGET}"
    echo " Executing User    : $(id -un 2>/dev/null || whoami) (UID=$(id -u 2>/dev/null || echo 'N/A'))"
    echo " Auto-Remediation  : $( [[ "$AUTO_REMEDIATE" -eq 1 ]] && echo 'ENABLED' || echo 'DISABLED (Audit-Only)' )"
    echo " Total Nodes Found : ${TOTAL_SCANNED}"
    echo "=============================================================================="
    echo ""

    # --------------------------------------------------------------------------
    # Check 1: World-Writable Files (mode bit 0002 -> o+w)
    # --------------------------------------------------------------------------
    echo "[1] WORLD-WRITABLE FILES (DAC Violation: Unauthorised Modification Risk)"
    echo "------------------------------------------------------------------------------"
    while IFS= read -r -d '' file_path; do
        COUNT_WORLD_WRITABLE_FILES=$((COUNT_WORLD_WRITABLE_FILES + 1))
        echo "  [HIGH] ${file_path}"
        echo "         Current Permissions : $(get_file_meta "$file_path")"
        echo "         DAC Assessment      : Any local account ('other') can overwrite or tamper with file contents."
        echo "         Recommended Fix     : chmod o-w \"${file_path}\""
        if [[ "$AUTO_REMEDIATE" -eq 1 ]]; then
            chmod o-w "$file_path"
            REMEDIATED_COUNT=$((REMEDIATED_COUNT + 1))
            echo "         [REMEDIATED]        : Removed world-write bit -> $(get_file_meta "$file_path")"
        fi
    done < <(find "$RESOLVED_TARGET" -type f -perm -0002 -print0 2>/dev/null)
    [[ "$COUNT_WORLD_WRITABLE_FILES" -eq 0 ]] && echo "  [PASS] No world-writable files detected."
    echo ""

    # --------------------------------------------------------------------------
    # Check 2: World-Writable Directories Missing Sticky Bit (0002 without 1000)
    # --------------------------------------------------------------------------
    echo "[2] WORLD-WRITABLE DIRECTORIES WITHOUT STICKY BIT (Deletion/Rename Risk)"
    echo "------------------------------------------------------------------------------"
    while IFS= read -r -d '' dir_path; do
        COUNT_WORLD_WRITABLE_DIRS=$((COUNT_WORLD_WRITABLE_DIRS + 1))
        echo "  [HIGH] ${dir_path}"
        echo "         Current Permissions : $(get_file_meta "$dir_path")"
        echo "         DAC Assessment      : Any user can delete or replace files owned by other users in this folder."
        echo "         Recommended Fix     : chmod 0750 \"${dir_path}\"  (or 'chmod +t' if shared dropbox intended)"
        if [[ "$AUTO_REMEDIATE" -eq 1 ]]; then
            chmod o-w "$dir_path"
            REMEDIATED_COUNT=$((REMEDIATED_COUNT + 1))
            echo "         [REMEDIATED]        : Restricted world-write on directory -> $(get_file_meta "$dir_path")"
        fi
    done < <(find "$RESOLVED_TARGET" -type d -perm -0002 ! -perm -1000 -print0 2>/dev/null)
    [[ "$COUNT_WORLD_WRITABLE_DIRS" -eq 0 ]] && echo "  [PASS] No unprotected world-writable directories detected."
    echo ""

    # --------------------------------------------------------------------------
    # Check 3: SUID (4000) and SGID (2000) Binaries / Scripts
    # --------------------------------------------------------------------------
    echo "[3] SUID / SGID PRIVILEGED EXECUTABLES (Privilege Escalation Risk)"
    echo "------------------------------------------------------------------------------"
    while IFS= read -r -d '' bin_path; do
        COUNT_SUID_SGID=$((COUNT_SUID_SGID + 1))
        echo "  [CRITICAL] ${bin_path}"
        echo "         Current Permissions : $(get_file_meta "$bin_path")"
        echo "         DAC Assessment      : Executes with elevated owner/group EUID/EGID instead of caller privileges."
        echo "         Recommended Fix     : chmod u-s,g-s \"${bin_path}\""
        if [[ "$AUTO_REMEDIATE" -eq 1 ]]; then
            chmod u-s,g-s "$bin_path"
            REMEDIATED_COUNT=$((REMEDIATED_COUNT + 1))
            echo "         [REMEDIATED]        : Stripped SUID/SGID bits -> $(get_file_meta "$bin_path")"
        fi
    done < <(find "$RESOLVED_TARGET" -type f \( -perm -4000 -o -perm -2000 \) -print0 2>/dev/null)
    [[ "$COUNT_SUID_SGID" -eq 0 ]] && echo "  [PASS] No SUID or SGID files detected."
    echo ""

    # --------------------------------------------------------------------------
    # Check 4: Sensitive / Credential Files with Overly Broad DAC Modes
    # --------------------------------------------------------------------------
    echo "[4] SENSITIVE / KEY FILES WITH EXCESSIVE PERMISSIONS (Confidentiality Risk)"
    echo "------------------------------------------------------------------------------"
    while IFS= read -r -d '' sens_path; do
        # Flag if 'other' has any r/w/x access OR if a .pem/.key file grants group access
        base_lower="$(basename "$sens_path" | tr '[:upper:]' '[:lower:]')"
        octal_mode="$(stat -c '%a' "$sens_path" 2>/dev/null || echo '644')"
        # Extract group and other digits (last two digits of octal mode)
        other_digit="${octal_mode: -1}"
        group_digit="${octal_mode: -2:1}"

        is_key=0
        [[ "$base_lower" == *.pem || "$base_lower" == *.key || "$base_lower" == *secret* || "$base_lower" == *password* ]] && is_key=1

        if [[ "$is_key" -eq 1 && ( "$group_digit" != "0" || "$other_digit" != "0" ) ]]; then
            COUNT_SENSITIVE_EXPOSED=$((COUNT_SENSITIVE_EXPOSED + 1))
            echo "  [HIGH] ${sens_path}"
            echo "         Current Permissions : $(get_file_meta "$sens_path")"
            echo "         DAC Assessment      : Secret/key material must be strictly owner-only (0600)."
            echo "         Recommended Fix     : chmod 0600 \"${sens_path}\""
            if [[ "$AUTO_REMEDIATE" -eq 1 ]]; then
                chmod 0600 "$sens_path"
                REMEDIATED_COUNT=$((REMEDIATED_COUNT + 1))
                echo "         [REMEDIATED]        : Tightened to 0600 -> $(get_file_meta "$sens_path")"
            fi
        elif [[ "$other_digit" != "0" ]]; then
            COUNT_SENSITIVE_EXPOSED=$((COUNT_SENSITIVE_EXPOSED + 1))
            echo "  [MEDIUM] ${sens_path}"
            echo "         Current Permissions : $(get_file_meta "$sens_path")"
            echo "         DAC Assessment      : Departmental confidential data exposed to 'other' users."
            echo "         Recommended Fix     : chmod 0640 \"${sens_path}\""
            if [[ "$AUTO_REMEDIATE" -eq 1 ]]; then
                chmod 0640 "$sens_path"
                REMEDIATED_COUNT=$((REMEDIATED_COUNT + 1))
                echo "         [REMEDIATED]        : Tightened to 0640 -> $(get_file_meta "$sens_path")"
            fi
        fi
    done < <(find "$RESOLVED_TARGET" -type f \( \
        -iname "*.pem" -o -iname "*.key" -o -iname "*secret*" \
        -o -iname "*password*" -o -iname "*salary*" -o -iname "*confidential*" \
        -o -iname "*budget*" \) -print0 2>/dev/null)
    [[ "$COUNT_SENSITIVE_EXPOSED" -eq 0 ]] && echo "  [PASS] All sensitive/credential files comply with strict DAC modes."
    echo ""

    # --------------------------------------------------------------------------
    # Check 5: Extended POSIX ACL Weaknesses (getfacl)
    # --------------------------------------------------------------------------
    echo "[5] EXTENDED POSIX ACL ENTRIES (getfacl Inspection)"
    echo "------------------------------------------------------------------------------"
    if command -v getfacl >/dev/null 2>&1; then
        while IFS= read -r -d '' acl_item; do
            acl_dump="$(getfacl -p "$acl_item" 2>/dev/null || true)"
            # Flag extended named user/group write grants or explicit other::rw / other::rwx
            if echo "$acl_dump" | grep -Eq '^(user:[^:]+:.[w].|group:[^:]+:.[w].|other::.[w].)'; then
                # Avoid double-counting plain mode unless extended ACL or other write exists
                if echo "$acl_dump" | grep -Eq '^(user:[^:]+:|group:[^:]+:|mask::|default:)'; then
                    COUNT_WEAK_ACLS=$((COUNT_WEAK_ACLS + 1))
                    echo "  [MEDIUM] ${acl_item}"
                    echo "         DAC Assessment      : Extended POSIX ACL grants additional write access beyond base mode."
                    echo "         Recommended Fix     : setfacl -b \"${acl_item}\""
                    if [[ "$AUTO_REMEDIATE" -eq 1 ]] && command -v setfacl >/dev/null 2>&1; then
                        setfacl -b "$acl_item" 2>/dev/null || true
                        REMEDIATED_COUNT=$((REMEDIATED_COUNT + 1))
                        echo "         [REMEDIATED]        : Cleared extended POSIX ACL entries."
                    fi
                fi
            fi
        done < <(find "$RESOLVED_TARGET" -print0 2>/dev/null)
        [[ "$COUNT_WEAK_ACLS" -eq 0 ]] && echo "  [PASS] No overly permissive extended POSIX ACLs found."
    else
        echo "  [INFO] 'getfacl' utility not installed on host (install 'acl' package on Ubuntu/Pi: sudo apt install acl)."
    fi
    echo ""

    # --------------------------------------------------------------------------
    # Check 6: Orphaned / Unowned Files (-nouser / -nogroup)
    # --------------------------------------------------------------------------
    echo "[6] ORPHANED / UNOWNED FILES (Accountability Check)"
    echo "------------------------------------------------------------------------------"
    while IFS= read -r -d '' orphan_path; do
        COUNT_UNOWNED=$((COUNT_UNOWNED + 1))
        echo "  [MEDIUM] ${orphan_path}"
        echo "         DAC Assessment      : UID/GID does not map to an active account in /etc/passwd or /etc/group."
        echo "         Recommended Fix     : sudo chown $(id -un):$(id -gn) \"${orphan_path}\""
    done < <(find "$RESOLVED_TARGET" \( -nouser -o -nogroup \) -print0 2>/dev/null)
    [[ "$COUNT_UNOWNED" -eq 0 ]] && echo "  [PASS] All audited files map to valid user and group owners."
    echo ""

    # --------------------------------------------------------------------------
    # Check 7: Mandatory Access Control (MAC) & Kernel Sysctl Hardening Posture
    # --------------------------------------------------------------------------
    # OS THEORY NOTE: Discretionary Access Control (DAC) allows resource owners
    # to delegate permissions, leaving systems vulnerable to confused-deputy and
    # symlink/hardlink race (TOCTOU) attacks. Modern Linux distributions pair DAC
    # with Mandatory Access Control (AppArmor on Ubuntu / SELinux) and kernel
    # /proc/sys hardening toggles.
    echo "[7] MANDATORY ACCESS CONTROL (MAC) & KERNEL SYSCTL POSTURE (Read-Only)"
    echo "------------------------------------------------------------------------------"
    MAC_STATUS="Not Detected (Standard DAC-Only Kernel / Container)"
    if [[ -r /sys/module/apparmor/parameters/enabled ]]; then
        AA_VAL="$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo 'N')"
        if [[ "$AA_VAL" == "Y" ]]; then
            MAC_STATUS="AppArmor ENABLED (Ubuntu/Debian MAC Enforcement Active)"
        fi
    elif command -v getenforce >/dev/null 2>&1; then
        MAC_STATUS="SELinux $(getenforce 2>/dev/null || echo 'Available')"
    fi
    echo "  MAC Framework       : ${MAC_STATUS}"

    if [[ -d /proc/sys/fs && -d /proc/sys/kernel ]]; then
        check_sysctl_knob() {
            local rel_knob="$1"
            local min_safe="$2"
            local desc="$3"
            local knob_file="/proc/sys/${rel_knob}"
            if [[ -r "$knob_file" ]]; then
                local cur_val
                cur_val="$(cat "$knob_file" 2>/dev/null | tr -d '[:space:]' || echo '0')"
                if [[ "$cur_val" =~ ^[0-9]+$ ]] && [[ "$cur_val" -ge "$min_safe" ]]; then
                    printf "  [PASS] %-30s = %-4s (%s)\n" "${rel_knob//\//.}" "$cur_val" "$desc"
                else
                    printf "  [WARN] %-30s = %-4s (Recommended >= %s: %s)\n" "${rel_knob//\//.}" "$cur_val" "$min_safe" "$desc"
                fi
            fi
        }
        check_sysctl_knob "fs/protected_symlinks" "1" "Mitigates /tmp symlink TOCTOU races"
        check_sysctl_knob "fs/protected_hardlinks" "1" "Blocks hardlinking to SUID/unowned files"
        check_sysctl_knob "kernel/randomize_va_space" "2" "Full ASLR memory layout randomisation"
        check_sysctl_knob "kernel/kptr_restrict" "1" "Masks kernel pointer addresses in /proc"
        check_sysctl_knob "kernel/dmesg_restrict" "1" "Restricts unprivileged kernel ring buffer reads"
    else
        echo "  [INFO] Kernel /proc/sys hardening parameters not exposed in current environment."
    fi
    echo ""

    # --------------------------------------------------------------------------
    # Executive Summary
    # --------------------------------------------------------------------------
    TOTAL_ISSUES=$((COUNT_WORLD_WRITABLE_FILES + COUNT_WORLD_WRITABLE_DIRS + COUNT_SUID_SGID + COUNT_SENSITIVE_EXPOSED + COUNT_WEAK_ACLS + COUNT_UNOWNED))
    echo "=============================================================================="
    echo " AUDIT SUMMARY (${RUN_TIMESTAMP})"
    echo "=============================================================================="
    printf "  %-42s : %d\n" "World-Writable Files" "$COUNT_WORLD_WRITABLE_FILES"
    printf "  %-42s : %d\n" "World-Writable Directories (No Sticky Bit)" "$COUNT_WORLD_WRITABLE_DIRS"
    printf "  %-42s : %d\n" "SUID / SGID Privileged Files" "$COUNT_SUID_SGID"
    printf "  %-42s : %d\n" "Exposed Confidential / Key Files" "$COUNT_SENSITIVE_EXPOSED"
    printf "  %-42s : %d\n" "Overly Permissive POSIX ACLs" "$COUNT_WEAK_ACLS"
    printf "  %-42s : %d\n" "Orphaned / Unowned Nodes" "$COUNT_UNOWNED"
    echo "------------------------------------------------------------------------------"
    printf "  %-42s : %d\n" "TOTAL DAC WEAKNESSES DETECTED" "$TOTAL_ISSUES"
    if [[ "$AUTO_REMEDIATE" -eq 1 ]]; then
        printf "  %-42s : %d\n" "TOTAL ITEMS AUTO-REMEDIATED" "$REMEDIATED_COUNT"
    fi
    echo "  Saved Report Path                          : ${REPORT_FILE}"
    echo "=============================================================================="
} | tee "$REPORT_FILE"

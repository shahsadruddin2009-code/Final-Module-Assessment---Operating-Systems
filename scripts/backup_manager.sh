#!/usr/bin/env bash
# ==============================================================================
# Script Name : backup_manager.sh
# Module      : Core Script 3 - Automated Backup, Rotation & SHA-256 Integrity
# Author      : Shahzad Sadruddin (2513806)
# Platform    : Ubuntu Linux / Raspberry Pi OS (Bash 4+)
# ==============================================================================
# PURPOSE & CRYPTOGRAPHIC INTEGRITY NOTES:
#   Provides end-to-end data protection with four deterministic operations:
#     1. backup  : Copies a source directory into a timestamped backup slot,
#                  creates a compressed archive (archive.tar.gz), computes a
#                  per-file SHA-256 manifest (manifest.sha256), and enforces
#                  retention of ONLY the 3 most recent backups (FIFO pruning).
#     2. verify  : Re-computes SHA-256 digests against manifest.sha256 to detect
#                  bit-rot/corrupted files, missing/deleted files, and untracked
#                  additions (supports verifying either the backup storage itself
#                  or comparing a live directory via --check-dir).
#     3. restore : Verifies cryptographic integrity of the chosen backup BEFORE
#                  extracting/restoring files to a destination directory, then
#                  re-verifies the restored tree post-copy.
#     4. list    : Displays all retained backups with timestamps and file counts.
#
# USAGE:
#   ./backup_manager.sh backup  [--source <dir>] [--backup-root <dir>] [--keep 3]
#   ./backup_manager.sh verify  [--backup <id|latest>] [--backup-root <dir>] [--check-dir <dir>]
#   ./backup_manager.sh restore [--backup <id|latest>] [--dest <dir>] [--backup-root <dir>] [--force]
#   ./backup_manager.sh list    [--backup-root <dir>]
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

ACTION="${1:-help}"
[[ $# -gt 0 ]] && shift

SOURCE_DIR="${PROJECT_ROOT}/test_environment"
BACKUP_ROOT="${PROJECT_ROOT}/backups"
REPORT_DIR="${PROJECT_ROOT}/reports"
BACKUP_ID="latest"
CHECK_DIR=""
DEST_DIR=""
MAX_KEEP=3
FORCE_RESTORE=0

# ------------------------------------------------------------------------------
# 1. Argument Parsing
# ------------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
    case "$1" in
        --source|-s)
            SOURCE_DIR="${2:-}"
            shift 2
            ;;
        --backup-root|-b)
            BACKUP_ROOT="${2:-}"
            shift 2
            ;;
        --backup|-i)
            BACKUP_ID="${2:-latest}"
            shift 2
            ;;
        --check-dir|-c)
            CHECK_DIR="${2:-}"
            shift 2
            ;;
        --dest|-d)
            DEST_DIR="${2:-}"
            shift 2
            ;;
        --report-dir|-r)
            REPORT_DIR="${2:-}"
            shift 2
            ;;
        --keep|-k)
            MAX_KEEP="${2:-3}"
            shift 2
            ;;
        --force|-f)
            FORCE_RESTORE=1
            shift
            ;;
        *)
            echo "[ERROR] Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

mkdir -p "$BACKUP_ROOT" "$REPORT_DIR"
RUN_TIMESTAMP="$(date '+%Y-%m-%d %H:%M:%S')"
FILE_TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"

# ------------------------------------------------------------------------------
# 2. Safety, Concurrency Locking & Cryptographic Helper Functions
# ------------------------------------------------------------------------------
LOCK_DIR="${BACKUP_ROOT}/.backup_manager.lock"
LOCK_ACQUIRED=0

release_backup_lock() {
    if [[ "$LOCK_ACQUIRED" -eq 1 && -d "$LOCK_DIR" ]]; then
        rm -rf "$LOCK_DIR" 2>/dev/null || true
        LOCK_ACQUIRED=0
    fi
}

acquire_backup_lock() {
    # Kernel-atomic mkdir lock prevents concurrent cron + CLI backup races
    local waited=0
    while ! mkdir "$LOCK_DIR" 2>/dev/null; do
        if [[ -f "${LOCK_DIR}/pid" ]]; then
            local holder_pid
            holder_pid="$(cat "${LOCK_DIR}/pid" 2>/dev/null || echo '')"
            if [[ -n "$holder_pid" ]] && ! kill -0 "$holder_pid" 2>/dev/null; then
                rm -rf "$LOCK_DIR" 2>/dev/null || true
                continue
            fi
        fi
        sleep 0.5
        waited=$((waited + 1))
        if [[ "$waited" -ge 40 ]]; then
            echo "[ERROR] Timeout waiting for concurrent backup lock '${LOCK_DIR}'." >&2
            exit 3
        fi
    done
    echo "$$" > "${LOCK_DIR}/pid"
    LOCK_ACQUIRED=1
    trap release_backup_lock EXIT INT TERM
}

verify_archive_envelope() {
    local slot_dir="$1"
    local archive_file="${slot_dir}/archive.tar.gz"
    local archive_sum_file="${slot_dir}/archive.sha256"

    if [[ ! -f "$archive_sum_file" ]]; then
        echo "  [INFO]      No archive.sha256 envelope present (skipped)."
        return 0
    fi
    if [[ ! -f "$archive_file" ]]; then
        echo "  [MISSING]   archive.tar.gz (compressed backup envelope missing!)"
        return 4
    fi

    local expected_arc_hash actual_arc_hash
    expected_arc_hash="$(head -n 1 "$archive_sum_file" | tr -d '\r' | awk '{print $1}')"
    actual_arc_hash="$(sha256sum "$archive_file" | awk '{print $1}')"
    if [[ "$actual_arc_hash" != "$expected_arc_hash" ]]; then
        echo "  [CORRUPTED] archive.tar.gz (Compressed tarball SHA-256 mismatch!)"
        echo "              Expected SHA-256 : ${expected_arc_hash}"
        echo "              Actual SHA-256   : ${actual_arc_hash}"
        return 4
    fi

    echo "  [VERIFIED]  archive.tar.gz envelope (${actual_arc_hash:0:16}...)"
    return 0
}

assert_non_system_path() {
    local target="$1"
    mkdir -p "$target" 2>/dev/null || true
    local resolved
    resolved="$(cd "$target" 2>/dev/null && pwd || echo "")"
    if [[ -z "$resolved" || "$resolved" == "/" ]]; then
        echo "[ERROR] Invalid or root directory rejected: '$target'" >&2
        exit 1
    fi
    local sys_dirs=("/bin" "/boot" "/dev" "/etc" "/lib" "/lib64" "/proc" "/root" "/run" "/sbin" "/sys" "/usr" "/var")
    for s in "${sys_dirs[@]}"; do
        if [[ "$resolved" == "$s" || "$resolved" == "${s}/"* ]]; then
            echo "[ERROR] Safety policy forbids operating on system folder: '$resolved'" >&2
            exit 1
        fi
    done
}

resolve_backup_slot() {
    local requested="$1"
    if [[ "$requested" == "latest" ]]; then
        local latest_dir
        latest_dir="$(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -name 'backup_*' | LC_ALL=C sort | tail -n 1)"
        if [[ -z "$latest_dir" ]]; then
            echo "[ERROR] No backups found in '${BACKUP_ROOT}'." >&2
            exit 1
        fi
        echo "$latest_dir"
    elif [[ -d "$requested" ]]; then
        cd "$requested" && pwd
    elif [[ -d "${BACKUP_ROOT}/${requested}" ]]; then
        cd "${BACKUP_ROOT}/${requested}" && pwd
    else
        echo "[ERROR] Backup '${requested}' not found in '${BACKUP_ROOT}'." >&2
        exit 1
    fi
}

# Verify a directory against a SHA-256 manifest file.
# Returns 0 when intact, 4 when corrupted or missing files are found.
verify_tree_against_manifest() {
    local manifest_file="$1"
    local target_tree="$2"

    if [[ ! -f "$manifest_file" ]]; then
        echo "  [CRITICAL] Manifest file missing: ${manifest_file}"
        return 4
    fi
    if [[ ! -d "$target_tree" ]]; then
        echo "  [CRITICAL] Target directory missing: ${target_tree}"
        return 4
    fi

    local ok_count=0
    local corrupt_count=0
    local missing_count=0
    local untracked_count=0

    # Track expected relative paths in a temporary file for untracked comparison
    local expected_list
    expected_list="$(mktemp)"

    while IFS= read -r line || [[ -n "$line" ]]; do
        # Strip trailing CR if present
        line="${line%$'\r'}"
        [[ -z "$line" ]] && continue

        local expected_hash="${line:0:64}"
        # sha256sum outputs '<64hex>  <path>' or '<64hex> *<path>'
        local rel_path="${line:66}"
        rel_path="${rel_path#./}"
        echo "$rel_path" >> "$expected_list"

        local full_file="${target_tree}/${rel_path}"
        if [[ ! -f "$full_file" ]]; then
            missing_count=$((missing_count + 1))
            echo "  [MISSING]   ${rel_path}"
        else
            local actual_hash
            actual_hash="$(sha256sum "$full_file" | awk '{print $1}')"
            if [[ "$actual_hash" != "$expected_hash" ]]; then
                corrupt_count=$((corrupt_count + 1))
                echo "  [CORRUPTED] ${rel_path}"
                echo "              Expected SHA-256 : ${expected_hash}"
                echo "              Actual SHA-256   : ${actual_hash}"
            else
                ok_count=$((ok_count + 1))
                echo "  [VERIFIED]  ${rel_path} (${actual_hash:0:16}...)"
            fi
        fi
    done < "$manifest_file"

    # Detect unexpected/untracked files added after backup was captured
    while IFS= read -r -d '' existing_file; do
        local rel_existing="${existing_file#${target_tree}/}"
        rel_existing="${rel_existing#./}"
        if ! grep -Fxq "$rel_existing" "$expected_list" 2>/dev/null; then
            untracked_count=$((untracked_count + 1))
            echo "  [UNTRACKED] ${rel_existing} (present on disk, absent from manifest)"
        fi
    done < <(find "$target_tree" -type f -print0 2>/dev/null)

    rm -f "$expected_list"

    echo "------------------------------------------------------------------------------"
    printf "  Files Verified Intact   : %d\n" "$ok_count"
    printf "  Corrupted (Hash Mismatch): %d\n" "$corrupt_count"
    printf "  Missing / Deleted Files : %d\n" "$missing_count"
    printf "  Untracked Extra Files   : %d\n" "$untracked_count"
    echo "------------------------------------------------------------------------------"

    if [[ "$corrupt_count" -gt 0 || "$missing_count" -gt 0 ]]; then
        echo "  INTEGRITY RESULT        : FAILED (Tampering, corruption, or data loss detected!)"
        return 4
    fi
    echo "  INTEGRITY RESULT        : PASSED (All backed-up files match SHA-256 manifest)"
    return 0
}

# ------------------------------------------------------------------------------
# 3. Subcommand Dispatch
# ------------------------------------------------------------------------------
case "$ACTION" in
    backup)
        if [[ ! -d "$SOURCE_DIR" ]]; then
            echo "[ERROR] Source directory does not exist: '$SOURCE_DIR'" >&2
            exit 1
        fi
        assert_non_system_path "$SOURCE_DIR"
        assert_non_system_path "$BACKUP_ROOT"
        acquire_backup_lock
        RESOLVED_SRC="$(cd "$SOURCE_DIR" && pwd)"

        # Ensure unique backup directory name even if invoked multiple times per second
        SLOT_NAME="backup_${FILE_TIMESTAMP}"
        SEQ=1
        while [[ -e "${BACKUP_ROOT}/${SLOT_NAME}" ]]; do
            SLOT_NAME="$(printf 'backup_%s_%02d' "$FILE_TIMESTAMP" "$SEQ")"
            SEQ=$((SEQ + 1))
        done
        SLOT_DIR="${BACKUP_ROOT}/${SLOT_NAME}"
        mkdir -p "${SLOT_DIR}/files"

        # Copy directory tree preserving permissions/timestamps where supported
        cp -a "${RESOLVED_SRC}/." "${SLOT_DIR}/files/"

        # Build compressed tarball alongside snapshot directory
        tar -czf "${SLOT_DIR}/archive.tar.gz" -C "${SLOT_DIR}/files" .

        # Generate deterministic per-file SHA-256 manifest (normalised two-space separator)
        (
            cd "${SLOT_DIR}/files"
            find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum | sed 's/^\([0-9a-fA-F]\{64\}\) [* ]/\1  /'
        ) > "${SLOT_DIR}/manifest.sha256"

        # Record tarball checksum as secondary envelope verification
        (cd "$SLOT_DIR" && sha256sum "archive.tar.gz" | sed 's/^\([0-9a-fA-F]\{64\}\) [* ]/\1  /') > "${SLOT_DIR}/archive.sha256"

        FILE_COUNT="$(wc -l < "${SLOT_DIR}/manifest.sha256" | tr -d ' ')"
        ARCHIVE_SIZE="$(du -sh "${SLOT_DIR}/archive.tar.gz" 2>/dev/null | awk '{print $1}' || echo 'N/A')"

        cat > "${SLOT_DIR}/metadata.txt" <<EOF
Backup_ID=${SLOT_NAME}
Created_At=${RUN_TIMESTAMP}
Source_Path=${RESOLVED_SRC}
File_Count=${FILE_COUNT}
Archive_Size=${ARCHIVE_SIZE}
EOF

        # Enforce Retention Policy: Retain ONLY the N (default 3) most recent backups
        PRUNED_LIST=()
        mapfile -t ALL_BACKUPS < <(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -name 'backup_*' | LC_ALL=C sort)
        TOTAL_COUNT="${#ALL_BACKUPS[@]}"
        if [[ "$TOTAL_COUNT" -gt "$MAX_KEEP" ]]; then
            REMOVE_COUNT=$((TOTAL_COUNT - MAX_KEEP))
            for (( idx=0; idx<REMOVE_COUNT; idx++ )); do
                OLD_PATH="${ALL_BACKUPS[$idx]}"
                PRUNED_LIST+=("$(basename "$OLD_PATH")")
                rm -rf "$OLD_PATH"
            done
        fi

        REPORT_FILE="${REPORT_DIR}/backup_run_${FILE_TIMESTAMP}.txt"
        {
            echo "=============================================================================="
            echo " BACKUP & SHA-256 MANIFEST CREATION REPORT"
            echo "=============================================================================="
            echo " Run Date & Time      : ${RUN_TIMESTAMP}"
            echo " Source Directory     : ${RESOLVED_SRC}"
            echo " Created Backup Slot  : ${SLOT_DIR}"
            echo " Backed-Up Files      : ${FILE_COUNT}"
            echo " Compressed Tarball   : ${SLOT_DIR}/archive.tar.gz (${ARCHIVE_SIZE})"
            echo " SHA-256 Manifest     : ${SLOT_DIR}/manifest.sha256"
            echo " Retention Policy     : Keep ${MAX_KEEP} most recent backups"
            if [[ "${#PRUNED_LIST[@]}" -gt 0 ]]; then
                echo " Pruned Old Backups   : ${PRUNED_LIST[*]}"
            else
                echo " Pruned Old Backups   : None (within retention limit of ${MAX_KEEP})"
            fi
            echo "------------------------------------------------------------------------------"
            echo " Currently Retained Backups:"
            find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -name 'backup_*' | LC_ALL=C sort | while IFS= read -r bdir; do
                echo "   - $(basename "$bdir")"
            done
            echo "=============================================================================="
        } | tee "$REPORT_FILE"
        ;;

    verify)
        SLOT_DIR="$(resolve_backup_slot "$BACKUP_ID")"
        SLOT_NAME="$(basename "$SLOT_DIR")"
        TARGET_TO_VERIFY="${CHECK_DIR:-${SLOT_DIR}/files}"
        REPORT_FILE="${REPORT_DIR}/backup_verify_${FILE_TIMESTAMP}.txt"

        VERIFY_RC=0
        ARC_RC=0
        {
            echo "=============================================================================="
            echo " BACKUP CRYPTOGRAPHIC INTEGRITY VERIFICATION REPORT"
            echo "=============================================================================="
            echo " Run Date & Time      : ${RUN_TIMESTAMP}"
            echo " Backup Snapshot      : ${SLOT_NAME}"
            echo " Manifest File        : ${SLOT_DIR}/manifest.sha256"
            echo " Verified Directory   : ${TARGET_TO_VERIFY}"
            echo "------------------------------------------------------------------------------"
        } | tee "$REPORT_FILE"

        if [[ -z "$CHECK_DIR" ]]; then
            verify_archive_envelope "$SLOT_DIR" | tee -a "$REPORT_FILE" || ARC_RC=$?
        fi

        verify_tree_against_manifest "${SLOT_DIR}/manifest.sha256" "$TARGET_TO_VERIFY" | tee -a "$REPORT_FILE" || VERIFY_RC=$?
        [[ "$ARC_RC" -ne 0 ]] && VERIFY_RC="$ARC_RC"

        {
            echo " Saved Report         : ${REPORT_FILE}"
            echo "=============================================================================="
        } | tee -a "$REPORT_FILE"
        exit "$VERIFY_RC"
        ;;

    restore)
        if [[ -z "$DEST_DIR" ]]; then
            echo "[ERROR] Restore requires --dest <destination_directory>." >&2
            exit 2
        fi
        assert_non_system_path "$DEST_DIR"
        acquire_backup_lock
        SLOT_DIR="$(resolve_backup_slot "$BACKUP_ID")"
        SLOT_NAME="$(basename "$SLOT_DIR")"
        REPORT_FILE="${REPORT_DIR}/backup_restore_${FILE_TIMESTAMP}.txt"
        SELF_HEALED_NOTE="No (Primary snapshot intact)"

        # Step 1: Pre-restore integrity check of backup snapshot (with self-healing tarball fallback)
        PRE_RC=0
        echo "[INFO] Verifying backup '${SLOT_NAME}' integrity prior to restoration..."
        verify_tree_against_manifest "${SLOT_DIR}/manifest.sha256" "${SLOT_DIR}/files" >/dev/null || PRE_RC=$?
        if [[ "$PRE_RC" -ne 0 ]]; then
            ARC_CHECK_RC=0
            verify_archive_envelope "$SLOT_DIR" >/dev/null || ARC_CHECK_RC=$?
            if [[ "$ARC_CHECK_RC" -eq 0 && -f "${SLOT_DIR}/archive.tar.gz" ]]; then
                echo "[SELF-HEAL] Snapshot tree damaged; reconstructing from verified archive.tar.gz..."
                rm -rf "${SLOT_DIR}/files"
                mkdir -p "${SLOT_DIR}/files"
                tar -xzf "${SLOT_DIR}/archive.tar.gz" -C "${SLOT_DIR}/files"
                PRE_RC=0
                verify_tree_against_manifest "${SLOT_DIR}/manifest.sha256" "${SLOT_DIR}/files" >/dev/null || PRE_RC=$?
                if [[ "$PRE_RC" -eq 0 ]]; then
                    SELF_HEALED_NOTE="YES (Reconstructed from SHA-256 verified archive.tar.gz)"
                fi
            fi
        fi

        if [[ "$PRE_RC" -ne 0 && "$FORCE_RESTORE" -ne 1 ]]; then
            echo "[ERROR] Backup '${SLOT_NAME}' failed pre-restore SHA-256 verification! Aborting restore (use --force to override)." >&2
            exit "$PRE_RC"
        fi

        # Step 2: Restore files into destination directory
        mkdir -p "$DEST_DIR"
        RESOLVED_DEST="$(cd "$DEST_DIR" && pwd)"
        cp -a "${SLOT_DIR}/files/." "${RESOLVED_DEST}/"

        # Step 3: Post-restore verification against manifest
        POST_RC=0
        {
            echo "=============================================================================="
            echo " DATA RESTORATION & POST-RESTORE INTEGRITY REPORT"
            echo "=============================================================================="
            echo " Run Date & Time      : ${RUN_TIMESTAMP}"
            echo " Source Backup Slot   : ${SLOT_NAME}"
            echo " Self-Healing Used    : ${SELF_HEALED_NOTE}"
            echo " Restored Destination : ${RESOLVED_DEST}"
            echo "------------------------------------------------------------------------------"
        } | tee "$REPORT_FILE"

        verify_tree_against_manifest "${SLOT_DIR}/manifest.sha256" "$RESOLVED_DEST" | tee -a "$REPORT_FILE" || POST_RC=$?
        {
            echo " Saved Restore Report : ${REPORT_FILE}"
            echo "=============================================================================="
        } | tee -a "$REPORT_FILE"
        exit "$POST_RC"
        ;;

    list)
        echo "=============================================================================="
        echo " RETAINED BACKUP INVENTORY (Timestamp: ${RUN_TIMESTAMP})"
        echo " Backup Root: ${BACKUP_ROOT} | Policy: Retain ${MAX_KEEP} Most Recent"
        echo "=============================================================================="
        mapfile -t FOUND < <(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -name 'backup_*' | LC_ALL=C sort)
        if [[ "${#FOUND[@]}" -eq 0 ]]; then
            echo "  (No backups currently stored)"
        else
            for b in "${FOUND[@]}"; do
                bname="$(basename "$b")"
                fcount="0"
                [[ -f "${b}/manifest.sha256" ]] && fcount="$(wc -l < "${b}/manifest.sha256" | tr -d ' ')"
                asize="$(du -sh "${b}/archive.tar.gz" 2>/dev/null | awk '{print $1}' || echo 'N/A')"
                created="$(grep '^Created_At=' "${b}/metadata.txt" 2>/dev/null | cut -d'=' -f2- || echo 'Unknown')"
                printf "  %-28s | Created: %-19s | Files: %-4s | Archive: %s\n" "$bname" "$created" "$fcount" "$asize"
            done
        fi
        echo "=============================================================================="
        ;;

    *)
        echo "Usage: $0 {backup|verify|restore|list} [options]"
        exit 2
        ;;
esac

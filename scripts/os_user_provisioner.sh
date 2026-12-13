#!/usr/bin/env bash
# ==============================================================================
# Script Name : os_user_provisioner.sh
# Module      : Extended Script 5 - Hybrid Linux User & Restricted-Mode Helper
# Author      : Shahzad Sadruddin (2513806)
# Platform    : Ubuntu Linux / Raspberry Pi OS (Bash 4+)
# ==============================================================================
# PURPOSE & HYBRID ISOLATION ARCHITECTURE:
#   Supports the Python Administration Suite's Hybrid User & Directory Access
#   Control model on Ubuntu and Raspberry Pi:
#     1. Safe Default (--dry-run): Validates account names and generates the
#        exact POSIX user/ACL commands without mutating /etc/passwd unless the
#        Administrator explicitly passes --apply-os while running as root/sudo.
#     2. Restricted Browse-Only OS Mode: When --apply-os is used with root on
#        Ubuntu/Raspberry Pi, provisions the user with /bin/rbash (Restricted
#        Bash), locks their $PATH to a curated browser-only directory, and uses
#        POSIX ACLs (setfacl -R -m u:<user>:---) to block local workspace files.
#     3. Granular Directory Access Enforcement: Maps Administrator access grants
#        (none, read, write, edit) onto real POSIX chmod/setfacl permissions.
#
# USAGE:
#   ./os_user_provisioner.sh provision-user --username <u1> --mode <admin|standard|restricted>
#                                           [--workspace <dir>] [--apply-os]
#   ./os_user_provisioner.sh apply-dir-acl  --dir <path> --username <u1>
#                                           --access <none|read|write|edit> [--apply-os]
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

SUBCOMMAND="${1:-help}"
[[ $# -gt 0 ]] && shift

USERNAME=""
USER_MODE="restricted"
WORKSPACE_DIR="${PROJECT_ROOT}/managed_workspace"
TARGET_DIR=""
ACCESS_LEVEL="read"
APPLY_OS=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --username|-u)
            USERNAME="${2:-}"
            shift 2
            ;;
        --mode|-m)
            USER_MODE="${2:-restricted}"
            shift 2
            ;;
        --workspace|-w)
            WORKSPACE_DIR="${2:-}"
            shift 2
            ;;
        --dir|-d)
            TARGET_DIR="${2:-}"
            shift 2
            ;;
        --access|-a)
            ACCESS_LEVEL="${2:-read}"
            shift 2
            ;;
        --apply-os)
            APPLY_OS=1
            shift
            ;;
        *)
            echo "[ERROR] Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

RUN_TIMESTAMP="$(date '+%Y-%m-%d %H:%M:%S')"

# Validate POSIX username format (prevents command injection via account names)
validate_username() {
    local u="$1"
    if [[ ! "$u" =~ ^[a-z_][a-z0-9_-]{1,30}$ ]]; then
        echo "[ERROR] Invalid POSIX username '${u}'. Use 2-31 lowercase letters, digits, '_' or '-'." >&2
        exit 2
    fi
}

case "$SUBCOMMAND" in
    provision-user)
        validate_username "$USERNAME"
        if [[ "$USER_MODE" != "admin" && "$USER_MODE" != "standard" && "$USER_MODE" != "restricted" ]]; then
            echo "[ERROR] Unsupported mode '${USER_MODE}'. Expected admin, standard, or restricted." >&2
            exit 2
        fi

        echo "=============================================================================="
        echo " LINUX OS USER & ISOLATION PROVISIONING (${RUN_TIMESTAMP})"
        echo "=============================================================================="
        echo " Target Username : ${USERNAME}"
        echo " Assigned Mode   : ${USER_MODE}"
        echo " Execution Mode  : $( [[ "$APPLY_OS" -eq 1 ]] && echo 'LIVE OS APPLY (requires root)' || echo 'SAFE DRY-RUN / PREVIEW' )"
        echo "------------------------------------------------------------------------------"

        if [[ "$USER_MODE" == "restricted" ]]; then
            # Restricted mode: rbash shell + browser-only PATH + explicit deny ACL on workspace
            COMMANDS=(
                "useradd -m -s /bin/rbash '${USERNAME}'"
                "mkdir -p /home/${USERNAME}/.restricted_bin"
                "ln -sf \"\$(command -v xdg-open || command -v chromium-browser || command -v lynx || echo /usr/bin/xdg-open)\" /home/${USERNAME}/.restricted_bin/browse"
                "chmod 0755 /home/${USERNAME} && chown root:root /home/${USERNAME}/.profile 2>/dev/null || true"
                "setfacl -R -m u:${USERNAME}:--- '${WORKSPACE_DIR}'"
            )
        elif [[ "$USER_MODE" == "standard" ]]; then
            COMMANDS=(
                "useradd -m -s /bin/bash '${USERNAME}'"
            )
        else
            COMMANDS=(
                "useradd -m -s /bin/bash -G sudo '${USERNAME}'"
            )
        fi

        echo " Planned Linux Kernel / POSIX Commands:"
        for cmd in "${COMMANDS[@]}"; do
            echo "   $ ${cmd}"
        done

        if [[ "$APPLY_OS" -eq 1 ]]; then
            if [[ "$(id -u)" -ne 0 ]]; then
                echo "[WARN] --apply-os requested, but current process is not root (UID=$(id -u))."
                echo "       Re-run on Ubuntu / Raspberry Pi with: sudo $0 provision-user --username ${USERNAME} --mode ${USER_MODE} --apply-os"
                exit 3
            fi

            if ! id "$USERNAME" >/dev/null 2>&1; then
                if [[ "$USER_MODE" == "restricted" ]]; then
                    SHELL_BIN="/bin/rbash"
                    [[ ! -x "$SHELL_BIN" ]] && SHELL_BIN="/bin/bash"
                    useradd -m -s "$SHELL_BIN" "$USERNAME"
                elif [[ "$USER_MODE" == "admin" ]]; then
                    useradd -m -s /bin/bash -G sudo "$USERNAME"
                else
                    useradd -m -s /bin/bash "$USERNAME"
                fi
            fi

            if [[ "$USER_MODE" == "restricted" ]]; then
                mkdir -p "/home/${USERNAME}/.restricted_bin"
                BROWSER_BIN="$(command -v chromium-browser || command -v firefox || command -v xdg-open || command -v lynx || true)"
                if [[ -n "$BROWSER_BIN" ]]; then
                    ln -sf "$BROWSER_BIN" "/home/${USERNAME}/.restricted_bin/browse"
                fi
                cat > "/home/${USERNAME}/.bash_profile" <<EOF
# Managed by OS Admin Suite - Restricted Browse-Only Profile
export PATH="/home/${USERNAME}/.restricted_bin"
readonly PATH
echo "Restricted Browse-Only Account: Use 'browse https://example.com' to browse the web."
EOF
                chown root:root "/home/${USERNAME}/.bash_profile"
                chmod 0644 "/home/${USERNAME}/.bash_profile"
                if command -v setfacl >/dev/null 2>&1 && [[ -d "$WORKSPACE_DIR" ]]; then
                    setfacl -R -m "u:${USERNAME}:---" "$WORKSPACE_DIR" 2>/dev/null || true
                fi
            fi
            echo "[OK] OS account '${USERNAME}' (${USER_MODE}) configured on Linux host."
        else
            echo "[INFO] Dry-run complete. Application-layer RBAC is active immediately; pass --apply-os as root on Ubuntu/Pi to enforce OS-level rbash accounts."
        fi
        echo "=============================================================================="
        ;;

    apply-dir-acl)
        validate_username "$USERNAME"
        if [[ -z "$TARGET_DIR" || ! -d "$TARGET_DIR" ]]; then
            echo "[ERROR] Valid --dir <directory> is required." >&2
            exit 2
        fi

        case "$ACCESS_LEVEL" in
            none)  ACL_SPEC="---" ;;
            read)  ACL_SPEC="r-X" ;;
            write) ACL_SPEC="rwX" ;;
            edit)  ACL_SPEC="rwx" ;;
            *)
                echo "[ERROR] Invalid access level '${ACCESS_LEVEL}'. Expected none, read, write, or edit." >&2
                exit 2
                ;;
        esac

        echo "[${RUN_TIMESTAMP}] Directory ACL mapping: user='${USERNAME}' dir='${TARGET_DIR}' access='${ACCESS_LEVEL}' (POSIX ACL='${ACL_SPEC}')"
        if [[ "$APPLY_OS" -eq 1 ]]; then
            if command -v setfacl >/dev/null 2>&1 && id "$USERNAME" >/dev/null 2>&1; then
                setfacl -R -m "u:${USERNAME}:${ACL_SPEC}" "$TARGET_DIR"
                echo "[OK] Applied POSIX setfacl u:${USERNAME}:${ACL_SPEC} on '${TARGET_DIR}'."
            else
                echo "[INFO] POSIX user '${USERNAME}' or 'setfacl' not present at OS level; enforced via application DAC vault."
            fi
        else
            echo "[DRY-RUN] Command: setfacl -R -m u:${USERNAME}:${ACL_SPEC} '${TARGET_DIR}'"
        fi
        ;;

    *)
        echo "Usage: $0 {provision-user|apply-dir-acl} [options]"
        exit 2
        ;;
esac

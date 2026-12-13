#!/usr/bin/env bash
# ==============================================================================
# Script Name : setup_test_env.sh
# Module      : Operating Systems Final Assessment - Test Environment Builder
# Author      : Shahzad Sadruddin (2513806)
# Platform    : Ubuntu Linux / Raspberry Pi OS (Debian-based POSIX Bash)
# ==============================================================================
# PURPOSE & DESIGN NOTES:
#   Creates an isolated, safe organisational test environment containing four
#   departmental folders (exceeding the minimum 3-folder scenario requirement):
#     1. HR_Department/        - Personnel & payroll records
#     2. Finance_Department/   - Budgets, invoices, & calculation utilities
#     3. IT_Operations/        - Diagnostic helpers & deployment credentials
#     4. R_and_D_Lab/          - Engineering specs & simulated audit artefacts
#
#   Deliberately seeds specific Discretionary Access Control (DAC) weaknesses
#   so the Permission Auditor, Backup Manager, and Security Scanner have
#   verifiable findings without ever touching real OS system directories:
#     - World-writable files (0666)
#     - World-writable shared directory without sticky bit (0777)
#     - SUID (4755) and SGID (2755) executable scripts
#     - Overly permissive confidential/key files (0644 / 0664 instead of 0600)
#     - Extended POSIX ACL weakness (via setfacl when available on host)
#     - Hidden executable probe file for spyware/malware heuristic testing
# ==============================================================================

set -euo pipefail

# ------------------------------------------------------------------------------
# 1. Argument Parsing & Default Paths
# ------------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_DIR="${1:-${PROJECT_ROOT}/test_environment}"
REPORT_DIR="${2:-${PROJECT_ROOT}/reports}"
RUN_TIMESTAMP="$(date '+%Y-%m-%d %H:%M:%S')"
FILE_TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"

# ------------------------------------------------------------------------------
# 2. Safety Guardrail: Never Touch System Directories
# ------------------------------------------------------------------------------
validate_safe_path() {
    local raw_path="$1"
    local resolved
    mkdir -p "$raw_path" 2>/dev/null || true
    resolved="$(cd "$raw_path" 2>/dev/null && pwd || echo "")"

    if [[ -z "$resolved" || "$resolved" == "/" ]]; then
        echo "[ERROR] Refusing to operate on invalid or root path: '$raw_path'" >&2
        exit 1
    fi

    local forbidden_prefixes=("/bin" "/boot" "/dev" "/etc" "/lib" "/lib64" "/proc" "/root" "/run" "/sbin" "/sys" "/usr" "/var")
    for prefix in "${forbidden_prefixes[@]}"; do
        if [[ "$resolved" == "$prefix" || "$resolved" == "${prefix}/"* ]]; then
            echo "[ERROR] Safety policy violation: '$resolved' is inside protected OS path '$prefix'." >&2
            exit 1
        fi
    done
}

validate_safe_path "$TARGET_DIR"
mkdir -p "$REPORT_DIR"
REPORT_FILE="${REPORT_DIR}/test_env_setup_${FILE_TIMESTAMP}.txt"

# ------------------------------------------------------------------------------
# 3. Create Organisational Department Hierarchy
# ------------------------------------------------------------------------------
mkdir -p "${TARGET_DIR}/HR_Department"
mkdir -p "${TARGET_DIR}/Finance_Department/shared_invoices"
mkdir -p "${TARGET_DIR}/IT_Operations"
mkdir -p "${TARGET_DIR}/R_and_D_Lab"

# Set compliant baseline directory permissions first (rwxr-x--- = 0750)
chmod 0750 "${TARGET_DIR}/HR_Department"
chmod 0750 "${TARGET_DIR}/Finance_Department"
chmod 0750 "${TARGET_DIR}/IT_Operations"
chmod 0750 "${TARGET_DIR}/R_and_D_Lab"

# ------------------------------------------------------------------------------
# 4. Populate Departmental Sample Files (Compliant + Deliberately Weak DAC)
# ------------------------------------------------------------------------------

# --- Department 1: HR_Department ---
cat > "${TARGET_DIR}/HR_Department/leave_policy_2026.txt" <<'EOF'
St Mary's Enterprise - Annual Leave Policy (2026)
Standard entitlement: 28 days paid annual leave.
Classification: Internal Staff Read-Only.
EOF
chmod 0640 "${TARGET_DIR}/HR_Department/leave_policy_2026.txt"

# WEAKNESS 1: World-writable file (0666 -> rw-rw-rw-)
cat > "${TARGET_DIR}/HR_Department/onboarding_notes.txt" <<'EOF'
New starter induction checklist and desk allocation notes.
WARNING: Deliberately configured as world-writable (0666) for DAC audit testing.
EOF
chmod 0666 "${TARGET_DIR}/HR_Department/onboarding_notes.txt"

# WEAKNESS 2: Confidential salary data readable by 'other' (0664 -> rw-rw-r--)
cat > "${TARGET_DIR}/HR_Department/salary_bands_confidential.csv" <<'EOF'
Band,Role,Annual_GBP
B1,Junior Systems Analyst,34000
B2,Senior Linux Administrator,58000
B3,Principal Security Architect,82000
EOF
chmod 0664 "${TARGET_DIR}/HR_Department/salary_bands_confidential.csv"

cat > "${TARGET_DIR}/HR_Department/contractor_roster.csv" <<'EOF'
Contractor_ID,Department,Access_Expiry
CTR-101,IT_Operations,2026-12-31
CTR-102,Finance_Department,2026-11-30
EOF
chmod 0640 "${TARGET_DIR}/HR_Department/contractor_roster.csv"
# WEAKNESS 3: Overly permissive POSIX ACL (grants rwx to 'other' via extended ACL)
if command -v setfacl >/dev/null 2>&1; then
    setfacl -m o::rwx "${TARGET_DIR}/HR_Department/contractor_roster.csv" 2>/dev/null || true
fi

# --- Department 2: Finance_Department ---
cat > "${TARGET_DIR}/Finance_Department/q4_budget_forecast.csv" <<'EOF'
Cost_Centre,Allocated_GBP,Spent_GBP
Cloud_Infrastructure,45000,31200
Raspberry_Pi_Edge_Nodes,8500,6100
Security_Operations,29000,19400
EOF
chmod 0600 "${TARGET_DIR}/Finance_Department/q4_budget_forecast.csv"

# WEAKNESS 4: World-writable financial ledger (0666)
cat > "${TARGET_DIR}/Finance_Department/petty_cash_log.txt" <<'EOF'
2026-11-02: Office stationery - GBP 42.50
2026-11-19: USB-C Ethernet adapters for Raspberry Pi rack - GBP 64.00
EOF
chmod 0666 "${TARGET_DIR}/Finance_Department/petty_cash_log.txt"

# WEAKNESS 5: World-writable directory WITHOUT sticky bit (0777)
cat > "${TARGET_DIR}/Finance_Department/shared_invoices/inv_2026_0091.txt" <<'EOF'
Invoice #2026-0091 | Supplier: Linux Hardware Ltd | Total: GBP 1,240.00
EOF
chmod 0644 "${TARGET_DIR}/Finance_Department/shared_invoices/inv_2026_0091.txt"
chmod 0777 "${TARGET_DIR}/Finance_Department/shared_invoices"

# WEAKNESS 6: SGID bit set on script/executable (2755 -> rwxr-sr-x)
cat > "${TARGET_DIR}/Finance_Department/expense_calc.sh" <<'EOF'
#!/usr/bin/env bash
# Harmless test calculation helper with SGID bit enabled for DAC audit testing
echo "Calculating departmental VAT summary..."
EOF
chmod 0755 "${TARGET_DIR}/Finance_Department/expense_calc.sh"
chmod g+s "${TARGET_DIR}/Finance_Department/expense_calc.sh" 2>/dev/null || true

# --- Department 3: IT_Operations ---
cat > "${TARGET_DIR}/IT_Operations/server_inventory.txt" <<'EOF'
pi-node-01.local | Raspberry Pi 5 (8GB) | Role: Monitoring & Backup Controller
ubuntu-srv-01    | Ubuntu 24.04 LTS     | Role: Primary Application Server
EOF
chmod 0640 "${TARGET_DIR}/IT_Operations/server_inventory.txt"

# WEAKNESS 7: SUID bit set on executable (4755 -> rwsr-xr-x)
cat > "${TARGET_DIR}/IT_Operations/net_diag_helper.sh" <<'EOF'
#!/usr/bin/env bash
# Harmless network ping wrapper seeded with SUID bit for DAC audit detection
echo "Running simulated network interface check..."
EOF
chmod 0755 "${TARGET_DIR}/IT_Operations/net_diag_helper.sh"
chmod u+s "${TARGET_DIR}/IT_Operations/net_diag_helper.sh" 2>/dev/null || true

# WEAKNESS 8: Private key backup file exposed to group/others (0644 instead of 0600)
cat > "${TARGET_DIR}/IT_Operations/deploy_key_secret.pem" <<'EOF'
-----BEGIN SIMULATED TEST KEY (NOT A REAL PRIVATE KEY)-----
SIMULATED-KEY-MATERIAL-FOR-DAC-PERMISSION-AUDITOR-TESTING-ONLY
-----END SIMULATED TEST KEY (NOT A REAL PRIVATE KEY)-----
EOF
chmod 0644 "${TARGET_DIR}/IT_Operations/deploy_key_secret.pem"

# --- Department 4: R_and_D_Lab ---
cat > "${TARGET_DIR}/R_and_D_Lab/iot_architecture_spec.md" <<'EOF'
# Edge Telemetry Specification
Raspberry Pi sensor nodes report CPU thermal metrics every 60 seconds.
EOF
chmod 0640 "${TARGET_DIR}/R_and_D_Lab/iot_architecture_spec.md"

# Safe heuristic test file for Spyware/Malware scanner (harmless comment marker,
# hidden filename + executable bit in user workspace)
cat > "${TARGET_DIR}/R_and_D_Lab/.hidden_telemetry_probe.sh" <<'EOF'
#!/usr/bin/env bash
# Harmless educational test sample for security_scanner.sh heuristic check
# Marker: AUDIT_SIMULATED_SPYWARE_BEACON
echo "Simulated benign probe for educational scanner verification."
EOF
chmod 0755 "${TARGET_DIR}/R_and_D_Lab/.hidden_telemetry_probe.sh"

# ------------------------------------------------------------------------------
# 5. Generate Timestamped Setup Report
# ------------------------------------------------------------------------------
{
    echo "=============================================================================="
    echo " TEST ENVIRONMENT INITIALISATION REPORT"
    echo "=============================================================================="
    echo " Run Date & Time : ${RUN_TIMESTAMP}"
    echo " Target Root     : ${TARGET_DIR}"
    echo " Host Platform   : $(uname -srm 2>/dev/null || echo 'Linux')"
    echo "------------------------------------------------------------------------------"
    echo " Created Organisational Folders & Seeded Artefacts:"
    echo "------------------------------------------------------------------------------"
    find "$TARGET_DIR" -mindepth 1 | sort | while IFS= read -r item; do
        if stat -c "%a %A %U:%G" "$item" >/dev/null 2>&1; then
            meta="$(stat -c "%a (%A) owner=%U:%G" "$item")"
        else
            meta="$(ls -ld "$item" | awk '{print $1, $3":"$4}')"
        fi
        rel_path="${item#${TARGET_DIR}/}"
        printf "  %-48s | %s\n" "$rel_path" "$meta"
    done
    echo "=============================================================================="
    echo " Status: Test environment successfully provisioned with deliberate DAC findings."
    echo "=============================================================================="
} | tee "$REPORT_FILE"

echo "[OK] Setup report saved to: ${REPORT_FILE}"

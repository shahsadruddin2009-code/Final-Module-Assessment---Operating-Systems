"""
os_admin/config.py
==================
Centralised configuration, scenario thresholds, directory paths, and safety rules.

DESIGN NOTES:
1. All paths are resolved dynamically relative to PROJECT_ROOT using pathlib.Path,
   making the application portable across Ubuntu desktops, Raspberry Pi (/home/pi/...),
   and test environments without hardcoded user paths.
2. Scenario thresholds match the assessment specification:
   - CPU_THRESHOLD_PERCENT    = 80  (Flag CPU utilisation above 80%)
   - MEMORY_THRESHOLD_PERCENT = 75  (Flag RAM utilisation above 75%)
   - DISK_THRESHOLD_PERCENT   = 85  (Flag Disk utilisation above 85%)
   - MAX_RETAINED_BACKUPS     = 3   (Retain only the 3 most recent backups)
3. Protected Linux system paths (/etc, /usr, /boot, /proc, /sys, /dev, /sbin, /bin, /lib)
   are explicitly blocklisted so audits, file managers, and backups never mutate
   critical operating system directories.
"""

from __future__ import annotations

import os
import platform
from datetime import datetime
from pathlib import Path
from typing import Dict, Tuple

# ---------------------------------------------------------------------------
# Base Project Paths (Dynamic Resolution)
# ---------------------------------------------------------------------------
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
SCRIPTS_DIR: Path = PROJECT_ROOT / "scripts"
# OS_ADMIN_DATA_DIR relocates all persistent state (user database, policies,
# audit log), e.g. to /var/lib on a deployed host. The test suite uses it to
# keep test runs out of the real audit trail.
DATA_DIR: Path = Path(os.environ.get("OS_ADMIN_DATA_DIR") or PROJECT_ROOT / "data")
REPORTS_DIR: Path = PROJECT_ROOT / "reports"
BACKUPS_DIR: Path = PROJECT_ROOT / "backups"
QUARANTINE_DIR: Path = PROJECT_ROOT / "quarantine"
TEST_ENV_DIR: Path = PROJECT_ROOT / "test_environment"
USER_WORKSPACE_DIR: Path = PROJECT_ROOT / "managed_workspace"

# Persistent JSON state & audit log files stored inside data/
USERS_DB_FILE: Path = DATA_DIR / "users.json"
DIR_POLICIES_FILE: Path = DATA_DIR / "dir_policies.json"
NETWORK_POLICY_FILE: Path = DATA_DIR / "network_auth_policy.json"
AUDIT_LOG_FILE: Path = DATA_DIR / "audit_events.log"
AUTOMATION_TOKEN_FILE: Path = DATA_DIR / "automation_token.json"
AUTOMATION_KEY_FILE: Path = DATA_DIR / "automation.key"
COMMAND_LOG_FILE: Path = DATA_DIR / "custom_bash_history.log"

# ---------------------------------------------------------------------------
# Assessment Scenario Parameters & Thresholds
# ---------------------------------------------------------------------------
CPU_THRESHOLD_PERCENT: int = 80
MEMORY_THRESHOLD_PERCENT: int = 75
DISK_THRESHOLD_PERCENT: int = 85
MAX_RETAINED_BACKUPS: int = 3

# Subprocess execution timeout (seconds) to prevent hung scripts/commands
DEFAULT_SCRIPT_TIMEOUT_SEC: int = 60
DEFAULT_CUSTOM_CMD_TIMEOUT_SEC: int = 30

# Password hashing parameters (salted PBKDF2-HMAC-SHA256).
# PBKDF2_ITERATIONS is the work factor for NEW hashes and follows OWASP's
# current guidance for this KDF. Every stored hash records the count it was
# made with, so this value can be changed at any time: older hashes still
# verify and login passwords are upgraded transparently at the next login.
# Hashes written before the count was recorded used PBKDF2_LEGACY_ITERATIONS.
# Run `python3 main.py --benchmark` to measure the cost on your hardware; on a
# slow device set OS_ADMIN_PBKDF2_ITERATIONS (never below the legacy count).
PBKDF2_LEGACY_ITERATIONS: int = 120_000
PBKDF2_ITERATIONS: int = 600_000
try:
    PBKDF2_ITERATIONS = max(
        PBKDF2_LEGACY_ITERATIONS,
        int(os.environ.get("OS_ADMIN_PBKDF2_ITERATIONS", PBKDF2_ITERATIONS)),
    )
except ValueError:
    pass
PBKDF2_MAX_ITERATIONS: int = 10_000_000  # Upper bound accepted from stored data
SALT_BYTES: int = 16

# Persistent PAM-style brute-force account lockout policy
MAX_FAILED_LOGIN_ATTEMPTS: int = 5
ACCOUNT_LOCKOUT_SECONDS: int = 300

# Password quality & ageing policy (analogous to pam_pwquality minlen/minclass,
# pam_pwhistory remember=N and /etc/shadow maximum password age)
PASSWORD_MIN_LENGTH: int = 8
PASSWORD_MIN_CHAR_CLASSES: int = 3
PASSWORD_HISTORY_DEPTH: int = 3
PASSWORD_MAX_AGE_DAYS: int = 90  # 0 disables password expiry

# Permitted outbound ports in the restricted browser sandbox
ALLOWED_WEB_PORTS: Tuple[int, ...] = (80, 443, 8080, 8443)

# Catalogue of vulnerable, unencrypted, exposed-admin, and malware C2 ports:
# port -> (service_label, severity, risk_and_remediation_advice)
VULNERABLE_PORTS_CATALOG: Dict[int, Tuple[str, str, str]] = {
    21: ("FTP", "HIGH", "Cleartext credentials/files; replace with SFTP (22) & run 'sudo ufw deny 21/tcp'."),
    23: ("Telnet", "CRITICAL", "Unencrypted remote shell; stop telnetd & run 'sudo ufw deny 23/tcp'."),
    25: ("SMTP-Relay", "MEDIUM", "Exposed mail relay risk; bind to 127.0.0.1 or enforce TLS + SASL auth."),
    69: ("TFTP", "HIGH", "Unauthenticated file transfer; disable tftpd & run 'sudo ufw deny 69/udp'."),
    110: ("POP3", "MEDIUM", "Cleartext mail auth; enforce POP3S (995) & close port 110."),
    135: ("MS-RPC", "HIGH", "RPC lateral-movement vector; block port 135 on perimeter/host firewall."),
    139: ("NetBIOS-SSN", "HIGH", "Legacy NetBIOS/SMB exposure; restrict Samba & run 'sudo ufw deny 139/tcp'."),
    143: ("IMAP", "MEDIUM", "Cleartext mail auth; migrate to IMAPS (993) & close port 143."),
    445: ("SMB/CIFS", "CRITICAL", "Ransomware/worm propagation vector; restrict Samba or 'sudo ufw deny 445/tcp'."),
    1337: ("Backdoor-1337", "CRITICAL", "Known RAT/reverse-shell port; terminate owning PID & quarantine binary."),
    2375: ("Docker-TCP-Unauth", "CRITICAL", "Unauthenticated root-equivalent Docker API; disable -H tcp://0.0.0.0:2375."),
    3306: ("MySQL/MariaDB", "HIGH", "Database exposed if wildcard-bound; set bind-address=127.0.0.1."),
    3389: ("RDP/xrdp", "HIGH", "Remote desktop brute-force target; tunnel via SSH/VPN & restrict CIDR."),
    4444: ("Metasploit-C2", "CRITICAL", "Default Meterpreter/reverse-shell listener; terminate rogue PID immediately."),
    4445: ("Worm/Backdoor-4445", "CRITICAL", "Secondary reverse-shell/worm C2 channel; terminate owning PID."),
    5432: ("PostgreSQL", "HIGH", "Database exposed if wildcard-bound; set listen_addresses='localhost'."),
    5555: ("ADB/IoT-Botnet", "CRITICAL", "Unauthenticated debug/botnet target; stop daemon & block 5555/tcp."),
    5900: ("VNC-Desktop", "HIGH", "Raspberry Pi/Linux VNC port; require SSH tunnel + strong VNC auth."),
    6379: ("Redis", "CRITICAL", "Unauthenticated memory store risk; bind 127.0.0.1 & enable requirepass."),
    6667: ("IRC-Botnet-C2", "CRITICAL", "Classic botnet C2 channel; terminate rogue process & block 6667/tcp."),
    31337: ("Elite/BackOrifice", "CRITICAL", "Trojan/RAT backdoor listener; terminate PID & quarantine executable."),
}

# ---------------------------------------------------------------------------
# Protected System Directories (Safety Guardrail)
# ---------------------------------------------------------------------------
# Per scenario rules: "Do not run your scripts against system folders or data
# that is not your own." Any attempt to audit-remediate, overwrite, or target
# these system roots is rejected.
PROTECTED_SYSTEM_PATHS: Tuple[str, ...] = (
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib64",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/var",
)


def ensure_runtime_directories() -> None:
    """
    Create required runtime folders (data, reports, backups, quarantine,
    managed_workspace) if they do not already exist, applying owner-restricted
    permissions (0700) to sensitive vaults on Linux / Raspberry Pi.
    """
    for folder in (DATA_DIR, REPORTS_DIR, BACKUPS_DIR, QUARANTINE_DIR, USER_WORKSPACE_DIR):
        folder.mkdir(parents=True, exist_ok=True)

    # Tighten data and malware quarantine vaults (0700 = rwx------) on Linux/Pi
    if os.name == "posix":
        for restricted_dir in (DATA_DIR, QUARANTINE_DIR):
            try:
                os.chmod(restricted_dir, 0o700)
            except OSError:
                pass


def current_timestamp(for_filename: bool = False) -> str:
    """
    Return the current local timestamp.
    - Human-readable report format: 'YYYY-MM-DD HH:MM:SS'
    - Filename-safe format:         'YYYYMMDD_HHMMSS'
    """
    now = datetime.now()
    if for_filename:
        return now.strftime("%Y%m%d_%H%M%S")
    return now.strftime("%Y-%m-%d %H:%M:%S")


def is_raspberry_pi() -> bool:
    """
    Detect whether the current Linux host is a Raspberry Pi by inspecting
    /sys/firmware/devicetree/base/model or /proc/cpuinfo.
    """
    model_path = Path("/sys/firmware/devicetree/base/model")
    try:
        if model_path.exists():
            content = model_path.read_text(encoding="utf-8", errors="ignore").lower()
            if "raspberry pi" in content:
                return True
    except OSError:
        pass

    cpuinfo_path = Path("/proc/cpuinfo")
    try:
        if cpuinfo_path.exists():
            content = cpuinfo_path.read_text(encoding="utf-8", errors="ignore").lower()
            if "raspberry pi" in content or "bcm27" in content or "bcm28" in content:
                return True
    except OSError:
        pass

    return False


def get_host_summary() -> str:
    """Return a concise description of the current OS and hardware platform."""
    sys_name = platform.system()
    release = platform.release()
    machine = platform.machine()
    pi_tag = " [Raspberry Pi Detected]" if is_raspberry_pi() else ""
    return f"{sys_name} {release} ({machine}){pi_tag}"


def is_safe_user_path(target: Path) -> bool:
    """
    Verify that `target` does NOT resolve to "/" or any protected Linux system
    directory tree (/etc, /usr, /proc, /sys, /boot, etc.).

    NOTE: Paths inside /tmp or /home or the project workspace are permitted.
    """
    try:
        resolved_str = target.resolve().as_posix().rstrip("/")
    except OSError:
        return False

    if resolved_str == "":
        # Root directory "/"
        return False

    for forbidden in PROTECTED_SYSTEM_PATHS:
        if forbidden == "/":
            continue
        if resolved_str == forbidden or resolved_str.startswith(forbidden + "/"):
            return False

    return True

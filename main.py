#!/usr/bin/env python3
"""
main.py
=======
Interactive Linux & Raspberry Pi Operating System Administration CLI Suite.
Module: St Mary's University MSc Software Engineering - Operating Systems
Author: Shahzad Sadruddin (2513806)

EXECUTION ON UBUNTU / RASPBERRY PI:
    chmod +x scripts/*.sh main.py
    python3 main.py

ARCHITECTURE OVERVIEW:
- Role-aware terminal menu supporting three security tiers:
    * Administrator ('admin')     : Full access to core OS scripts, user creation,
                                    folder passwords, DAC grants, and Bash console.
    * Standard User ('standard')  : Workspace access governed by Administrator
                                    'read' / 'write' / 'edit' grants + folder
                                    passwords, plus read-only system monitoring.
    * Restricted ('restricted')   : Kiosk Web-Browse-Only mode; strictly blocked
                                    from local computer files and Bash execution.
- Every submenu is wrapped in defensive exception handling (`AuthError`,
  `PermissionDeniedError`, `FileAccessError`, `BrowserSecurityError`,
  `UserCancelledInput`, `KeyboardInterrupt`, `OSError`) so invalid inputs or
  runtime errors display clear guidance instead of crashing.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional

from os_admin.auth_manager import (
    AUTOMATION_ACTOR,
    DEFAULT_ADMIN_USERNAME,
    DEFAULT_AUTOMATION_ACTIONS,
    EVENT_DELETED,
    AccountDisabledError,
    AccountLockedError,
    AuthError,
    AuthManager,
    PermissionDeniedError,
    SessionInvalidError,
    UserDatabaseError,
    UserSession,
    describe_password_policy,
)
from os_admin.bash_console import execute_custom_bash
from os_admin.browser_sandbox import (
    BrowserSecurityError,
    fetch_web_preview,
    launch_external_browser,
)
from os_admin.config import (
    AUDIT_LOG_FILE,
    BACKUPS_DIR,
    CPU_THRESHOLD_PERCENT,
    DISK_THRESHOLD_PERCENT,
    MAX_RETAINED_BACKUPS,
    MEMORY_THRESHOLD_PERCENT,
    QUARANTINE_DIR,
    REPORTS_DIR,
    TEST_ENV_DIR,
    USER_WORKSPACE_DIR,
    ensure_runtime_directories,
    get_host_summary,
)
from os_admin.file_manager import FileAccessError, WorkspaceFileManager
from os_admin.health_service import SystemAdminService
from os_admin.incident_response import IncidentResponseEngine
from os_admin.network_auth import NetworkAuthError, NetworkAuthManager
from os_admin.performance_profiler import PerformanceProfiler
from os_admin.script_runner import (
    AuditVerificationResult,
    audit_sealing_enabled,
    enable_audit_sealing,
    log_audit_event,
    verify_audit_log_integrity,
)
from os_admin.time_manager import (
    SystemTimeDetails,
    TimeConfigError,
    TimeManager,
    format_live_clock_badge,
)
from os_admin.ui import (
    UserCancelledInput,
    pause_for_enter,
    print_banner,
    print_error,
    print_info,
    print_section,
    print_success,
    print_table,
    print_warning,
    prompt_password,
    prompt_text,
    prompt_yes_no,
)

AUDIT_SEAL_KEY_ENV = "OS_ADMIN_AUDIT_SEAL_KEY"

# Command-line flags that run an operation and exit. Every one of them needs an
# authenticated Administrator or a matching automation token.
CLI_ACTIONS = (
    "setup-test-env",
    "audit-permissions",
    "monitor-resources",
    "backup-now",
    "security-scan",
    "full-compliance",
    "benchmark",
    "verify-audit-log",
    "schedule-preview",
    "incident-response",
    "network-auth-audit",
    "time-status",
)


class OSAdminCLIApp:
    """Main interactive Command-Prompt controller."""

    def __init__(self) -> None:
        ensure_runtime_directories()
        self.auth = AuthManager()
        self.files = WorkspaceFileManager()
        self.admin_service = SystemAdminService()
        self.incident_engine = IncidentResponseEngine()
        self.net_auth = NetworkAuthManager()
        self.profiler = PerformanceProfiler()
        self.time_manager = TimeManager()
        self._session: Optional[UserSession] = None
        self.auth.add_account_listener(self._revoke_access_for_account)

    @property
    def session(self) -> Optional[UserSession]:
        """
        The logged-in user, re-read from the user database on every access.
        A role change, disablement or deletion made from another terminal
        therefore applies at this user's very next permission check, even in
        the middle of a submenu. Raises SessionInvalidError once the account
        is gone or disabled.
        """
        if self._session is not None:
            self._session = self.auth.refresh_session(self._session)
        return self._session

    @session.setter
    def session(self, value: Optional[UserSession]) -> None:
        self._session = value

    def _revoke_access_for_account(self, event: str, username: str, actor: UserSession) -> None:
        """
        Drop access that outlives an account change: network tokens carry the
        role they were issued with, and folder grants are keyed by username, so
        a deleted name must not hand its grants to a future account.
        """
        self.net_auth.revoke_user_tokens(actor, username)
        if event == EVENT_DELETED:
            self.files.revoke_user_access(actor, username)

    # ------------------------------------------------------------------
    # Authentication Loop
    # ------------------------------------------------------------------
    def login_flow(self) -> bool:
        """
        Authenticate a user at the Linux terminal.
        Returns True when authenticated, False if user chooses to exit.
        """
        print_banner(
            "LINUX & RASPBERRY PI OS ADMINISTRATION SUITE",
            f"Host: {get_host_summary()} | Time: {format_live_clock_badge()}",
        )
        print_info(
            f"First-time bootstrap login: username='{DEFAULT_ADMIN_USERNAME}' "
            f"(update password or create your own admin account in User Management)."
        )
        print_info("Type 'exit' or press Ctrl+C at the username prompt to quit.\n")

        for attempt in range(1, 6):
            try:
                uname = prompt_text("Username")
                if uname.lower() in ("exit", "quit", "q"):
                    return False
                pwd = prompt_password("Password")
                self.session = self.auth.authenticate(uname, pwd)
                print_success(
                    f"Authenticated as '{self.session.username}' [Mode: {self.session.role.upper()}]"
                )
                print_info(f"Last login: {self.session.last_login_at or 'never'}")
                if self.session.failed_since_last_login:
                    print_warning(
                        f"{self.session.failed_since_last_login} failed login attempt(s) "
                        "since your last successful login."
                    )
                if self.session.must_change_password and not self._force_password_change(pwd):
                    self.session = None
                    return False
                return True
            except (AccountLockedError, AccountDisabledError) as exc:
                print_error(str(exc))
                return False
            except AuthError as exc:
                remaining = 5 - attempt
                print_error(f"{exc} ({remaining} attempt(s) remaining)")
            except UserCancelledInput:
                print_info("Login cancelled.")
                return False

        print_error("Maximum failed login attempts reached. Exiting for security.")
        return False

    def _force_password_change(self, current_password: str) -> bool:
        """
        Require a new password before the session may continue (like `chage -d 0`).
        Returns False if the user cancels or the account can no longer be updated.
        """
        assert self.session is not None
        print_warning(f"{self.session.password_change_reason} Choose a new password to continue.")
        print_info(f"Password policy: {describe_password_policy()}.")
        while True:
            try:
                new_pwd = prompt_password("New password", confirm=True)
                self.auth.change_password(self.session, current_password, new_pwd)
            except UserCancelledInput:
                print_info("Password change cancelled. Logging out.")
                return False
            except (AccountLockedError, SessionInvalidError, UserDatabaseError) as exc:
                print_error(str(exc))
                return False
            except AuthError as exc:
                print_error(str(exc))
                continue
            print_success("Password updated.")
            return True

    # ------------------------------------------------------------------
    # Top-Level Role-Aware Event Loop
    # ------------------------------------------------------------------
    def run_interactive(self) -> None:
        """Primary interactive loop supporting user switching and clean exit."""
        while True:
            try:
                if self.session is None and not self.login_flow():
                    print_info("Session closed. Goodbye.")
                    return

                assert self.session is not None
                if self.session.is_restricted:
                    keep_running = self._menu_restricted_user()
                else:
                    keep_running = self._menu_standard_or_admin()
                if not keep_running:
                    print_info("Exiting Linux OS Administration Suite. Goodbye.")
                    return
            except UserCancelledInput:
                print_warning("Operation cancelled — returning to menu.")
            except SessionInvalidError as exc:
                print_error(str(exc))
                self.session = None
            except UserDatabaseError as exc:
                print_error(str(exc))
                return
            except PermissionDeniedError as exc:
                print_error(str(exc))
                pause_for_enter()
            except Exception as exc:  # Defensive catch-all so CLI never crashes unexpectedly
                print_error(f"Unexpected runtime error handled safely: {exc}")
                pause_for_enter()

    # ------------------------------------------------------------------
    # Restricted (Browse-Only) Kiosk Menu
    # ------------------------------------------------------------------
    def _menu_restricted_user(self) -> bool:
        """
        Menu shown when logged in as a 'restricted' user:
        Strictly prohibits all local computer file/directory/Bash access and
        permits ONLY external website browsing.
        """
        assert self.session is not None
        print_banner(
            f"RESTRICTED BROWSE-ONLY MODE | User: {self.session.username}",
            "Security Policy: Local computer files & Bash commands are disabled.",
        )
        print("  [1] Browse Website in Terminal (Safe HTTP/HTTPS Reader)")
        print("  [2] Launch External Web Browser (Chromium / Firefox / Lynx)")
        print("  [3] Change My Password")
        print("  [S] Switch User / Log Out")
        print("  [0] Exit Application")

        choice = prompt_text("Select option").lower()
        if choice == "1":
            self._action_web_preview()
            pause_for_enter()
        elif choice == "2":
            self._action_launch_browser()
            pause_for_enter()
        elif choice == "3":
            self._action_change_own_password()
            pause_for_enter()
        elif choice == "s":
            print_info(f"Logging out '{self.session.username}'...")
            self.session = None
        elif choice == "0":
            return False
        else:
            print_warning("Invalid option. Restricted accounts may only use web browsing options.")
        return True

    # ------------------------------------------------------------------
    # Administrator & Standard User Main Menu
    # ------------------------------------------------------------------
    def _menu_standard_or_admin(self) -> bool:
        assert self.session is not None
        role_badge = self.session.role.upper()
        print_banner(
            f"OS ADMINISTRATION CONTROL PANEL | User: {self.session.username} [{role_badge}]",
            f"Clock: {format_live_clock_badge()} | "
            f"Thresholds: CPU>{CPU_THRESHOLD_PERCENT}% MEM>{MEMORY_THRESHOLD_PERCENT}% DISK>{DISK_THRESHOLD_PERCENT}%",
        )

        if self.session.is_admin:
            print("  --- Core Assessment Automation Scripts ---")
            print("  [1] Initialise / Reset Departmental Test Environment (setup_test_env.sh)")
            print("  [2] Permission Auditor & DAC Remediation (permission_auditor.sh)")
            print("  [3] Process, Resource, 'top' & Live 'htop' Monitor + Process Kill (resource_monitor.sh)")
            print("  [4] Backup, 3-Slot Rotation, SHA-256 Verify & Restore (backup_manager.sh)")
            print("")
            print("  --- Extended Security, Workspace & User Modules ---")
            print("  [5] Virus, Malware, Spyware & Vulnerable Port Scanner + Quarantine/Repair")
            print("  [6] File & Folder Manager (Vault Encryption, Passwords & Read/Write/Edit DAC)")
            print("  [7] User & Role Manager (Admin / Standard / Restricted + Lockout & OS Provisioner)")
            print("  [8] Custom Bash Command Console (Guarded Subprocess Runner)")
            print("  [9] Web Browser, Reports & Hash-Chained Audit Verifier")
            print("  [10] System Date, Time, Timezone & NTP Clock Manager (timedatectl)")
            print("")
            print("  --- Advanced Automation, Network Auth & Empirical Benchmarking ---")
            print("  [N] Network Authentication, SSH Hardening, CIDR Gate & Token Report")
            print("  [A] Unified Compliance Pipeline, Cron Scheduler & Continuous Watchdog")
            print("  [B] Algorithmic Performance Profiler (PBKDF2 / SHA-256 / O(N) VFS Scan)")
        else:
            # Standard departmental user view
            print("  [3] View System Resource, 'top' & Live 'htop' Health Monitor (Read-Only)")
            print("  [5] Run Virus, Malware, Spyware & Vulnerable Port Scan")
            print("  [6] Workspace File & Folder Manager (Subject to Admin DAC & Folder Passwords)")
            if self.session.can_run_custom_bash():
                print("  [8] Custom Bash Command Console")
            print("  [9] Web Browser & Change Password")
            print("  [10] View System Date, Time, Timezone & NTP Clock Details (Read-Only)")

        print("  [S] Switch User / Log Out")
        print("  [0] Exit Suite")

        choice = prompt_text("Select menu option").lower()

        if choice == "1":
            self._submenu_test_environment()
        elif choice == "2":
            self._submenu_permission_auditor()
        elif choice == "3":
            self._submenu_resource_monitor()
        elif choice == "4":
            self._submenu_backup_manager()
        elif choice == "5":
            self._submenu_security_scanner()
        elif choice == "6":
            self._submenu_file_manager()
        elif choice == "7":
            self._submenu_user_manager()
        elif choice == "8":
            self._submenu_bash_console()
        elif choice == "9":
            self._submenu_browser_and_reports()
        elif choice == "10":
            self._submenu_time_and_timezone()
        elif choice == "n" and self.session.is_admin:
            self._submenu_network_authentication()
        elif choice == "a" and self.session.is_admin:
            self._submenu_automation_and_compliance()
        elif choice == "b" and self.session.is_admin:
            self._submenu_performance_profiler()
        elif choice == "s":
            print_info(f"Logged out '{self.session.username}'.")
            self.session = None
        elif choice == "0":
            return False
        else:
            print_warning(f"Unrecognised menu selection: '{choice}'.")

        return True

    # ------------------------------------------------------------------
    # Submenu 1: Test Environment Builder
    # ------------------------------------------------------------------
    def _submenu_test_environment(self) -> None:
        assert self.session is not None
        AuthManager.require_admin(self.session)
        print_section("Departmental Test Environment Setup")
        target_str = prompt_text("Target test directory", default=str(TEST_ENV_DIR))
        result = self.admin_service.setup_test_environment(
            self.session,
            target_dir=Path(target_str),
            stream=True,
        )
        if not result.succeeded:
            print_error(result.error_message or f"Script exited with code {result.return_code}")
        pause_for_enter()

    # ------------------------------------------------------------------
    # Submenu 2: DAC Permission Auditor
    # ------------------------------------------------------------------
    def _submenu_permission_auditor(self) -> None:
        assert self.session is not None
        AuthManager.require_admin(self.session)
        print_section("Discretionary Access Control (DAC) Permission Auditor")
        target_str = prompt_text("Directory tree to audit", default=str(TEST_ENV_DIR))
        auto_fix = prompt_yes_no(
            "Automatically remediate weak permissions (world-writable, SUID/SGID, keys)?",
            default=False,
        )
        result = self.admin_service.run_permission_audit(
            self.session,
            target_dir=Path(target_str),
            remediate=auto_fix,
            stream=True,
        )
        if not result.succeeded:
            print_error(result.error_message or f"Audit exited with code {result.return_code}")
        pause_for_enter()

    # ------------------------------------------------------------------
    # Submenu 3: Process, Resource, 'top' & Live 'htop' Monitor
    # ------------------------------------------------------------------
    def _submenu_resource_monitor(self) -> None:
        assert self.session is not None
        while True:
            print_section("Process, Resource, 'top' & Live 'htop' Health Monitor")
            print_info(
                f"Scenario Thresholds: CPU > {CPU_THRESHOLD_PERCENT}% | "
                f"Memory > {MEMORY_THRESHOLD_PERCENT}% | Disk > {DISK_THRESHOLD_PERCENT}%"
            )
            print("  [1] Run Threshold Resource & 'top' Health Snapshot Report (resource_monitor.sh)")
            print("  [2] Launch Live Interactive 'htop' Viewer (Real-Time CPU, Memory & Swap Bars)")
            print("  [3] Launch Live 'htop' Sorted by Memory Usage (%MEM)")
            print("  [4] Show Instant Live Memory, Swap, Buffers/Cache & Top RAM Processes Table")
            if self.session.is_admin:
                print("  [5] Terminate High-Resource Process by PID (Guarded SIGTERM / SIGKILL)")
            print("  [0] Back to Main Menu")

            sub = prompt_text("Resource monitor option").strip()
            if sub == "0":
                return

            if sub == "1":
                result = self.admin_service.run_resource_monitor(self.session, stream=True)
                if not result.succeeded:
                    print_error(result.error_message or f"Monitor exited with code {result.return_code}")

                ps_snap = self.admin_service.collect_psutil_snapshot(self.session)
                if ps_snap.available:
                    freq_str = f" | Freq={ps_snap.cpu_freq_mhz} MHz" if ps_snap.cpu_freq_mhz else ""
                    print_info(
                        f"[psutil Cross-Check] CPU={ps_snap.cpu_percent}% | "
                        f"MEM={ps_snap.memory_percent}% ({ps_snap.memory_used_mb}/{ps_snap.memory_total_mb} MB) | "
                        f"DISK={ps_snap.disk_percent}% | Procs={ps_snap.process_count}{freq_str}"
                    )
                pause_for_enter()
            elif sub in ("2", "3"):
                ro_note = " [Read-Only Mode]" if not self.session.is_admin else ""
                print_info(
                    f"Opening live 'htop'{ro_note} — press 'q' or F10 inside htop to return to this menu..."
                )
                msg = self.admin_service.launch_live_htop(
                    self.session,
                    sort_by_memory=(sub == "3"),
                )
                print_info(msg)
            elif sub == "4":
                mem = self.admin_service.get_live_memory_breakdown(self.session)
                mem_flag = (
                    "ALERT (> Threshold)"
                    if mem.used_percent > MEMORY_THRESHOLD_PERCENT
                    else "HEALTHY"
                )
                print_section("Live Kernel Memory, Swap & Load Breakdown (/proc/meminfo)")
                print_table(
                    ["Metric", "Current Value"],
                    [
                        ("RAM Utilisation", f"{mem.used_percent}% ({mem.used_mb} MB / {mem.total_mb} MB) [{mem_flag}]"),
                        ("Available RAM", f"{mem.available_mb} MB (Free: {mem.free_mb} MB)"),
                        ("Kernel Buffers / Page Cache", f"Buffers={mem.buffers_mb} MB | Cached={mem.cached_mb} MB"),
                        ("Swap Space Usage", f"{mem.swap_percent}% ({mem.swap_used_mb} MB / {mem.swap_total_mb} MB)"),
                        ("Kernel Load Average", mem.load_avg),
                    ],
                )
                if mem.top_memory_processes:
                    print_section("Top Live Memory-Consuming Processes")
                    print_table(
                        ["PID", "User", "%MEM", "%CPU", "RSS", "Command"],
                        mem.top_memory_processes,
                    )
                pause_for_enter()
            elif sub == "5" and self.session.is_admin:
                pid_raw = prompt_text("Enter numeric PID to terminate")
                if not pid_raw.isdigit():
                    print_error(f"Invalid PID '{pid_raw}': must be a positive integer.")
                else:
                    force = prompt_yes_no(
                        "Escalate to SIGKILL (-9) if SIGTERM (-15) does not stop it?",
                        default=False,
                    )
                    self.admin_service.run_resource_monitor(
                        self.session,
                        kill_pid=int(pid_raw),
                        force_kill=force,
                        stream=True,
                    )
                pause_for_enter()
            else:
                print_warning("Invalid resource monitor option.")

    # ------------------------------------------------------------------
    # Submenu 4: Backup & SHA-256 Integrity Manager
    # ------------------------------------------------------------------
    def _submenu_backup_manager(self) -> None:
        assert self.session is not None
        AuthManager.require_admin(self.session)
        while True:
            print_section(
                f"Backup & SHA-256 Integrity Verification (Retains {MAX_RETAINED_BACKUPS} Most Recent)"
            )
            print("  [1] Create New Backup Snapshot + SHA-256 Manifest")
            print("  [2] List Retained Backups")
            print("  [3] Verify Backup Archive Integrity against SHA-256 Manifest")
            print("  [4] Detect Drift/Corruption in Live Folder vs Backup Manifest")
            print("  [5] Restore Data from Backup (with Pre- & Post-Restore Hash Check)")
            print("  [0] Back to Main Menu")

            sub = prompt_text("Backup option").strip()
            if sub == "0":
                return
            elif sub == "1":
                src = Path(prompt_text("Source directory to back up", default=str(TEST_ENV_DIR)))
                self.admin_service.create_backup(self.session, source_dir=src, stream=True)
            elif sub == "2":
                self.admin_service.list_backups(self.session, stream=True)
            elif sub == "3":
                bid = prompt_text("Backup ID to verify (or 'latest')", default="latest")
                res = self.admin_service.verify_backup(self.session, backup_id=bid, stream=True)
                if res.return_code != 0:
                    print_warning("Integrity verification flagged modified or missing files!")
            elif sub == "4":
                bid = prompt_text("Reference Backup ID (or 'latest')", default="latest")
                live = Path(prompt_text("Live folder to compare", default=str(TEST_ENV_DIR)))
                res = self.admin_service.verify_backup(
                    self.session,
                    backup_id=bid,
                    check_live_dir=live,
                    stream=True,
                )
                if res.return_code != 0:
                    print_warning("Live directory differs from backup SHA-256 manifest!")
            elif sub == "5":
                bid = prompt_text("Backup ID to restore from (or 'latest')", default="latest")
                dest = Path(prompt_text("Destination directory for restore", default=str(TEST_ENV_DIR)))
                res = self.admin_service.restore_backup(
                    self.session,
                    dest_dir=dest,
                    backup_id=bid,
                    stream=True,
                )
                if res.return_code == 0:
                    print_success("Data restored and SHA-256 hashes verified successfully.")
                else:
                    print_error("Restore aborted or failed integrity check.")
            else:
                print_warning("Invalid backup option.")
            pause_for_enter()

    # ------------------------------------------------------------------
    # Submenu 5: Virus, Malware, Spyware & Vulnerable Port Scanner + Quarantine
    # ------------------------------------------------------------------
    def _submenu_security_scanner(self) -> None:
        assert self.session is not None
        while True:
            print_section("Virus, Malware, Spyware & Vulnerable Port Incident Center")
            print("  [1] Scan for Virus/Malware/Spyware & Vulnerable Ports (Prompts Safety Procedures)")
            print("  [2] Show All Currently Exposed / Vulnerable Network Ports")
            if self.session.is_admin:
                print("  [3] Run Safety Procedures Immediately (Quarantine + Repair Files/Ports + Report)")
                print(f"  [4] Inspect Quarantine Vault ({QUARANTINE_DIR})")
            print("  [0] Back to Main Menu")

            sub = prompt_text("Security option").strip()
            if sub == "0":
                return

            if sub == "1":
                target = Path(
                    prompt_text("Directory to scan for virus/malware/spyware", default=str(TEST_ENV_DIR))
                )
                clam = prompt_yes_no("Run ClamAV signature scan as well (if installed on Ubuntu/Pi)?", default=False)
                assessment = self.incident_engine.scan_threats_and_ports(
                    self.session,
                    target_dir=target,
                    report_dir=REPORTS_DIR,
                    use_clamav=clam,
                    stream_bash_report=True,
                )

                if assessment.file_threats:
                    print_section("Detected Virus / Malware / Spyware Files")
                    print_table(
                        ["Category", "Severity", "Relative Path", "Reason"],
                        [
                            (f.category, f.severity, f.relative_path, f.reason)
                            for f in assessment.file_threats
                        ],
                    )

                if assessment.vulnerable_ports:
                    print_section("Detected Vulnerable / Backdoor Listening Ports")
                    print_table(
                        ["Proto:Port", "Service", "Severity", "Bind", "PID / Process", "Remediation"],
                        [
                            (
                                f"{p.protocol}:{p.port}",
                                p.service_label,
                                p.severity,
                                p.bind_address,
                                f"{p.pid or 'N/A'} ({p.process_name})",
                                p.advice,
                            )
                            for p in assessment.vulnerable_ports
                        ],
                    )

                if assessment.has_threats:
                    print_warning(
                        f"ALERT: Detected {len(assessment.file_threats)} file threat(s) and "
                        f"{len(assessment.vulnerable_ports)} vulnerable port(s)!"
                    )
                    if self.session.is_admin:
                        if prompt_yes_no(
                            "Run Automated Safety Procedures now (Move to quarantine/, repair files/ports & save report)?",
                            default=True,
                        ):
                            rep = self.incident_engine.execute_safety_procedures(
                                self.session,
                                target_dir=target,
                                quarantine_root=QUARANTINE_DIR,
                                backup_root=BACKUPS_DIR,
                                report_dir=REPORTS_DIR,
                                assessment=assessment,
                            )
                            print_table(
                                ["Target", "Category", "Action / Repair Status", "Details"],
                                [
                                    (a.target, a.category, a.repair_status, a.detail)
                                    for a in rep.actions
                                ],
                            )
                            if rep.quarantine_dir:
                                print_info(f"Quarantine Vault: {rep.quarantine_dir}")
                            print_success(f"Incident Response Report saved: {rep.report_txt_path}")
                    else:
                        print_warning(
                            "Log in as an Administrator to execute Quarantine & File/Port Repair procedures."
                        )
                else:
                    print_success("System Clean: Zero virus/malware/spyware indicators or vulnerable ports found.")
                pause_for_enter()

            elif sub == "2":
                assessment = self.incident_engine.scan_threats_and_ports(
                    self.session,
                    target_dir=TEST_ENV_DIR,
                    report_dir=REPORTS_DIR,
                    stream_bash_report=False,
                )
                print_section("Vulnerable & Exposed Network Port Audit")
                if not assessment.vulnerable_ports:
                    print_success("No vulnerable, unencrypted, or backdoor ports currently listening.")
                else:
                    print_table(
                        ["Proto:Port", "Service", "Severity", "Bind", "PID / Process", "Remediation"],
                        [
                            (
                                f"{p.protocol}:{p.port}",
                                p.service_label,
                                p.severity,
                                p.bind_address,
                                f"{p.pid or 'N/A'} ({p.process_name})",
                                p.advice,
                            )
                            for p in assessment.vulnerable_ports
                        ],
                    )
                pause_for_enter()

            elif sub == "3" and self.session.is_admin:
                target = Path(prompt_text("Target directory to protect & repair", default=str(TEST_ENV_DIR)))
                rep = self.incident_engine.execute_safety_procedures(
                    self.session,
                    target_dir=target,
                    quarantine_root=QUARANTINE_DIR,
                    backup_root=BACKUPS_DIR,
                    report_dir=REPORTS_DIR,
                )
                print(rep.report_txt_path.read_text(encoding="utf-8"))
                pause_for_enter()

            elif sub == "4" and self.session.is_admin:
                incidents = self.incident_engine.list_quarantined_incidents(
                    self.session, quarantine_root=QUARANTINE_DIR
                )
                if not incidents:
                    print_info("Quarantine vault is currently empty.")
                else:
                    rows = []
                    for inc in incidents:
                        for item in inc.get("items", []):
                            rows.append(
                                (
                                    inc.get("incident_id", "N/A"),
                                    item.get("category", "N/A"),
                                    item.get("relative_path", "N/A"),
                                    item.get("repair_status", "N/A"),
                                    item.get("infected_sha256", "")[:16] + "...",
                                )
                            )
                    print_table(
                        ["Incident ID", "Type", "Original File", "Repair Outcome", "SHA-256"],
                        rows,
                    )
                pause_for_enter()
            else:
                print_warning("Invalid security option.")

    # ------------------------------------------------------------------
    # Submenu 6: File & Directory Manager (Passwords + Read/Write/Edit DAC)
    # ------------------------------------------------------------------
    def _prompt_dir_password_if_needed(self, rel_path: str) -> Optional[str]:
        """Ask for the folder password only if the target folder is password-protected."""
        if self.files.requires_directory_password(rel_path):
            print_info("Target folder is password-protected.")
            return prompt_password("Enter Folder Password")
        return None

    def _submenu_file_manager(self) -> None:
        assert self.session is not None
        while True:
            print_section(f"Managed Workspace File & Folder Manager ({USER_WORKSPACE_DIR})")
            print("  [1] List Folder Contents")
            print("  [2] Create New Folder (Checks Duplicate + Optional Password Protection)")
            print("  [3] Create New File (Checks if File Already Exists)")
            print("  [4] Read File Contents   [Requires: 'read', 'write', or 'edit']")
            print("  [5] Append to File       [Requires: 'write' or 'edit']")
            print("  [6] Edit/Overwrite File  [Requires: 'edit']")
            print("  [7] Delete File          [Requires: 'edit']")
            print("  [E] Encrypt File at Rest (OSVAULT-1.0 Encrypt-then-MAC) [Requires: 'edit']")
            print("  [D] Decrypt File at Rest (OSVAULT-1.0)                  [Requires: 'edit']")
            print("  [I] Inspect File SHA-256 Checksum & DAC Metadata        [Requires: 'read']")
            if self.session.is_admin:
                print("  [8] [Admin] Grant/Revoke User Folder Access ('none' | 'read' | 'write' | 'edit')")
                print("  [9] [Admin] Set or Remove Folder Password Protection")
                print("  [P] [Admin] View All Directory Access Policies")
            print("  [0] Back to Main Menu")

            sub = prompt_text("Workspace option").lower()
            if sub == "0":
                return
            try:
                if sub == "1":
                    rel = prompt_text("Folder path (relative to workspace)", default=".")
                    pwd = self._prompt_dir_password_if_needed(rel)
                    items = self.files.list_directory(self.session, rel, dir_password=pwd)
                    rows = [
                        (
                            i["name"],
                            i["type"],
                            str(i["size_bytes"]),
                            i["octal_mode"],
                            "YES (Locked)" if i["password_protected"] else "No",
                            "OSVAULT-1.0" if i.get("encrypted") else "-",
                        )
                        for i in items
                    ]
                    print_table(["Name", "Type", "Bytes", "Mode", "Password Protected", "Vault Cipher"], rows)

                elif sub == "2":
                    rel = prompt_text("New folder path (e.g. 'Engineering' or 'HR/Confidential')")
                    parent_rel = str(Path(rel).parent) if str(Path(rel).parent) != "" else "."
                    parent_pwd = self._prompt_dir_password_if_needed(parent_rel)
                    protect = prompt_yes_no("Password-protect this folder?", default=False)
                    folder_pwd = prompt_password("Set Folder Password", confirm=True) if protect else None
                    outcome = self.files.create_directory(
                        self.session,
                        rel,
                        password=folder_pwd,
                        parent_dir_password=parent_pwd,
                    )
                    if outcome.already_exists:
                        print_warning(outcome.message)
                    elif outcome.success:
                        print_success(outcome.message)

                elif sub == "3":
                    rel = prompt_text("New file path (e.g. 'Engineering/notes.txt')")
                    parent_rel = str(Path(rel).parent)
                    pwd = self._prompt_dir_password_if_needed(parent_rel)
                    content = prompt_text("Initial text content (optional)", default="", allow_empty=True)
                    outcome = self.files.create_file(
                        self.session,
                        rel,
                        initial_content=(content + "\n" if content else ""),
                        dir_password=pwd,
                    )
                    if outcome.already_exists:
                        print_warning(outcome.message)
                    elif outcome.success:
                        print_success(outcome.message)

                elif sub == "4":
                    rel = prompt_text("File path to read")
                    pwd = self._prompt_dir_password_if_needed(rel)
                    data = self.files.read_file(self.session, rel, dir_password=pwd)
                    print_section(f"Contents of {rel}")
                    print(data if data else "(empty file)")

                elif sub == "5":
                    rel = prompt_text("File path to append to")
                    pwd = self._prompt_dir_password_if_needed(rel)
                    line = prompt_text("Line to append")
                    outcome = self.files.append_to_file(
                        self.session, rel, line + "\n", dir_password=pwd
                    )
                    print_success(outcome.message)

                elif sub == "6":
                    rel = prompt_text("File path to edit/overwrite")
                    pwd = self._prompt_dir_password_if_needed(rel)
                    new_text = prompt_text("New file content", allow_empty=True)
                    outcome = self.files.edit_file(
                        self.session,
                        rel,
                        new_text + ("\n" if new_text else ""),
                        dir_password=pwd,
                    )
                    print_success(outcome.message)

                elif sub == "7":
                    rel = prompt_text("File path to delete")
                    pwd = self._prompt_dir_password_if_needed(rel)
                    if prompt_yes_no(f"Confirm permanent deletion of '{rel}'?", default=False):
                        outcome = self.files.delete_file(self.session, rel, dir_password=pwd)
                        print_success(outcome.message)

                elif sub == "8" and self.session.is_admin:
                    rel = prompt_text("Target folder path (relative to workspace)")
                    uname = prompt_text("Username to grant/update")
                    if not self.auth.user_exists(uname):
                        print_warning(
                            f"Note: User '{uname}' is not registered yet; policy will still be pre-staged."
                        )
                    mode = prompt_text(
                        "Access mode ('none' | 'read' | 'write' | 'edit')",
                        default="read",
                    ).lower()
                    apply_os = prompt_yes_no(
                        "Also apply POSIX setfacl rule at OS level if account exists?",
                        default=False,
                    )
                    msg = self.files.grant_directory_access(
                        self.session,
                        rel,
                        uname,
                        mode,
                        apply_os_acl=apply_os,
                    )
                    print_success(msg)

                elif sub == "9" and self.session.is_admin:
                    rel = prompt_text("Target folder path")
                    enable = prompt_yes_no("Enable/update password protection? ('n' removes password)", default=True)
                    new_pwd = prompt_password("New Folder Password", confirm=True) if enable else None
                    msg = self.files.set_directory_password(self.session, rel, new_pwd)
                    print_success(msg)

                elif sub == "e":
                    rel = prompt_text("File path to encrypt at rest")
                    pwd = self._prompt_dir_password_if_needed(rel)
                    enc_pwd = prompt_password("Set File Encryption Password (min 6 chars)", confirm=True)
                    outcome = self.files.encrypt_file(
                        self.session, rel, enc_pwd, dir_password=pwd
                    )
                    if outcome.success:
                        print_success(outcome.message)
                    else:
                        print_warning(outcome.message)

                elif sub == "d":
                    rel = prompt_text("Encrypted file path to decrypt")
                    pwd = self._prompt_dir_password_if_needed(rel)
                    dec_pwd = prompt_password("Enter File Encryption Password")
                    outcome = self.files.decrypt_file(
                        self.session, rel, dec_pwd, dir_password=pwd
                    )
                    print_success(outcome.message)

                elif sub == "i":
                    rel = prompt_text("File path to inspect")
                    pwd = self._prompt_dir_password_if_needed(rel)
                    meta = self.files.inspect_file_integrity(self.session, rel, dir_password=pwd)
                    print_table(
                        ["Property", "Value"],
                        [
                            ("Relative Path", meta["path"]),
                            ("Size (Bytes)", str(meta["size_bytes"])),
                            ("SHA-256 Digest", meta["sha256"]),
                            ("POSIX Octal Mode", meta["octal_mode"]),
                            ("Encrypted at Rest", "YES (OSVAULT-1.0)" if meta["encrypted_at_rest"] else "No"),
                            ("Governing Policy", meta["governing_policy"]),
                            ("Effective Access", meta["effective_access"]),
                        ],
                    )

                elif sub == "p" and self.session.is_admin:
                    pols = self.files.list_policies(self.session)
                    rows = [
                        (
                            p["directory"],
                            p["owner"],
                            "YES" if p["password_protected"] else "No",
                            p["default_access"],
                            ", ".join(f"{u}:{m}" for u, m in p["permissions"].items()) or "-",
                        )
                        for p in pols
                    ]
                    print_table(["Directory", "Owner", "Password", "Default", "User Grants"], rows)

                else:
                    print_warning("Invalid selection.")
            except (FileAccessError, PermissionDeniedError) as exc:
                print_error(str(exc))

    # ------------------------------------------------------------------
    # Submenu 7: Administrator User & Role Manager
    # ------------------------------------------------------------------
    def _submenu_user_manager(self) -> None:
        assert self.session is not None
        while True:
            # Re-checked every pass: an administrator who demotes their own
            # account here must lose this menu immediately
            AuthManager.require_admin(self.session)
            print_section("User & Access Mode Administration")
            print("  [1] List Registered Users, Modes, Lockout & Last Login")
            print("  [2] Create New User ('admin' | 'standard' | 'restricted' Browse-Only)")
            print("  [3] Change User Mode / Bash Permission")
            print("  [4] Reset User Password (Temporary; User Must Change at Next Login)")
            print("  [5] Delete User Account")
            print("  [6] Run Linux OS Account Isolation Provisioner (rbash / setfacl)")
            print("  [7] Unlock Locked-Out User Account (Clear Brute-Force Lock)")
            print("  [8] Disable / Re-Enable User Account (Keeps Role, Password & Grants)")
            print("  [9] Unattended Automation Token for Cron / Command-Line Flags")
            print("  [0] Back to Main Menu")

            sub = prompt_text("User admin option").strip()
            if sub == "0":
                return
            try:
                if sub == "1":
                    users = self.auth.list_users()
                    rows = [
                        (
                            u["username"],
                            u["role"].upper(),
                            "Yes" if u["allow_custom_bash"] else "No",
                            "Web-Only (No Files)" if u["role"] == "restricted" else "Workspace DAC",
                            self._describe_auth_status(u),
                            u["last_login_at"],
                            u["created_at"],
                        )
                        for u in users
                    ]
                    print_table(
                        [
                            "Username",
                            "Mode",
                            "Bash Allowed",
                            "File Access Policy",
                            "Auth Status",
                            "Last Login",
                            "Created",
                        ],
                        rows,
                    )

                elif sub == "2":
                    uname = prompt_text("New username (lowercase, e.g. 'guest_web' or 'alice')")
                    role = prompt_text(
                        "Select user mode ('restricted' = web-only, 'standard' = folder DAC, 'admin' = full)",
                        default="restricted",
                    ).lower()
                    print_info(f"Password policy: {describe_password_policy()}.")
                    pwd = prompt_password(f"Password for '{uname}'", confirm=True)
                    allow_bash = False
                    if role == "standard":
                        allow_bash = prompt_yes_no("Allow this standard user to run custom Bash commands?", default=False)
                    must_change = prompt_yes_no(
                        "Require the user to choose their own password at first login?", default=True
                    )
                    self.auth.create_user(
                        self.session,
                        username=uname,
                        password=pwd,
                        role=role,
                        allow_custom_bash=allow_bash,
                        must_change_password=must_change,
                    )
                    print_success(f"User '{uname}' created in '{role}' mode.")
                    if role == "restricted":
                        print_info(
                            "Restricted mode active: this user can ONLY browse websites and cannot access local files."
                        )

                elif sub == "3":
                    uname = prompt_text("Target username to modify")
                    new_role = prompt_text("New mode ('admin' | 'standard' | 'restricted')").lower()
                    allow_bash = None
                    if new_role == "standard":
                        allow_bash = prompt_yes_no("Permit custom Bash commands?", default=False)
                    self.auth.update_user_mode(
                        self.session,
                        target_username=uname,
                        new_role=new_role,
                        allow_custom_bash=allow_bash,
                    )
                    print_success(f"Updated '{uname}' to mode '{new_role}'.")

                elif sub == "4":
                    uname = prompt_text("Username for password reset")
                    print_info(f"Password policy: {describe_password_policy()}.")
                    new_pwd = prompt_password("New password", confirm=True)
                    self.auth.reset_password(self.session, uname, new_pwd)
                    print_success(f"Password updated for '{uname}'.")
                    if uname.strip().lower() != self.session.username:
                        print_info(f"'{uname}' must choose a new password at next login.")

                elif sub == "5":
                    uname = prompt_text("Username to delete")
                    if prompt_yes_no(f"Delete user '{uname}' permanently?", default=False):
                        self.auth.delete_user(self.session, uname)
                        print_success(
                            f"Deleted user '{uname}' and revoked its folder grants and network tokens."
                        )

                elif sub == "6":
                    uname = prompt_text("Username to provision on Ubuntu / Raspberry Pi OS")
                    apply_live = prompt_yes_no(
                        "Apply live OS changes (/etc/passwd rbash + setfacl, requires sudo/root)? ('n' runs safe preview)",
                        default=False,
                    )
                    res = self.auth.provision_linux_os_account(
                        self.session,
                        username=uname,
                        apply_os=apply_live,
                    )
                    print(res.stdout)
                    if res.stderr:
                        print_warning(res.stderr.strip())

                elif sub == "7":
                    uname = prompt_text("Username to unlock")
                    self.auth.unlock_user(self.session, uname)
                    print_success(f"Cleared lockout and failed-attempt counters for '{uname}'.")

                elif sub == "8":
                    uname = prompt_text("Username to disable or re-enable")
                    enable = prompt_yes_no(
                        f"Enable login for '{uname}'? ('n' disables the account)", default=False
                    )
                    self.auth.set_account_enabled(self.session, uname, enable)
                    print_success(f"Account '{uname}' is now {'ENABLED' if enable else 'DISABLED'}.")

                elif sub == "9":
                    self._manage_automation_token()
                else:
                    print_warning("Invalid option.")
            except (AuthError, PermissionDeniedError) as exc:
                print_error(str(exc))

    def _manage_automation_token(self) -> None:
        """Enable, re-issue or disable the token that lets cron run command-line flags."""
        assert self.session is not None
        scheduled = ", ".join(f"--{action}" for action in DEFAULT_AUTOMATION_ACTIONS)
        status = self.auth.automation_status()
        if status:
            granted = ", ".join(f"--{action}" for action in status["actions"])
            print_info(f"ENABLED by '{status['issued_by']}' at {status['issued_at']} for: {granted}")
        else:
            print_info("DISABLED: command-line flags run without a login (e.g. from cron) are refused.")

        if prompt_yes_no(f"Issue a new token for the scheduled jobs ({scheduled})?", default=False):
            self.auth.issue_automation_token(self.session)
            print_success(
                f"Unattended automation enabled. Token saved for cron (owner-only) in "
                f"{self.auth.automation_key_file}; any earlier token no longer works."
            )
            print_info(
                "The token stops working if your account is deleted, disabled or demoted. "
                "All other flags still require --user and a password."
            )
        elif status and prompt_yes_no("Disable unattended automation?", default=False):
            self.auth.revoke_automation_token(self.session)
            print_success("Unattended automation disabled; scheduled jobs will now be refused.")

    @staticmethod
    def _describe_auth_status(user: dict) -> str:
        """Condense an account's login state into one table cell."""
        if user["disabled"]:
            return "DISABLED"
        if user["locked"]:
            return "LOCKED"
        if user["must_change_password"]:
            return "PASSWORD CHANGE DUE"
        return f"OK (fails={user['failed_attempts']})"

    # ------------------------------------------------------------------
    # Submenu 8: Custom Bash Command Runner
    # ------------------------------------------------------------------
    def _submenu_bash_console(self) -> None:
        assert self.session is not None
        if not self.session.can_run_custom_bash():
            raise PermissionDeniedError("Your account is not authorised to run custom Bash commands.")

        print_section("Guarded Custom Bash Command Console")
        print_info(
            "Enter any Linux/Raspberry Pi diagnostic or admin command (e.g., 'uname -a', "
            "'lsblk', 'df -h', 'free -m', 'ps aux | head -n 10')."
        )
        print_info("Destructive commands (rm -rf /, mkfs, dd to SD/disk, fork bombs) are blocked.")
        print_info("Type 'back' or 'exit' to return to the main menu.\n")

        while True:
            cmd = prompt_text(f"{self.session.username}@os-admin-bash$", allow_empty=True)
            if cmd.lower() in ("back", "exit", "quit"):
                return
            if not cmd:
                continue

            result = execute_custom_bash(self.session, cmd)
            if result.blocked:
                print_error(result.stderr)
            elif result.timed_out:
                if result.stdout:
                    print(result.stdout)
                print_warning(result.stderr)
            else:
                if result.stdout:
                    print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
                if result.stderr:
                    print_warning(result.stderr.rstrip())
                print_info(
                    f"[Exit Code: {result.return_code} | Duration: {result.duration_sec}s]"
                )

    # ------------------------------------------------------------------
    # Submenu 9 & Shared Actions: Browser + Report Viewer
    # ------------------------------------------------------------------
    def _action_web_preview(self) -> None:
        assert self.session is not None
        url = prompt_text("Enter external website URL (e.g. https://example.com)")
        try:
            res = fetch_web_preview(self.session, url)
            if res.error:
                print_warning(res.error)
            else:
                print_section(f"[{res.status_code}] {res.title}")
                print_info(f"URL: {res.url}")
                print(res.content_snippet)
        except BrowserSecurityError as exc:
            print_error(str(exc))

    def _action_launch_browser(self) -> None:
        assert self.session is not None
        url = prompt_text("Enter external website URL (e.g. https://www.raspberrypi.com)")
        try:
            msg = launch_external_browser(self.session, url)
            print_info(msg)
        except BrowserSecurityError as exc:
            print_error(str(exc))

    def _action_change_own_password(self) -> None:
        assert self.session is not None
        current_pwd = prompt_password("Current password")
        print_info(f"Password policy: {describe_password_policy()}.")
        new_pwd = prompt_password("New password", confirm=True)
        try:
            self.auth.change_password(self.session, current_pwd, new_pwd)
            print_success("Your password has been updated.")
        except AuthError as exc:
            print_error(str(exc))

    def _submenu_browser_and_reports(self) -> None:
        assert self.session is not None
        while True:
            print_section("Web Browser Sandbox & Generated Reports")
            print("  [1] Preview External Website in Terminal")
            print("  [2] Launch Linux Web Browser")
            print("  [3] Change My Password")
            if self.session.is_admin:
                print("  [4] List & Read Generated Timestamped Reports (reports/)")
                print("  [5] View Security & Session Audit Log (last 25 entries)")
                print("  [6] Verify Audit Log Hash Chain & Forward-Secure Seal")
                print("  [7] Enable / Restart Forward-Secure Audit Sealing (Shows Key Once)")
            print("  [0] Back to Main Menu")

            sub = prompt_text("Select option").strip()
            if sub == "0":
                return
            elif sub == "1":
                self._action_web_preview()
            elif sub == "2":
                self._action_launch_browser()
            elif sub == "3":
                self._action_change_own_password()
            elif sub == "4" and self.session.is_admin:
                reports = sorted(REPORTS_DIR.glob("*.txt"), reverse=True)
                if not reports:
                    print_info("No reports generated yet. Run an audit, monitor, or backup first.")
                else:
                    rows = [(str(idx + 1), r.name, f"{r.stat().st_size} B") for idx, r in enumerate(reports[:15])]
                    print_table(["#", "Report File", "Size"], rows)
                    pick = prompt_text("Enter report # to view (or Enter to skip)", default="", allow_empty=True)
                    if pick.isdigit() and 1 <= int(pick) <= len(reports[:15]):
                        chosen = reports[int(pick) - 1]
                        print_section(chosen.name)
                        print(chosen.read_text(encoding="utf-8", errors="replace"))
            elif sub == "5" and self.session.is_admin:
                if AUDIT_LOG_FILE.exists():
                    lines = AUDIT_LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
                    print_section("Recent Security Audit Trail")
                    for ln in lines[-25:]:
                        print(f"  {ln}")
                else:
                    print_info("Audit log is empty.")
            elif sub == "6" and self.session.is_admin:
                seal_key = None
                if audit_sealing_enabled() and prompt_yes_no(
                    "Prove the seal with your off-host verification key?", default=False
                ):
                    seal_key = prompt_password("Verification key")
                report_audit_verification(verify_audit_log_integrity(seal_key_hex=seal_key))
            elif sub == "7" and self.session.is_admin:
                if audit_sealing_enabled():
                    print_warning(
                        "Sealing is already active. Restarting issues a NEW key; the current key "
                        "will no longer verify the log."
                    )
                if prompt_yes_no("Start forward-secure sealing and display the verification key?", default=False):
                    seal_key = enable_audit_sealing(self.session.username)
                    print_success("Forward-secure sealing is active for the whole audit log.")
                    print_warning("VERIFICATION KEY - shown once and not stored anywhere on this computer:")
                    print(f"\n    {seal_key}\n")
                    print_info(
                        "Keep it off this host (password manager, printed copy). Menu [9] -> [6] or "
                        f"'{AUDIT_SEAL_KEY_ENV}=<key> python3 main.py --verify-audit-log' uses it to "
                        "prove no record was rewritten, even by someone with full access to data/."
                    )
            else:
                print_warning("Invalid selection.")

    # ------------------------------------------------------------------
    # Submenu A: Unified Compliance Pipeline, Cron Scheduler & Watchdog
    # ------------------------------------------------------------------
    def _submenu_automation_and_compliance(self) -> None:
        assert self.session is not None
        AuthManager.require_admin(self.session)
        while True:
            print_section("Automated Compliance Pipeline, Cron Scheduler & Watchdog")
            print("  [1] Run One-Click Full Compliance, Security & Backup Pipeline")
            print("  [2] Run Bounded Continuous Resource Watchdog (Multi-Cycle Polling)")
            print("  [3] Preview Managed Ubuntu/Raspberry Pi Cron Schedule (Dry-Run)")
            print("  [4] Check Installed Cron Automation & Daemon Status")
            print("  [5] Install Managed User Crontab Schedule on Ubuntu / Raspberry Pi")
            print("  [6] Remove Managed User Crontab Schedule")
            print("  [0] Back to Main Menu")

            sub = prompt_text("Automation option").strip()
            if sub == "0":
                return
            elif sub == "1":
                target = Path(prompt_text("Target directory", default=str(TEST_ENV_DIR)))
                self.admin_service.run_full_compliance_pipeline(
                    self.session,
                    target_dir=target,
                    backup_root=BACKUPS_DIR,
                    report_dir=REPORTS_DIR,
                    stream=True,
                )
            elif sub == "2":
                cyc_raw = prompt_text("Number of polling cycles (1-20)", default="3")
                int_raw = prompt_text("Interval between cycles in seconds", default="2")
                if not cyc_raw.isdigit() or not int_raw.isdigit():
                    print_error("Cycles and interval must be positive integers.")
                else:
                    summary = self.admin_service.run_continuous_watchdog(
                        self.session,
                        cycles=max(1, min(20, int(cyc_raw))),
                        interval_sec=float(int_raw),
                        report_dir=REPORTS_DIR,
                        stream=True,
                    )
                    print_info(
                        f"Watchdog finished: {summary.cycles_completed} cycle(s), "
                        f"{summary.alert_cycles} alert cycle(s) in {summary.total_duration_sec}s."
                    )
            elif sub == "3":
                prof = prompt_text("Schedule profile ('standard' | 'frequent')", default="standard").lower()
                self.admin_service.manage_schedule(self.session, action="preview", profile=prof, stream=True)
            elif sub == "4":
                self.admin_service.manage_schedule(self.session, action="status", stream=True)
            elif sub == "5":
                prof = prompt_text("Schedule profile ('standard' | 'frequent')", default="standard").lower()
                if prompt_yes_no("Install managed cron schedule into current user's crontab?", default=False):
                    self.admin_service.manage_schedule(self.session, action="install", profile=prof, stream=True)
                    if not self.auth.automation_status():
                        print_warning(
                            "Scheduled jobs will be refused until unattended automation is enabled "
                            "in Menu [7] -> [9]."
                        )
            elif sub == "6":
                if prompt_yes_no("Remove managed OS Admin Suite cron jobs?", default=False):
                    self.admin_service.manage_schedule(self.session, action="remove", stream=True)
            else:
                print_warning("Invalid automation selection.")
            pause_for_enter()

    # ------------------------------------------------------------------
    # Submenu N: Network Authentication, SSH Security & Token/CIDR Gate
    # ------------------------------------------------------------------
    def _submenu_network_authentication(self) -> None:
        assert self.session is not None
        AuthManager.require_admin(self.session)
        while True:
            print_section("Network Authentication, SSH Hardening & Origin Access Control")
            print("  [1] Run OS + Application Network Authentication Audit & Generate Report")
            print("  [2] Issue HMAC-SHA256 IP-Bound Network Session Token")
            print("  [3] Verify Network Session Token against Client IP")
            print("  [4] Inspect Remote HTTPS Endpoint TLS Certificate & Auth Headers")
            print("  [5] Add Trusted Subnet CIDR / Block or Unblock Source IP")
            print("  [0] Back to Main Menu")

            sub = prompt_text("Network auth option").strip()
            if sub == "0":
                return
            try:
                if sub == "1":
                    rep = self.net_auth.generate_network_auth_report(
                        self.session, report_dir=REPORTS_DIR, stream=True
                    )
                    print_success(f"Saved Network Auth Report: {rep.report_txt_path}")
                elif sub == "2":
                    uname = prompt_text("Username", default=self.session.username)
                    pwd = prompt_password(f"Password for '{uname}'")
                    cip = prompt_text("Client IPv4/IPv6 address to bind token to", default="127.0.0.1")
                    tok = self.net_auth.authenticate_network_session(
                        self.auth, uname, pwd, client_ip=cip
                    )
                    print_success(f"Issued HMAC-SHA256 Token (ID={tok.token_id}, IP={tok.client_ip}):")
                    print(f"  {tok.to_compact_token()}")
                elif sub == "3":
                    raw_tok = prompt_text("Paste compact HMAC network token")
                    cip = prompt_text("Presenting client IP", default="127.0.0.1")
                    verified = self.net_auth.verify_network_token(raw_tok, client_ip=cip)
                    print_success(
                        f"Token VALID for user='{verified.username}' role='{verified.role}' ip='{verified.client_ip}'."
                    )
                elif sub == "4":
                    url = prompt_text("HTTPS endpoint to inspect (e.g. https://ubuntu.com)")
                    tls_res = self.net_auth.inspect_https_endpoint_auth(self.session, url)
                    if tls_res.error:
                        print_warning(tls_res.error)
                    print_table(
                        ["Field", "Value"],
                        [
                            ("Host:Port", f"{tls_res.hostname}:{tls_res.port}"),
                            ("TLS Verified", "YES" if tls_res.tls_verified else "NO"),
                            ("TLS Protocol", tls_res.tls_version),
                            ("Cipher Suite", tls_res.cipher_name),
                            ("Certificate Expiry", tls_res.cert_not_after),
                            ("HTTP Status", str(tls_res.http_status)),
                            ("Auth Challenge", tls_res.auth_header),
                        ],
                    )
                elif sub == "5":
                    act = prompt_text("Choose action ('allow-cidr' | 'block-ip' | 'unblock-ip')").lower()
                    if act == "allow-cidr":
                        cidr = prompt_text("Trusted CIDR (e.g. 192.168.1.0/24)")
                        print_success(self.net_auth.add_allowed_cidr(self.session, cidr))
                    elif act == "block-ip":
                        ip_s = prompt_text("Attacker IP to block")
                        print_success(self.net_auth.block_ip(self.session, ip_s))
                    elif act == "unblock-ip":
                        ip_s = prompt_text("IP address to unblock")
                        print_success(self.net_auth.unblock_ip(self.session, ip_s))
                    else:
                        print_warning("Unknown IP policy action.")
                else:
                    print_warning("Invalid network authentication selection.")
            except (NetworkAuthError, AuthError, PermissionDeniedError, ValueError) as exc:
                print_error(str(exc))
            pause_for_enter()

    # ------------------------------------------------------------------
    # Submenu B: Empirical Algorithmic Performance Profiler
    # ------------------------------------------------------------------
    def _submenu_performance_profiler(self) -> None:
        assert self.session is not None
        AuthManager.require_admin(self.session)
        print_section("Empirical Algorithmic Complexity & Throughput Profiler")
        print_info(
            "Running non-destructive benchmarks for PBKDF2-SHA256 O(I), SHA-256 O(B), "
            "OSVAULT-1.0 Encrypt-then-MAC, and VFS DAC Inode Scanning O(N)..."
        )
        bench = self.profiler.run_suite(self.session, report_dir=REPORTS_DIR)
        rows = [
            (m.category, m.workload, m.complexity_class, f"{m.elapsed_ms:.2f}", m.throughput)
            for m in bench.metrics
        ]
        print_table(["Category", "Workload", "Complexity", "Latency (ms)", "Throughput"], rows)
        print_success(f"Saved empirical benchmark report: {bench.report_txt_path}")
        pause_for_enter()

    # ------------------------------------------------------------------
    # Submenu 10: System Date, Time, Timezone & NTP Clock Manager
    # ------------------------------------------------------------------
    @staticmethod
    def _render_time_details_table(details: SystemTimeDetails) -> None:
        ntp_str = (
            "Unknown"
            if details.ntp_enabled is None
            else ("ACTIVE (Auto Network Sync)" if details.ntp_enabled else "INACTIVE (Manual Clock Mode)")
        )
        sync_str = (
            "Unknown"
            if details.ntp_synchronized is None
            else ("YES" if details.ntp_synchronized else "NO")
        )
        print_table(
            ["Clock / Timezone Property", "Current System Value"],
            [
                ("Local Date & Time", f"{details.local_datetime} ({details.day_of_week})"),
                ("Universal Time (UTC)", details.utc_datetime),
                ("IANA Timezone", details.timezone),
                ("Timezone Abbreviation & Offset", f"{details.tz_abbreviation} (UTC{details.utc_offset})"),
                ("Daylight Saving Time (DST)", "ACTIVE" if details.dst_active else "INACTIVE"),
                ("NTP Auto-Sync Service", ntp_str),
                ("System Clock Synchronized", sync_str),
                ("Hardware RTC Time", details.rtc_time),
                ("RTC Stored in Local TZ", "YES" if details.local_rtc else "NO (UTC Standard)"),
                ("Unix Epoch Timestamp", f"{details.unix_epoch} s"),
                ("Kernel Uptime", details.uptime_human),
            ],
        )

    def _submenu_time_and_timezone(self) -> None:
        assert self.session is not None
        while True:
            details = self.time_manager.get_time_details(self.session)
            ntp_badge = (
                "N/A"
                if details.ntp_enabled is None
                else ("ACTIVE" if details.ntp_enabled else "MANUAL")
            )
            print_section("System Date, Time, Timezone & NTP Clock Manager")
            print_info(
                f"Local: {details.local_datetime} {details.tz_abbreviation} (UTC{details.utc_offset}) | "
                f"Timezone: {details.timezone} | UTC: {details.utc_datetime} | NTP: {ntp_badge}"
            )
            print("  [1] View Full Date, Time, UTC, RTC, Timezone, DST & NTP Details")
            if self.session.is_admin:
                print("  [2] Change System Date & Time Together (YYYY-MM-DD HH:MM:SS)")
                print("  [3] Change System Date Only (YYYY-MM-DD — keeps current time)")
                print("  [4] Change System Time Only (HH:MM:SS or HH:MM — keeps current date)")
                print("  [5] Search / List Timezones & Change System Timezone (e.g. Europe/London)")
                print("  [6] Enable or Disable Automatic NTP Network Time Synchronization")
            print("  [7] Export Timestamped Clock & Timezone Audit Report (reports/)")
            print("  [0] Back to Main Menu")

            sub = prompt_text("Date/Time option").strip()
            if sub == "0":
                return

            try:
                if sub == "1":
                    self._render_time_details_table(self.time_manager.get_time_details(self.session))
                elif sub == "2" and self.session.is_admin:
                    new_dt = prompt_text(
                        "Enter new Date & Time (YYYY-MM-DD HH:MM:SS)",
                        default=details.local_datetime,
                    )
                    if prompt_yes_no(f"Apply system clock '{new_dt}' ({details.timezone})?", default=False):
                        res = self.time_manager.set_system_datetime(self.session, new_dt)
                        print_success(res.message)
                        if res.updated_details:
                            self._render_time_details_table(res.updated_details)
                elif sub == "3" and self.session.is_admin:
                    new_d = prompt_text(
                        "Enter new Date (YYYY-MM-DD)",
                        default=details.local_date,
                    )
                    if prompt_yes_no(f"Update system calendar date to '{new_d}'?", default=False):
                        res = self.time_manager.set_system_date(self.session, new_d)
                        print_success(res.message)
                elif sub == "4" and self.session.is_admin:
                    new_t = prompt_text(
                        "Enter new 24-hour Time (HH:MM:SS or HH:MM)",
                        default=details.local_time,
                    )
                    if prompt_yes_no(f"Update system wall-clock time to '{new_t}'?", default=False):
                        res = self.time_manager.set_system_time(self.session, new_t)
                        print_success(res.message)
                elif sub == "5" and self.session.is_admin:
                    filt = prompt_text(
                        "Filter timezones by region/city (e.g. 'London', 'America', 'Asia', or Enter for common zones)",
                        default="",
                        allow_empty=True,
                    )
                    zones = self.time_manager.list_timezones(self.session, search_query=filt, limit=30)
                    if zones:
                        print_table(
                            ["#", "Available IANA Timezone"],
                            [(str(i + 1), z) for i, z in enumerate(zones)],
                        )
                    else:
                        print_warning(f"No timezones matched '{filt}'. You can still type an exact IANA timezone.")

                    pick = prompt_text(
                        "Enter # from table or full IANA timezone (or Enter to cancel)",
                        default="",
                        allow_empty=True,
                    )
                    if pick:
                        chosen_tz = (
                            zones[int(pick) - 1]
                            if pick.isdigit() and 1 <= int(pick) <= len(zones)
                            else pick
                        )
                        res = self.time_manager.set_timezone(self.session, chosen_tz)
                        print_success(res.message)
                        if res.updated_details:
                            self._render_time_details_table(res.updated_details)
                elif sub == "6" and self.session.is_admin:
                    target_default = not bool(details.ntp_enabled)
                    enable_ntp = prompt_yes_no(
                        "Enable automatic NTP network time synchronization? ('n' disables NTP for manual clock mode)",
                        default=target_default,
                    )
                    res = self.time_manager.set_ntp_sync(self.session, enable_ntp)
                    print_success(res.message)
                elif sub == "7":
                    rep_path = self.time_manager.export_time_report(self.session, report_dir=REPORTS_DIR)
                    print_success(f"Saved Clock & Timezone Report: {rep_path}")
                else:
                    print_warning("Invalid date/time menu selection.")
            except (TimeConfigError, PermissionDeniedError) as exc:
                print_error(str(exc))
            pause_for_enter()


def build_arg_parser() -> argparse.ArgumentParser:
    """Support both interactive CLI launch and quick non-interactive automation flags."""
    parser = argparse.ArgumentParser(
        description="Linux & Raspberry Pi OS Administration Suite (MSc Software Engineering)",
        epilog="Every action flag requires an Administrator login (--user), or, when run "
        "unattended, the automation token enabled in Menu [7] -> [9].",
    )
    parser.add_argument(
        "--user",
        metavar="USERNAME",
        help="Administrator account to authenticate as for the flags below (the password is "
        "prompted for, or read from stdin when it is not a terminal).",
    )
    parser.add_argument(
        "--setup-test-env",
        action="store_true",
        help="Initialise the 4-department test environment and exit.",
    )
    parser.add_argument(
        "--audit-permissions",
        action="store_true",
        help="Run the DAC permission auditor against test_environment/ and exit.",
    )
    parser.add_argument(
        "--monitor-resources",
        action="store_true",
        help="Run the CPU/Memory/Disk/'top' resource monitor once and exit.",
    )
    parser.add_argument(
        "--backup-now",
        action="store_true",
        help="Create a SHA-256 verified backup of test_environment/ (retaining 3 latest) and exit.",
    )
    parser.add_argument(
        "--security-scan",
        action="store_true",
        help="Run the spyware, malware & system health scanner and exit.",
    )
    parser.add_argument(
        "--full-compliance",
        action="store_true",
        help="Run the unified 6-stage compliance, backup, SHA-256 & audit-chain pipeline and exit.",
    )
    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Run the empirical algorithmic performance & complexity benchmark suite and exit.",
    )
    parser.add_argument(
        "--verify-audit-log",
        action="store_true",
        help="Verify the cryptographic SHA-256 hash chain of data/audit_events.log and exit.",
    )
    parser.add_argument(
        "--schedule-preview",
        action="store_true",
        help="Preview recommended Ubuntu / Raspberry Pi cron schedule entries and exit.",
    )
    parser.add_argument(
        "--incident-response",
        action="store_true",
        help="Scan for virus/malware/spyware & vulnerable ports, move threats to quarantine/, repair files/ports & save report.",
    )
    parser.add_argument(
        "--network-auth-audit",
        action="store_true",
        help="Run OS SSH/PAM + Application Network Authentication audit, save report, and exit.",
    )
    parser.add_argument(
        "--time-status",
        action="store_true",
        help="Display detailed system date, time, UTC, RTC, timezone, DST & NTP status and exit.",
    )
    return parser


def report_audit_verification(check: AuditVerificationResult) -> bool:
    """Print an audit verification result; returns whether the log passed."""
    if check.valid:
        print_success(f"{check.reason} (Head SHA-256: {check.head_hash[:16]}...)")
    else:
        print_error(f"TAMPER DETECTED: {check.reason}")
    print_info(f"Forward-secure seal: {check.seal_status}")
    return check.valid


def authenticate_cli(app: OSAdminCLIApp, username: Optional[str], requested: List[str]) -> Optional[UserSession]:
    """
    Authorise a run of command-line action flags. A person (terminal, or
    --user) must log in as an Administrator. An unattended process must hold
    the automation token and may run only the actions that token was granted.
    Returns None, after explaining why, when the run is refused.
    """
    if username or sys.stdin.isatty():
        try:
            session = app.auth.authenticate(
                username or prompt_text("Administrator username"),
                prompt_password("Password"),
            )
        except UserCancelledInput:
            print_info("Cancelled.")
            return None
        except AuthError as exc:
            print_error(str(exc))
            return None
        if not session.is_admin:
            print_error("Command-line action flags require an Administrator account.")
            return None
        if session.must_change_password:
            print_error(
                f"{session.password_change_reason} Run 'python3 main.py' and log in to choose "
                "a new password first."
            )
            return None
        return session

    token = app.auth.read_automation_token()
    if not token:
        log_audit_event(AUTOMATION_ACTOR, "AUTOMATION_DENIED", "No automation token available")
        print_error(
            "Unattended run refused: no automation token. An Administrator can enable scheduled "
            "automation in Menu [7] -> [9], or run this command with --user USERNAME."
        )
        return None
    try:
        return app.auth.authenticate_automation(token, requested)
    except AuthError as exc:
        print_error(f"Unattended run refused: {exc}")
        return None


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()
    try:
        app = OSAdminCLIApp()
    except (UserDatabaseError, NetworkAuthError) as exc:
        print_error(str(exc))
        return 2

    requested = [action for action in CLI_ACTIONS if getattr(args, action.replace("-", "_"))]
    if requested:
        cli_admin = authenticate_cli(app, args.user, requested)
        if cli_admin is None:
            return 3
        rc = 0
        if args.setup_test_env:
            rc = max(rc, app.admin_service.setup_test_environment(cli_admin, stream=True).return_code)
        if args.audit_permissions:
            rc = max(rc, app.admin_service.run_permission_audit(cli_admin, stream=True).return_code)
        if args.monitor_resources:
            rc = max(rc, app.admin_service.run_resource_monitor(cli_admin, stream=True).return_code)
        if args.backup_now:
            rc = max(rc, app.admin_service.create_backup(cli_admin, stream=True).return_code)
        if args.security_scan:
            rc = max(rc, app.admin_service.run_security_and_malware_scan(cli_admin, stream=True).return_code)
        if args.incident_response:
            ir_rep = app.incident_engine.execute_safety_procedures(cli_admin)
            print(ir_rep.report_txt_path.read_text(encoding="utf-8"))
        if args.network_auth_audit:
            app.net_auth.generate_network_auth_report(cli_admin, stream=True)
        if args.full_compliance:
            pipe_res = app.admin_service.run_full_compliance_pipeline(cli_admin, stream=True)
            if pipe_res.overall_status == "FAILED":
                rc = max(rc, 4)
        if args.benchmark:
            bench_res = app.profiler.run_suite(cli_admin)
            print(bench_res.report_txt_path.read_text(encoding="utf-8"))
        if args.verify_audit_log:
            seal_key = os.environ.get(AUDIT_SEAL_KEY_ENV, "").strip() or None
            if not report_audit_verification(verify_audit_log_integrity(seal_key_hex=seal_key)):
                rc = max(rc, 4)
        if args.schedule_preview:
            rc = max(rc, app.admin_service.manage_schedule(cli_admin, action="preview", stream=True).return_code)
        if args.time_status:
            app._render_time_details_table(app.time_manager.get_time_details(cli_admin))
        return rc

    # Default: Full interactive command-prompt session
    app.run_interactive()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[INFO] Interrupted by user. Exiting cleanly.")
        sys.exit(130)

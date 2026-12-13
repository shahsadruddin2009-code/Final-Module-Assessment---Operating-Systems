"""
tests/test_core_scripts.py
==========================
End-to-end integration tests for the Bash administration scripts:
  1. setup_test_env.sh     : Creates 4 departmental directories + timestamped report
  2. permission_auditor.sh : Audits DAC permissions + rejects OS system folders
  3. resource_monitor.sh   : Evaluates 80%/75%/85% thresholds + blocks killing PID 1
  4. backup_manager.sh     : Enforces 3-backup rotation, detects SHA-256 corruption &
                             missing files, and restores lost data cleanly
  5. security_scanner.sh   : Flags seeded hidden/heuristic spyware test markers
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import tests  # noqa: F401  (must precede os_admin imports: isolates state)
from os_admin.auth_manager import UserSession
from os_admin.health_service import SystemAdminService
from os_admin.script_runner import run_bash_script


class TestCoreAndExtendedBashScripts(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.test_env = self.base / "test_environment"
        self.reports = self.base / "reports"
        self.backups = self.base / "backups"
        self.restore_dest = self.base / "restored_output"
        self.service = SystemAdminService()
        self.admin = UserSession("admin", "admin", True, "2026-12-05 12:00:00")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_01_setup_and_permission_auditor_and_system_guardrail(self) -> None:
        """Setup creates >=3 departmental folders; auditor scans and produces timestamped report."""
        setup_res = self.service.setup_test_environment(
            self.admin,
            target_dir=self.test_env,
            report_dir=self.reports,
            stream=False,
        )
        self.assertEqual(setup_res.return_code, 0, msg=setup_res.stderr)

        # Confirm all 4 departmental folders exist
        for dept in ("HR_Department", "Finance_Department", "IT_Operations", "R_and_D_Lab"):
            self.assertTrue((self.test_env / dept).is_dir(), msg=f"Missing {dept}")

        audit_res = self.service.run_permission_audit(
            self.admin,
            target_dir=self.test_env,
            report_dir=self.reports,
            remediate=False,
            stream=False,
        )
        self.assertEqual(audit_res.return_code, 0, msg=audit_res.stderr)
        self.assertIn("Run Date & Time", audit_res.stdout)
        self.assertIn("DISCRETIONARY ACCESS CONTROL (DAC) PERMISSION AUDIT REPORT", audit_res.stdout)
        # Sensitive exposed files (.pem / salary csv) should be flagged across all platforms
        self.assertIn("deploy_key_secret.pem", audit_res.stdout)

        # Verify system directory guardrail inside permission_auditor.sh
        blocked_sys = run_bash_script(
            "permission_auditor.sh",
            args=["--target", "/etc", "--report-dir", str(self.reports)],
            actor="admin",
        )
        self.assertNotEqual(blocked_sys.return_code, 0)

    def test_02_resource_monitor_thresholds_and_pid1_protection(self) -> None:
        """Resource monitor checks 80/75/85 thresholds and refuses to terminate PID 1."""
        mon_res = self.service.run_resource_monitor(
            self.admin,
            kill_pid=1,  # Attempt to terminate init/systemd PID 1 must be safely blocked!
            report_dir=self.reports,
            stream=False,
        )
        self.assertEqual(mon_res.return_code, 0, msg=mon_res.stderr)
        self.assertIn("CPU > 80% | Memory > 75% | Disk > 85%", mon_res.stdout)
        self.assertIn("Run Date & Time", mon_res.stdout)
        self.assertIn("[BLOCKED]", mon_res.stdout)

    def test_03_backup_rotation_sha256_tamper_detection_and_restore(self) -> None:
        """
        End-to-end verification of Core Script 3:
          1. Seed test_environment.
          2. Run 4 backups -> verify ONLY 3 most recent backups are retained.
          3. Verify latest backup passes SHA-256 manifest check.
          4. Corrupt one file & delete another in live folder -> verify drift check fails (rc=4).
          5. Restore from latest backup -> verify all files & SHA-256 hashes are recovered!
        """
        self.service.setup_test_environment(
            self.admin, target_dir=self.test_env, report_dir=self.reports, stream=False
        )

        # Create 4 backups in succession
        for _ in range(4):
            b_res = self.service.create_backup(
                self.admin,
                source_dir=self.test_env,
                backup_root=self.backups,
                report_dir=self.reports,
                keep_count=3,
                stream=False,
            )
            self.assertEqual(b_res.return_code, 0, msg=b_res.stderr)

        retained = sorted(p.name for p in self.backups.glob("backup_*") if p.is_dir())
        self.assertEqual(
            len(retained),
            3,
            msg=f"Expected strictly 3 retained backups, found {len(retained)}: {retained}",
        )

        # Verify intact backup passes SHA-256 verification
        ver_ok = self.service.verify_backup(
            self.admin,
            backup_id="latest",
            backup_root=self.backups,
            report_dir=self.reports,
            stream=False,
        )
        self.assertEqual(ver_ok.return_code, 0, msg=ver_ok.stdout)
        self.assertIn("PASSED", ver_ok.stdout)

        # Simulate corruption + file deletion in live folder
        budget_file = self.test_env / "Finance_Department" / "q4_budget_forecast.csv"
        leave_file = self.test_env / "HR_Department" / "leave_policy_2026.txt"
        budget_file.write_text("CORRUPTED DATA INJECTED!\n", encoding="utf-8")
        leave_file.unlink()

        ver_fail = self.service.verify_backup(
            self.admin,
            backup_id="latest",
            backup_root=self.backups,
            check_live_dir=self.test_env,
            report_dir=self.reports,
            stream=False,
        )
        self.assertEqual(ver_fail.return_code, 4)
        self.assertIn("[CORRUPTED]", ver_fail.stdout)
        self.assertIn("[MISSING]", ver_fail.stdout)
        self.assertIn("FAILED", ver_fail.stdout)

        # Restore into damaged live directory and confirm recovery
        restore_res = self.service.restore_backup(
            self.admin,
            dest_dir=self.test_env,
            backup_id="latest",
            backup_root=self.backups,
            report_dir=self.reports,
            stream=False,
        )
        self.assertEqual(restore_res.return_code, 0, msg=restore_res.stderr)
        self.assertTrue(leave_file.is_file())
        self.assertIn("Raspberry_Pi_Edge_Nodes", budget_file.read_text(encoding="utf-8"))

    def test_04_security_and_malware_scanner(self) -> None:
        """Spyware/malware scanner detects seeded heuristic probe and records timestamp."""
        self.service.setup_test_environment(
            self.admin, target_dir=self.test_env, report_dir=self.reports, stream=False
        )
        scan_res = self.service.run_security_and_malware_scan(
            self.admin,
            target_dir=self.test_env,
            report_dir=self.reports,
            stream=False,
        )
        self.assertEqual(scan_res.return_code, 0, msg=scan_res.stderr)
        self.assertIn("Run Date & Time", scan_res.stdout)
        self.assertIn(".hidden_telemetry_probe.sh", scan_res.stdout)


if __name__ == "__main__":
    unittest.main()

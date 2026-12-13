"""
tests/test_advanced_features.py
===============================
Tests for the advanced software design capabilities:
  1. SHA-256 hash-chained audit logging & tamper/deletion detection
  2. PAM-style persistent brute-force account lockout & Administrator unlock
  3. Hierarchical ancestor folder password & DAC grant inheritance on subfolders
  4. Authenticated file encryption/decryption at rest (OSVAULT-1.0 Encrypt-then-MAC)
  5. Dual-layer archive.sha256 verification & self-healing tarball fallback restore
  6. Raspberry Pi vcgencmd bitmask decoding, MAC/sysctl check, cron scheduler,
     psutil cross-check, full compliance pipeline & empirical algorithm profiler
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import tests  # noqa: F401  (must precede os_admin imports: isolates state)
from os_admin.auth_manager import (
    DEFAULT_ADMIN_PASSWORD,
    DEFAULT_ADMIN_USERNAME,
    AccountLockedError,
    AuthError,
    AuthManager,
    PermissionDeniedError,
    UserSession,
)
from os_admin.file_manager import FileAccessError, WorkspaceFileManager
from os_admin.health_service import SystemAdminService
from os_admin.performance_profiler import PerformanceProfiler
from os_admin.script_runner import (
    CHAINED_LOG_RE,
    GENESIS_AUDIT_HASH,
    _compute_audit_entry_hash,
    enable_audit_sealing,
    log_audit_event,
    run_bash_script,
    to_bash_path,
    verify_audit_log_integrity,
)
from os_admin.time_manager import TimeConfigError, TimeManager


class TestAdvancedOSDesignFeatures(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.admin = UserSession("admin", "admin", True, "2026-12-06 00:00:00")
        self.alice = UserSession("alice", "standard", False, "2026-12-06 00:00:00")
        self.bob = UserSession("bob", "standard", False, "2026-12-06 00:00:00")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_01_audit_log_sha256_hash_chain_and_tamper_detection(self) -> None:
        """Audit trail must detect both in-place content edits and deleted lines."""
        audit_file = self.base / "audit_events.log"
        log_audit_event("admin", "INIT", "System booted", log_path=audit_file)
        log_audit_event("alice", "FILE_READ", "Read HR policy", log_path=audit_file)
        log_audit_event("admin", "BACKUP", "Completed snapshot", log_path=audit_file)

        intact = verify_audit_log_integrity(log_path=audit_file)
        self.assertTrue(intact.valid, msg=intact.reason)
        self.assertEqual(intact.entries_checked, 3)

        original_lines = audit_file.read_text(encoding="utf-8").splitlines()

        # Tamper case A: alter text inside record #2 without updating chain hashes
        tampered_lines = list(original_lines)
        tampered_lines[1] = tampered_lines[1].replace("Read HR policy", "Read Payroll CSV")
        audit_file.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")

        tamper_res = verify_audit_log_integrity(log_path=audit_file)
        self.assertFalse(tamper_res.valid)
        self.assertEqual(tamper_res.broken_at_line, 2)

        # Tamper case B: delete record #2 completely (sequence/chain gap)
        deleted_lines = [original_lines[0], original_lines[2]]
        audit_file.write_text("\n".join(deleted_lines) + "\n", encoding="utf-8")

        gap_res = verify_audit_log_integrity(log_path=audit_file)
        self.assertFalse(gap_res.valid)
        self.assertEqual(gap_res.broken_at_line, 2)

    def test_01b_forward_secure_seal_exposes_a_fully_recomputed_chain(self) -> None:
        """Someone who rewrites a record AND recomputes every hash is caught by the seal key."""
        audit_file = self.base / "audit_events.log"
        log_audit_event("admin", "INIT", "System booted", log_path=audit_file)
        log_audit_event("alice", "FILE_READ", "Read HR policy", log_path=audit_file)
        seal_key = enable_audit_sealing("admin", log_path=audit_file)
        log_audit_event("admin", "BACKUP", "Completed snapshot", log_path=audit_file)

        self.assertNotIn(seal_key, (self.base / "audit_events.log.seal").read_text(encoding="utf-8"))
        self.assertTrue(verify_audit_log_integrity(audit_file, seal_key).valid)
        self.assertFalse(verify_audit_log_integrity(audit_file, "ab" * 32).valid)  # Wrong key

        # Rewrite a record written BEFORE sealing began, then rebuild the whole hash chain
        honest_log = audit_file.read_text(encoding="utf-8")
        forged, prev = [], GENESIS_AUDIT_HASH
        for line in honest_log.splitlines():
            rec = CHAINED_LOG_RE.match(line)
            detail = rec["detail"].replace("Read HR policy", "Read nothing")
            digest = _compute_audit_entry_hash(int(rec["seq"]), rec["ts"], rec["user"], rec["cat"], detail, prev)
            forged.append(
                f"[{rec['ts']}] seq={rec['seq']} | user={rec['user']} | category={rec['cat']} | "
                f"{detail} | prev={prev[:16]} | hash={digest}"
            )
            prev = digest
        audit_file.write_text("\n".join(forged) + "\n", encoding="utf-8")

        self.assertTrue(verify_audit_log_integrity(audit_file).valid)  # Plain chain is fooled
        self.assertFalse(verify_audit_log_integrity(audit_file, seal_key).valid)

        # Dropping the newest record is noticed even without the key
        audit_file.write_text("\n".join(honest_log.splitlines()[:-1]) + "\n", encoding="utf-8")
        self.assertFalse(verify_audit_log_integrity(audit_file).valid)

    def test_01c_concurrent_audit_writers_keep_one_unbroken_chain(self) -> None:
        audit_file = self.base / "audit_events.log"
        seal_key = enable_audit_sealing("admin", log_path=audit_file)

        def writer(name: str) -> None:
            for idx in range(10):
                log_audit_event(name, "EVENT", f"entry {idx}", log_path=audit_file)

        threads = [threading.Thread(target=writer, args=(f"user{n}",)) for n in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        result = verify_audit_log_integrity(audit_file, seal_key)
        self.assertTrue(result.valid, msg=result.reason)
        self.assertEqual(result.entries_checked, 61)  # 60 events + the seal-enabled record

    def test_02_persistent_brute_force_lockout_and_admin_unlock(self) -> None:
        """Repeated failed logins persistently lock the account until Admin unlocks it."""
        db_file = self.base / "users.json"
        auth = AuthManager(db_path=db_file, max_failed_attempts=3, lockout_seconds=180)
        admin_sess = auth.authenticate(DEFAULT_ADMIN_USERNAME, DEFAULT_ADMIN_PASSWORD)
        auth.create_user(admin_sess, "operator1", "CorrectHorse99", role="standard")

        with self.assertRaises(AuthError):
            auth.authenticate("operator1", "wrong-1")
        with self.assertRaises(AuthError):
            auth.authenticate("operator1", "wrong-2")
        with self.assertRaises(AccountLockedError):
            auth.authenticate("operator1", "wrong-3")

        # Re-instantiate AuthManager to prove lockout persists on disk across CLI restarts
        auth_reloaded = AuthManager(db_path=db_file, max_failed_attempts=3, lockout_seconds=180)
        with self.assertRaises(AccountLockedError):
            auth_reloaded.authenticate("operator1", "CorrectHorse99")

        # Administrator unlocks account -> valid password now succeeds
        auth_reloaded.unlock_user(admin_sess, "operator1")
        unlocked_sess = auth_reloaded.authenticate("operator1", "CorrectHorse99")
        self.assertEqual(unlocked_sess.username, "operator1")

    def test_03_subfolder_inherits_ancestor_password_and_dac_grants(self) -> None:
        """Child folders inside a password-protected vault inherit parent password & DAC grants."""
        fm = WorkspaceFileManager(
            workspace_root=self.base / "ws",
            policies_file=self.base / "policies.json",
        )
        fm.create_directory(self.admin, "SecureVault", password="ParentLock#7")
        fm.grant_directory_access(self.admin, "SecureVault", "alice", "write")

        # Alice creates a child directory without setting a separate child password
        sub_out = fm.create_directory(
            self.alice,
            "SecureVault/2026_Logs",
            password=None,
            parent_dir_password="ParentLock#7",
        )
        self.assertTrue(sub_out.success)
        self.assertTrue(fm.requires_directory_password("SecureVault/2026_Logs"))

        # Accessing child subfolder WITHOUT parent vault password must be blocked!
        with self.assertRaises(FileAccessError):
            fm.create_file(self.alice, "SecureVault/2026_Logs/entry.txt", "hello")

        # Supplying parent vault password lets Alice use inherited 'write' access
        created = fm.create_file(
            self.alice,
            "SecureVault/2026_Logs/entry.txt",
            "Inherited write works!\n",
            dir_password="ParentLock#7",
        )
        self.assertTrue(created.success)

        # Unauthorised user Bob is still denied even if he knows the folder password
        with self.assertRaises(PermissionDeniedError):
            fm.read_file(
                self.bob,
                "SecureVault/2026_Logs/entry.txt",
                dir_password="ParentLock#7",
            )

    def test_04_authenticated_file_encryption_decryption_and_hmac_tamper_check(self) -> None:
        """OSVAULT-1.0 encrypts files at rest and rejects wrong keys or tampered ciphertext."""
        fm = WorkspaceFileManager(
            workspace_root=self.base / "vault_ws",
            policies_file=self.base / "vault_policies.json",
        )
        fm.create_directory(self.admin, "R_and_D")
        secret_body = "Raspberry Pi Edge Encryption Key=9f81a2c4\n"
        fm.create_file(self.admin, "R_and_D/keys.conf", secret_body)

        meta_before = fm.inspect_file_integrity(self.admin, "R_and_D/keys.conf")
        self.assertFalse(meta_before["encrypted_at_rest"])

        enc_res = fm.encrypt_file(self.admin, "R_and_D/keys.conf", "FileCipher!2026")
        self.assertTrue(enc_res.success)
        self.assertTrue(fm.is_file_encrypted("R_and_D/keys.conf"))

        on_disk_encrypted = fm.read_file(self.admin, "R_and_D/keys.conf")
        self.assertNotIn("9f81a2c4", on_disk_encrypted)

        # Wrong password rejected via HMAC-SHA256 check
        with self.assertRaises(FileAccessError):
            fm.decrypt_file(self.admin, "R_and_D/keys.conf", "WrongCipherPass")

        # Bit-level tampering of ciphertext must fail HMAC before decryption
        env_obj = json.loads(on_disk_encrypted)
        orig_b64 = env_obj["payload_b64"]
        flipped = ("A" if orig_b64[0] != "A" else "B") + orig_b64[1:]
        env_obj["payload_b64"] = flipped
        (self.base / "vault_ws" / "R_and_D" / "keys.conf").write_text(
            json.dumps(env_obj), encoding="utf-8"
        )
        with self.assertRaises(FileAccessError):
            fm.decrypt_file(self.admin, "R_and_D/keys.conf", "FileCipher!2026")

        # Restore valid ciphertext and verify lossless decryption
        (self.base / "vault_ws" / "R_and_D" / "keys.conf").write_text(
            on_disk_encrypted, encoding="utf-8"
        )
        dec_res = fm.decrypt_file(self.admin, "R_and_D/keys.conf", "FileCipher!2026")
        self.assertTrue(dec_res.success)
        self.assertEqual(fm.read_file(self.admin, "R_and_D/keys.conf"), secret_body)
        meta_after = fm.inspect_file_integrity(self.admin, "R_and_D/keys.conf")
        self.assertEqual(meta_before["sha256"], meta_after["sha256"])

    def test_05_self_healing_backup_restore_and_archive_envelope_check(self) -> None:
        """Backup restore reconstructs damaged snapshot files from verified archive.tar.gz."""
        svc = SystemAdminService()
        test_env = self.base / "test_env"
        backups = self.base / "backups"
        reports = self.base / "reports"
        restored_dir = self.base / "restored_clean"

        svc.setup_test_environment(self.admin, target_dir=test_env, report_dir=reports, stream=False)
        svc.create_backup(
            self.admin, source_dir=test_env, backup_root=backups, report_dir=reports, stream=False
        )

        slot_dir = sorted(backups.glob("backup_*"))[-1]
        # Corrupt the uncompressed snapshot inside the backup slot while archive.tar.gz stays intact
        damaged_snap_file = slot_dir / "files" / "HR_Department" / "leave_policy_2026.txt"
        damaged_snap_file.unlink()

        # Restore should self-heal from verified archive.tar.gz automatically!
        restore_res = svc.restore_backup(
            self.admin,
            dest_dir=restored_dir,
            backup_id=slot_dir.name,
            backup_root=backups,
            report_dir=reports,
            stream=False,
        )
        self.assertEqual(restore_res.return_code, 0, msg=restore_res.stderr)
        self.assertIn("YES (Reconstructed from SHA-256 verified archive.tar.gz)", restore_res.stdout)
        self.assertTrue((restored_dir / "HR_Department" / "leave_policy_2026.txt").is_file())

        # Now corrupt archive.tar.gz itself -> dual-layer verify must detect envelope tampering
        (slot_dir / "archive.tar.gz").write_bytes(b"corrupted-gzip-stream")
        ver_arc_fail = svc.verify_backup(
            self.admin,
            backup_id=slot_dir.name,
            backup_root=backups,
            report_dir=reports,
            stream=False,
        )
        self.assertEqual(ver_arc_fail.return_code, 4)
        self.assertIn("archive.tar.gz", ver_arc_fail.stdout)

    def test_06_pi_bitmask_scheduler_pipeline_and_algorithm_profiler(self) -> None:
        """Verify Pi throttle bitmask decode, cron preview, compliance pipeline & profiler."""
        svc = SystemAdminService()
        reports = self.base / "reports"
        test_env = self.base / "pipeline_env"
        backups = self.base / "pipeline_backups"
        audit_log = self.base / "pipeline_audit.log"

        # 1. Test Raspberry Pi vcgencmd 0x50005 bitmask decoding
        mon_sim = run_bash_script(
            "resource_monitor.sh",
            args=["--simulate-throttled", "0x50005", "--report-dir", to_bash_path(reports)],
            actor="admin",
        )
        self.assertEqual(mon_sim.return_code, 0, msg=mon_sim.stderr)
        self.assertIn("UNDER-VOLTAGE-NOW", mon_sim.stdout)
        self.assertIn("THROTTLED-NOW", mon_sim.stdout)
        self.assertIn("PAST-UNDER-VOLTAGE", mon_sim.stdout)

        # 2. Test scheduler_manager.sh preview
        sched_res = svc.manage_schedule(
            self.admin, action="preview", profile="frequent", report_dir=reports, stream=False
        )
        self.assertEqual(sched_res.return_code, 0, msg=sched_res.stderr)
        self.assertIn("OS_ADMIN_SUITE_MANAGED", sched_res.stdout)

        # 3. Test bounded watchdog (2 quick cycles)
        wd = svc.run_continuous_watchdog(
            self.admin, cycles=2, interval_sec=0.0, report_dir=reports, stream=False
        )
        self.assertEqual(wd.cycles_completed, 2)

        # 4. Test full 6-stage compliance pipeline (including auto-seed & JSON report)
        log_audit_event("admin", "PIPELINE_INIT", "Starting test pipeline", log_path=audit_log)
        pipe = svc.run_full_compliance_pipeline(
            self.admin,
            target_dir=test_env,
            backup_root=backups,
            report_dir=reports,
            audit_log_path=audit_log,
            stream=False,
        )
        self.assertIn(pipe.overall_status, ("HEALTHY_COMPLIANT", "ATTENTION_REQUIRED"))
        self.assertTrue(pipe.report_txt_path.is_file())
        self.assertTrue(pipe.report_json_path.is_file())

        # 5. Test empirical algorithmic performance profiler
        profiler = PerformanceProfiler()
        bench = profiler.run_suite(self.admin, report_dir=reports)
        self.assertGreaterEqual(len(bench.metrics), 7)
        self.assertTrue(bench.report_txt_path.is_file())
        self.assertTrue(bench.report_json_path.is_file())

    def test_07_time_manager_details_validation_and_ntp_aware_updates(self) -> None:
        """TimeManager exposes timezone/NTP telemetry, blocks invalid/non-admin edits, and pauses NTP safely."""
        tm = TimeManager()
        restricted = UserSession("kiosk", "restricted", False, "2026-12-06 00:00:00")

        with self.assertRaises(PermissionDeniedError):
            tm.get_time_details(restricted)

        details = tm.get_time_details(self.alice)
        self.assertTrue(details.timezone)
        self.assertIn("UTC", details.utc_datetime)
        self.assertRegex(details.utc_offset, r"^[+-]\d{2}:\d{2}$")

        # Standard user cannot alter system clock or timezone
        with self.assertRaises(PermissionDeniedError):
            tm.set_system_datetime(self.alice, "2026-12-06 14:30:00")
        with self.assertRaises(PermissionDeniedError):
            tm.set_timezone(self.alice, "UTC")

        # Strict format & range validation before touching OS commands
        self.assertEqual(tm.validate_datetime_str("2026-12-06 09:05"), "2026-12-06 09:05:00")
        with self.assertRaises(TimeConfigError):
            tm.validate_date_str("2026-02-30")
        with self.assertRaises(TimeConfigError):
            tm.validate_date_str("1998-05-01")
        with self.assertRaises(TimeConfigError):
            tm.validate_time_str("25:10:00")
        with self.assertRaises(TimeConfigError):
            tm.validate_timezone_str("../../etc/passwd")

        # Simulate NTP=yes -> set_system_datetime must pause NTP first, then set-time
        calls: list[list[str]] = []

        def fake_priv(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            mock.patch("os_admin.time_manager.log_audit_event"),
            mock.patch("shutil.which", return_value="/usr/bin/timedatectl"),
            mock.patch.object(tm, "_query_timedatectl_props", return_value={"NTP": "yes", "Timezone": "UTC"}),
            mock.patch.object(tm, "_run_privileged", side_effect=fake_priv),
            mock.patch.object(tm, "_get_all_timezones", return_value=["UTC", "Europe/London", "America/Toronto"]),
        ):
            res_dt = tm.set_system_datetime(self.admin, "2026-12-06 15:45")
            self.assertTrue(res_dt.success)
            self.assertTrue(res_dt.ntp_paused_automatically)
            self.assertEqual(calls[0], ["/usr/bin/timedatectl", "set-ntp", "false"])
            self.assertEqual(calls[1], ["/usr/bin/timedatectl", "set-time", "2026-12-06 15:45:00"])

            calls.clear()
            res_tz = tm.set_timezone(self.admin, "europe/london")
            self.assertTrue(res_tz.success)
            self.assertEqual(calls[0], ["/usr/bin/timedatectl", "set-timezone", "Europe/London"])

        with mock.patch("os_admin.time_manager.log_audit_event"):
            rep = tm.export_time_report(self.alice, report_dir=self.base / "time_reports")
        self.assertTrue(rep.is_file())
        self.assertIn("IANA Timezone", rep.read_text(encoding="utf-8"))

    def test_07b_time_manager_sudo_escalation_ubuntu_and_raspberry_pi(self) -> None:
        """_run_privileged escalates to interactive/askpass sudo on Ubuntu sudo-rs while keeping Pi NOPASSWD fast."""
        target_cmd = ["/usr/bin/timedatectl", "set-timezone", "America/Adak"]

        # 1. Raspberry Pi NOPASSWD: `sudo -n` succeeds immediately without interactive prompt
        with (
            mock.patch("os.geteuid", return_value=1000),
            mock.patch("shutil.which", return_value="/usr/bin/sudo"),
            mock.patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess(["/usr/bin/sudo", "-n", *target_cmd], 0, "", ""),
            ) as run_pi,
        ):
            res_pi = TimeManager._run_privileged(target_cmd)
            self.assertEqual(res_pi.returncode, 0)
            self.assertEqual(run_pi.call_count, 1)
            self.assertEqual(run_pi.call_args[0][0], ["/usr/bin/sudo", "-n", *target_cmd])

        # 2. Ubuntu `sudo-rs`: `sudo -n` emits "sudo: interactive authentication is required" -> escalates on TTY
        ubuntu_calls: list[list[str]] = []

        def fake_ubuntu_tty_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            ubuntu_calls.append(cmd)
            if "-n" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 1, stdout="", stderr="sudo: interactive authentication is required\n"
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            mock.patch("os.geteuid", return_value=1000),
            mock.patch("shutil.which", return_value="/usr/bin/sudo"),
            mock.patch("sys.stdin.isatty", return_value=True),
            mock.patch("os_admin.time_manager.print_info"),
            mock.patch("subprocess.run", side_effect=fake_ubuntu_tty_run),
        ):
            res_ubuntu = TimeManager._run_privileged(target_cmd)
            self.assertEqual(res_ubuntu.returncode, 0)
            self.assertEqual(
                ubuntu_calls,
                [
                    ["/usr/bin/sudo", "-n", *target_cmd],
                    ["/usr/bin/sudo", *target_cmd],
                ],
            )

        # 3. Headless SUDO_ASKPASS with Ubuntu `sudo-rs` -> escalates via `sudo -A`
        askpass_calls: list[list[str]] = []

        def fake_askpass_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            askpass_calls.append(cmd)
            if "-n" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 1, stdout="", stderr="sudo: interactive authentication is required\n"
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            mock.patch("os.geteuid", return_value=1000),
            mock.patch("shutil.which", return_value="/usr/bin/sudo"),
            mock.patch("sys.stdin.isatty", return_value=False),
            mock.patch.dict("os.environ", {"SUDO_ASKPASS": "/usr/bin/askpass"}, clear=False),
            mock.patch("subprocess.run", side_effect=fake_askpass_run),
        ):
            res_ask = TimeManager._run_privileged(target_cmd)
            self.assertEqual(res_ask.returncode, 0)
            self.assertEqual(
                askpass_calls,
                [
                    ["/usr/bin/sudo", "-n", *target_cmd],
                    ["/usr/bin/sudo", "-A", *target_cmd],
                ],
            )

        # 4. Non-auth failure (e.g. user not in sudoers) must NOT re-prompt interactively
        with (
            mock.patch("os.geteuid", return_value=1000),
            mock.patch("shutil.which", return_value="/usr/bin/sudo"),
            mock.patch("sys.stdin.isatty", return_value=True),
            mock.patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess(
                    ["/usr/bin/sudo", "-n", *target_cmd],
                    1,
                    stdout="",
                    stderr="sudo: guest is not in the sudoers file.\n",
                ),
            ) as run_denied,
        ):
            res_denied = TimeManager._run_privileged(target_cmd)
            self.assertEqual(res_denied.returncode, 1)
            self.assertEqual(run_denied.call_count, 1)

    def test_08_live_htop_rbac_flags_and_memory_breakdown(self) -> None:
        """Menu 3 htop launcher enforces --readonly for standard users and supports %MEM sorting."""
        svc = SystemAdminService()
        restricted = UserSession("kiosk", "restricted", False, "2026-12-06 00:00:00")

        with self.assertRaises(PermissionDeniedError):
            svc.launch_live_htop(restricted)

        with (
            mock.patch("os_admin.health_service.log_audit_event"),
            mock.patch("shutil.which", side_effect=lambda b: "/usr/bin/htop" if b == "htop" else None),
            mock.patch("sys.stdin.isatty", return_value=True),
            mock.patch("sys.stdout.isatty", return_value=True),
            mock.patch("subprocess.run") as run_mock,
        ):
            svc.launch_live_htop(self.alice, sort_by_memory=True)
            std_cmd = run_mock.call_args[0][0]
            self.assertEqual(std_cmd, ["/usr/bin/htop", "--readonly", "--sort-key=PERCENT_MEM"])

            run_mock.reset_mock()
            svc.launch_live_htop(self.admin, sort_by_memory=False)
            adm_cmd = run_mock.call_args[0][0]
            self.assertEqual(adm_cmd, ["/usr/bin/htop"])

        mem = svc.get_live_memory_breakdown(self.alice, top_n=5)
        self.assertGreater(mem.total_mb, 0)
        self.assertGreaterEqual(mem.used_percent, 0.0)
        self.assertLessEqual(mem.used_percent, 100.0)


if __name__ == "__main__":
    unittest.main()

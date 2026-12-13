"""
tests/test_bash_console.py
==========================
Tests custom Bash command execution, role restrictions, destructive command
guardrails (including Raspberry Pi /dev/mmcblk0 SD protection), empty inputs,
non-zero exit codes, and subprocess timeout recovery.
"""

from __future__ import annotations

import unittest

import tests  # noqa: F401  (must precede os_admin imports: isolates state)
from os_admin.auth_manager import PermissionDeniedError, UserSession
from os_admin.bash_console import execute_custom_bash


class TestCustomBashConsole(unittest.TestCase):
    def setUp(self) -> None:
        self.admin = UserSession("admin", "admin", True, "2026-12-05 12:00:00")
        self.std_denied = UserSession("bob", "standard", False, "2026-12-05 12:00:00")
        self.restricted = UserSession("guest", "restricted", False, "2026-12-05 12:00:00")

    def test_valid_bash_command_execution(self) -> None:
        res = execute_custom_bash(self.admin, "echo 'RaspberryPi-Linux-OK'")
        self.assertEqual(res.return_code, 0)
        self.assertFalse(res.blocked)
        self.assertIn("RaspberryPi-Linux-OK", res.stdout)

    def test_unauthorized_roles_cannot_execute_custom_bash(self) -> None:
        with self.assertRaises(PermissionDeniedError):
            execute_custom_bash(self.restricted, "ls -la")
        with self.assertRaises(PermissionDeniedError):
            execute_custom_bash(self.std_denied, "whoami")

    def test_empty_command_handled_gracefully(self) -> None:
        res = execute_custom_bash(self.admin, "   ")
        self.assertTrue(res.blocked)
        self.assertEqual(res.error_type, "EmptyCommandError")

    def test_dangerous_commands_blocked_by_guardrails(self) -> None:
        dangerous_samples = [
            "rm -rf /",
            "rm -fr /* --no-preserve-root",
            "mkfs.ext4 /dev/sda1",
            "dd if=/dev/zero of=/dev/mmcblk0 bs=4M",  # Raspberry Pi SD card!
            ":(){ :|:& };:",
            "sudo shutdown -h now",
            "cat /etc/shadow",
            "chmod -R 777 /",
        ]
        for cmd in dangerous_samples:
            with self.subTest(cmd=cmd):
                res = execute_custom_bash(self.admin, cmd)
                self.assertTrue(res.blocked, msg=f"Expected command to be blocked: {cmd}")
                self.assertEqual(res.error_type, "DangerousCommandBlockedError")

    def test_timeout_handling_terminates_hung_command(self) -> None:
        res = execute_custom_bash(self.admin, "sleep 4", timeout_sec=1)
        self.assertTrue(res.timed_out)
        self.assertEqual(res.return_code, 124)
        self.assertEqual(res.error_type, "TimeoutExpired")

    def test_invalid_timeout_parameter_caught(self) -> None:
        res = execute_custom_bash(self.admin, "echo hi", timeout_sec=0)
        self.assertEqual(res.error_type, "ValueError")


if __name__ == "__main__":
    unittest.main()

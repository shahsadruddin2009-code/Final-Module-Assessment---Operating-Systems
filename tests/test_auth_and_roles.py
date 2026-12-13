"""
tests/test_auth_and_roles.py
============================
Tests User Authentication, PBKDF2-SHA256 storage, Admin/Standard/Restricted
role transitions, Web-Browse-Only URL sandboxing, and OS provisioning dry-run.
"""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import tests  # noqa: F401  (must precede os_admin imports: isolates state)
import main
from os_admin.auth_manager import (
    AUTOMATION_ACTOR,
    DEFAULT_ADMIN_PASSWORD,
    DEFAULT_ADMIN_USERNAME,
    EVENT_DELETED,
    EVENT_DISABLED,
    EVENT_PASSWORD_CHANGED,
    EVENT_ROLE_CHANGED,
    AccountDisabledError,
    AuthError,
    AuthManager,
    PermissionDeniedError,
    SessionInvalidError,
    UserDatabaseError,
    hash_secret,
)
from os_admin.config import PBKDF2_ITERATIONS, PBKDF2_LEGACY_ITERATIONS
from os_admin.browser_sandbox import (
    BrowserSecurityError,
    fetch_web_preview,
    launch_external_browser,
    validate_and_normalise_url,
)
from os_admin.ui import UserCancelledInput, prompt_password


class TestAuthAndRestrictedRoles(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_file = Path(self.tmp.name) / "users.json"
        self.auth = AuthManager(db_path=self.db_file)
        self.admin_session = self.auth.authenticate(
            DEFAULT_ADMIN_USERNAME, DEFAULT_ADMIN_PASSWORD
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_bootstrap_admin_and_hashed_storage(self) -> None:
        """Passwords must never be stored in plaintext inside users.json."""
        self.assertTrue(self.admin_session.is_admin)
        raw_json = self.db_file.read_text(encoding="utf-8")
        self.assertNotIn(DEFAULT_ADMIN_PASSWORD, raw_json)
        parsed = json.loads(raw_json)
        self.assertEqual(len(parsed["admin"]["salt"]), 32)
        self.assertEqual(len(parsed["admin"]["password_hash"]), 64)

    def test_invalid_credentials_rejected(self) -> None:
        with self.assertRaises(AuthError):
            self.auth.authenticate("admin", "WrongPassword123")
        with self.assertRaises(AuthError):
            self.auth.authenticate("nonexistent", DEFAULT_ADMIN_PASSWORD)

    def test_create_restricted_and_standard_users(self) -> None:
        """Admin can create restricted browse-only and standard users."""
        self.auth.create_user(
            self.admin_session,
            username="kiosk_guest",
            password="GuestPass123",
            role="restricted",
            allow_custom_bash=True,  # Must be forced False for restricted role!
        )
        guest = self.auth.authenticate("kiosk_guest", "GuestPass123")
        self.assertTrue(guest.is_restricted)
        self.assertFalse(guest.can_access_local_files())
        self.assertFalse(guest.can_run_custom_bash())

        # Restricted user cannot create other users
        with self.assertRaises(PermissionDeniedError):
            self.auth.create_user(guest, "hacker", "Secret123", role="admin")

    def test_protect_last_remaining_admin(self) -> None:
        """System must block deleting or demoting the sole remaining administrator."""
        with self.assertRaises(AuthError):
            self.auth.delete_user(self.admin_session, "admin")
        with self.assertRaises(AuthError):
            self.auth.update_user_mode(self.admin_session, "admin", "restricted")

    def test_browser_sandbox_allows_https_and_blocks_local_files(self) -> None:
        """Restricted browser sandbox must permit external sites and block local computer paths."""
        self.assertEqual(
            validate_and_normalise_url("raspberrypi.com/documentation"),
            "https://raspberrypi.com/documentation",
        )
        self.assertEqual(
            validate_and_normalise_url("https://ubuntu.com"),
            "https://ubuntu.com",
        )

        blocked_inputs = [
            "file:///etc/passwd",
            "file:/home/pi/secret.txt",
            "/etc/shadow",
            "../data/users.json",
            "~/Documents/private.pdf",
            "javascript:alert(1)",
            "http://localhost:8080/admin",
            "http://127.0.0.1:5000",
            "http://192.168.1.10",
            "https://example.com;cat /etc/passwd",
        ]
        for unsafe in blocked_inputs:
            with self.subTest(unsafe=unsafe):
                with self.assertRaises(BrowserSecurityError):
                    validate_and_normalise_url(unsafe)

    def test_os_provisioner_dry_run_for_restricted_user(self) -> None:
        """Hybrid OS provisioner dry-run outputs rbash and setfacl isolation commands."""
        self.auth.create_user(
            self.admin_session,
            username="pi_visitor",
            password="VisitorPass99",
            role="restricted",
        )
        res = self.auth.provision_linux_os_account(
            self.admin_session,
            username="pi_visitor",
            apply_os=False,
            workspace_dir=Path(self.tmp.name),
        )
        self.assertEqual(res.return_code, 0, msg=res.stderr)
        self.assertIn("rbash", res.stdout)
        self.assertIn("setfacl", res.stdout)

    def test_web_preview_extracts_body_after_large_script_head(self) -> None:
        """Pages with >64 KB of inline <script> before <body> (e.g. Google) still yield body text."""
        large_js = "var x = 1;\n" * 7000  # ~77 KB inside <script>
        html_payload = (
            f"<html><head><title>Google</title><script>{large_js}</script></head>"
            f"<body><div>Gmail Images Advanced search</div></body></html>"
        ).encode("utf-8")

        fake_resp = io.BytesIO(html_payload)
        fake_resp.status = 200  # type: ignore[attr-defined]
        fake_resp.headers = mock.Mock(get_content_charset=lambda: "utf-8")  # type: ignore[attr-defined]
        cm = mock.MagicMock()
        cm.__enter__.return_value = fake_resp

        with (
            mock.patch("os_admin.browser_sandbox.log_audit_event"),
            mock.patch("urllib.request.urlopen", return_value=cm),
        ):
            preview = fetch_web_preview(self.admin_session, "www.google.com")

        self.assertEqual(preview.status_code, 200)
        self.assertEqual(preview.title, "Google")
        self.assertIn("Advanced search", preview.content_snippet)

    def test_launch_external_browser_uses_env_browser_over_remote_ssh(self) -> None:
        """Remote-SSH sessions with $BROWSER set open the real host browser instead of lynx."""
        helper = "/home/user/.vscode-server/bin/helpers/browser.sh"
        with (
            mock.patch.dict(
                os.environ,
                {"DISPLAY": "", "WAYLAND_DISPLAY": "", "BROWSER": helper},
                clear=False,
            ),
            mock.patch("os_admin.browser_sandbox.log_audit_event"),
            mock.patch(
                "shutil.which",
                side_effect=lambda name: helper if name == helper else None,
            ),
            mock.patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess([helper], 0),
            ) as run_mock,
        ):
            msg = launch_external_browser(self.admin_session, "www.google.com")

        self.assertIn("browser.sh", msg)
        run_mock.assert_called_once()
        self.assertEqual(run_mock.call_args[0][0], [helper, "https://www.google.com"])

    def test_launch_external_browser_uses_valid_lynx_restriction_flags(self) -> None:
        """Headless terminal mode must pass valid lynx restriction flags (not invalid -nolocal)."""
        with (
            mock.patch.dict(
                os.environ,
                {"DISPLAY": "", "WAYLAND_DISPLAY": "", "BROWSER": ""},
                clear=False,
            ),
            mock.patch("os_admin.browser_sandbox.log_audit_event"),
            mock.patch(
                "shutil.which",
                side_effect=lambda name: "/usr/bin/lynx" if name == "lynx" else None,
            ),
            mock.patch("subprocess.run") as run_mock,
        ):
            msg = launch_external_browser(self.admin_session, "www.google.com")

        self.assertIn("lynx", msg)
        invoked_cmd = run_mock.call_args[0][0]
        self.assertEqual(invoked_cmd[0], "/usr/bin/lynx")
        self.assertEqual(invoked_cmd[-1], "https://www.google.com")
        self.assertIn("-validate", invoked_cmd)
        self.assertNotIn("-nolocal", invoked_cmd)


class TestAccountLifecycleAndHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        audit_patch = mock.patch("os_admin.auth_manager.log_audit_event")
        audit_patch.start()
        self.addCleanup(audit_patch.stop)
        self.db_file = Path(self.tmp.name) / "users.json"
        self.auth = AuthManager(db_path=self.db_file)
        self.admin = self.auth.authenticate(DEFAULT_ADMIN_USERNAME, DEFAULT_ADMIN_PASSWORD)

    def test_corrupt_user_database_fails_closed(self) -> None:
        """A damaged users.json must never be replaced by a fresh default administrator."""
        self.auth.create_user(self.admin, "alice", "Wonder#Land1", role="standard")
        truncated = '{"admin": {"role": "adm'
        self.db_file.write_text(truncated, encoding="utf-8")

        with self.assertRaises(UserDatabaseError):
            AuthManager(db_path=self.db_file)
        self.assertEqual(self.db_file.read_text(encoding="utf-8"), truncated)

    def test_demoted_admin_loses_bash_and_stale_session_rights(self) -> None:
        """Demotion drops Bash access and a pre-demotion session cannot manage users."""
        self.auth.create_user(self.admin, "second_admin", "Str0ng#Pass", role="admin")
        stale = self.auth.authenticate("second_admin", "Str0ng#Pass")

        self.auth.update_user_mode(self.admin, "second_admin", "standard")
        self.assertTrue(stale.is_admin)  # The in-memory snapshot still claims admin
        with self.assertRaises(dataclasses.FrozenInstanceError):
            stale.role = "admin"  # type: ignore[misc]
        with self.assertRaises(PermissionDeniedError):
            self.auth.create_user(stale, "intruder", "Str0ng#Pass", role="admin")

        refreshed = self.auth.refresh_session(stale)
        self.assertEqual(refreshed.role, "standard")
        self.assertFalse(refreshed.can_run_custom_bash())

        self.auth.delete_user(self.admin, "second_admin")
        with self.assertRaises(SessionInvalidError):
            self.auth.refresh_session(stale)

    def test_change_password_needs_current_password_policy_and_history(self) -> None:
        self.auth.create_user(self.admin, "carol", "First#Pass1", role="standard")
        carol = self.auth.authenticate("carol", "First#Pass1")

        with self.assertRaises(PermissionDeniedError):
            self.auth.reset_password(carol, "carol", "Second#Pass2")
        with self.assertRaises(AuthError):
            self.auth.change_password(carol, "not-the-password", "Second#Pass2")

        rejected = {
            "too short": "Ab#1",
            "single character class": "alllowercaseletters",
            "contains username": "Xcarol#99",
            "same as current": "First#Pass1",
            "bootstrap default": DEFAULT_ADMIN_PASSWORD,
        }
        for why, candidate in rejected.items():
            with self.subTest(why=why), self.assertRaises(AuthError):
                self.auth.change_password(carol, "First#Pass1", candidate)

        self.auth.change_password(carol, "First#Pass1", "Second#Pass2")
        with self.assertRaises(AuthError):
            self.auth.change_password(carol, "Second#Pass2", "First#Pass1")  # Recently used
        self.assertEqual(self.auth.authenticate("carol", "Second#Pass2").username, "carol")

    def test_forced_password_change_for_default_temporary_and_reset_passwords(self) -> None:
        self.assertTrue(self.admin.must_change_password)  # Published bootstrap default
        self.auth.change_password(self.admin, DEFAULT_ADMIN_PASSWORD, "Fresh#Start9")
        admin = self.auth.authenticate(DEFAULT_ADMIN_USERNAME, "Fresh#Start9")
        self.assertFalse(admin.must_change_password)

        self.auth.create_user(admin, "dave", "Temp#Pass12", role="standard")
        dave = self.auth.authenticate("dave", "Temp#Pass12")
        self.assertTrue(dave.must_change_password)
        self.auth.change_password(dave, "Temp#Pass12", "Own#Choice34")
        self.assertFalse(self.auth.authenticate("dave", "Own#Choice34").must_change_password)

        self.auth.reset_password(admin, "dave", "Reset#Pass56")
        self.assertTrue(self.auth.authenticate("dave", "Reset#Pass56").must_change_password)

    def test_expired_password_requires_change(self) -> None:
        auth = AuthManager(db_path=self.db_file, password_max_age_days=30)
        auth.create_user(
            self.admin, "erin", "Valid#Pass12", role="standard", must_change_password=False
        )
        self.assertFalse(auth.authenticate("erin", "Valid#Pass12").must_change_password)

        in_31_days = time.time() + 31 * 86_400
        with mock.patch("os_admin.auth_manager.time.time", return_value=in_31_days):
            self.assertTrue(auth.authenticate("erin", "Valid#Pass12").must_change_password)

    def test_disabled_account_cannot_log_in_until_re_enabled(self) -> None:
        self.auth.create_user(self.admin, "frank", "Valid#Pass12", role="standard")
        self.auth.set_account_enabled(self.admin, "frank", False)

        with self.assertRaises(AccountDisabledError):
            self.auth.authenticate("frank", "Valid#Pass12")
        with self.assertRaises(AuthError) as wrong_pwd:
            self.auth.authenticate("frank", "wrong-password")
        # Account status is only disclosed to someone who knows the password
        self.assertNotIsInstance(wrong_pwd.exception, AccountDisabledError)

        with self.assertRaises(AuthError):
            self.auth.set_account_enabled(self.admin, DEFAULT_ADMIN_USERNAME, False)

        self.auth.set_account_enabled(self.admin, "frank", True)
        self.assertEqual(self.auth.authenticate("frank", "Valid#Pass12").username, "frank")

    def test_session_reports_previous_login_and_failures_since(self) -> None:
        self.auth.create_user(self.admin, "gina", "Valid#Pass12", role="standard")
        first = self.auth.authenticate("gina", "Valid#Pass12")
        self.assertEqual(first.last_login_at, "")

        for _ in range(2):
            with self.assertRaises(AuthError):
                self.auth.authenticate("gina", "wrong-password")
        second = self.auth.authenticate("gina", "Valid#Pass12")
        self.assertEqual(second.failed_since_last_login, 2)
        self.assertTrue(second.last_login_at)

    def test_reserved_names_self_delete_and_no_hash_leak(self) -> None:
        for reserved in ("root", "system", "cli-admin"):
            with self.subTest(reserved=reserved), self.assertRaises(AuthError):
                self.auth.create_user(self.admin, reserved, "Valid#Pass12", role="standard")

        created = self.auth.create_user(self.admin, "harry", "Valid#Pass12", role="admin")
        self.assertNotIn("password_hash", created)
        self.assertNotIn("salt", created)

        # Blocked even though a second administrator now exists
        with self.assertRaises(AuthError):
            self.auth.delete_user(self.admin, DEFAULT_ADMIN_USERNAME)

    def test_concurrent_failed_logins_are_all_counted(self) -> None:
        """Parallel wrong guesses must not overwrite each other's failure count."""
        attempts = 8
        auth = AuthManager(db_path=self.db_file, max_failed_attempts=attempts + 1)
        auth.create_user(self.admin, "ivan", "Valid#Pass12", role="standard")

        def wrong_guess() -> None:
            with self.assertRaises(AuthError):
                auth.authenticate("ivan", "wrong-password")

        threads = [threading.Thread(target=wrong_guess) for _ in range(attempts)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        ivan = next(u for u in auth.list_users() if u["username"] == "ivan")
        self.assertEqual(ivan["failed_attempts"], attempts)

    def _rewrite_credential(self, username: str, password: str, iterations: int, record_count: bool) -> None:
        """Replace a stored credential with one hashed at an older work factor."""
        users = json.loads(self.db_file.read_text(encoding="utf-8"))
        salt_hex, digest_hex = hash_secret(password, iterations=iterations)
        users[username].update(salt=salt_hex, password_hash=digest_hex)
        users[username].pop("iterations", None)
        if record_count:
            users[username]["iterations"] = iterations
        self.db_file.write_text(json.dumps(users), encoding="utf-8")

    def test_old_work_factor_still_verifies_and_is_upgraded_at_login(self) -> None:
        self.auth.create_user(self.admin, "kate", "Valid#Pass12", role="standard")

        # Hash written before iteration counts were recorded
        self._rewrite_credential("kate", "Valid#Pass12", PBKDF2_LEGACY_ITERATIONS, record_count=False)
        self.assertEqual(self.auth.authenticate("kate", "Valid#Pass12").username, "kate")

        # Hash with a recorded, weaker work factor is re-hashed at the current one
        self._rewrite_credential("kate", "Valid#Pass12", 100_000, record_count=True)
        self.auth.authenticate("kate", "Valid#Pass12")
        stored = json.loads(self.db_file.read_text(encoding="utf-8"))["kate"]
        self.assertEqual(stored["iterations"], PBKDF2_ITERATIONS)
        self.assertEqual(self.auth.authenticate("kate", "Valid#Pass12").username, "kate")

    def test_account_listeners_receive_changes_and_failures_surface(self) -> None:
        events = []
        self.auth.add_account_listener(lambda event, user, actor: events.append((event, user)))
        self.auth.create_user(self.admin, "liam", "Valid#Pass12", role="standard")

        self.auth.update_user_mode(self.admin, "liam", "standard")  # Same role: no event
        self.auth.update_user_mode(self.admin, "liam", "restricted")
        self.auth.reset_password(self.admin, "liam", "Other#Pass34")
        self.auth.set_account_enabled(self.admin, "liam", False)
        self.auth.set_account_enabled(self.admin, "liam", True)  # Enabling revokes nothing
        self.auth.delete_user(self.admin, "liam")
        self.assertEqual(
            events,
            [
                (EVENT_ROLE_CHANGED, "liam"),
                (EVENT_PASSWORD_CHANGED, "liam"),
                (EVENT_DISABLED, "liam"),
                (EVENT_DELETED, "liam"),
            ],
        )

        def broken_listener(event: str, user: str, actor: object) -> None:
            raise RuntimeError("policy store offline")

        self.auth.create_user(self.admin, "mona", "Valid#Pass12", role="standard")
        self.auth.add_account_listener(broken_listener)
        with self.assertRaises(AuthError) as failed:
            self.auth.delete_user(self.admin, "mona")
        self.assertIn("policy store offline", str(failed.exception))

    def test_automation_token_is_scoped_revocable_and_tied_to_its_issuer(self) -> None:
        with self.assertRaises(AuthError):
            self.auth.authenticate_automation("anything", ["backup-now"])  # Disabled by default
        with self.assertRaises(AuthError):
            self.auth.issue_automation_token(self.admin, ["incident-response"])  # Never automatable

        self.auth.create_user(self.admin, "ops_admin", "Valid#Pass12", role="admin")
        ops = self.auth.authenticate("ops_admin", "Valid#Pass12")
        token = self.auth.issue_automation_token(ops, ["backup-now", "security-scan"])

        self.assertNotIn(token, self.auth.automation_file.read_text(encoding="utf-8"))
        if os.name == "posix":
            self.assertEqual(self.auth.automation_key_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.auth.read_automation_token(), token)

        session = self.auth.authenticate_automation(token, ["backup-now"])
        self.assertEqual((session.username, session.role), (AUTOMATION_ACTOR, "admin"))
        with self.assertRaises(PermissionDeniedError):
            self.auth.authenticate_automation(token, ["backup-now", "benchmark"])
        with self.assertRaises(AuthError):
            self.auth.authenticate_automation("0" * 64, ["backup-now"])
        with self.assertRaises(PermissionDeniedError):
            self.auth.create_user(session, "sneaky", "Valid#Pass12", role="admin")

        self.auth.set_account_enabled(self.admin, "ops_admin", False)
        with self.assertRaises(AuthError):
            self.auth.authenticate_automation(token, ["backup-now"])  # Issuer no longer active

        self.auth.set_account_enabled(self.admin, "ops_admin", True)
        self.auth.authenticate_automation(token, ["backup-now"])
        self.assertTrue(self.auth.revoke_automation_token(self.admin))
        self.assertIsNone(self.auth.read_automation_token())
        with self.assertRaises(AuthError):
            self.auth.authenticate_automation(token, ["backup-now"])

    def test_command_line_flags_require_admin_login_or_granted_token(self) -> None:
        app = mock.Mock(auth=self.auth)
        self.auth.change_password(self.admin, DEFAULT_ADMIN_PASSWORD, "Fresh#Start9")
        self.auth.create_user(
            self.admin, "nora", "Valid#Pass12", role="standard", must_change_password=False
        )

        def run_gate(username, actions, stdin_text=""):
            with (
                mock.patch("sys.stdin", io.StringIO(stdin_text)),
                mock.patch.dict(os.environ, {"OS_ADMIN_AUTOMATION_TOKEN": ""}),
                mock.patch("main.log_audit_event"),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                return main.authenticate_cli(app, username, actions)

        # Unattended (no terminal, no --user) and no token: refused
        self.assertIsNone(run_gate(None, ["backup-now"]))
        # --user with the right password but not an Administrator: refused
        self.assertIsNone(run_gate("nora", ["backup-now"], "Valid#Pass12\n"))
        # --user with a wrong password: refused
        self.assertIsNone(run_gate("admin", ["backup-now"], "wrong-password\n"))
        # --user Administrator: any action
        logged_in = run_gate("admin", ["incident-response"], "Fresh#Start9\n")
        self.assertEqual((logged_in.username, logged_in.role), ("admin", "admin"))

        # Unattended with the token: only what the token was granted
        self.auth.issue_automation_token(self.admin)
        self.assertEqual(run_gate(None, ["backup-now"]).username, AUTOMATION_ACTOR)
        self.assertIsNone(run_gate(None, ["backup-now", "incident-response"]))

    def test_cli_session_follows_changes_made_from_another_terminal(self) -> None:
        self.auth.create_user(self.admin, "owen", "Valid#Pass12", role="standard", allow_custom_bash=True)
        app = main.OSAdminCLIApp.__new__(main.OSAdminCLIApp)  # Only the session logic is needed
        app.auth = self.auth
        app.session = self.auth.authenticate("owen", "Valid#Pass12")
        self.assertTrue(app.session.can_run_custom_bash())

        self.auth.update_user_mode(self.admin, "owen", "restricted")  # "Other terminal"
        self.assertTrue(app.session.is_restricted)
        self.assertFalse(app.session.can_run_custom_bash())

        self.auth.set_account_enabled(self.admin, "owen", False)
        with self.assertRaises(SessionInvalidError):
            app.session

    def test_password_prompt_cancels_when_piped_input_is_exhausted(self) -> None:
        """End of piped stdin must cancel the prompt instead of re-prompting forever."""
        with mock.patch("sys.stdin", io.StringIO("")), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(UserCancelledInput):
                prompt_password("Password")


if __name__ == "__main__":
    unittest.main()

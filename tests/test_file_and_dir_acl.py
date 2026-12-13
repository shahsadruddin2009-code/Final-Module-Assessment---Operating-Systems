"""
tests/test_file_and_dir_acl.py
==============================
Tests WorkspaceFileManager:
  - Safe file & folder creation with duplicate detection (never overwrites)
  - Optional PBKDF2 password-protected folders
  - Granular Administrator DAC modes ('none', 'read', 'write', 'edit')
  - Strict denial of local file access for 'restricted' browse-only users
  - Path traversal prevention
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import tests  # noqa: F401  (must precede os_admin imports: isolates state)
from os_admin.auth_manager import PermissionDeniedError, UserSession
from os_admin.config import PBKDF2_ITERATIONS
from os_admin.file_manager import FileAccessError, WorkspaceFileManager


class TestFileAndDirectoryACL(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.workspace = base / "workspace"
        self.policies = base / "dir_policies.json"
        self.fm = WorkspaceFileManager(
            workspace_root=self.workspace,
            policies_file=self.policies,
        )

        self.admin = UserSession("admin", "admin", True, "2026-12-05 12:00:00")
        self.alice = UserSession("alice", "standard", False, "2026-12-05 12:00:00")
        self.bob = UserSession("bob", "standard", False, "2026-12-05 12:00:00")
        self.kiosk = UserSession("kiosk", "restricted", False, "2026-12-05 12:00:00")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_duplicate_folder_and_file_checks_preserve_existing_data(self) -> None:
        """Creating an already-existing folder or file must return already_exists=True and not overwrite."""
        d1 = self.fm.create_directory(self.admin, "Projects")
        self.assertTrue(d1.success)
        self.assertFalse(d1.already_exists)

        d2 = self.fm.create_directory(self.admin, "Projects")
        self.assertFalse(d2.success)
        self.assertTrue(d2.already_exists)
        self.assertIn("already exists", d2.message)

        f1 = self.fm.create_file(self.admin, "Projects/readme.txt", "Original Content")
        self.assertTrue(f1.success)
        self.assertFalse(f1.already_exists)

        f2 = self.fm.create_file(self.admin, "Projects/readme.txt", "Attempted Overwrite")
        self.assertFalse(f2.success)
        self.assertTrue(f2.already_exists)
        self.assertIn("already exists", f2.message)

        # Verify original content is completely untouched
        self.assertEqual(self.fm.read_file(self.admin, "Projects/readme.txt"), "Original Content")

    def test_password_protected_directory_enforcement(self) -> None:
        """Password-protected folders require the correct folder password even when access is granted."""
        self.fm.create_directory(self.admin, "Vault", password="VaultSecret!9")
        self.fm.create_file(
            self.admin,
            "Vault/keys.txt",
            "Top Secret Payload",
            dir_password="VaultSecret!9",
        )
        self.fm.grant_directory_access(self.admin, "Vault", "alice", "read")

        # Missing password -> rejected
        with self.assertRaises(FileAccessError):
            self.fm.read_file(self.alice, "Vault/keys.txt")

        # Wrong password -> rejected
        with self.assertRaises(FileAccessError):
            self.fm.read_file(self.alice, "Vault/keys.txt", dir_password="WrongPassword")

        # Correct password -> succeeds
        content = self.fm.read_file(
            self.alice, "Vault/keys.txt", dir_password="VaultSecret!9"
        )
        self.assertEqual(content, "Top Secret Payload")

    def test_granular_read_write_edit_permissions(self) -> None:
        """Verify strict hierarchy: none < read < write < edit."""
        self.fm.create_directory(self.admin, "Finance")
        self.fm.create_file(self.admin, "Finance/report.txt", "Line 1\n")

        # 1. Default 'none': Alice cannot even read
        with self.assertRaises(PermissionDeniedError):
            self.fm.read_file(self.alice, "Finance/report.txt")

        # 2. Grant 'read': Alice can read, but CANNOT create/append/edit/delete
        self.fm.grant_directory_access(self.admin, "Finance", "alice", "read")
        self.assertEqual(self.fm.read_file(self.alice, "Finance/report.txt"), "Line 1\n")
        with self.assertRaises(PermissionDeniedError):
            self.fm.create_file(self.alice, "Finance/new.txt", "data")
        with self.assertRaises(PermissionDeniedError):
            self.fm.append_to_file(self.alice, "Finance/report.txt", "Line 2\n")

        # 3. Grant 'write': Alice can create new files & append, but CANNOT overwrite (edit) or delete
        self.fm.grant_directory_access(self.admin, "Finance", "alice", "write")
        self.assertTrue(self.fm.create_file(self.alice, "Finance/log.txt", "Entry A\n").success)
        self.assertTrue(self.fm.append_to_file(self.alice, "Finance/report.txt", "Line 2\n").success)
        with self.assertRaises(PermissionDeniedError):
            self.fm.edit_file(self.alice, "Finance/report.txt", "Replaced\n")
        with self.assertRaises(PermissionDeniedError):
            self.fm.delete_file(self.alice, "Finance/log.txt")

        # 4. Grant 'edit': Alice can now modify/overwrite and delete files
        self.fm.grant_directory_access(self.admin, "Finance", "alice", "edit")
        self.assertTrue(self.fm.edit_file(self.alice, "Finance/report.txt", "Updated Full Text\n").success)
        self.assertEqual(self.fm.read_file(self.alice, "Finance/report.txt"), "Updated Full Text\n")
        self.assertTrue(self.fm.delete_file(self.alice, "Finance/log.txt").success)

    def test_restricted_user_completely_blocked_from_computer_files(self) -> None:
        """Restricted (browse-only) users cannot list, read, or create any local files."""
        self.fm.create_directory(self.admin, "PublicDocs", default_access="edit")
        self.fm.create_file(self.admin, "PublicDocs/info.txt", "Hello")

        with self.assertRaises(PermissionDeniedError):
            self.fm.list_directory(self.kiosk, ".")
        with self.assertRaises(PermissionDeniedError):
            self.fm.read_file(self.kiosk, "PublicDocs/info.txt")
        with self.assertRaises(PermissionDeniedError):
            self.fm.create_file(self.kiosk, "PublicDocs/hack.txt", "x")

    def test_revoking_a_user_removes_grants_and_reassigns_owned_folders(self) -> None:
        """A deleted username must not leave access behind for a future account."""
        self.fm.create_directory(self.admin, "HR")
        self.fm.grant_directory_access(self.admin, "HR", "alice", "edit")
        self.fm.create_directory(self.alice, "HR/alice_private")  # Owned by alice
        self.fm.create_file(self.alice, "HR/alice_private/notes.txt", "secret")
        self.fm.grant_directory_access(self.admin, "HR", "bob", "read")

        with self.assertRaises(PermissionDeniedError):
            self.fm.revoke_user_access(self.bob, "alice")
        self.assertEqual(self.fm.revoke_user_access(self.admin, "alice"), 2)

        recreated_alice = UserSession("alice", "standard", False, "2026-12-07 09:00:00")
        with self.assertRaises(PermissionDeniedError):
            self.fm.read_file(recreated_alice, "HR/alice_private/notes.txt")
        owners = {pol["directory"]: pol["owner"] for pol in self.fm.list_policies(self.admin)}
        self.assertEqual(owners["HR/alice_private"], "admin")
        # Other users' grants are untouched
        self.assertEqual(self.fm.read_file(self.bob, "HR/alice_private/notes.txt"), "secret")

    def test_corrupt_policy_file_fails_closed_and_is_not_overwritten(self) -> None:
        self.fm.create_directory(self.admin, "Vault", password="Vault#Pass1")
        self.policies.write_text('{"Vault": {"password_prot', encoding="utf-8")

        with self.assertRaises(FileAccessError):
            self.fm.read_file(self.admin, "Vault/anything.txt")
        with self.assertRaises(FileAccessError):
            self.fm.create_directory(self.admin, "Other")
        self.assertEqual(self.policies.read_text(encoding="utf-8"), '{"Vault": {"password_prot')

    def test_secrets_made_at_an_older_work_factor_keep_working(self) -> None:
        """Folder passwords and encrypted files record the PBKDF2 count they were made with."""
        with mock.patch("os_admin.file_manager.PBKDF2_ITERATIONS", 100_000), mock.patch(
            "os_admin.auth_manager.PBKDF2_ITERATIONS", 100_000
        ):
            self.fm.create_directory(self.admin, "Old", password="Folder#Pass1")
            self.fm.create_file(self.admin, "Old/report.txt", "quarterly", dir_password="Folder#Pass1")
            self.fm.encrypt_file(self.admin, "Old/report.txt", "File#Secret1", dir_password="Folder#Pass1")

        envelope = json.loads((self.workspace / "Old" / "report.txt").read_text(encoding="utf-8"))
        self.assertEqual(envelope["iterations"], 100_000)
        self.assertNotEqual(envelope["iterations"], PBKDF2_ITERATIONS)

        self.fm.decrypt_file(self.admin, "Old/report.txt", "File#Secret1", dir_password="Folder#Pass1")
        self.assertEqual(
            self.fm.read_file(self.admin, "Old/report.txt", dir_password="Folder#Pass1"), "quarterly"
        )

    def test_path_traversal_outside_workspace_blocked(self) -> None:
        with self.assertRaises(FileAccessError):
            self.fm.read_file(self.admin, "../../outside_secret.txt")


if __name__ == "__main__":
    unittest.main()

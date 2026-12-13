"""
os_admin/file_manager.py
========================
Safe File & Folder Creation, Optional Directory Password Protection, and
Granular Administrator-Controlled Access Permissions ('read', 'write', 'edit').

FEATURE SUMMARY & ACCESS MATRIX:
1. Duplicate Protection:
   - `create_file()` and `create_directory()` ALWAYS check whether a file or
     directory of the same path already exists. If it exists, the operation does
     NOT overwrite existing content and returns an explicit status message.
2. Optional Directory Password Vault:
   - Directories can be created with or without password protection.
   - When password-protected, a salted PBKDF2-HMAC-SHA256 hash is stored in
     `data/dir_policies.json`. Accessing that folder requires supplying the
     directory password (unless the Administrator explicitly resets it).
3. Granular Discretionary Access Control (DAC) Levels:
   - 'none'  : User has zero access to the directory.
   - 'read'  : User can list directory contents and read file contents only.
   - 'write' : User can read/list AND create new files or append notes, but
               cannot overwrite/edit existing lines or delete files.
   - 'edit'  : Full access to read, create, modify/overwrite, and delete files.
   - Restricted ('restricted' role) users are blocked at the entry gate and
     cannot inspect or touch ANY local files on the computer.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from os_admin.auth_manager import (
    PermissionDeniedError,
    UserSession,
    check_credential,
    make_credential,
    normalise_username,
)
from os_admin.config import (
    DIR_POLICIES_FILE,
    PBKDF2_ITERATIONS,
    PBKDF2_LEGACY_ITERATIONS,
    PBKDF2_MAX_ITERATIONS,
    SALT_BYTES,
    USER_WORKSPACE_DIR,
    current_timestamp,
    ensure_runtime_directories,
    is_safe_user_path,
)
from os_admin.script_runner import log_audit_event, run_bash_script, to_bash_path
from os_admin.state_store import (
    StateFileCorruptError,
    exclusive_lock,
    read_json_object,
    write_json_atomic,
)

VALID_ACCESS_MODES = ("none", "read", "write", "edit")
VAULT_VERSION = "OSVAULT-1.0"
VAULT_CIPHER_ID = "PBKDF2-HMAC-SHA256-CTR+HMAC-SHA256"

# Numeric hierarchy makes privilege comparisons clean and bug-free
ACCESS_RANK: Dict[str, int] = {
    "none": 0,
    "read": 1,
    "write": 2,
    "edit": 3,
}


class FileAccessError(Exception):
    """Raised on invalid paths, missing passwords, or insufficient folder grants."""


def _xor_keystream(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    """
    Generate a deterministic 256-bit HMAC-SHA256 counter-mode keystream and XOR
    with `data` in 32 KiB chunks for fast, pure-stdlib stream encryption/decryption.
    """
    if not data:
        return b""

    out = bytearray()
    counter = 0
    chunk_size = 32768
    for offset in range(0, len(data), chunk_size):
        chunk = data[offset : offset + chunk_size]
        blocks_needed = (len(chunk) + 31) // 32
        ks_parts = []
        for _ in range(blocks_needed):
            ks_parts.append(
                hmac.new(
                    enc_key,
                    nonce + counter.to_bytes(8, "big"),
                    hashlib.sha256,
                ).digest()
            )
            counter += 1
        keystream = b"".join(ks_parts)[: len(chunk)]
        xored_int = int.from_bytes(chunk, "big") ^ int.from_bytes(keystream, "big")
        out.extend(xored_int.to_bytes(len(chunk), "big"))
    return bytes(out)


def _derive_vault_keys(passphrase: str, salt: bytes, iterations: int) -> Tuple[bytes, bytes]:
    """Derive independent 256-bit encryption and MAC keys via PBKDF2-HMAC-SHA256."""
    material = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        iterations,
        dklen=64,
    )
    return material[:32], material[32:]


@dataclass
class OperationOutcome:
    """Standardised result returned by File & Directory Manager operations."""

    success: bool
    already_exists: bool
    message: str
    target_path: Optional[Path] = None


class WorkspaceFileManager:
    """
    Manages workspace folders, files, optional directory passwords, and per-user
    read/write/edit access grants enforced across both Python and Linux chmod/ACL.
    """

    def __init__(
        self,
        workspace_root: Path = USER_WORKSPACE_DIR,
        policies_file: Path = DIR_POLICIES_FILE,
    ) -> None:
        self.workspace_root = workspace_root.resolve()
        self.policies_file = policies_file
        ensure_runtime_directories()
        self.workspace_root.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Policy Persistence & Path Resolution
    # ------------------------------------------------------------------
    def _load_policies(self) -> Dict[str, dict]:
        """
        Load directory policies, failing closed if the file is corrupt: an
        empty policy set would silently drop every folder password and grant,
        and the next save would make that loss permanent.
        """
        try:
            policies = read_json_object(self.policies_file, strict=True)
        except StateFileCorruptError as exc:
            raise FileAccessError(self._corrupt_policy_message()) from exc
        if not all(isinstance(entry, dict) for entry in policies.values()):
            raise FileAccessError(self._corrupt_policy_message())
        return policies

    def _corrupt_policy_message(self) -> str:
        return (
            f"Directory policy file '{self.policies_file}' is corrupt or unreadable. File access "
            "is refused until it is restored from a backup (or removed to start with no "
            "folder passwords or grants)."
        )

    def _save_policies(self, policies: Dict[str, dict]) -> None:
        write_json_atomic(self.policies_file, policies)

    def _resolve_workspace_path(self, relative_or_abs: str | Path) -> Path:
        """
        Resolve a user-supplied path safely inside `self.workspace_root`,
        blocking `..` path traversal outside the workspace or into OS system dirs.
        """
        candidate = Path(relative_or_abs)
        if not candidate.is_absolute():
            resolved = (self.workspace_root / candidate).resolve()
        else:
            resolved = candidate.resolve()

        if not is_safe_user_path(resolved):
            raise FileAccessError(f"Refusing to access protected system path: '{resolved}'.")

        # Keep workspace operations strictly confined within workspace_root
        try:
            resolved.relative_to(self.workspace_root)
        except ValueError as exc:
            raise FileAccessError(
                f"Path '{resolved}' is outside the managed workspace '{self.workspace_root}'."
            ) from exc

        return resolved

    def _policy_key(self, dir_path: Path) -> str:
        """Store directory policy keys as normalised POSIX paths relative to workspace_root."""
        resolved = dir_path.resolve()
        if resolved == self.workspace_root:
            return "."
        return resolved.relative_to(self.workspace_root).as_posix()

    def _collect_policy_chain(self, target_path: Path) -> List[Tuple[str, dict]]:
        """
        Walk upward from `target_path` to `workspace_root` collecting all defined
        directory policies from nearest directory to root.
        Ensures child subfolders inherit ancestor password locks and user DAC grants.
        """
        policies = self._load_policies()
        current = target_path.resolve()
        if not current.is_dir():
            current = current.parent

        # Clamp any non-existent nested path segments inside workspace_root
        chain: List[Tuple[str, dict]] = []
        while True:
            try:
                current.relative_to(self.workspace_root)
            except ValueError:
                break

            key = self._policy_key(current)
            if key in policies:
                chain.append((key, policies[key]))
            if current == self.workspace_root or current.parent == current:
                break
            current = current.parent

        return chain

    def _find_governing_policy(self, target_path: Path) -> Tuple[str, Optional[dict]]:
        """Return the nearest explicit policy in the ancestor chain, if any."""
        chain = self._collect_policy_chain(target_path)
        if chain:
            return chain[0]
        return ".", None

    def _find_password_policy(self, target_path: Path) -> Tuple[str, Optional[dict]]:
        """
        Return the nearest password-protected policy along the ancestor chain so
        creating an unprotected child folder inside a locked parent vault never
        bypasses the parent vault's password requirement.
        """
        for key, pol in self._collect_policy_chain(target_path):
            if pol.get("password_protected"):
                return key, pol
        return ".", None

    def _resolve_effective_grant(self, actor: UserSession, chain: List[Tuple[str, dict]]) -> str:
        """
        Resolve effective DAC access ('none', 'read', 'write', 'edit') across the
        ancestor directory hierarchy (nearest explicit grant wins; inherits from
        parent folders if unspecified on child subfolder).
        """
        if actor.is_admin:
            return "edit"

        for _, pol in chain:
            if pol.get("owner") == actor.username:
                return "edit"
            perms = pol.get("permissions", {})
            if actor.username in perms:
                return perms[actor.username]

        for _, pol in chain:
            default_acc = pol.get("default_access", "none")
            if default_acc != "none":
                return default_acc

        return "none"

    # ------------------------------------------------------------------
    # Access & Password Enforcement Gate
    # ------------------------------------------------------------------
    def _enforce_access(
        self,
        actor: UserSession,
        target_path: Path,
        required_level: str,
        supplied_dir_password: Optional[str] = None,
    ) -> None:
        """
        Verify:
          1. Actor is NOT in 'restricted' (browse-only) mode.
          2. If any governing directory in the ancestor chain is password-protected,
             `supplied_dir_password` matches its salted PBKDF2-SHA256 digest.
          3. Actor holds at least `required_level` ('read', 'write', or 'edit')
             via direct or inherited directory policy.
        """
        if not actor.can_access_local_files():
            log_audit_event(
                actor.username,
                "RESTRICTED_BLOCK",
                f"Blocked local file access attempt on '{target_path}' (browse-only user)",
            )
            raise PermissionDeniedError(
                "Access Denied: Your account is in Restricted (Web-Browse-Only) mode and cannot access files on this computer."
            )

        _, pwd_policy = self._find_password_policy(target_path)

        # Check password protection if configured on this directory or an ancestor vault
        if pwd_policy and pwd_policy.get("password_protected"):
            if not supplied_dir_password:
                raise FileAccessError(
                    "This directory is password-protected. Please provide the directory password."
                )
            if not check_credential(supplied_dir_password, pwd_policy):
                log_audit_event(
                    actor.username,
                    "DIR_PASSWORD_FAIL",
                    f"Incorrect directory password for '{target_path}'",
                )
                raise FileAccessError("Incorrect directory password. Access denied.")

        # Administrators automatically hold 'edit' capability once password check passes
        if actor.is_admin:
            return

        chain = self._collect_policy_chain(target_path)
        granted = self._resolve_effective_grant(actor, chain)

        if ACCESS_RANK.get(granted, 0) < ACCESS_RANK[required_level]:
            log_audit_event(
                actor.username,
                "DAC_DENIED",
                f"Required='{required_level}' Granted='{granted}' Path='{target_path}'",
            )
            raise PermissionDeniedError(
                f"Insufficient directory permission: '{required_level}' required, "
                f"but user '{actor.username}' has '{granted}' access."
            )

    # ------------------------------------------------------------------
    # Directory Creation, Password Protection & Admin Permission Grants
    # ------------------------------------------------------------------
    def create_directory(
        self,
        actor: UserSession,
        dir_path_input: str | Path,
        password: Optional[str] = None,
        default_access: str = "none",
        parent_dir_password: Optional[str] = None,
    ) -> OperationOutcome:
        """
        Create a new directory inside the workspace.
        - Checks first whether a directory or file already exists at that path;
          if so, returns `already_exists=True` with a descriptive message.
        - Optionally enables PBKDF2-SHA256 password protection on the folder.
        """
        if default_access not in VALID_ACCESS_MODES:
            raise FileAccessError(f"Invalid default_access '{default_access}'.")

        resolved = self._resolve_workspace_path(dir_path_input)

        # Check parent access (admins always allowed; standard users need 'write'/'edit' on parent)
        parent = resolved.parent if resolved != self.workspace_root else self.workspace_root
        if not actor.is_admin and parent == self.workspace_root:
            # Allow standard user to check root policy if configured; otherwise require admin grant
            _, root_pol = self._find_governing_policy(parent)
            if root_pol is not None:
                self._enforce_access(actor, parent, "write", supplied_dir_password=parent_dir_password)
            elif not actor.can_access_local_files():
                raise PermissionDeniedError("Restricted users cannot create folders.")
            else:
                raise PermissionDeniedError(
                    "Standard users can only create subfolders inside directories where the Administrator granted 'write' or 'edit' access."
                )
        else:
            self._enforce_access(actor, parent, "write", supplied_dir_password=parent_dir_password)

        # Explicit existence check before creation
        if resolved.exists():
            kind = "Directory" if resolved.is_dir() else "File"
            msg = f"{kind} '{resolved.name}' already exists at '{resolved}'. No changes were made."
            return OperationOutcome(
                success=False,
                already_exists=True,
                message=msg,
                target_path=resolved,
            )

        resolved.mkdir(parents=True, exist_ok=False)

        # Tighten Linux permissions: 0700 if password-protected, else 0750
        if os.name == "posix":
            try:
                os.chmod(resolved, 0o700 if password else 0o750)
            except OSError:
                pass

        key = self._policy_key(resolved)
        policy_entry: dict = {
            "directory": key,
            "owner": actor.username,
            "created_at": current_timestamp(),
            "password_protected": bool(password),
            "default_access": default_access,
            "permissions": {},
        }
        if password:
            policy_entry.update(make_credential(password))

        with exclusive_lock(self.policies_file):
            policies = self._load_policies()
            policies[key] = policy_entry
            self._save_policies(policies)

        prot_label = "password-protected" if password else "standard DAC"
        log_audit_event(actor.username, "DIR_CREATE", f"path='{key}' mode={prot_label}")
        return OperationOutcome(
            success=True,
            already_exists=False,
            message=f"Directory '{key}' created successfully ({prot_label}).",
            target_path=resolved,
        )

    def set_directory_password(
        self,
        actor: UserSession,
        dir_path_input: str | Path,
        new_password: Optional[str],
    ) -> str:
        """
        Administrator action: Enable, update, or remove (None) password protection
        on an existing directory.
        """
        if not actor.is_admin:
            raise PermissionDeniedError("Only an Administrator can change directory password protection.")

        resolved = self._resolve_workspace_path(dir_path_input)
        if not resolved.is_dir():
            raise FileAccessError(f"Directory does not exist: '{resolved}'.")

        key = self._policy_key(resolved)
        credential = make_credential(new_password) if new_password else None
        with exclusive_lock(self.policies_file):
            policies = self._load_policies()
            entry = policies.get(
                key,
                {
                    "directory": key,
                    "owner": actor.username,
                    "created_at": current_timestamp(),
                    "default_access": "none",
                    "permissions": {},
                },
            )

            if credential:
                entry["password_protected"] = True
                entry.update(credential)
                status_msg = f"Password protection ENABLED on directory '{key}'."
            else:
                entry["password_protected"] = False
                for field in ("salt", "password_hash", "iterations"):
                    entry.pop(field, None)
                status_msg = f"Password protection REMOVED from directory '{key}'."

            policies[key] = entry
            self._save_policies(policies)
        log_audit_event(actor.username, "DIR_PASSWORD_CONFIG", status_msg)
        return status_msg

    def grant_directory_access(
        self,
        actor: UserSession,
        dir_path_input: str | Path,
        target_username: str,
        access_mode: str,
        apply_os_acl: bool = False,
    ) -> str:
        """
        Administrator action: Grant 'none', 'read', 'write', or 'edit' access on
        a directory to a specific user, and mirror via `os_user_provisioner.sh`.
        """
        if not actor.is_admin:
            raise PermissionDeniedError("Only an Administrator can grant or revoke directory access.")

        uname = normalise_username(target_username)
        mode = access_mode.strip().lower()
        if mode not in VALID_ACCESS_MODES:
            raise FileAccessError(
                f"Invalid access mode '{mode}'. Choose from: {', '.join(VALID_ACCESS_MODES)}."
            )

        resolved = self._resolve_workspace_path(dir_path_input)
        if not resolved.is_dir():
            raise FileAccessError(f"Directory does not exist: '{resolved}'.")

        key = self._policy_key(resolved)
        with exclusive_lock(self.policies_file):
            policies = self._load_policies()
            entry = policies.get(
                key,
                {
                    "directory": key,
                    "owner": actor.username,
                    "created_at": current_timestamp(),
                    "password_protected": False,
                    "default_access": "none",
                    "permissions": {},
                },
            )
            entry.setdefault("permissions", {})[uname] = mode
            policies[key] = entry
            self._save_policies(policies)

        # Mirror rule through Hybrid POSIX ACL helper script
        acl_args = [
            "apply-dir-acl",
            "--dir",
            to_bash_path(resolved),
            "--username",
            uname,
            "--access",
            mode,
        ]
        if apply_os_acl:
            acl_args.append("--apply-os")
        run_bash_script("os_user_provisioner.sh", args=acl_args, actor=actor.username)

        log_audit_event(actor.username, "DIR_GRANT", f"dir='{key}' user='{uname}' access='{mode}'")
        return f"Granted '{mode}' access on '{key}' to user '{uname}'."

    def revoke_user_access(self, actor: UserSession, target_username: str) -> int:
        """
        Administrator action: remove every explicit grant held by a user and
        hand any folders they own to the acting administrator. Run when an
        account is deleted so a later account with the same name starts with no
        inherited access. Returns the number of policy entries changed.
        """
        if not actor.is_admin:
            raise PermissionDeniedError("Only an Administrator can grant or revoke directory access.")

        uname = normalise_username(target_username)
        changed = 0
        with exclusive_lock(self.policies_file):
            policies = self._load_policies()
            for entry in policies.values():
                if entry.get("permissions", {}).pop(uname, None) is not None:
                    changed += 1
                if entry.get("owner") == uname and uname != actor.username:
                    entry["owner"] = actor.username
                    changed += 1
            if changed:
                self._save_policies(policies)

        log_audit_event(
            actor.username,
            "DIR_REVOKE_ALL",
            f"user='{uname}' policy_entries_changed={changed}",
        )
        return changed

    # ------------------------------------------------------------------
    # File Operations (Create with Existence Check, Read, Append/Write, Edit, Delete)
    # ------------------------------------------------------------------
    def create_file(
        self,
        actor: UserSession,
        file_path_input: str | Path,
        initial_content: str = "",
        dir_password: Optional[str] = None,
    ) -> OperationOutcome:
        """
        Create a new file safely inside the workspace.
        - Requires 'write' or 'edit' permission on the containing directory.
        - Checks if the file (or folder) already exists; if so, preserves existing
          data and returns a clear warning message (`already_exists=True`).
        """
        resolved = self._resolve_workspace_path(file_path_input)
        parent_dir = resolved.parent
        if not parent_dir.exists():
            raise FileAccessError(
                f"Parent directory '{parent_dir}' does not exist. Create the folder first."
            )

        self._enforce_access(actor, parent_dir, "write", supplied_dir_password=dir_password)

        if resolved.exists():
            kind = "Directory" if resolved.is_dir() else "File"
            msg = f"{kind} '{resolved.name}' already exists at '{resolved}'. Creation skipped to prevent overwriting."
            return OperationOutcome(
                success=False,
                already_exists=True,
                message=msg,
                target_path=resolved,
            )

        resolved.write_text(initial_content, encoding="utf-8")
        if os.name == "posix":
            try:
                os.chmod(resolved, 0o640)
            except OSError:
                pass

        log_audit_event(actor.username, "FILE_CREATE", f"file='{resolved}'")
        return OperationOutcome(
            success=True,
            already_exists=False,
            message=f"File '{resolved.name}' created successfully ({len(initial_content)} bytes).",
            target_path=resolved,
        )

    def read_file(
        self,
        actor: UserSession,
        file_path_input: str | Path,
        dir_password: Optional[str] = None,
    ) -> str:
        """Read file contents (requires at least 'read' access)."""
        resolved = self._resolve_workspace_path(file_path_input)
        self._enforce_access(actor, resolved, "read", supplied_dir_password=dir_password)
        if not resolved.is_file():
            raise FileAccessError(f"File not found: '{resolved}'.")
        log_audit_event(actor.username, "FILE_READ", f"file='{resolved}'")
        return resolved.read_text(encoding="utf-8", errors="replace")

    def append_to_file(
        self,
        actor: UserSession,
        file_path_input: str | Path,
        text_to_append: str,
        dir_password: Optional[str] = None,
    ) -> OperationOutcome:
        """Append content to an existing file (requires 'write' or 'edit' access)."""
        resolved = self._resolve_workspace_path(file_path_input)
        self._enforce_access(actor, resolved, "write", supplied_dir_password=dir_password)
        if not resolved.is_file():
            raise FileAccessError(f"File not found: '{resolved}'.")

        with resolved.open("a", encoding="utf-8") as fh:
            fh.write(text_to_append)

        log_audit_event(actor.username, "FILE_APPEND", f"file='{resolved}'")
        return OperationOutcome(
            success=True,
            already_exists=True,
            message=f"Appended {len(text_to_append)} characters to '{resolved.name}'.",
            target_path=resolved,
        )

    def edit_file(
        self,
        actor: UserSession,
        file_path_input: str | Path,
        new_content: str,
        dir_password: Optional[str] = None,
    ) -> OperationOutcome:
        """Overwrite/edit an existing file (strictly requires 'edit' access!)."""
        resolved = self._resolve_workspace_path(file_path_input)
        self._enforce_access(actor, resolved, "edit", supplied_dir_password=dir_password)
        if not resolved.is_file():
            raise FileAccessError(f"Cannot edit non-existent file: '{resolved}'.")

        resolved.write_text(new_content, encoding="utf-8")
        log_audit_event(actor.username, "FILE_EDIT", f"file='{resolved}'")
        return OperationOutcome(
            success=True,
            already_exists=True,
            message=f"File '{resolved.name}' updated ({len(new_content)} bytes).",
            target_path=resolved,
        )

    def delete_file(
        self,
        actor: UserSession,
        file_path_input: str | Path,
        dir_password: Optional[str] = None,
    ) -> OperationOutcome:
        """Delete a workspace file (strictly requires 'edit' access!)."""
        resolved = self._resolve_workspace_path(file_path_input)
        self._enforce_access(actor, resolved, "edit", supplied_dir_password=dir_password)
        if not resolved.is_file():
            raise FileAccessError(f"File not found: '{resolved}'.")

        resolved.unlink()
        log_audit_event(actor.username, "FILE_DELETE", f"file='{resolved}'")
        return OperationOutcome(
            success=True,
            already_exists=False,
            message=f"File '{resolved.name}' deleted.",
            target_path=resolved,
        )

    def list_directory(
        self,
        actor: UserSession,
        dir_path_input: str | Path = ".",
        dir_password: Optional[str] = None,
    ) -> List[dict]:
        """List contents of a workspace directory (requires 'read', 'write', or 'edit')."""
        resolved = self._resolve_workspace_path(dir_path_input)
        if not resolved.is_dir():
            raise FileAccessError(f"Directory not found: '{resolved}'.")

        # For workspace root listing by standard users, show visible folders without crashing
        if resolved == self.workspace_root and not actor.is_admin:
            if not actor.can_access_local_files():
                raise PermissionDeniedError(
                    "Restricted (browse-only) users cannot list local computer directories."
                )
        else:
            self._enforce_access(actor, resolved, "read", supplied_dir_password=dir_password)

        policies = self._load_policies()
        entries: List[dict] = []
        for item in sorted(resolved.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            pol_key = self._policy_key(item) if item.is_dir() else None
            pol = policies.get(pol_key or "", {})
            stat_info = item.stat()
            entries.append(
                {
                    "name": item.name + ("/" if item.is_dir() else ""),
                    "type": "DIR" if item.is_dir() else "FILE",
                    "size_bytes": stat_info.st_size if item.is_file() else 0,
                    "octal_mode": oct(stat_info.st_mode & 0o7777),
                    "password_protected": (
                        self.requires_directory_password(item)
                        if item.is_dir()
                        else bool(pol.get("password_protected", False))
                    ),
                    "encrypted": self.is_file_encrypted(item) if item.is_file() else False,
                }
            )
        return entries

    def requires_directory_password(self, target_path_input: str | Path) -> bool:
        """Return True if `target_path_input` (or any ancestor folder) is password-protected."""
        resolved = self._resolve_workspace_path(target_path_input)
        _, policy = self._find_password_policy(resolved)
        return bool(policy and policy.get("password_protected", False))

    # ------------------------------------------------------------------
    # Authenticated At-Rest File Encryption, Decryption & SHA-256 Fingerprinting
    # ------------------------------------------------------------------
    def is_file_encrypted(self, file_path_input: str | Path) -> bool:
        """Check whether a workspace file is currently sealed in an OSVAULT-1.0 envelope."""
        resolved = self._resolve_workspace_path(file_path_input)
        if not resolved.is_file():
            return False
        try:
            raw = resolved.read_text(encoding="utf-8")
            if '"OSVAULT-1.0"' not in raw:
                return False
            parsed = json.loads(raw)
            return isinstance(parsed, dict) and parsed.get("vault_version") == VAULT_VERSION
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return False

    def encrypt_file(
        self,
        actor: UserSession,
        file_path_input: str | Path,
        file_password: str,
        dir_password: Optional[str] = None,
    ) -> OperationOutcome:
        """
        Encrypt a workspace file at rest using Encrypt-then-MAC
        (PBKDF2-HMAC-SHA256 key derivation + CTR keystream + HMAC-SHA256 tag).
        Requires 'edit' access on the governing directory.
        """
        if len(file_password) < 6:
            raise FileAccessError("Encryption password must be at least 6 characters long.")

        resolved = self._resolve_workspace_path(file_path_input)
        self._enforce_access(actor, resolved, "edit", supplied_dir_password=dir_password)
        if not resolved.is_file():
            raise FileAccessError(f"File not found: '{resolved}'.")
        if self.is_file_encrypted(resolved):
            return OperationOutcome(
                success=False,
                already_exists=True,
                message=f"File '{resolved.name}' is already encrypted with {VAULT_VERSION}.",
                target_path=resolved,
            )

        plaintext = resolved.read_bytes()
        salt = secrets.token_bytes(SALT_BYTES)
        nonce = secrets.token_bytes(16)
        enc_key, mac_key = _derive_vault_keys(file_password, salt, PBKDF2_ITERATIONS)
        ciphertext = _xor_keystream(plaintext, enc_key, nonce)

        auth_header = f"{VAULT_VERSION}|{VAULT_CIPHER_ID}|".encode("utf-8")
        mac_hex = hmac.new(
            mac_key,
            auth_header + salt + nonce + ciphertext,
            hashlib.sha256,
        ).hexdigest()

        envelope = {
            "vault_version": VAULT_VERSION,
            "cipher": VAULT_CIPHER_ID,
            "iterations": PBKDF2_ITERATIONS,
            "salt": salt.hex(),
            "nonce": nonce.hex(),
            "payload_b64": base64.b64encode(ciphertext).decode("ascii"),
            "mac": mac_hex,
        }
        resolved.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if os.name == "posix":
            try:
                os.chmod(resolved, 0o600)
            except OSError:
                pass

        log_audit_event(actor.username, "FILE_ENCRYPT", f"file='{resolved}'")
        return OperationOutcome(
            success=True,
            already_exists=True,
            message=f"File '{resolved.name}' encrypted at rest ({VAULT_CIPHER_ID}).",
            target_path=resolved,
        )

    def decrypt_file(
        self,
        actor: UserSession,
        file_path_input: str | Path,
        file_password: str,
        dir_password: Optional[str] = None,
    ) -> OperationOutcome:
        """
        Verify HMAC-SHA256 integrity in constant time and decrypt an OSVAULT-1.0
        workspace file back to its original contents. Requires 'edit' access.
        """
        resolved = self._resolve_workspace_path(file_path_input)
        self._enforce_access(actor, resolved, "edit", supplied_dir_password=dir_password)
        if not resolved.is_file():
            raise FileAccessError(f"File not found: '{resolved}'.")

        try:
            envelope = json.loads(resolved.read_text(encoding="utf-8"))
            if not isinstance(envelope, dict) or envelope.get("vault_version") != VAULT_VERSION:
                raise FileAccessError(f"File '{resolved.name}' is not an {VAULT_VERSION} encrypted file.")
            salt = bytes.fromhex(envelope["salt"])
            nonce = bytes.fromhex(envelope["nonce"])
            ciphertext = base64.b64decode(envelope["payload_b64"].encode("ascii"), validate=True)
            expected_mac = str(envelope["mac"])
            # Derive keys with the work factor this file was sealed with, so
            # files survive later changes to PBKDF2_ITERATIONS
            iterations = int(envelope.get("iterations", PBKDF2_LEGACY_ITERATIONS))
            if not 1 <= iterations <= PBKDF2_MAX_ITERATIONS:
                raise ValueError(f"unsupported PBKDF2 iteration count {iterations}")
        except FileAccessError:
            raise
        except Exception as exc:
            raise FileAccessError(f"Corrupted encryption envelope in '{resolved.name}': {exc}") from exc

        enc_key, mac_key = _derive_vault_keys(file_password, salt, iterations)
        auth_header = f"{VAULT_VERSION}|{VAULT_CIPHER_ID}|".encode("utf-8")
        computed_mac = hmac.new(
            mac_key,
            auth_header + salt + nonce + ciphertext,
            hashlib.sha256,
        ).hexdigest()

        if not hmac.compare_digest(computed_mac, expected_mac):
            log_audit_event(
                actor.username,
                "FILE_DECRYPT_FAIL",
                f"HMAC mismatch / wrong password for '{resolved}'",
            )
            raise FileAccessError(
                "Decryption failed: incorrect file password or tampered ciphertext (HMAC verification failed)."
            )

        plaintext = _xor_keystream(ciphertext, enc_key, nonce)
        resolved.write_bytes(plaintext)
        if os.name == "posix":
            try:
                os.chmod(resolved, 0o640)
            except OSError:
                pass

        log_audit_event(actor.username, "FILE_DECRYPT", f"file='{resolved}'")
        return OperationOutcome(
            success=True,
            already_exists=True,
            message=f"File '{resolved.name}' verified and decrypted ({len(plaintext)} bytes).",
            target_path=resolved,
        )

    def inspect_file_integrity(
        self,
        actor: UserSession,
        file_path_input: str | Path,
        dir_password: Optional[str] = None,
    ) -> dict:
        """
        Compute on-demand SHA-256 checksum and POSIX DAC metadata for a workspace
        file (requires at least 'read' permission).
        """
        resolved = self._resolve_workspace_path(file_path_input)
        self._enforce_access(actor, resolved, "read", supplied_dir_password=dir_password)
        if not resolved.is_file():
            raise FileAccessError(f"File not found: '{resolved}'.")

        raw_bytes = resolved.read_bytes()
        sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
        stat_info = resolved.stat()
        chain = self._collect_policy_chain(resolved)
        gov_key = chain[0][0] if chain else "."

        return {
            "path": resolved.relative_to(self.workspace_root).as_posix(),
            "size_bytes": len(raw_bytes),
            "sha256": sha256_hex,
            "octal_mode": oct(stat_info.st_mode & 0o7777),
            "encrypted_at_rest": self.is_file_encrypted(resolved),
            "governing_policy": gov_key,
            "effective_access": self._resolve_effective_grant(actor, chain),
        }

    def list_policies(self, actor: UserSession) -> List[dict]:
        """Return directory access policies (admin inspection helper)."""
        if not actor.is_admin:
            raise PermissionDeniedError("Only Administrators can inspect all directory ACL policies.")
        policies = self._load_policies()
        summary: List[dict] = []
        for key in sorted(policies.keys()):
            pol = policies[key]
            summary.append(
                {
                    "directory": key,
                    "owner": pol.get("owner", "admin"),
                    "password_protected": bool(pol.get("password_protected", False)),
                    "default_access": pol.get("default_access", "none"),
                    "permissions": dict(pol.get("permissions", {})),
                }
            )
        return summary

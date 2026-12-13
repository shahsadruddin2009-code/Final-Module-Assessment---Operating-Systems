"""
os_admin/auth_manager.py
========================
User Authentication & Role-Based Access Control (RBAC) Engine.

USER MODES SUPPORTED:
1. 'admin'      : Full system administrator (Shahzad / root admin). Can run all
                  audits, backups, custom Bash commands, create/modify users,
                  password-protect folders, and grant read/write/edit access.
2. 'standard'   : Departmental user. Can access workspace files/folders ONLY
                  where granted 'read', 'write', or 'edit' permissions by the
                  Administrator (and must supply directory password if set).
                  Can view read-only system status, and run custom Bash only if
                  explicitly enabled by the Administrator.
3. 'restricted' : Browse-Only Kiosk User. Strictly prohibited from accessing
                  local computer files/directories, running Bash commands, or
                  modifying OS settings. Permitted ONLY to browse external
                  HTTP/HTTPS websites via `browser_sandbox.py`.

SECURITY IMPLEMENTATION NOTES:
- Passwords are NEVER stored in plaintext. Every password uses PBKDF2-HMAC-SHA256
  with a cryptographically random 16-byte salt (`secrets`), and verification uses
  `hmac.compare_digest()`. Unknown usernames spend the same hashing cost as real
  ones, so response time does not reveal which accounts exist.
- Each stored hash records its own PBKDF2 iteration count. The work factor in
  `config.py` can therefore be changed freely: old hashes keep verifying and
  are upgraded transparently the next time the user logs in.
- Account lifecycle mirrors the Linux shadow suite: brute-force lockout
  (`pam_faillock`), password quality and history (`pam_pwquality`,
  `pam_pwhistory`), maximum password age and forced change at next login
  (`chage`), account disable/enable (`usermod -L/-U`), and last-login reporting
  (`lastlog`).
- `users.json` is updated under an exclusive `flock` with atomic replacement
  (see `state_store.py`), and a corrupt database fails closed instead of being
  replaced by a fresh default administrator.
- User-management operations are authorised against the stored account, not
  only the in-memory session, so a deleted, disabled, or demoted administrator
  cannot keep acting through a stale session.
- Sessions are immutable and are only issued here: by `authenticate()` for
  people, or by `authenticate_automation()` for unattended cron runs holding an
  administrator-issued, revocable token limited to named actions. Python cannot
  stop code inside the same process from constructing a `UserSession` by hand
  (the unit tests do), so the guarantee is that no user-reachable path does.
- Account listeners let the application revoke everything tied to an account
  (folder grants, network tokens) when it is deleted, disabled, demoted, or has
  its password changed, so a re-created username never inherits old access.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from os_admin.config import (
    ACCOUNT_LOCKOUT_SECONDS,
    AUTOMATION_KEY_FILE,
    AUTOMATION_TOKEN_FILE,
    MAX_FAILED_LOGIN_ATTEMPTS,
    PASSWORD_HISTORY_DEPTH,
    PASSWORD_MAX_AGE_DAYS,
    PASSWORD_MIN_CHAR_CLASSES,
    PASSWORD_MIN_LENGTH,
    PBKDF2_ITERATIONS,
    PBKDF2_LEGACY_ITERATIONS,
    PBKDF2_MAX_ITERATIONS,
    SALT_BYTES,
    USER_WORKSPACE_DIR,
    USERS_DB_FILE,
    current_timestamp,
    ensure_runtime_directories,
)
from os_admin.script_runner import ScriptResult, log_audit_event, run_bash_script, to_bash_path
from os_admin.state_store import (
    StateFileCorruptError,
    exclusive_lock,
    read_json_object,
    write_json_atomic,
)

VALID_ROLES = ("admin", "standard", "restricted")
USERNAME_PATTERN = re.compile(r"^[a-z_][a-z0-9_-]{1,30}$")

# Names that appear as synthetic actors in the audit trail, plus the OS superuser
RESERVED_USERNAMES = frozenset({"root", "system", "unknown", "bootstrap", "cli-admin"})

# Default bootstrap credentials created automatically on a fresh installation
DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = "Admin@2026"

# Account events delivered to listeners registered with `add_account_listener`
EVENT_DELETED = "deleted"
EVENT_DISABLED = "disabled"
EVENT_ROLE_CHANGED = "role_changed"
EVENT_PASSWORD_CHANGED = "password_changed"

# Command-line flags an automation token may be granted. Flags that reset data
# or terminate processes (--setup-test-env, --incident-response) always need a
# person to log in.
AUTOMATION_ACTIONS = (
    "audit-permissions",
    "backup-now",
    "benchmark",
    "full-compliance",
    "monitor-resources",
    "network-auth-audit",
    "schedule-preview",
    "security-scan",
    "time-status",
    "verify-audit-log",
)
# The four jobs installed by scripts/scheduler_manager.sh
DEFAULT_AUTOMATION_ACTIONS = ("audit-permissions", "backup-now", "monitor-resources", "security-scan")
AUTOMATION_ACTOR = "cli-admin"
AUTOMATION_TOKEN_ENV = "OS_ADMIN_AUTOMATION_TOKEN"

_INVALID_CREDENTIALS = "Invalid username or password."
_SECONDS_PER_DAY = 86_400
_DUMMY_SALT_HEX = "00" * SALT_BYTES
_DUMMY_DIGEST_HEX = "0" * 64


class AuthError(Exception):
    """Base exception for authentication and user management errors."""


class AccountLockedError(AuthError):
    """Raised when an account is temporarily locked due to brute-force protection."""


class AccountDisabledError(AuthError):
    """Raised when valid credentials are presented for an administratively disabled account."""


class PermissionDeniedError(AuthError):
    """Raised when the active user role forbids a requested operation."""


class SessionInvalidError(Exception):
    """
    Raised when a session's underlying account was deleted or disabled.
    Deliberately not an AuthError: menus that report AuthErrors and carry on
    must not swallow it, because the session has to end.
    """


class UserDatabaseError(AuthError):
    """Raised when the user database exists but cannot be trusted."""


def normalise_username(username: str) -> str:
    """Canonical lookup form of a username."""
    return username.strip().lower()


def effective_bash_permission(role: str, requested: bool) -> bool:
    """Admins always hold Bash access, restricted users never do, standard users need a grant."""
    if role == "admin":
        return True
    return role == "standard" and bool(requested)


@dataclass(frozen=True)
class UserSession:
    """
    Represents the currently authenticated user in the CLI session. Immutable:
    a role change takes effect through `AuthManager.refresh_session()`, never
    by editing a live session.
    """

    username: str
    role: str  # 'admin' | 'standard' | 'restricted'
    allow_custom_bash: bool
    created_at: str
    must_change_password: bool = False
    password_change_reason: str = ""
    last_login_at: str = ""
    failed_since_last_login: int = 0

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def is_restricted(self) -> bool:
        return self.role == "restricted"

    def can_access_local_files(self) -> bool:
        """Restricted (browse-only) users cannot access any local computer files."""
        return self.role in ("admin", "standard")

    def can_run_custom_bash(self) -> bool:
        """Restricted users can never run Bash; standard users require admin grant."""
        return effective_bash_permission(self.role, self.allow_custom_bash)


def hash_secret(
    secret_text: str,
    salt_hex: Optional[str] = None,
    iterations: int = PBKDF2_ITERATIONS,
) -> Tuple[str, str]:
    """
    Derive a PBKDF2-HMAC-SHA256 digest from `secret_text`.
    Returns `(salt_hex, digest_hex)`.
    """
    if not secret_text:
        raise ValueError("Password/secret cannot be empty.")
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        secret_text.encode("utf-8"),
        salt,
        iterations,
    )
    return salt.hex(), digest.hex()


def verify_secret(
    secret_text: str,
    salt_hex: str,
    expected_digest_hex: str,
    iterations: int = PBKDF2_ITERATIONS,
) -> bool:
    """Constant-time verification of `secret_text` against stored PBKDF2 parameters."""
    if not secret_text or not salt_hex or not expected_digest_hex:
        return False
    if not 1 <= iterations <= PBKDF2_MAX_ITERATIONS:
        # A stored count outside sane bounds is corrupt or a denial-of-service attempt
        return False
    try:
        _, computed_hex = hash_secret(secret_text, salt_hex=salt_hex, iterations=iterations)
    except ValueError:
        # A malformed stored salt can never match
        return False
    return hmac.compare_digest(computed_hex, expected_digest_hex)


def make_credential(secret_text: str) -> dict:
    """Hash `secret_text` at the current work factor into storable credential fields."""
    iterations = PBKDF2_ITERATIONS
    salt_hex, digest_hex = hash_secret(secret_text, iterations=iterations)
    return {"salt": salt_hex, "password_hash": digest_hex, "iterations": iterations}


def _stored_iterations(stored: dict) -> int:
    """Work factor a stored credential was hashed with (0 if the value is unusable)."""
    try:
        return int(stored.get("iterations", PBKDF2_LEGACY_ITERATIONS))
    except (TypeError, ValueError):
        return 0


def check_credential(secret_text: str, stored: dict) -> bool:
    """Verify `secret_text` against credential fields made by `make_credential`."""
    return verify_secret(
        secret_text,
        stored.get("salt", ""),
        stored.get("password_hash", ""),
        _stored_iterations(stored),
    )


def credential_is_outdated(stored: dict) -> bool:
    """True when a credential was hashed with a work factor other than the current one."""
    return _stored_iterations(stored) != PBKDF2_ITERATIONS


def describe_password_policy() -> str:
    """One-line summary of the password rules for prompts and help text."""
    return (
        f"min {PASSWORD_MIN_LENGTH} chars, at least {PASSWORD_MIN_CHAR_CLASSES} of: "
        "lowercase, uppercase, digit, symbol"
    )


def validate_password_strength(password: str, username: str = "") -> None:
    """Raise AuthError listing every password quality rule that `password` breaks."""
    problems: List[str] = []
    if len(password) < PASSWORD_MIN_LENGTH:
        problems.append(f"be at least {PASSWORD_MIN_LENGTH} characters long")
    char_classes = sum(
        (
            any(ch.islower() for ch in password),
            any(ch.isupper() for ch in password),
            any(ch.isdigit() for ch in password),
            any(not ch.isalnum() for ch in password),
        )
    )
    if char_classes < PASSWORD_MIN_CHAR_CLASSES:
        problems.append(
            f"mix at least {PASSWORD_MIN_CHAR_CLASSES} of: lowercase, uppercase, digits, symbols"
        )
    if len(username) >= 3 and username.lower() in password.lower():
        problems.append("not contain the username")
    if password == DEFAULT_ADMIN_PASSWORD:
        problems.append("not be the published bootstrap default")
    if problems:
        raise AuthError("Password must " + "; ".join(problems) + ".")


AccountListener = Callable[[str, str, UserSession], None]


class AuthManager:
    """
    Manages persistent user accounts, password verification, role transitions,
    and optional hybrid Linux OS account provisioning (`os_user_provisioner.sh`).
    """

    def __init__(
        self,
        db_path: Path = USERS_DB_FILE,
        max_failed_attempts: int = MAX_FAILED_LOGIN_ATTEMPTS,
        lockout_seconds: int = ACCOUNT_LOCKOUT_SECONDS,
        password_max_age_days: int = PASSWORD_MAX_AGE_DAYS,
    ) -> None:
        self.db_path = db_path
        self.automation_file = db_path.with_name(AUTOMATION_TOKEN_FILE.name)
        self.automation_key_file = db_path.with_name(AUTOMATION_KEY_FILE.name)
        self._account_listeners: List[AccountListener] = []
        self.max_failed_attempts = max(1, int(max_failed_attempts))
        self.lockout_seconds = max(1, int(lockout_seconds))
        self.password_max_age_days = max(0, int(password_max_age_days))
        ensure_runtime_directories()
        self._ensure_bootstrap_admin()

    # ------------------------------------------------------------------
    # Internal Persistence Helpers
    # ------------------------------------------------------------------
    def _load_users(self) -> Dict[str, dict]:
        """
        Load the user database, failing closed if it is corrupt. Treating a
        damaged file as empty would recreate the default administrator with
        its published password and discard every real account.
        """
        try:
            users = read_json_object(self.db_path, strict=True)
        except StateFileCorruptError as exc:
            raise UserDatabaseError(self._corrupt_db_message()) from exc
        if not all(isinstance(record, dict) for record in users.values()):
            raise UserDatabaseError(self._corrupt_db_message())
        return users

    def _corrupt_db_message(self) -> str:
        return (
            f"User database '{self.db_path}' is corrupt or unreadable. Refusing to continue so "
            "existing accounts are not replaced by a default administrator. Restore the file "
            "from a backup, or remove it to re-initialise the suite."
        )

    def _save_users(self, users: Dict[str, dict]) -> None:
        write_json_atomic(self.db_path, users)

    def _ensure_bootstrap_admin(self) -> None:
        """Ensure at least one administrator exists on initial startup."""
        with exclusive_lock(self.db_path):
            users = self._load_users()
            if any(record.get("role") == "admin" for record in users.values()):
                return
            users[DEFAULT_ADMIN_USERNAME] = self._new_record(
                DEFAULT_ADMIN_USERNAME,
                DEFAULT_ADMIN_PASSWORD,
                role="admin",
                allow_custom_bash=True,
                created_by="bootstrap",
                must_change_password=True,
            )
            self._save_users(users)

    # ------------------------------------------------------------------
    # Internal Record Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _new_record(
        username: str,
        password: str,
        role: str,
        allow_custom_bash: bool,
        created_by: str,
        must_change_password: bool,
    ) -> dict:
        return {
            "username": username,
            "role": role,
            **make_credential(password),
            "allow_custom_bash": effective_bash_permission(role, allow_custom_bash),
            "created_at": current_timestamp(),
            "created_by": created_by,
            "must_change_password": must_change_password,
            "password_changed_at": round(time.time(), 3),
        }

    @staticmethod
    def _require_user(users: Dict[str, dict], uname: str) -> dict:
        record = users.get(uname)
        if record is None:
            raise AuthError(f"User '{uname}' does not exist.")
        return record

    @staticmethod
    def _validate_role(role: str) -> None:
        if role not in VALID_ROLES:
            raise AuthError(f"Invalid role '{role}'. Must be one of: {', '.join(VALID_ROLES)}.")

    @staticmethod
    def _is_active_admin(record: dict) -> bool:
        return record.get("role") == "admin" and not record.get("disabled")

    def _authorise_admin(self, users: Dict[str, dict], actor: UserSession) -> None:
        """
        Authorise `actor` against the stored account rather than the session
        snapshot alone, so stale sessions lose user-management rights at once.
        """
        self.require_admin(actor)
        record = users.get(actor.username)
        if record is None or not self._is_active_admin(record):
            raise PermissionDeniedError(
                f"Session for '{actor.username}' is no longer valid: the account was removed, "
                "disabled, or is no longer an Administrator. Log in again."
            )

    @staticmethod
    def _clear_lockout(record: dict) -> None:
        record["failed_attempts"] = 0
        record["locked_until"] = 0.0

    @staticmethod
    def _lock_state(record: dict, now_ts: float) -> Tuple[float, int]:
        """
        Return `(seconds_of_lock_remaining, failures_counting_towards_next_lock)`.
        Once a lockout window has expired the failure count starts afresh.
        """
        locked_until = float(record.get("locked_until", 0.0) or 0.0)
        failures = int(record.get("failed_attempts", 0) or 0)
        if locked_until > now_ts:
            return locked_until - now_ts, failures
        return 0.0, 0 if locked_until > 0 else failures

    def _password_change_reason(self, record: dict, now_ts: float) -> str:
        """Explain why the account must choose a new password, or '' if it need not."""
        if record.get("must_change_password"):
            return "This account is using a temporary or default password."
        changed_at = float(record.get("password_changed_at", 0.0) or 0.0)
        max_age_sec = self.password_max_age_days * _SECONDS_PER_DAY
        if max_age_sec and changed_at and now_ts - changed_at > max_age_sec:
            return f"Your password is older than {self.password_max_age_days} days."
        return ""

    def _session_from_record(
        self,
        uname: str,
        record: dict,
        now_ts: float,
        last_login_at: str = "",
        failed_since_last_login: int = 0,
    ) -> UserSession:
        role = record.get("role")
        if role not in VALID_ROLES:
            # An unrecognised stored role gets the least-privileged mode
            role = "restricted"
        reason = self._password_change_reason(record, now_ts)
        return UserSession(
            username=uname,
            role=role,
            allow_custom_bash=effective_bash_permission(role, record.get("allow_custom_bash", False)),
            created_at=record.get("created_at", ""),
            must_change_password=bool(reason),
            password_change_reason=reason,
            last_login_at=last_login_at,
            failed_since_last_login=failed_since_last_login,
        )

    def _public_view(self, uname: str, record: dict, now_ts: float) -> dict:
        """Non-sensitive account metadata (never includes salts or hashes)."""
        lock_remaining, failures = self._lock_state(record, now_ts)
        return {
            "username": uname,
            "role": record.get("role", "restricted"),
            "allow_custom_bash": bool(record.get("allow_custom_bash", False)),
            "locked": lock_remaining > 0,
            "failed_attempts": failures,
            "disabled": bool(record.get("disabled", False)),
            "must_change_password": bool(self._password_change_reason(record, now_ts)),
            "last_login_at": record.get("last_login_at") or "never",
            "created_at": record.get("created_at", "N/A"),
            "created_by": record.get("created_by", "N/A"),
        }

    def _verify_password_or_register_failure(
        self,
        users: Dict[str, dict],
        uname: str,
        record: dict,
        password: str,
        now_ts: float,
        failure_message: str,
    ) -> None:
        """
        Enforce the lockout window, then verify `password`. A wrong password is
        counted, persisted, and may lock the account. Caller must hold the lock.
        """
        lock_remaining, prior_fails = self._lock_state(record, now_ts)
        if lock_remaining > 0:
            remaining = max(1, int(round(lock_remaining)))
            log_audit_event(
                uname,
                "AUTH_LOCKED",
                f"Blocked password check on locked account ({remaining}s remaining)",
            )
            raise AccountLockedError(
                f"Account '{uname}' is temporarily locked due to repeated failed attempts. "
                f"Try again in {remaining}s or ask an Administrator to unlock it."
            )

        if check_credential(password, record):
            return

        fails = prior_fails + 1
        locked = fails >= self.max_failed_attempts
        record["failed_attempts"] = fails
        record["failures_since_login"] = int(record.get("failures_since_login", 0) or 0) + 1
        record["locked_until"] = round(now_ts + self.lockout_seconds, 3) if locked else 0.0
        self._save_users(users)

        if locked:
            log_audit_event(
                uname,
                "ACCOUNT_LOCKOUT",
                f"Locked account for {self.lockout_seconds}s after {fails} consecutive failures",
            )
            raise AccountLockedError(
                f"Account '{uname}' has been locked for {self.lockout_seconds}s after "
                f"{fails} failed login attempts."
            )
        log_audit_event(
            uname,
            "AUTH_FAIL",
            f"Incorrect password (attempt {fails}/{self.max_failed_attempts})",
        )
        raise AuthError(failure_message)

    def _apply_password(self, record: dict, uname: str, new_password: str) -> None:
        """Validate and store a replacement password, keeping a bounded reuse history."""
        validate_password_strength(new_password, uname)
        previous = [record, *record.get("password_history", [])]
        if any(check_credential(new_password, old) for old in previous):
            raise AuthError(
                "New password must differ from the current password and the previous "
                f"{PASSWORD_HISTORY_DEPTH} passwords."
            )

        record["password_history"] = [
            {field: old[field] for field in ("salt", "password_hash", "iterations") if field in old}
            for old in previous[:PASSWORD_HISTORY_DEPTH]
        ]
        record.update(make_credential(new_password))
        record["password_changed_at"] = round(time.time(), 3)
        self._clear_lockout(record)

    # ------------------------------------------------------------------
    # Account Event Listeners
    # ------------------------------------------------------------------
    def add_account_listener(self, listener: AccountListener) -> None:
        """
        Register `listener(event, username, actor)` to run after an account is
        deleted, disabled, demoted/promoted, or has its password changed. The
        application uses this to revoke folder grants and network tokens.
        """
        self._account_listeners.append(listener)

    def _notify(self, event: str, uname: str, actor: UserSession) -> None:
        """Run listeners after the change is committed; report any that fail."""
        failures: List[str] = []
        for listener in self._account_listeners:
            try:
                listener(event, uname, actor)
            except Exception as exc:  # A failed revocation must be surfaced, not hidden
                failures.append(str(exc))
        if failures:
            detail = "; ".join(failures)
            log_audit_event(actor.username, "ACCOUNT_CLEANUP_FAILED", f"user='{uname}' event={event}: {detail}")
            raise AuthError(
                f"Account '{uname}' was updated ({event}), but revoking its remaining access "
                f"failed: {detail}"
            )

    # ------------------------------------------------------------------
    # Authentication & Session Creation (with PAM-style Brute-Force Lockout)
    # ------------------------------------------------------------------
    def authenticate(self, username: str, password: str) -> UserSession:
        """
        Verify credentials and return an active `UserSession`.
        Enforces persistent brute-force rate limiting (`failed_attempts` and
        `locked_until` stored in `users.json`, analogous to Linux `pam_faillock`).

        The returned session reports the previous login time, the number of
        failed attempts since then, and whether a password change is required.
        """
        uname = normalise_username(username)
        with exclusive_lock(self.db_path):
            users = self._load_users()
            record = users.get(uname)
            if record is None:
                # Spend the same PBKDF2 cost as a real check so response time
                # does not reveal which usernames exist
                verify_secret(password, _DUMMY_SALT_HEX, _DUMMY_DIGEST_HEX)
                log_audit_event(uname or "unknown", "AUTH_FAIL", "Unknown username")
                raise AuthError(_INVALID_CREDENTIALS)

            now_ts = time.time()
            self._verify_password_or_register_failure(
                users, uname, record, password, now_ts, _INVALID_CREDENTIALS
            )

            # Checked only after the password, so account status is not
            # disclosed to someone who does not know the credentials
            if record.get("disabled"):
                log_audit_event(uname, "AUTH_DISABLED", "Blocked login on disabled account")
                raise AccountDisabledError(
                    f"Account '{uname}' has been disabled. Contact an Administrator."
                )

            previous_login = str(record.get("last_login_at", "") or "")
            failed_since = int(record.get("failures_since_login", 0) or 0)
            self._clear_lockout(record)
            record["failures_since_login"] = 0
            record["last_login_at"] = current_timestamp()
            if hmac.compare_digest(password.encode("utf-8"), DEFAULT_ADMIN_PASSWORD.encode("utf-8")):
                record["must_change_password"] = True
            if credential_is_outdated(record):
                # The plaintext is only available now, so this is the moment to
                # move the stored hash to the current work factor
                record.update(make_credential(password))
            self._save_users(users)
            session = self._session_from_record(uname, record, now_ts, previous_login, failed_since)

        log_audit_event(uname, "AUTH_SUCCESS", f"Logged in with role={session.role}")
        return session

    # ------------------------------------------------------------------
    # Unattended Automation Token (cron / non-interactive CLI flags)
    # ------------------------------------------------------------------
    def issue_automation_token(
        self,
        actor: UserSession,
        actions: Iterable[str] = DEFAULT_AUTOMATION_ACTIONS,
    ) -> str:
        """
        Administrator action: allow unattended runs of the named command-line
        `actions` and return the new token. The verifier file stores only the
        token's SHA-256; the token itself is written to an owner-only key file
        for cron to read (it may instead be supplied through the
        OS_ADMIN_AUTOMATION_TOKEN environment variable and the key file
        deleted). Issuing again replaces (revokes) the previous token.
        """
        self.require_admin(actor)
        granted = sorted(set(actions))
        unknown = [action for action in granted if action not in AUTOMATION_ACTIONS]
        if unknown or not granted:
            raise AuthError(
                f"Automation actions must be chosen from: {', '.join(AUTOMATION_ACTIONS)}."
            )
        self._authorise_admin(self._load_users(), actor)

        token = secrets.token_hex(32)
        with exclusive_lock(self.automation_file):
            write_json_atomic(
                self.automation_file,
                {
                    "token_sha256": hashlib.sha256(token.encode("ascii")).hexdigest(),
                    "actions": granted,
                    "issued_by": actor.username,
                    "issued_at": current_timestamp(),
                },
            )
            # Created 0600 from the start so the token is never briefly readable by others
            fd = os.open(self.automation_key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(token + "\n")
            if os.name == "posix":
                os.chmod(self.automation_key_file, 0o600)
        log_audit_event(actor.username, "AUTOMATION_TOKEN_ISSUED", f"actions={','.join(granted)}")
        return token

    def revoke_automation_token(self, actor: UserSession) -> bool:
        """Administrator action: disable unattended runs. Returns False if none was enabled."""
        self.require_admin(actor)
        self._authorise_admin(self._load_users(), actor)
        with exclusive_lock(self.automation_file):
            existed = self.automation_file.exists()
            for path in (self.automation_file, self.automation_key_file):
                if path.exists():
                    path.unlink()
        if existed:
            log_audit_event(actor.username, "AUTOMATION_TOKEN_REVOKED", "Unattended automation disabled")
        return existed

    def automation_status(self) -> Optional[dict]:
        """Describe the active automation grant (never the token), or None if disabled."""
        try:
            state = read_json_object(self.automation_file, strict=True)
        except StateFileCorruptError:
            return None
        if not state:
            return None
        return {
            "actions": list(state.get("actions", [])),
            "issued_by": state.get("issued_by", "unknown"),
            "issued_at": state.get("issued_at", "unknown"),
        }

    def read_automation_token(self) -> Optional[str]:
        """Token for this unattended process: environment variable first, then the key file."""
        from_env = os.environ.get(AUTOMATION_TOKEN_ENV, "").strip()
        if from_env:
            return from_env
        try:
            return self.automation_key_file.read_text(encoding="ascii").strip() or None
        except (OSError, UnicodeDecodeError):
            return None

    def authenticate_automation(self, token: str, requested_actions: Iterable[str]) -> UserSession:
        """
        Authorise an unattended run. The token must match, every requested
        action must have been granted, and the administrator who issued the
        token must still be an active administrator.
        """
        requested = sorted(set(requested_actions))
        try:
            state = read_json_object(self.automation_file, strict=True)
        except StateFileCorruptError as exc:
            raise AuthError(f"Automation token file '{self.automation_file}' is corrupt.") from exc
        if not state:
            raise AuthError("Unattended automation is not enabled.")

        supplied = hashlib.sha256(token.strip().encode("utf-8")).hexdigest()
        if not hmac.compare_digest(supplied, str(state.get("token_sha256", ""))):
            log_audit_event(AUTOMATION_ACTOR, "AUTOMATION_DENIED", "Invalid automation token")
            raise AuthError("Invalid automation token.")

        refused = [action for action in requested if action not in state.get("actions", [])]
        if refused:
            log_audit_event(AUTOMATION_ACTOR, "AUTOMATION_DENIED", f"Not granted: {','.join(refused)}")
            raise PermissionDeniedError(
                f"The automation token does not permit: {', '.join(refused)}."
            )

        issuer = str(state.get("issued_by", ""))
        issuer_record = self._load_users().get(issuer)
        if issuer_record is None or not self._is_active_admin(issuer_record):
            log_audit_event(AUTOMATION_ACTOR, "AUTOMATION_DENIED", f"Issuer '{issuer}' is no longer an active admin")
            raise AuthError(
                f"The automation token is void: '{issuer}', who issued it, is no longer an "
                "active Administrator."
            )

        log_audit_event(
            AUTOMATION_ACTOR,
            "AUTOMATION_AUTH",
            f"actions={','.join(requested)} issued_by={issuer}",
        )
        return UserSession(
            username=AUTOMATION_ACTOR,
            role="admin",
            allow_custom_bash=False,
            created_at=current_timestamp(),
        )

    def refresh_session(self, session: UserSession) -> UserSession:
        """
        Rebuild `session` from the stored account so role, Bash permission and
        password-change state reflect changes made since login. Raises
        `SessionInvalidError` if the account was deleted or disabled.
        """
        record = self._load_users().get(session.username)
        if record is None or record.get("disabled"):
            raise SessionInvalidError(
                f"Account '{session.username}' was removed or disabled; the session has ended."
            )
        return self._session_from_record(
            session.username,
            record,
            time.time(),
            session.last_login_at,
            session.failed_since_last_login,
        )

    # ------------------------------------------------------------------
    # Administrator User Management Operations
    # ------------------------------------------------------------------
    @staticmethod
    def require_admin(actor: UserSession) -> None:
        """Raise PermissionDeniedError if `actor` is not an Administrator."""
        if not actor.is_admin:
            raise PermissionDeniedError(
                f"User '{actor.username}' (role='{actor.role}') is not authorised. Administrator privileges required."
            )

    def create_user(
        self,
        actor: UserSession,
        username: str,
        password: str,
        role: str = "restricted",
        allow_custom_bash: bool = False,
        must_change_password: bool = True,
    ) -> dict:
        """
        Create a new user account with role in ('admin', 'standard', 'restricted').
        Restricted users always have `allow_custom_bash = False`. By default the
        administrator-chosen password is temporary and must be replaced by the
        account owner at first login. Returns non-sensitive account metadata.
        """
        self.require_admin(actor)
        uname = normalise_username(username)

        if not USERNAME_PATTERN.match(uname):
            raise AuthError(
                "Invalid username format. Use 2-31 lowercase letters, digits, '_' or '-', starting with a letter or '_'."
            )
        if uname in RESERVED_USERNAMES:
            raise AuthError(f"Username '{uname}' is reserved for system use.")
        self._validate_role(role)
        validate_password_strength(password, uname)

        with exclusive_lock(self.db_path):
            users = self._load_users()
            self._authorise_admin(users, actor)
            if uname in users:
                raise AuthError(f"User '{uname}' already exists.")
            record = self._new_record(
                uname,
                password,
                role=role,
                allow_custom_bash=allow_custom_bash,
                created_by=actor.username,
                must_change_password=must_change_password,
            )
            users[uname] = record
            self._save_users(users)

        log_audit_event(
            actor.username,
            "USER_CREATE",
            f"Created user='{uname}' role='{role}' bash={record['allow_custom_bash']}",
        )
        return self._public_view(uname, record, time.time())

    def update_user_mode(
        self,
        actor: UserSession,
        target_username: str,
        new_role: str,
        allow_custom_bash: Optional[bool] = None,
    ) -> dict:
        """
        Update an existing user's mode ('admin', 'standard', 'restricted')
        while preventing removal of the system's last active administrator.
        When the role changes and `allow_custom_bash` is not given, a standard
        user starts without Bash access. Returns non-sensitive account metadata.
        """
        self.require_admin(actor)
        uname = normalise_username(target_username)
        self._validate_role(new_role)

        with exclusive_lock(self.db_path):
            users = self._load_users()
            self._authorise_admin(users, actor)
            record = self._require_user(users, uname)

            if new_role != "admin" and self._is_active_admin(record):
                if sum(1 for rec in users.values() if self._is_active_admin(rec)) <= 1:
                    raise AuthError("Cannot demote the last remaining Administrator account.")

            if allow_custom_bash is None:
                # Keep the existing grant only when the role itself is unchanged,
                # so a demoted administrator does not retain Bash access
                requested = record.get("role") == new_role and record.get("allow_custom_bash", False)
            else:
                requested = allow_custom_bash

            role_changed = record.get("role") != new_role
            record["role"] = new_role
            record["allow_custom_bash"] = effective_bash_permission(new_role, requested)
            self._save_users(users)

        log_audit_event(
            actor.username,
            "USER_UPDATE_MODE",
            f"Updated user='{uname}' -> role='{new_role}' bash={record['allow_custom_bash']}",
        )
        if role_changed:
            self._notify(EVENT_ROLE_CHANGED, uname, actor)
        return self._public_view(uname, record, time.time())

    def reset_password(self, actor: UserSession, target_username: str, new_password: str) -> None:
        """
        Administrator override: set a new password for any account without
        knowing the old one. A password reset for another user is temporary and
        must be replaced by that user at next login. Non-administrators change
        their own password with `change_password()`.
        """
        uname = normalise_username(target_username)
        if not actor.is_admin:
            if actor.username == uname:
                raise PermissionDeniedError("Changing your own password requires your current password.")
            raise PermissionDeniedError("Only an Administrator can reset another user's password.")

        with exclusive_lock(self.db_path):
            users = self._load_users()
            self._authorise_admin(users, actor)
            record = self._require_user(users, uname)
            self._apply_password(record, uname, new_password)
            record["must_change_password"] = uname != actor.username
            self._save_users(users)

        log_audit_event(actor.username, "PASSWORD_RESET", f"Reset password for user='{uname}'")
        self._notify(EVENT_PASSWORD_CHANGED, uname, actor)

    def change_password(self, actor: UserSession, current_password: str, new_password: str) -> None:
        """
        Self-service password change. The current password is re-verified so an
        unattended terminal cannot be used to take over the account, and wrong
        guesses count towards the brute-force lockout.
        """
        uname = actor.username
        with exclusive_lock(self.db_path):
            users = self._load_users()
            record = users.get(uname)
            if record is None or record.get("disabled"):
                raise SessionInvalidError(
                    f"Account '{uname}' was removed or disabled; the session has ended."
                )
            self._verify_password_or_register_failure(
                users, uname, record, current_password, time.time(), "Current password is incorrect."
            )
            self._apply_password(record, uname, new_password)
            record["must_change_password"] = False
            self._save_users(users)

        log_audit_event(uname, "PASSWORD_CHANGE", "User changed own password")
        self._notify(EVENT_PASSWORD_CHANGED, uname, actor)

    def unlock_user(self, actor: UserSession, target_username: str) -> None:
        """Administrator action: Clear brute-force lockout and failed-attempt counters."""
        self.require_admin(actor)
        uname = normalise_username(target_username)
        with exclusive_lock(self.db_path):
            users = self._load_users()
            self._authorise_admin(users, actor)
            self._clear_lockout(self._require_user(users, uname))
            self._save_users(users)
        log_audit_event(actor.username, "USER_UNLOCK", f"Cleared lockout state for user='{uname}'")

    def set_account_enabled(self, actor: UserSession, target_username: str, enabled: bool) -> None:
        """
        Administrator action: disable or re-enable an account without deleting
        it (like `usermod -L` / `usermod -U`). A disabled account keeps its
        role, password and folder grants but cannot log in.
        """
        self.require_admin(actor)
        uname = normalise_username(target_username)
        with exclusive_lock(self.db_path):
            users = self._load_users()
            self._authorise_admin(users, actor)
            record = self._require_user(users, uname)
            if not enabled and uname == actor.username:
                raise AuthError("You cannot disable the account you are logged in with.")
            record["disabled"] = not enabled
            self._save_users(users)
        log_audit_event(
            actor.username,
            "USER_ENABLE" if enabled else "USER_DISABLE",
            f"{'Enabled' if enabled else 'Disabled'} user='{uname}'",
        )
        if not enabled:
            self._notify(EVENT_DISABLED, uname, actor)

    def delete_user(self, actor: UserSession, target_username: str) -> None:
        """
        Delete a user account. Administrators cannot delete the account they
        are logged in with, which also guarantees one administrator remains.
        """
        self.require_admin(actor)
        uname = normalise_username(target_username)
        with exclusive_lock(self.db_path):
            users = self._load_users()
            self._authorise_admin(users, actor)
            self._require_user(users, uname)
            if uname == actor.username:
                raise AuthError("You cannot delete the account you are logged in with.")
            del users[uname]
            self._save_users(users)
        log_audit_event(actor.username, "USER_DELETE", f"Deleted user='{uname}'")
        self._notify(EVENT_DELETED, uname, actor)

    def list_users(self) -> List[dict]:
        """Return non-sensitive metadata for all registered accounts."""
        users = self._load_users()
        now_ts = time.time()
        return [self._public_view(uname, users[uname], now_ts) for uname in sorted(users)]

    def user_exists(self, username: str) -> bool:
        return normalise_username(username) in self._load_users()

    def provision_linux_os_account(
        self,
        actor: UserSession,
        username: str,
        apply_os: bool = False,
        workspace_dir: Path = USER_WORKSPACE_DIR,
    ) -> ScriptResult:
        """
        Invoke `scripts/os_user_provisioner.sh` to preview (dry-run) or apply
        OS-level Linux `rbash` & `setfacl` rules on Ubuntu / Raspberry Pi.
        """
        self.require_admin(actor)
        uname = normalise_username(username)
        users = self._load_users()
        self._authorise_admin(users, actor)
        if uname not in users:
            raise AuthError(f"User '{uname}' must be created before OS provisioning.")

        args = [
            "provision-user",
            "--username",
            uname,
            "--mode",
            users[uname].get("role", "restricted"),
            "--workspace",
            to_bash_path(workspace_dir),
        ]
        if apply_os:
            args.append("--apply-os")

        return run_bash_script(
            "os_user_provisioner.sh",
            args=args,
            actor=actor.username,
            stream_to_console=False,
        )

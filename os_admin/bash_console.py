"""
os_admin/bash_console.py
========================
Controlled Custom Bash Command Runner with Multi-Layered Exception Handling.

DESIGN & DEFENSIVE ENGINEERING NOTES:
Allows authorised Linux administrators (and explicitly permitted standard users)
to execute custom Bash commands directly from the menu while enforcing:
1. Role Gate: Restricted (web-browse-only) users are strictly blocked.
2. Destructive Pattern Guardrails: Rejects catastrophic commands before invoking
   Bash, including:
   - Root filesystem wipes (`rm -rf /`, `--no-preserve-root`)
   - Block-device formatting or SD-card overwrites (`mkfs`, `dd of=/dev/mmcblk0`,
     `dd of=/dev/sda` — vital on Raspberry Pi microSD storage!)
   - Fork bombs (`:(){ :|:& };:`)
   - Host power state mutations (`shutdown`, `reboot`, `poweroff`, `init 0`)
   - Raw `/etc/shadow` or `/etc/sudoers` tampering
3. Comprehensive Exception Handling:
   - `EmptyCommandError`             : Blank input
   - `DangerousCommandBlockedError`  : Matched safety guardrail
   - `subprocess.TimeoutExpired`     : Prevents infinite commands (e.g. `ping`
                                       without `-c` on Linux) from hanging CLI
   - `KeyboardInterrupt`             : Clean recovery from Ctrl+C
   - `FileNotFoundError` / `OSError` : Missing Bash binary or OS resource limit
"""

from __future__ import annotations

import re
import subprocess
import time
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple


from os_admin.auth_manager import PermissionDeniedError, UserSession
from os_admin.config import (
    COMMAND_LOG_FILE,
    DEFAULT_CUSTOM_CMD_TIMEOUT_SEC,
    PROJECT_ROOT,
    current_timestamp,
    ensure_runtime_directories,
)
from os_admin.script_runner import log_audit_event, resolve_bash_binary


class BashConsoleError(Exception):
    """Base exception for custom Bash command validation errors."""


class EmptyCommandError(BashConsoleError):
    """Raised when the user submits an empty or whitespace-only command."""


class DangerousCommandBlockedError(BashConsoleError):
    """Raised when a custom command triggers a system-protection guardrail."""


@dataclass
class CommandExecutionResult:
    """Structured result returned after executing (or blocking) a Bash command."""

    command: str
    return_code: int
    stdout: str
    stderr: str
    duration_sec: float
    timed_out: bool = False
    blocked: bool = False
    error_type: Optional[str] = None


# Curated list of (compiled_regex, human_readable_reason) safety guardrails
DANGEROUS_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"\brm\b[^\n]*(--no-preserve-root|-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(\s|\*|$)|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+/(\s|\*|$))"),
        "Recursive root filesystem deletion ('rm -rf /') is blocked.",
    ),
    (
        re.compile(r"\b(mkfs(\.[a-z0-9]+)?|wipefs|fdisk|sfdisk|parted)\b", re.IGNORECASE),
        "Filesystem formatting / partition table utilities are blocked.",
    ),
    (
        re.compile(r"\bdd\b[^\n]*\bof=/dev/(sd|hd|vd|nvme|mmcblk|loop)", re.IGNORECASE),
        "Raw block-device overwrite ('dd of=/dev/...') is blocked to protect Ubuntu/Raspberry Pi disks.",
    ),
    (
        re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
        "Bash fork-bomb signature detected and blocked.",
    ),
    (
        re.compile(r"\b(shutdown|reboot|poweroff|halt)\b|\binit\s+[06]\b"),
        "System power/reboot commands are blocked inside the interactive console.",
    ),
    (
        re.compile(r"\b(chmod|chown)\b[^\n]*-R[^\n]+\s+/(\s|$)"),
        "Recursive root permission/ownership mutation ('chmod/chown -R /') is blocked.",
    ),
    (
        re.compile(r"(/etc/shadow|/etc/sudoers)\b"),
        "Direct access to critical OS credential files (/etc/shadow, /etc/sudoers) is blocked.",
    ),
]


def inspect_command_safety(command_text: str) -> None:
    """
    Validate `command_text` before execution.
    Raises `EmptyCommandError` or `DangerousCommandBlockedError` when unsafe.
    """
    stripped = command_text.strip()
    if not stripped:
        raise EmptyCommandError("Command cannot be empty. Enter a valid Linux command (e.g. 'uname -a' or 'df -h').")

    for regex, reason in DANGEROUS_PATTERNS:
        if regex.search(stripped):
            raise DangerousCommandBlockedError(reason)


def _record_command_history(
    actor: UserSession,
    command_text: str,
    rc: int,
    duration: float,
    status_note: str,
) -> None:
    """Persist custom command execution metadata to data/custom_bash_history.log."""
    try:
        ensure_runtime_directories()
        sanitized_cmd = command_text.replace("\n", " ").strip()
        entry = (
            f"[{current_timestamp()}] user={actor.username} role={actor.role} "
            f"rc={rc} duration={duration}s status={status_note} | cmd={sanitized_cmd}\n"
        )
        with COMMAND_LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(entry)
    except OSError:
        pass


def execute_custom_bash(
    actor: UserSession,
    command_text: str,
    working_dir: Path = PROJECT_ROOT,
    timeout_sec: int = DEFAULT_CUSTOM_CMD_TIMEOUT_SEC,
) -> CommandExecutionResult:
    """
    Validate and execute a user-supplied Bash command with comprehensive
    exception handling and audit logging.
    """
    # 1. Role-based authorisation gate
    if not actor.can_run_custom_bash():
        log_audit_event(
            actor.username,
            "CUSTOM_BASH_DENIED",
            f"Role '{actor.role}' denied custom command execution.",
        )
        raise PermissionDeniedError(
            f"Access Denied: Account '{actor.username}' (mode='{actor.role}') is not permitted to run custom Bash commands."
        )

    # 2. Pre-execution validation & destructive guardrail check
    try:
        inspect_command_safety(command_text)
    except EmptyCommandError as exc:
        return CommandExecutionResult(
            command=command_text,
            return_code=2,
            stdout="",
            stderr=str(exc),
            duration_sec=0.0,
            blocked=True,
            error_type="EmptyCommandError",
        )
    except DangerousCommandBlockedError as exc:
        _record_command_history(actor, command_text, 126, 0.0, "BLOCKED_UNSAFE")
        log_audit_event(actor.username, "CUSTOM_BASH_BLOCKED", f"reason='{exc}' cmd='{command_text.strip()}'")
        return CommandExecutionResult(
            command=command_text,
            return_code=126,
            stdout="",
            stderr=f"[SECURITY GUARDRAIL BLOCKED] {exc}",
            duration_sec=0.0,
            blocked=True,
            error_type="DangerousCommandBlockedError",
        )

    # 3. Controlled subprocess execution with full runtime exception handling
    start = time.monotonic()
    try:
        if timeout_sec <= 0 or timeout_sec > 300:
            raise ValueError("Timeout must be between 1 and 300 seconds.")

        bash_bin = resolve_bash_binary()
        cwd_target = working_dir if working_dir.is_dir() else PROJECT_ROOT
        print("\033[38;2;139;0;0mPress Ctrl+C to interrupt the command if it hangs. \033[0m", flush=True)
        completed = subprocess.run(
            [bash_bin, "-c", command_text],
            cwd=str(cwd_target),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        elapsed = round(time.monotonic() - start, 3)
        status_tag = "OK" if completed.returncode == 0 else f"NONZERO_EXIT({completed.returncode})"
        _record_command_history(actor, command_text, completed.returncode, elapsed, status_tag)
        log_audit_event(
            actor.username,
            "CUSTOM_BASH_EXEC",
            f"rc={completed.returncode} duration={elapsed}s cmd='{command_text.strip()}'",
        )
        return CommandExecutionResult(
            command=command_text,
            return_code=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            duration_sec=elapsed,
        )

    except subprocess.TimeoutExpired as exc:
        elapsed = round(time.monotonic() - start, 3)
        out_str = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err_str = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        timeout_msg = (
            f"[TIMEOUT] Command exceeded {timeout_sec}s limit and was terminated "
            f"(Hint: for continuous tools like 'ping' or 'top', pass bounded flags such as 'ping -c 4' or 'top -b -n 1')."
        )
        combined_err = f"{err_str}\n{timeout_msg}".strip()
        _record_command_history(actor, command_text, 124, elapsed, "TIMEOUT")
        return CommandExecutionResult(
            command=command_text,
            return_code=124,
            stdout=out_str,
            stderr=combined_err,
            duration_sec=elapsed,
            timed_out=True,
            error_type="TimeoutExpired",
        )

    except KeyboardInterrupt:
        elapsed = round(time.monotonic() - start, 3)
        _record_command_history(actor, command_text, 130, elapsed, "INTERRUPTED")
        return CommandExecutionResult(
            command=command_text,
            return_code=130,
            stdout="",
            stderr="[INTERRUPTED] Command cancelled via Ctrl+C.",
            duration_sec=elapsed,
            error_type="KeyboardInterrupt",
        )

    except ValueError as exc:
        return CommandExecutionResult(
            command=command_text,
            return_code=2,
            stdout="",
            stderr=f"[INVALID PARAMETER] {exc}",
            duration_sec=0.0,
            error_type="ValueError",
        )

    except FileNotFoundError as exc:
        elapsed = round(time.monotonic() - start, 3)
        _record_command_history(actor, command_text, 127, elapsed, "BASH_MISSING")
        return CommandExecutionResult(
            command=command_text,
            return_code=127,
            stdout="",
            stderr=f"[INTERPRETER ERROR] {exc}",
            duration_sec=elapsed,
            error_type="FileNotFoundError",
        )

    except PermissionError as exc:
        elapsed = round(time.monotonic() - start, 3)
        _record_command_history(actor, command_text, 126, elapsed, "PERMISSION_ERROR")
        return CommandExecutionResult(
            command=command_text,
            return_code=126,
            stdout="",
            stderr=f"[OS PERMISSION ERROR] {exc}",
            duration_sec=elapsed,
            error_type="PermissionError",
        )

    except OSError as exc:
        elapsed = round(time.monotonic() - start, 3)
        _record_command_history(actor, command_text, 1, elapsed, "OS_ERROR")
        return CommandExecutionResult(
            command=command_text,
            return_code=1,
            stdout="",
            stderr=f"[OS EXECUTION ERROR] {exc}",
            duration_sec=elapsed,
            error_type="OSError",
        )

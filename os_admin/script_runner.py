"""
os_admin/script_runner.py
=========================
Subprocess execution engine for invoking Linux Bash administration scripts.

DESIGN & RELIABILITY NOTES:
1. Line-Ending Self-Healing: Students frequently transfer files between editors
   and Ubuntu / Raspberry Pi hosts. If a '.sh' script accidentally acquires
   Windows CRLF ('\\r\\n') bytes, Linux fails with:
       /usr/bin/env: 'bash\\r': No such file or directory
   `prepare_script()` automatically strips '\\r' bytes and sets executable bits
   (chmod 0755) before running any script.
2. Safe Subprocess Invocation: Always passes an argument vector (List[str]) with
   `shell=False` to `subprocess.run`, preventing shell-metacharacter injection.
3. Comprehensive Exception Handling: Catches missing interpreters, missing script
   files, OS permission errors, execution timeouts, and Ctrl+C interrupts cleanly.
4. Audit Trail Integrity (two layers):
   - Hash chain: every record embeds SHA-256 over its fields and the previous
     record's digest. Anyone can verify it, and it exposes accidental or naive
     edits, but someone able to rewrite the file could recompute the chain.
   - Forward-secure seal (optional, `enable_audit_sealing`): a secret key signs
     a running HMAC over the chain and is replaced by its own hash after every
     record, so the key on disk can only sign FUTURE records. Rewriting history
     needs the original key, which is shown once and kept off the host; the
     same key later proves the whole log untouched (cf. journald FSS).
   Appends take an exclusive lock and read only the file tail, so concurrent
   writers cannot fork the chain and cost does not grow with log size.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from os_admin.config import (
    AUDIT_LOG_FILE,
    DEFAULT_SCRIPT_TIMEOUT_SEC,
    SCRIPTS_DIR,
    current_timestamp,
    ensure_runtime_directories,
)
from os_admin.state_store import (
    StateFileCorruptError,
    exclusive_lock,
    read_json_object,
    write_json_atomic,
)

GENESIS_AUDIT_HASH: str = "0" * 64
_TAIL_READ_BYTES = 65_536
_SEAL_INIT_LABEL = b"os-admin-audit-seal-init|"
_SEAL_EVOLVE_LABEL = b"os-admin-audit-seal-evolve|"
SEAL_NOT_ENABLED = "not enabled"
CHAINED_LOG_RE = re.compile(
    r"^\[(?P<ts>[^\]]+)\] seq=(?P<seq>\d+) \| user=(?P<user>[^|]+?) \| "
    r"category=(?P<cat>[^|]+?) \| (?P<detail>.*) \| "
    r"prev=(?P<prev>[0-9a-f]{16}) \| hash=(?P<hash>[0-9a-f]{64})$"
)


@dataclass
class AuditVerificationResult:
    """Result of verifying the cryptographic SHA-256 audit log hash chain."""

    valid: bool
    entries_checked: int
    broken_at_line: Optional[int] = None
    reason: str = "Audit log cryptographic SHA-256 chain is intact."
    head_hash: str = GENESIS_AUDIT_HASH
    seal_status: str = SEAL_NOT_ENABLED
    sealed_entries: int = 0


@dataclass
class ScriptResult:
    """Structured outcome returned from every Bash script invocation."""

    script_name: str
    return_code: int
    stdout: str
    stderr: str
    duration_sec: float
    timed_out: bool = False
    error_message: Optional[str] = None

    @property
    def succeeded(self) -> bool:
        return self.return_code == 0 and not self.timed_out and self.error_message is None


def _compute_audit_entry_hash(
    seq: int,
    timestamp: str,
    actor: str,
    category: str,
    detail: str,
    prev_full_hash: str,
) -> str:
    """Compute SHA-256 digest chaining the current audit record to `prev_full_hash`."""
    payload = f"{seq}|{timestamp}|{actor}|{category}|{detail}|{prev_full_hash}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _read_chain_head(log_path: Path) -> Tuple[int, str]:
    """
    Return `(last_seq, last_full_hash)` of the newest chained record, reading
    only the tail of the file so appends stay O(1) as the log grows.
    """
    if not log_path.is_file():
        return 0, GENESIS_AUDIT_HASH

    with log_path.open("rb") as fh:
        size = fh.seek(0, os.SEEK_END)
        start = max(0, size - _TAIL_READ_BYTES)
        while True:
            fh.seek(start)
            lines = fh.read().decode("utf-8", errors="replace").split("\n")
            if start > 0:
                # The read began mid-record; only whole lines are trustworthy
                lines = lines[1:]
            for raw_line in reversed(lines):
                match = CHAINED_LOG_RE.match(raw_line.strip())
                if match:
                    return int(match.group("seq")), match.group("hash")
            if start == 0:
                return 0, GENESIS_AUDIT_HASH
            start = 0  # Unusually long final record: fall back to a full scan


def _seal_state_path(log_path: Path) -> Path:
    return log_path.with_name(log_path.name + ".seal")


def _evolve_seal_key(key: bytes) -> bytes:
    """One-way key update: the new key cannot be turned back into the old one."""
    return hashlib.sha256(_SEAL_EVOLVE_LABEL + key).digest()


def _seal_init_tag(key: bytes, anchor_hash_hex: str) -> bytes:
    return hmac.new(key, _SEAL_INIT_LABEL + bytes.fromhex(anchor_hash_hex), hashlib.sha256).digest()


def _seal_tag(key: bytes, previous_tag: bytes, entry_hash_hex: str) -> bytes:
    return hmac.new(key, previous_tag + bytes.fromhex(entry_hash_hex), hashlib.sha256).digest()


def _advance_seal(log_path: Path, seq: int, entry_hash_hex: str) -> None:
    """
    Fold record `seq` into the forward-secure seal and evolve the key. Does
    nothing when sealing is off or the seal is out of step with the log; the
    mismatch is then reported by `verify_audit_log_integrity`.
    """
    state_path = _seal_state_path(log_path)
    if not state_path.exists():
        return
    try:
        state = read_json_object(state_path, strict=True)
        if state["next_seq"] != seq:
            return
        key = bytes.fromhex(state["key"])
        tag = _seal_tag(key, bytes.fromhex(state["tag"]), entry_hash_hex)
    except (StateFileCorruptError, KeyError, ValueError, TypeError):
        return
    state.update(next_seq=seq + 1, key=_evolve_seal_key(key).hex(), tag=tag.hex())
    write_json_atomic(state_path, state)


def log_audit_event(
    actor: str,
    category: str,
    detail: str,
    log_path: Path = AUDIT_LOG_FILE,
) -> None:
    """
    Append a tamper-evident, SHA-256 hash-chained administrative audit record.

    Every log line embeds its sequence number, the 16-char prefix of the
    previous record's digest, and `SHA-256(seq|ts|user|cat|detail|prev_hash)`.
    Modifying, reordering, or deleting any historical log line breaks the chain.
    When sealing is enabled the record is also folded into the forward-secure
    seal. The whole append runs under an exclusive lock.
    """
    try:
        ensure_runtime_directories()
        log_path.parent.mkdir(parents=True, exist_ok=True)

        safe_actor = (actor or "unknown").replace("\r", " ").replace("\n", " ").replace("|", "/").strip()
        safe_cat = (category or "EVENT").replace("\r", " ").replace("\n", " ").replace("|", "/").strip()
        safe_detail = (
            detail.replace("\r", " ")
            .replace("\n", " ")
            .replace(" | prev=", " / prev=")
            .replace(" | hash=", " / hash=")
            .strip()
        )

        with exclusive_lock(log_path):
            last_seq, prev_hash = _read_chain_head(log_path)
            # Re-seal the newest record if a crash interrupted its seal update
            _advance_seal(log_path, last_seq, prev_hash)

            next_seq = last_seq + 1
            ts = current_timestamp()
            entry_hash = _compute_audit_entry_hash(
                next_seq, ts, safe_actor, safe_cat, safe_detail, prev_hash
            )
            line = (
                f"[{ts}] seq={next_seq} | user={safe_actor} | category={safe_cat} | "
                f"{safe_detail} | prev={prev_hash[:16]} | hash={entry_hash}\n"
            )
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
            if os.name == "posix":
                try:
                    os.chmod(log_path, 0o600)
                except OSError:
                    pass
            _advance_seal(log_path, next_seq, entry_hash)
    except OSError:
        # Logging failures must never crash critical recovery/monitoring tasks
        pass


def enable_audit_sealing(actor: str, log_path: Path = AUDIT_LOG_FILE) -> str:
    """
    Start (or restart) forward-secure sealing of the audit log and return the
    one-time verification key as hex. The key is not stored anywhere: only a
    one-way evolved form stays on disk, so the caller must keep the returned
    value off this host. Everything already in the log is covered too, because
    the first sealed record's hash commits to the entire earlier chain.
    """
    ensure_runtime_directories()
    genesis_key = secrets.token_bytes(32)
    fingerprint = hashlib.sha256(genesis_key).hexdigest()[:16]
    with exclusive_lock(log_path):
        last_seq, head_hash = _read_chain_head(log_path)
        write_json_atomic(
            _seal_state_path(log_path),
            {
                "version": 1,
                "sealed_from_seq": last_seq + 1,
                "next_seq": last_seq + 1,
                "key": genesis_key.hex(),
                "tag": _seal_init_tag(genesis_key, head_hash).hex(),
                "key_fingerprint": fingerprint,
                "enabled_at": current_timestamp(),
            },
        )
    # Logging this event immediately evolves the key, so the genesis key itself
    # never remains on disk
    log_audit_event(
        actor,
        "AUDIT_SEAL_ENABLED",
        f"Forward-secure sealing active from seq={last_seq + 1} key_fingerprint={fingerprint}",
        log_path=log_path,
    )
    return genesis_key.hex()


def audit_sealing_enabled(log_path: Path = AUDIT_LOG_FILE) -> bool:
    return _seal_state_path(log_path).exists()


def _verify_seal(
    log_path: Path,
    entry_hashes: List[str],
    seal_key_hex: Optional[str],
) -> Tuple[bool, str, int]:
    """
    Check the forward-secure seal. `entry_hashes[i]` is the digest of record
    `seq = i + 1`. Returns `(ok, status_text, sealed_entry_count)`.
    """
    state_path = _seal_state_path(log_path)
    if not state_path.exists():
        if seal_key_hex:
            return (
                False,
                "FAILED - a verification key was supplied but the seal state file is missing "
                "(sealing was removed outside the suite).",
                0,
            )
        return True, SEAL_NOT_ENABLED, 0

    try:
        state = read_json_object(state_path, strict=True)
        sealed_from = int(state["sealed_from_seq"])
        next_seq = int(state["next_seq"])
        stored_key = bytes.fromhex(state["key"])
        stored_tag = bytes.fromhex(state["tag"])
    except (StateFileCorruptError, KeyError, ValueError, TypeError):
        return False, "FAILED - the seal state file is corrupt.", 0

    sealed_count = next_seq - sealed_from
    if sealed_from < 1 or sealed_count < 0:
        return False, "FAILED - the seal state file is corrupt.", 0
    if next_seq != len(entry_hashes) + 1:
        return (
            False,
            f"FAILED - the seal covers records up to seq={next_seq - 1} but the log ends at "
            f"seq={len(entry_hashes)} (records were removed or added outside the logger).",
            sealed_count,
        )
    if not seal_key_hex:
        return (
            True,
            f"enabled ({sealed_count} sealed record(s), counters consistent); supply the "
            "verification key for cryptographic proof",
            sealed_count,
        )

    try:
        key = bytes.fromhex(seal_key_hex.strip())
    except ValueError:
        return False, "FAILED - the verification key is not valid hexadecimal.", sealed_count

    anchor = entry_hashes[sealed_from - 2] if sealed_from > 1 else GENESIS_AUDIT_HASH
    tag = _seal_init_tag(key, anchor)
    for entry_hash in entry_hashes[sealed_from - 1 :]:
        tag = _seal_tag(key, tag, entry_hash)
        key = _evolve_seal_key(key)

    if hmac.compare_digest(tag, stored_tag) and hmac.compare_digest(key, stored_key):
        return True, f"VERIFIED with key ({sealed_count} sealed record(s))", sealed_count
    return (
        False,
        "FAILED - wrong verification key, or the sealed history was rewritten.",
        sealed_count,
    )


def verify_audit_log_integrity(
    log_path: Path = AUDIT_LOG_FILE,
    seal_key_hex: Optional[str] = None,
) -> AuditVerificationResult:
    """
    Verify every SHA-256 link in `audit_events.log` from genesis (`seq=1`).
    Detects modified fields, deleted/inserted lines, or forged hashes.

    If forward-secure sealing is enabled, the seal's record counters are
    checked as well, and passing the one-time verification key as
    `seal_key_hex` proves that nobody, including someone able to rewrite both
    the log and its hashes, changed any record written before they gained access.
    """
    if not log_path.is_file():
        seal_ok, seal_status, sealed = _verify_seal(log_path, [], seal_key_hex)
        return AuditVerificationResult(
            valid=seal_ok,
            entries_checked=0,
            reason=(
                "No audit log file present yet (0 entries)."
                if seal_ok
                else f"Audit seal check {seal_status}"
            ),
            head_hash=GENESIS_AUDIT_HASH,
            seal_status=seal_status,
            sealed_entries=sealed,
        )

    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return AuditVerificationResult(
            valid=False,
            entries_checked=0,
            reason=f"Unable to read audit log: {exc}",
        )

    expected_prev = GENESIS_AUDIT_HASH
    expected_seq = 1
    entry_hashes: List[str] = []

    def broken(line_no: int, reason: str) -> AuditVerificationResult:
        return AuditVerificationResult(
            valid=False,
            entries_checked=len(entry_hashes),
            broken_at_line=line_no,
            reason=reason,
            head_hash=expected_prev,
            seal_status="not checked (hash chain is broken)",
        )

    for line_no, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped:
            continue

        match = CHAINED_LOG_RE.match(stripped)
        if not match:
            return broken(
                line_no,
                f"Line {line_no} is malformed or missing cryptographic hash-chain fields.",
            )

        seq = int(match.group("seq"))
        prev_prefix = match.group("prev")
        recorded_hash = match.group("hash")

        if seq != expected_seq:
            return broken(
                line_no,
                f"Sequence gap/reorder at line {line_no}: expected seq={expected_seq}, "
                f"found seq={seq} (possible deleted or injected audit record).",
            )

        if prev_prefix != expected_prev[:16]:
            return broken(
                line_no,
                f"Chain link mismatch at line {line_no}: prev={prev_prefix} does not "
                f"match prior record hash prefix {expected_prev[:16]}.",
            )

        recomputed = _compute_audit_entry_hash(
            seq,
            match.group("ts"),
            match.group("user"),
            match.group("cat"),
            match.group("detail"),
            expected_prev,
        )
        if recomputed != recorded_hash:
            return broken(
                line_no,
                f"SHA-256 digest mismatch at line {line_no}: log content was altered after creation.",
            )

        expected_prev = recorded_hash
        expected_seq += 1
        entry_hashes.append(recorded_hash)

    checked = len(entry_hashes)
    seal_ok, seal_status, sealed = _verify_seal(log_path, entry_hashes, seal_key_hex)
    if not seal_ok:
        return AuditVerificationResult(
            valid=False,
            entries_checked=checked,
            reason=f"Hash chain is intact, but the forward-secure seal check {seal_status}",
            head_hash=expected_prev,
            seal_status=seal_status,
            sealed_entries=sealed,
        )
    return AuditVerificationResult(
        valid=True,
        entries_checked=checked,
        reason=f"Verified {checked} hash-chained audit record(s); zero tampering detected.",
        head_hash=expected_prev,
        seal_status=seal_status,
        sealed_entries=sealed,
    )


def resolve_bash_binary() -> str:
    """
    Locate a native POSIX Bash binary.
    - On Ubuntu / Raspberry Pi (os.name == 'posix'): uses /bin/bash or PATH 'bash'.
    - On non-POSIX test runners: explicitly avoids Windows System32\\bash.exe (WSL)
      and uses standalone Git Bash if available.
    """
    if os.name == "posix":
        for candidate in ("/bin/bash", "/usr/bin/bash"):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        found = shutil.which("bash")
        if found:
            return found
        raise FileNotFoundError("GNU Bash interpreter not found on this Linux host.")

    # Non-WSL fallback for local unit-test verification on Windows hosts
    git_bash_candidates = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
    ]
    for candidate in git_bash_candidates:
        if os.path.isfile(candidate):
            return candidate

    found = shutil.which("bash")
    if found and "system32" not in found.lower():
        return found

    raise FileNotFoundError(
        "No standalone Bash interpreter found. Run this suite on Ubuntu Linux or Raspberry Pi OS."
    )


def prepare_script(script_path: Path) -> None:
    """
    Ensure a Bash script exists, uses strict Unix LF ('\\n') line endings,
    and carries owner/group execute permissions (0755) on Linux/Raspberry Pi.
    """
    if not script_path.is_file():
        raise FileNotFoundError(f"Required Bash script not found: {script_path}")

    raw_bytes = script_path.read_bytes()
    if b"\r\n" in raw_bytes:
        script_path.write_bytes(raw_bytes.replace(b"\r\n", b"\n"))

    if os.name == "posix":
        try:
            os.chmod(script_path, 0o755)
        except OSError:
            pass


def to_bash_path(path_obj: Path) -> str:
    """
    Convert a Path into a clean forward-slash POSIX path compatible with Bash.
    On Linux/Raspberry Pi this is simply '/home/...'. On Git Bash test runners
    it converts 'C:/Users/...' -> '/c/Users/...'.
    """
    posix_str = path_obj.resolve().as_posix()
    if os.name != "posix" and len(posix_str) >= 3 and posix_str[1:3] == ":/":
        drive = posix_str[0].lower()
        return f"/{drive}{posix_str[2:]}"
    return posix_str


def run_bash_script(
    script_filename: str,
    args: Optional[Sequence[str]] = None,
    timeout_sec: int = DEFAULT_SCRIPT_TIMEOUT_SEC,
    actor: str = "system",
    stream_to_console: bool = False,
) -> ScriptResult:
    """
    Execute a script inside `scripts/` safely with full exception handling.

    Args:
        script_filename:   Name of script in `scripts/`, e.g. 'permission_auditor.sh'.
        args:              Optional sequence of CLI flags/arguments.
        timeout_sec:       Maximum execution time before terminating subprocess.
        actor:             Logged-in username for audit trail.
        stream_to_console: When True, prints captured stdout/stderr for interactive CLI.
    """
    script_path = SCRIPTS_DIR / script_filename
    arg_list: List[str] = list(args) if args else []
    start = time.monotonic()

    try:
        bash_bin = resolve_bash_binary()
        prepare_script(script_path)
        cmd = [bash_bin, to_bash_path(script_path), *arg_list]

        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        elapsed = round(time.monotonic() - start, 3)

        if stream_to_console:
            if completed.stdout:
                print(completed.stdout, end="" if completed.stdout.endswith("\n") else "\n")
            if completed.stderr:
                print(completed.stderr, end="" if completed.stderr.endswith("\n") else "\n")

        log_audit_event(
            actor=actor,
            category="SCRIPT_EXEC",
            detail=f"script={script_filename} args={arg_list} rc={completed.returncode} time={elapsed}s",
        )
        return ScriptResult(
            script_name=script_filename,
            return_code=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            duration_sec=elapsed,
        )

    except subprocess.TimeoutExpired as exc:
        elapsed = round(time.monotonic() - start, 3)
        out_str = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err_str = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        msg = f"Script '{script_filename}' timed out after {timeout_sec} seconds."
        log_audit_event(actor, "SCRIPT_TIMEOUT", msg)
        return ScriptResult(
            script_name=script_filename,
            return_code=124,
            stdout=out_str,
            stderr=err_str,
            duration_sec=elapsed,
            timed_out=True,
            error_message=msg,
        )

    except KeyboardInterrupt:
        elapsed = round(time.monotonic() - start, 3)
        msg = f"Execution of '{script_filename}' interrupted by user (Ctrl+C)."
        log_audit_event(actor, "SCRIPT_INTERRUPTED", msg)
        return ScriptResult(
            script_name=script_filename,
            return_code=130,
            stdout="",
            stderr="",
            duration_sec=elapsed,
            error_message=msg,
        )

    except (FileNotFoundError, PermissionError, OSError) as exc:
        elapsed = round(time.monotonic() - start, 3)
        msg = f"Failed to execute '{script_filename}': {exc}"
        log_audit_event(actor, "SCRIPT_ERROR", msg)
        return ScriptResult(
            script_name=script_filename,
            return_code=127,
            stdout="",
            stderr=str(exc),
            duration_sec=elapsed,
            error_message=msg,
        )

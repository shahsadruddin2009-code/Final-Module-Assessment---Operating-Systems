"""
os_admin/state_store.py
=======================
Shared persistence primitives for the suite's JSON state files
(`users.json`, `dir_policies.json`, `network_auth_policy.json`).

DESIGN NOTES:
1. Crash-Safe Atomic Writes: state is written to a private temporary file in
   the same directory, flushed with `fsync`, then swapped into place with
   `os.replace()` (an atomic `rename(2)` on Linux). A power cut on a Raspberry
   Pi therefore leaves either the old or the new file, never a truncated one.
   `tempfile.mkstemp` creates the file with mode 0600, so secrets are never
   briefly world-readable.
2. Advisory Inter-Process Locking: `exclusive_lock()` wraps `flock(2)` on a
   sidecar `<file>.lock`, serialising read-modify-write cycles across separate
   CLI/cron processes (the same idea as `/etc/passwd.lock` / `lckpwdf(3)`).
3. Strict vs Lenient Reads: lenient reads return `{}` for unreadable state;
   strict reads raise `StateFileCorruptError` so security-critical stores can
   fail closed instead of silently starting from an empty database.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterator

try:
    import fcntl
except ImportError:  # Non-POSIX test runners have no flock(2)
    fcntl = None  # type: ignore[assignment]

_PROCESS_LOCKS: Dict[str, threading.Lock] = {}
_PROCESS_LOCKS_GUARD = threading.Lock()


class StateFileCorruptError(Exception):
    """Raised by strict reads when a state file exists but cannot be trusted."""


def read_json_object(path: Path, strict: bool = False) -> dict:
    """
    Load a JSON object from `path`. A missing file is an empty store.
    Unreadable or non-object content returns `{}` unless `strict` is set.
    """
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        if strict:
            raise StateFileCorruptError(f"State file '{path}' is unreadable: {exc}") from exc
        return {}
    if not isinstance(data, dict):
        if strict:
            raise StateFileCorruptError(f"State file '{path}' does not contain a JSON object.")
        return {}
    return data


def write_json_atomic(path: Path, data: dict) -> None:
    """Atomically replace `path` with `data`, readable by the owner only (0600)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


@contextmanager
def exclusive_lock(path: Path) -> Iterator[None]:
    """
    Hold an exclusive lock for a read-modify-write cycle on `path`.
    Not re-entrant: never nest two locks on the same file.
    """
    lock_path = path.with_name(path.name + ".lock")
    with _PROCESS_LOCKS_GUARD:
        thread_lock = _PROCESS_LOCKS.setdefault(str(lock_path), threading.Lock())

    with thread_lock:
        if fcntl is None:
            yield
            return
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

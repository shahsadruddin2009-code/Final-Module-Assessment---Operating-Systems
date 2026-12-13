"""
os_admin/ui.py
==============
Command-Prompt (CLI) presentation and exception-safe user input helpers.

DESIGN NOTES:
1. Designed specifically for Linux & Raspberry Pi terminal environments (local TTY,
   Ubuntu GNOME Terminal, or headless SSH sessions).
2. Automatically disables ANSI escape codes if stdout is redirected to a file or
   if NO_COLOR is set, keeping saved outputs clean and readable.
3. Wraps every input/getpass prompt in try/except blocks for EOFError and
   KeyboardInterrupt so pressing Ctrl+C or Ctrl+D never crashes with an ugly
   Python traceback.
"""

from __future__ import annotations

import getpass
import os
import sys
from typing import Iterable, List, Optional, Sequence


def _supports_color() -> bool:
    """Check whether standard output supports ANSI terminal colours."""
    if os.environ.get("NO_COLOR"):
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


USE_COLOR: bool = _supports_color()


class Colors:
    """ANSI colour constants with automatic plain-text fallback."""

    RESET = "\033[0m" if USE_COLOR else ""
    BOLD = "\033[1m" if USE_COLOR else ""
    DIM = "\033[2m" if USE_COLOR else ""
    CYAN = "\033[96m" if USE_COLOR else ""
    GREEN = "\033[92m" if USE_COLOR else ""
    YELLOW = "\033[93m" if USE_COLOR else ""
    RED = "\033[91m" if USE_COLOR else ""
    MAGENTA = "\033[95m" if USE_COLOR else ""
    BLUE = "\033[94m" if USE_COLOR else ""


def clear_screen() -> None:
    """Clear the terminal viewport safely without spawning a shell."""
    if USE_COLOR:
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


def print_banner(title: str, subtitle: str = "") -> None:
    """Render a structured box header for menus and modules."""
    width = max(72, len(title) + 8, len(subtitle) + 8)
    border = "=" * width
    print(f"\n{Colors.CYAN}{Colors.BOLD}{border}{Colors.RESET}")
    print(f"{Colors.CYAN}{Colors.BOLD}  {title}{Colors.RESET}")
    if subtitle:
        print(f"{Colors.DIM}  {subtitle}{Colors.RESET}")
    print(f"{Colors.CYAN}{Colors.BOLD}{border}{Colors.RESET}")


def print_section(heading: str) -> None:
    """Render a lightweight sub-section divider."""
    print(f"\n{Colors.BLUE}{Colors.BOLD}--- {heading} ---{Colors.RESET}")


def print_success(message: str) -> None:
    """Display a green [OK] status line."""
    print(f"{Colors.GREEN}[OK]{Colors.RESET} {message}")


def print_info(message: str) -> None:
    """Display a cyan [INFO] status line."""
    print(f"{Colors.CYAN}[INFO]{Colors.RESET} {message}")


def print_warning(message: str) -> None:
    """Display a yellow [WARN] status line."""
    print(f"{Colors.YELLOW}[WARN]{Colors.RESET} {message}")


def print_error(message: str) -> None:
    """Display a red [ERROR] status line."""
    print(f"{Colors.RED}[ERROR]{Colors.RESET} {message}")


def print_table(headers: Sequence[str], rows: Iterable[Sequence[str]]) -> None:
    """
    Format and print an aligned ASCII table suitable for 80+ column terminals.
    """
    row_list: List[List[str]] = [[str(cell) for cell in r] for r in rows]
    col_widths = [len(str(h)) for h in headers]

    for row in row_list:
        for idx, cell in enumerate(row):
            if idx < len(col_widths):
                col_widths[idx] = max(col_widths[idx], len(cell))

    header_line = " | ".join(
        str(h).ljust(col_widths[idx]) for idx, h in enumerate(headers)
    )
    separator = "-+-".join("-" * w for w in col_widths)

    print(f"{Colors.BOLD}{header_line}{Colors.RESET}")
    print(separator)
    if not row_list:
        print("(no records)")
        return

    for row in row_list:
        line = " | ".join(
            row[idx].ljust(col_widths[idx]) if idx < len(row) else " " * col_widths[idx]
            for idx in range(len(headers))
        )
        print(line)


# ---------------------------------------------------------------------------
# Exception-Safe Interactive Prompts
# ---------------------------------------------------------------------------
class UserCancelledInput(Exception):
    """Raised when the user presses Ctrl+C or Ctrl+D to cancel an operation."""


def prompt_text(
    label: str,
    default: Optional[str] = None,
    allow_empty: bool = False,
) -> str:
    """
    Prompt the user for text input with optional default value.
    Raises UserCancelledInput cleanly if interrupted.
    """
    suffix = f" [{default}]" if default is not None else ""
    while True:
        try:
            raw = input(f"{Colors.BOLD}{label}{suffix}: {Colors.RESET}").strip()
        except (EOFError, KeyboardInterrupt) as exc:
            print()
            raise UserCancelledInput("Input cancelled by user.") from exc

        if not raw and default is not None:
            return default
        if raw or allow_empty:
            return raw
        print_warning("Value cannot be empty. Please enter a value or press Ctrl+C to cancel.")


def _read_secret(label: str) -> str:
    """Read one secret without echo, or from piped stdin when not on a TTY."""
    try:
        if sys.stdin.isatty():
            return getpass.getpass(f"{Colors.BOLD}{label}: {Colors.RESET}")
        line = sys.stdin.readline()
        if not line:
            # readline() signals end of piped input with '' instead of raising
            raise EOFError
        return line.rstrip("\r\n")
    except (EOFError, KeyboardInterrupt) as exc:
        print()
        raise UserCancelledInput(f"{label} prompt cancelled by user.") from exc


def prompt_password(label: str = "Password", confirm: bool = False) -> str:
    """
    Read a secret password without echoing characters to the Linux terminal.
    Falls back gracefully to standard input if stdin is not an interactive TTY.
    """
    while True:
        pwd = _read_secret(label)
        if not pwd:
            print_warning("Password cannot be empty.")
            continue

        if not confirm or pwd == _read_secret(f"Confirm {label}"):
            return pwd
        print_error("Passwords do not match. Please try again.")


def prompt_yes_no(question: str, default: bool = False) -> bool:
    """Ask a Y/N confirmation question with safe default handling."""
    hint = "Y/n" if default else "y/N"
    while True:
        try:
            ans = input(f"{Colors.BOLD}{question} ({hint}): {Colors.RESET}").strip().lower()
        except (EOFError, KeyboardInterrupt) as exc:
            print()
            raise UserCancelledInput("Confirmation cancelled by user.") from exc

        if not ans:
            return default
        if ans in ("y", "yes"):
            return True
        if ans in ("n", "no"):
            return False
        print_warning("Please enter 'y' for yes or 'n' for no.")


def pause_for_enter(message: str = "Press Enter to return to the menu...") -> None:
    """Pause terminal output so the user can review script results before redrawing."""
    try:
        if sys.stdin.isatty():
            input(f"\n{Colors.DIM}{message}{Colors.RESET}")
    except (EOFError, KeyboardInterrupt):
        print()

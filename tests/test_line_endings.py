"""
tests/test_line_endings.py
==========================
Ensures every '.sh' script in `scripts/` uses strict Unix LF ('\\n') line
endings (zero '\\r' bytes) and passes `bash -n` syntax validation so it runs
cleanly on Ubuntu Linux and Raspberry Pi OS without interpreter errors.
"""

from __future__ import annotations

import subprocess
import unittest

import tests  # noqa: F401  (must precede os_admin imports: isolates state)
from os_admin.config import SCRIPTS_DIR
from os_admin.script_runner import resolve_bash_binary, to_bash_path


class TestBashSyntaxAndLFLineEndings(unittest.TestCase):
    def test_all_shell_scripts_use_lf_and_valid_bash_syntax(self) -> None:
        bash_bin = resolve_bash_binary()
        scripts = sorted(SCRIPTS_DIR.glob("*.sh"))
        self.assertGreaterEqual(len(scripts), 8, "Expected all 8 Bash scripts in scripts/")

        for script in scripts:
            with self.subTest(script=script.name):
                raw = script.read_bytes()
                self.assertNotIn(
                    b"\r",
                    raw,
                    msg=f"{script.name} contains Windows CR ('\\r') bytes; must be pure LF for Ubuntu/Pi.",
                )
                proc = subprocess.run(
                    [bash_bin, "-n", to_bash_path(script)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    msg=f"Syntax error in {script.name}: {proc.stderr}",
                )


if __name__ == "__main__":
    unittest.main()

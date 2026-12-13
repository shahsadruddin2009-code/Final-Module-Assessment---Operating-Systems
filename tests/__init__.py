"""
Automated unit and integration test suite for Linux & Raspberry Pi OS Admin Suite.

Importing this package points OS_ADMIN_DATA_DIR at a throwaway directory, so
tests never write to the real user database, policies, or audit trail. Every
test module imports it before importing `os_admin`.
"""

import atexit
import os
import shutil
import tempfile

if not os.environ.get("OS_ADMIN_DATA_DIR"):
    _TEST_DATA_DIR = tempfile.mkdtemp(prefix="os_admin_test_data_")
    os.environ["OS_ADMIN_DATA_DIR"] = _TEST_DATA_DIR
    atexit.register(shutil.rmtree, _TEST_DATA_DIR, ignore_errors=True)

"""
os_admin package
================
Modular Linux & Raspberry Pi Operating System Administration Suite.

Modules:
    - config:          Centralised scenario thresholds, paths, and safety constants.
    - ui:              Command-prompt terminal formatting, banners, and safe input helpers.
    - script_runner:   Bash subprocess execution engine with LF normalisation and logging.
    - auth_manager:    Role-Based Access Control (Admin, Standard, Restricted Browse-Only).
    - file_manager:    Safe file/folder creator (duplicate check), password-protected
                       directories, and granular DAC permissions (read / write / edit).
    - browser_sandbox: Kiosk-style web-only access layer for Restricted users.
    - bash_console:    Custom Bash command executor with guardrails and exception handling.
    - health_service:  High-level orchestrator for Core Scripts & Spyware/Malware checks.
"""

__version__ = "1.0.0"
__author__ = "Shahzad Sadruddin (2513806)"

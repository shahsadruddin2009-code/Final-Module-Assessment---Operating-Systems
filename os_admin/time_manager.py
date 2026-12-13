"""
os_admin/time_manager.py
========================
System Date, Time, Timezone & NTP Clock Management for Ubuntu Linux & Raspberry Pi OS.

DESIGN & SECURITY NOTES:
1. Role-Based Access Control (RBAC):
   - Restricted (browse-only) users are strictly blocked from reading or changing
     local host clock configuration.
   - Standard users may inspect live local time, UTC, RTC, IANA timezone, UTC
     offset, DST state, system uptime, and NTP synchronization status.
   - Only Administrators ('admin') may modify system date, time, timezone, or
     NTP network synchronization.
2. Safe Privileged Execution (`shell=False`):
   - Every date (`YYYY-MM-DD`), time (`HH:MM[:SS]`), and IANA timezone string is
     strictly validated in Python BEFORE invoking `timedatectl` / `date` with
     argument vectors (`shell=False`), preventing command injection or invalid
     clock values (such as pre-2000 epochs that would break TLS verification).
   - Automatically pauses `systemd-timesyncd` / NTP (`timedatectl set-ntp false`)
     prior to applying a manual date/time override, since `timedatectl set-time`
     rejects manual changes while automatic NTP sync is active.
   - Calls `time.tzset()` on POSIX after timezone updates so the running Python
     CLI immediately reflects the new timezone without restarting.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from os_admin.auth_manager import AuthManager, PermissionDeniedError, UserSession
from os_admin.config import REPORTS_DIR, current_timestamp
from os_admin.script_runner import log_audit_event
from os_admin.ui import print_info

try:
    from zoneinfo import available_timezones as _stdlib_timezones
except ImportError:  # pragma: no cover
    _stdlib_timezones = None  # type: ignore[assignment]

TIMEZONE_SAFE_RE = re.compile(r"^[A-Za-z0-9_+./-]+$")
_SUDO_AUTH_REQUIRED_MARKERS: tuple[str, ...] = (
    "password is required",
    "terminal is required",
    "authentication is required",
    "passphrase is required",
)
COMMON_TIMEZONES: tuple[str, ...] = (
    "UTC",
    "Europe/London",
    "America/Toronto",
    "America/New_York",
    "America/Chicago",
    "America/Los_Angeles",
    "Europe/Paris",
    "Europe/Berlin",
    "Asia/Dubai",
    "Asia/Karachi",
    "Asia/Kolkata",
    "Asia/Singapore",
    "Asia/Tokyo",
    "Australia/Sydney",
)


class TimeConfigError(Exception):
    """Raised when date, time, timezone, or OS clock modification fails validation."""


@dataclass
class SystemTimeDetails:
    """Comprehensive snapshot of Linux / Raspberry Pi clock, timezone, and NTP state."""

    local_datetime: str
    local_date: str
    local_time: str
    day_of_week: str
    utc_datetime: str
    timezone: str
    tz_abbreviation: str
    utc_offset: str
    dst_active: bool
    ntp_enabled: Optional[bool]
    ntp_synchronized: Optional[bool]
    rtc_time: str
    local_rtc: bool
    unix_epoch: int
    uptime_human: str


@dataclass
class TimeOperationResult:
    """Outcome of a system date, time, timezone, or NTP update."""

    success: bool
    action: str
    message: str
    ntp_paused_automatically: bool = False
    updated_details: Optional[SystemTimeDetails] = None


def format_live_clock_badge() -> str:
    """Return a compact `YYYY-MM-DD HH:MM:SS TZ (IANA/Zone)` string for CLI banners."""
    if hasattr(time, "tzset"):
        try:
            time.tzset()
        except OSError:
            pass
    now_local = datetime.now().astimezone()
    tz_abbr = now_local.strftime("%Z") or "LOCAL"
    iana = _detect_iana_timezone()
    return f"{now_local.strftime('%Y-%m-%d %H:%M:%S')} {tz_abbr} ({iana})"


def _detect_iana_timezone(timedatectl_props: Optional[Dict[str, str]] = None) -> str:
    """Resolve the active IANA timezone name (e.g. 'America/Toronto' or 'Europe/London')."""
    if timedatectl_props and timedatectl_props.get("Timezone"):
        return timedatectl_props["Timezone"]

    env_tz = os.environ.get("TZ", "").strip()
    if env_tz and not env_tz.startswith(":"):
        return env_tz

    etc_tz = Path("/etc/timezone")
    try:
        if etc_tz.is_file():
            val = etc_tz.read_text(encoding="utf-8", errors="ignore").strip()
            if val:
                return val
    except OSError:
        pass

    localtime_link = Path("/etc/localtime")
    try:
        if localtime_link.exists():
            resolved = localtime_link.resolve().as_posix()
            marker = "/zoneinfo/"
            if marker in resolved:
                return resolved.split(marker, 1)[1]
    except OSError:
        pass

    return datetime.now().astimezone().strftime("%Z") or "UTC"


def _read_uptime_human() -> str:
    """Read kernel uptime from `/proc/uptime` and format as `Xd Xh Xm Xs`."""
    uptime_path = Path("/proc/uptime")
    try:
        if uptime_path.is_file():
            raw = uptime_path.read_text(encoding="utf-8", errors="ignore").split()[0]
            total_sec = max(0, int(float(raw)))
            days, rem = divmod(total_sec, 86400)
            hours, rem = divmod(rem, 3600)
            mins, secs = divmod(rem, 60)
            parts: List[str] = []
            if days:
                parts.append(f"{days}d")
            if hours or days:
                parts.append(f"{hours}h")
            parts.append(f"{mins}m")
            parts.append(f"{secs}s")
            return " ".join(parts)
    except (OSError, ValueError, IndexError):
        pass
    return "N/A"


class TimeManager:
    """Manages reading and updating system date, time, timezone, and NTP sync."""

    @staticmethod
    def _require_non_restricted(actor: UserSession) -> None:
        if actor.is_restricted:
            raise PermissionDeniedError(
                "Access Denied: Restricted (browse-only) users cannot access system clock settings."
            )

    # ------------------------------------------------------------------
    # Validation Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def validate_date_str(date_str: str) -> str:
        """Validate `YYYY-MM-DD` and enforce a safe operational year range (2000..2099)."""
        cleaned = date_str.strip()
        try:
            parsed = datetime.strptime(cleaned, "%Y-%m-%d")
        except ValueError as exc:
            raise TimeConfigError(
                f"Invalid date '{date_str}'. Expected format YYYY-MM-DD (e.g. 2026-12-06)."
            ) from exc

        if not (2000 <= parsed.year <= 2099):
            raise TimeConfigError(
                f"Year {parsed.year} is outside safe operational bounds (2000-2099)."
            )
        return parsed.strftime("%Y-%m-%d")

    @staticmethod
    def validate_time_str(time_str: str) -> str:
        """Validate 24-hour `HH:MM:SS` or `HH:MM` and return normalised `HH:MM:SS`."""
        cleaned = time_str.strip()
        for fmt in ("%H:%M:%S", "%H:%M"):
            try:
                parsed = datetime.strptime(cleaned, fmt)
                return parsed.strftime("%H:%M:%S")
            except ValueError:
                continue
        raise TimeConfigError(
            f"Invalid time '{time_str}'. Expected 24-hour HH:MM:SS or HH:MM (e.g. 14:30:00)."
        )

    @classmethod
    def validate_datetime_str(cls, datetime_str: str) -> str:
        """Validate `YYYY-MM-DD HH:MM[:SS]` (or ISO `T` separator) -> `YYYY-MM-DD HH:MM:SS`."""
        cleaned = datetime_str.strip().replace("T", " ")
        parts = cleaned.split()
        if len(parts) != 2:
            raise TimeConfigError(
                f"Invalid date/time '{datetime_str}'. Expected 'YYYY-MM-DD HH:MM:SS' (e.g. 2026-12-06 14:30:00)."
            )
        norm_date = cls.validate_date_str(parts[0])
        norm_time = cls.validate_time_str(parts[1])
        return f"{norm_date} {norm_time}"

    def _get_all_timezones(self) -> List[str]:
        """Return sorted list of valid IANA timezones installed on the host."""
        tdc = shutil.which("timedatectl")
        if tdc:
            try:
                proc = subprocess.run(
                    [tdc, "list-timezones"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    zones = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
                    if zones:
                        return zones
            except (OSError, subprocess.SubprocessError):
                pass

        if _stdlib_timezones is not None:
            try:
                zones = sorted(_stdlib_timezones())
                if zones:
                    return zones
            except Exception:
                pass

        return sorted(COMMON_TIMEZONES)

    def validate_timezone_str(self, tz_input: str) -> str:
        """Validate and canonicalise an IANA timezone name (case-insensitive match supported)."""
        cleaned = tz_input.strip()
        if not cleaned:
            raise TimeConfigError("Timezone cannot be empty (e.g. 'Europe/London' or 'America/Toronto').")
        if not TIMEZONE_SAFE_RE.match(cleaned) or ".." in cleaned or cleaned.startswith("/"):
            raise TimeConfigError(
                f"Invalid timezone format '{tz_input}'. Use an IANA zone such as 'Europe/London' or 'UTC'."
            )

        available = self._get_all_timezones()
        lower_map = {z.lower(): z for z in available}
        if cleaned.lower() in lower_map:
            return lower_map[cleaned.lower()]

        zone_file = Path("/usr/share/zoneinfo") / cleaned
        if zone_file.is_file():
            return cleaned

        suggestions = [z for z in available if cleaned.lower() in z.lower()][:5]
        hint = f" Did you mean: {', '.join(suggestions)}?" if suggestions else ""
        raise TimeConfigError(f"Unknown timezone '{tz_input}'.{hint}")

    # ------------------------------------------------------------------
    # OS Telemetry & Privileged Command Runner
    # ------------------------------------------------------------------
    @staticmethod
    def _query_timedatectl_props() -> Dict[str, str]:
        tdc = shutil.which("timedatectl")
        if not tdc:
            return {}
        props: Dict[str, str] = {}
        try:
            proc = subprocess.run(
                [tdc, "show"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        props[k.strip()] = v.strip()

            status_proc = subprocess.run(
                [tdc, "status"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if status_proc.returncode == 0:
                for line in status_proc.stdout.splitlines():
                    stripped = line.strip()
                    if stripped.lower().startswith("rtc time:"):
                        props["RTCTime"] = stripped.split(":", 1)[1].strip()
        except (OSError, subprocess.SubprocessError):
            pass
        return props

    @staticmethod
    def _run_privileged(args: List[str]) -> subprocess.CompletedProcess[str]:
        """
        Execute a validated OS clock command (`shell=False`), using `sudo -n`
        first when non-root (succeeding immediately on NOPASSWD hosts such as
        Raspberry Pi OS), and escalating cleanly to `sudo -A` or interactive
        `sudo` when classic `sudo` or Ubuntu `sudo-rs` requires authentication.
        """
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
        if is_root:
            return subprocess.run(args, capture_output=True, text=True, timeout=15, check=False)

        sudo_bin = shutil.which("sudo")
        if not sudo_bin:
            return subprocess.run(args, capture_output=True, text=True, timeout=15, check=False)

        probe_env = {**os.environ, "LC_MESSAGES": "C"}
        non_interactive = subprocess.run(
            [sudo_bin, "-n", *args],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            env=probe_env,
        )
        if non_interactive.returncode == 0:
            return non_interactive

        err_lower = (non_interactive.stderr or "").lower()
        needs_auth = any(marker in err_lower for marker in _SUDO_AUTH_REQUIRED_MARKERS)
        if not needs_auth:
            return non_interactive

        has_askpass = bool(os.environ.get("SUDO_ASKPASS") or os.environ.get("SSH_ASKPASS"))
        if has_askpass and not sys.stdin.isatty():
            try:
                return subprocess.run(
                    [sudo_bin, "-A", *args],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return subprocess.CompletedProcess(
                    [sudo_bin, "-A", *args],
                    1,
                    stdout="",
                    stderr="sudo askpass authentication timed out after 60 seconds",
                )

        if sys.stdin.isatty():
            print_info("Linux sudo authentication is required to apply system clock/timezone changes.")
            try:
                proc = subprocess.run([sudo_bin, *args], text=True, timeout=60, check=False)
            except subprocess.TimeoutExpired:
                return subprocess.CompletedProcess(
                    [sudo_bin, *args],
                    1,
                    stdout="",
                    stderr="sudo authentication timed out after 60 seconds",
                )
            except KeyboardInterrupt:
                print()
                return subprocess.CompletedProcess(
                    [sudo_bin, *args],
                    130,
                    stdout="",
                    stderr="sudo authentication cancelled by user",
                )
            fallback_err = (
                ""
                if proc.returncode == 0
                else f"sudo authentication or privileged command failed (exit code {proc.returncode})"
            )
            return subprocess.CompletedProcess(proc.args, proc.returncode, stdout="", stderr=fallback_err)

        return non_interactive

    @staticmethod
    def _refresh_process_tz() -> None:
        if hasattr(time, "tzset"):
            try:
                time.tzset()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # Public Read Operations (Admin & Standard Users)
    # ------------------------------------------------------------------
    def get_time_details(self, actor: UserSession) -> SystemTimeDetails:
        """Collect complete local time, UTC, RTC, timezone, offset, DST, uptime & NTP details."""
        self._require_non_restricted(actor)
        self._refresh_process_tz()

        props = self._query_timedatectl_props()
        now_local = datetime.now().astimezone()
        now_utc = datetime.now(timezone.utc)

        raw_offset = now_local.strftime("%z")
        if len(raw_offset) == 5:
            formatted_offset = f"{raw_offset[:3]}:{raw_offset[3:]}"
        else:
            formatted_offset = raw_offset or "+00:00"

        iso_year, iso_week, _ = now_local.isocalendar()
        day_label = f"{now_local.strftime('%A')} (ISO {iso_year}-W{iso_week:02d})"

        ntp_enabled: Optional[bool] = None
        if "NTP" in props:
            ntp_enabled = props["NTP"].lower() == "yes"

        ntp_sync: Optional[bool] = None
        if "NTPSynchronized" in props:
            ntp_sync = props["NTPSynchronized"].lower() == "yes"

        rtc_raw = props.get("RTCTime", "")
        if not rtc_raw or rtc_raw.lower() == "n/a":
            rtc_display = "n/a (Software/NTP Clock — no hardware battery RTC)"
        else:
            rtc_display = rtc_raw

        local_rtc = props.get("LocalRTC", "no").lower() == "yes"
        dst_flag = bool(now_local.dst() and now_local.dst().total_seconds() != 0)

        return SystemTimeDetails(
            local_datetime=now_local.strftime("%Y-%m-%d %H:%M:%S"),
            local_date=now_local.strftime("%Y-%m-%d"),
            local_time=now_local.strftime("%H:%M:%S"),
            day_of_week=day_label,
            utc_datetime=now_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
            timezone=_detect_iana_timezone(props),
            tz_abbreviation=now_local.strftime("%Z") or "UTC",
            utc_offset=formatted_offset,
            dst_active=dst_flag,
            ntp_enabled=ntp_enabled,
            ntp_synchronized=ntp_sync,
            rtc_time=rtc_display,
            local_rtc=local_rtc,
            unix_epoch=int(now_utc.timestamp()),
            uptime_human=_read_uptime_human(),
        )

    def list_timezones(
        self,
        actor: UserSession,
        search_query: str = "",
        limit: int = 40,
    ) -> List[str]:
        """List or filter available IANA timezones (returns common presets if query is empty)."""
        self._require_non_restricted(actor)
        all_zones = self._get_all_timezones()
        query = search_query.strip().lower()
        if not query:
            available_set = set(all_zones)
            presets = [z for z in COMMON_TIMEZONES if z in available_set]
            return presets if presets else all_zones[: max(1, limit)]

        matched = [z for z in all_zones if query in z.lower()]
        return matched[: max(1, limit)]

    def export_time_report(
        self,
        actor: UserSession,
        report_dir: Path = REPORTS_DIR,
    ) -> Path:
        """Write a timestamped System Clock, Timezone & NTP report to `reports/`."""
        details = self.get_time_details(actor)
        report_dir.mkdir(parents=True, exist_ok=True)
        out_path = report_dir / f"system_time_status_{current_timestamp(for_filename=True)}.txt"

        ntp_str = "Unknown" if details.ntp_enabled is None else ("ACTIVE" if details.ntp_enabled else "INACTIVE (Manual)")
        sync_str = "Unknown" if details.ntp_synchronized is None else ("YES" if details.ntp_synchronized else "NO")

        lines = [
            "=" * 74,
            "  SYSTEM DATE, TIME, TIMEZONE & NTP SYNCHRONIZATION REPORT",
            "=" * 74,
            f"Generated By        : {actor.username} (role={actor.role})",
            f"Local Date & Time   : {details.local_datetime} ({details.day_of_week})",
            f"Universal Time (UTC): {details.utc_datetime}",
            f"IANA Timezone       : {details.timezone}",
            f"Zone Abbreviation   : {details.tz_abbreviation} (UTC{details.utc_offset})",
            f"Daylight Saving Time: {'ACTIVE' if details.dst_active else 'INACTIVE'}",
            f"NTP Service Mode    : {ntp_str}",
            f"Clock Synchronized  : {sync_str}",
            f"Hardware RTC Time   : {details.rtc_time}",
            f"RTC in Local TZ     : {'YES' if details.local_rtc else 'NO (UTC standard)'}",
            f"Unix Epoch (sec)    : {details.unix_epoch}",
            f"System Uptime       : {details.uptime_human}",
            "=" * 74,
            "",
        ]
        out_path.write_text("\n".join(lines), encoding="utf-8")
        log_audit_event(actor.username, "TIME_REPORT_EXPORT", f"report={out_path.name}")
        return out_path

    # ------------------------------------------------------------------
    # Public Write Operations (Administrator Only)
    # ------------------------------------------------------------------
    def set_system_datetime(self, actor: UserSession, datetime_str: str) -> TimeOperationResult:
        """Set the host date and time (`YYYY-MM-DD HH:MM[:SS]`), pausing NTP if active."""
        AuthManager.require_admin(actor)
        norm_dt = self.validate_datetime_str(datetime_str)

        tdc = shutil.which("timedatectl")
        date_bin = shutil.which("date")
        if not tdc and not date_bin:
            raise TimeConfigError("Neither 'timedatectl' nor 'date' binary is available on this host.")

        ntp_paused = False
        if tdc:
            props = self._query_timedatectl_props()
            if props.get("NTP", "").lower() == "yes":
                pause_proc = self._run_privileged([tdc, "set-ntp", "false"])
                if pause_proc.returncode != 0:
                    err = (pause_proc.stderr or pause_proc.stdout or "permission denied").strip()
                    raise TimeConfigError(f"Failed to pause NTP before setting manual clock: {err}")
                ntp_paused = True

            proc = self._run_privileged([tdc, "set-time", norm_dt])
        else:
            assert date_bin is not None
            proc = self._run_privileged([date_bin, "-s", norm_dt])

        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
            raise TimeConfigError(f"Failed to set system date/time to '{norm_dt}': {err}")

        self._refresh_process_tz()
        updated = self.get_time_details(actor)
        log_audit_event(
            actor.username,
            "TIME_CHANGE",
            f"target='{norm_dt}' tz='{updated.timezone}' ntp_paused={ntp_paused}",
        )
        ntp_note = (
            " (Automatic NTP sync was paused so manual time stays in effect; re-enable anytime in option [6].)"
            if ntp_paused
            else ""
        )
        return TimeOperationResult(
            success=True,
            action="SET_DATETIME",
            message=f"System clock updated to {updated.local_datetime} {updated.tz_abbreviation}.{ntp_note}",
            ntp_paused_automatically=ntp_paused,
            updated_details=updated,
        )

    def set_system_date(self, actor: UserSession, date_str: str) -> TimeOperationResult:
        """Change only the calendar date (`YYYY-MM-DD`) while preserving current local `HH:MM:SS`."""
        AuthManager.require_admin(actor)
        norm_date = self.validate_date_str(date_str)
        self._refresh_process_tz()
        current_hms = datetime.now().astimezone().strftime("%H:%M:%S")
        return self.set_system_datetime(actor, f"{norm_date} {current_hms}")

    def set_system_time(self, actor: UserSession, time_str: str) -> TimeOperationResult:
        """Change only the wall-clock time (`HH:MM[:SS]`) while preserving current local `YYYY-MM-DD`."""
        AuthManager.require_admin(actor)
        norm_time = self.validate_time_str(time_str)
        self._refresh_process_tz()
        current_ymd = datetime.now().astimezone().strftime("%Y-%m-%d")
        return self.set_system_datetime(actor, f"{current_ymd} {norm_time}")

    def set_timezone(self, actor: UserSession, timezone_name: str) -> TimeOperationResult:
        """Update the OS IANA timezone (e.g. 'Europe/London', 'America/Toronto', 'UTC')."""
        AuthManager.require_admin(actor)
        canonical_tz = self.validate_timezone_str(timezone_name)

        tdc = shutil.which("timedatectl")
        if not tdc:
            raise TimeConfigError("'timedatectl' is required to update the system timezone on Linux.")

        proc = self._run_privileged([tdc, "set-timezone", canonical_tz])
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
            raise TimeConfigError(f"Failed to set timezone to '{canonical_tz}': {err}")

        if "TZ" in os.environ:
            os.environ["TZ"] = canonical_tz
        self._refresh_process_tz()
        updated = self.get_time_details(actor)
        log_audit_event(
            actor.username,
            "TIMEZONE_CHANGE",
            f"timezone='{canonical_tz}' offset='UTC{updated.utc_offset}'",
        )
        return TimeOperationResult(
            success=True,
            action="SET_TIMEZONE",
            message=(
                f"System timezone updated to '{updated.timezone}' "
                f"({updated.tz_abbreviation}, UTC{updated.utc_offset}). "
                f"Local time is now {updated.local_datetime}."
            ),
            updated_details=updated,
        )

    def set_ntp_sync(self, actor: UserSession, enabled: bool) -> TimeOperationResult:
        """Enable or disable automatic systemd/NTP network clock synchronization."""
        AuthManager.require_admin(actor)
        tdc = shutil.which("timedatectl")
        if not tdc:
            raise TimeConfigError("'timedatectl' is not available to configure NTP synchronization.")

        flag = "true" if enabled else "false"
        proc = self._run_privileged([tdc, "set-ntp", flag])
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
            raise TimeConfigError(f"Failed to set NTP={flag}: {err}")

        self._refresh_process_tz()
        updated = self.get_time_details(actor)
        state_word = "ENABLED" if enabled else "DISABLED"
        log_audit_event(actor.username, "NTP_SYNC_CHANGE", f"ntp={state_word}")
        return TimeOperationResult(
            success=True,
            action="SET_NTP",
            message=(
                f"Automatic NTP network time synchronization {state_word}. "
                f"Current local time: {updated.local_datetime} {updated.tz_abbreviation}."
            ),
            updated_details=updated,
        )

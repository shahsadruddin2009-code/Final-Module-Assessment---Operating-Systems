"""
os_admin/health_service.py
==========================
High-level Python orchestration layer bridging the CLI interface to the core
and extended Linux Bash scripts:
  1. Test Environment Initialiser   -> scripts/setup_test_env.sh
  2. DAC Permission Auditor         -> scripts/permission_auditor.sh
  3. Process & Resource Monitor     -> scripts/resource_monitor.sh
  4. Backup & SHA-256 Verifier      -> scripts/backup_manager.sh
  5. Spyware, Malware & Health Scan -> scripts/security_scanner.sh

Also optionally enriches live system snapshots with `psutil` if installed on the
Ubuntu / Raspberry Pi host, while remaining 100% functional without it.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from os_admin.auth_manager import PermissionDeniedError, UserSession
from os_admin.config import (
    AUDIT_LOG_FILE,
    BACKUPS_DIR,
    CPU_THRESHOLD_PERCENT,
    DISK_THRESHOLD_PERCENT,
    MAX_RETAINED_BACKUPS,
    MEMORY_THRESHOLD_PERCENT,
    PROJECT_ROOT,
    REPORTS_DIR,
    TEST_ENV_DIR,
    current_timestamp,
    get_host_summary,
    is_safe_user_path,
)
from os_admin.script_runner import (
    ScriptResult,
    log_audit_event,
    run_bash_script,
    to_bash_path,
    verify_audit_log_integrity,
)


@dataclass
class PsutilTelemetrySnapshot:
    """Optional cross-validated Python `psutil` host resource snapshot."""

    available: bool
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    memory_used_mb: int = 0
    memory_total_mb: int = 0
    swap_percent: float = 0.0
    disk_percent: float = 0.0
    process_count: int = 0
    cpu_freq_mhz: Optional[float] = None
    alerts: Optional[List[str]] = None


@dataclass
class PipelineStageRecord:
    """Outcome of a single stage in the unified compliance & health pipeline."""

    stage_name: str
    status: str
    return_code: int
    duration_sec: float
    summary: str


@dataclass
class CompliancePipelineResult:
    """Consolidated summary returned by `run_full_compliance_pipeline()`."""

    timestamp: str
    host_summary: str
    overall_status: str
    total_duration_sec: float
    stages: List[PipelineStageRecord]
    psutil_snapshot: PsutilTelemetrySnapshot
    report_txt_path: Path
    report_json_path: Path


@dataclass
class WatchdogRunSummary:
    """Summary returned after running bounded continuous monitoring cycles."""

    cycles_completed: int
    alert_cycles: int
    total_duration_sec: float
    snapshots: List[Dict[str, Any]]


@dataclass
class LiveMemoryBreakdown:
    """Detailed real-time Linux RAM, Buffers/Cache, Swap, LoadAvg & Top-MEM processes."""

    total_mb: int
    used_mb: int
    available_mb: int
    free_mb: int
    buffers_mb: int
    cached_mb: int
    used_percent: float
    swap_total_mb: int
    swap_used_mb: int
    swap_percent: float
    load_avg: str
    top_memory_processes: List[Tuple[str, str, str, str, str, str]]


class SystemAdminService:
    """
    Provides clean, role-checked Python methods for invoking every Bash
    administration script with validated paths and scenario thresholds.
    """

    @staticmethod
    def _require_non_restricted(actor: UserSession) -> None:
        if actor.is_restricted:
            raise PermissionDeniedError(
                "Access Denied: Restricted (browse-only) users cannot execute system administration tasks."
            )

    @staticmethod
    def _require_admin(actor: UserSession) -> None:
        if not actor.is_admin:
            raise PermissionDeniedError(
                f"Administrator role required (current user '{actor.username}' has role '{actor.role}')."
            )

    def setup_test_environment(
        self,
        actor: UserSession,
        target_dir: Path = TEST_ENV_DIR,
        report_dir: Path = REPORTS_DIR,
        stream: bool = True,
    ) -> ScriptResult:
        """Create the 4-department test environment populated with weak-DAC test files."""
        self._require_admin(actor)
        if not is_safe_user_path(target_dir):
            raise ValueError(f"Unsafe target path rejected: {target_dir}")

        return run_bash_script(
            "setup_test_env.sh",
            args=[to_bash_path(target_dir), to_bash_path(report_dir)],
            actor=actor.username,
            stream_to_console=stream,
        )

    def run_permission_audit(
        self,
        actor: UserSession,
        target_dir: Path = TEST_ENV_DIR,
        report_dir: Path = REPORTS_DIR,
        remediate: bool = False,
        stream: bool = True,
    ) -> ScriptResult:
        """Execute Core Script 1: DAC Permission Auditor."""
        self._require_admin(actor)
        if not is_safe_user_path(target_dir):
            raise ValueError(f"Refusing to audit or remediate protected system path: {target_dir}")

        args: List[str] = [
            "--target",
            to_bash_path(target_dir),
            "--report-dir",
            to_bash_path(report_dir),
        ]
        if remediate:
            args.append("--remediate")

        return run_bash_script(
            "permission_auditor.sh",
            args=args,
            actor=actor.username,
            stream_to_console=stream,
        )

    def run_resource_monitor(
        self,
        actor: UserSession,
        cpu_threshold: int = CPU_THRESHOLD_PERCENT,
        mem_threshold: int = MEMORY_THRESHOLD_PERCENT,
        disk_threshold: int = DISK_THRESHOLD_PERCENT,
        top_count: int = 10,
        kill_pid: Optional[int] = None,
        force_kill: bool = False,
        report_dir: Path = REPORTS_DIR,
        stream: bool = True,
    ) -> ScriptResult:
        """
        Execute Core Script 2: Process & Resource Monitor (80% CPU / 75% MEM / 85% Disk + top).
        Standard users may view read-only telemetry; terminating a PID requires Admin.
        """
        self._require_non_restricted(actor)
        if kill_pid is not None and not actor.is_admin:
            raise PermissionDeniedError("Only an Administrator can terminate processes.")

        args: List[str] = [
            "--cpu-threshold",
            str(cpu_threshold),
            "--mem-threshold",
            str(mem_threshold),
            "--disk-threshold",
            str(disk_threshold),
            "--top-count",
            str(top_count),
            "--report-dir",
            to_bash_path(report_dir),
        ]
        if kill_pid is not None:
            args.extend(["--kill-pid", str(kill_pid)])
            if force_kill:
                args.append("--force")

        return run_bash_script(
            "resource_monitor.sh",
            args=args,
            actor=actor.username,
            stream_to_console=stream,
        )

    def launch_live_htop(
        self,
        actor: UserSession,
        sort_by_memory: bool = False,
    ) -> str:
        """
        Launch interactive `htop` (or `top` fallback) attached to the Linux TTY
        to inspect live CPU cores, RAM/Swap gauges, load average, and processes.
        Enforces `--readonly` automatically for non-admin ('standard') users.
        """
        self._require_non_restricted(actor)
        sort_mode = "PERCENT_MEM" if sort_by_memory else "default"
        log_audit_event(
            actor.username,
            "LIVE_HTOP_MONITOR",
            f"role={actor.role} sort={sort_mode}",
        )

        interactive_tty = hasattr(sys.stdin, "isatty") and sys.stdin.isatty() and sys.stdout.isatty()
        htop_bin = shutil.which("htop")
        if htop_bin:
            cmd = [htop_bin]
            if not actor.is_admin:
                cmd.append("--readonly")
            if sort_by_memory:
                cmd.append("--sort-key=PERCENT_MEM")

            if interactive_tty:
                subprocess.run(cmd, check=False)
                return "Closed live 'htop' monitor session."
            return "Skipped interactive 'htop' (standard input is not an interactive TTY)."

        top_bin = shutil.which("top")
        if top_bin:
            cmd = [top_bin]
            if not actor.is_admin:
                cmd.append("-s")
            if sort_by_memory:
                cmd.extend(["-o", "%MEM"])
            if interactive_tty:
                subprocess.run(cmd, check=False)
                return "Closed live 'top' fallback monitor session ('htop' not installed)."
            return "Skipped interactive 'top' (standard input is not an interactive TTY)."

        return "Neither 'htop' nor 'top' is installed on this host (install via: sudo apt install htop)."

    def get_live_memory_breakdown(
        self,
        actor: UserSession,
        top_n: int = 8,
    ) -> LiveMemoryBreakdown:
        """Read real-time RAM, Cache/Buffers, Swap, Load Average & Top-%MEM processes."""
        self._require_non_restricted(actor)
        mem_kb: Dict[str, int] = {}
        meminfo = Path("/proc/meminfo")
        try:
            if meminfo.is_file():
                for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if ":" not in line:
                        continue
                    key, rest = line.split(":", 1)
                    parts = rest.strip().split()
                    if parts and parts[0].isdigit():
                        mem_kb[key.strip()] = int(parts[0])
        except OSError:
            pass

        total_kb = mem_kb.get("MemTotal", 0)
        free_kb = mem_kb.get("MemFree", 0)
        buffers_kb = mem_kb.get("Buffers", 0)
        cached_kb = mem_kb.get("Cached", 0) + mem_kb.get("SReclaimable", 0)
        avail_kb = mem_kb.get("MemAvailable", free_kb + buffers_kb + cached_kb)
        used_kb = max(0, total_kb - avail_kb)
        used_pct = round((used_kb * 100.0) / total_kb, 1) if total_kb > 0 else 0.0

        swap_total_kb = mem_kb.get("SwapTotal", 0)
        swap_free_kb = mem_kb.get("SwapFree", 0)
        swap_used_kb = max(0, swap_total_kb - swap_free_kb)
        swap_pct = round((swap_used_kb * 100.0) / swap_total_kb, 1) if swap_total_kb > 0 else 0.0

        load_str = "N/A"
        loadavg_path = Path("/proc/loadavg")
        try:
            if loadavg_path.is_file():
                fields = loadavg_path.read_text(encoding="utf-8", errors="ignore").split()
                if len(fields) >= 4:
                    load_str = f"1m={fields[0]} | 5m={fields[1]} | 15m={fields[2]} (Tasks: {fields[3]})"
        except OSError:
            pass

        top_procs: List[Tuple[str, str, str, str, str, str]] = []
        ps_bin = shutil.which("ps")
        if ps_bin:
            try:
                proc = subprocess.run(
                    [ps_bin, "-eo", "pid,user,%mem,%cpu,rss,comm", "--sort=-%mem"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if proc.returncode == 0:
                    for ln in proc.stdout.splitlines()[1 : max(1, top_n) + 1]:
                        cols = ln.split(None, 5)
                        if len(cols) == 6:
                            rss_mb = f"{round(int(cols[4]) / 1024.0, 1)} MB" if cols[4].isdigit() else cols[4]
                            top_procs.append((cols[0], cols[1], f"{cols[2]}%", f"{cols[3]}%", rss_mb, cols[5]))
            except (OSError, subprocess.SubprocessError):
                pass

        return LiveMemoryBreakdown(
            total_mb=total_kb // 1024,
            used_mb=used_kb // 1024,
            available_mb=avail_kb // 1024,
            free_mb=free_kb // 1024,
            buffers_mb=buffers_kb // 1024,
            cached_mb=cached_kb // 1024,
            used_percent=used_pct,
            swap_total_mb=swap_total_kb // 1024,
            swap_used_mb=swap_used_kb // 1024,
            swap_percent=swap_pct,
            load_avg=load_str,
            top_memory_processes=top_procs,
        )

    def create_backup(
        self,
        actor: UserSession,
        source_dir: Path = TEST_ENV_DIR,
        backup_root: Path = BACKUPS_DIR,
        report_dir: Path = REPORTS_DIR,
        keep_count: int = MAX_RETAINED_BACKUPS,
        stream: bool = True,
    ) -> ScriptResult:
        """Execute Core Script 3 (`backup`): Archive + SHA-256 manifest + 3-backup rotation."""
        self._require_admin(actor)
        if not is_safe_user_path(source_dir) or not is_safe_user_path(backup_root):
            raise ValueError("Backup source and destination must be non-system paths.")

        args = [
            "backup",
            "--source",
            to_bash_path(source_dir),
            "--backup-root",
            to_bash_path(backup_root),
            "--report-dir",
            to_bash_path(report_dir),
            "--keep",
            str(keep_count),
        ]
        return run_bash_script(
            "backup_manager.sh",
            args=args,
            actor=actor.username,
            stream_to_console=stream,
        )

    def verify_backup(
        self,
        actor: UserSession,
        backup_id: str = "latest",
        backup_root: Path = BACKUPS_DIR,
        check_live_dir: Optional[Path] = None,
        report_dir: Path = REPORTS_DIR,
        stream: bool = True,
    ) -> ScriptResult:
        """Execute Core Script 3 (`verify`): Validate SHA-256 manifest integrity."""
        self._require_admin(actor)
        args = [
            "verify",
            "--backup",
            backup_id,
            "--backup-root",
            to_bash_path(backup_root),
            "--report-dir",
            to_bash_path(report_dir),
        ]
        if check_live_dir is not None:
            args.extend(["--check-dir", to_bash_path(check_live_dir)])

        return run_bash_script(
            "backup_manager.sh",
            args=args,
            actor=actor.username,
            stream_to_console=stream,
        )

    def restore_backup(
        self,
        actor: UserSession,
        dest_dir: Path,
        backup_id: str = "latest",
        backup_root: Path = BACKUPS_DIR,
        report_dir: Path = REPORTS_DIR,
        force: bool = False,
        stream: bool = True,
    ) -> ScriptResult:
        """Execute Core Script 3 (`restore`): Pre-verify & restore files to `dest_dir`."""
        self._require_admin(actor)
        if not is_safe_user_path(dest_dir):
            raise ValueError(f"Refusing to restore over protected system folder: {dest_dir}")

        args = [
            "restore",
            "--backup",
            backup_id,
            "--dest",
            to_bash_path(dest_dir),
            "--backup-root",
            to_bash_path(backup_root),
            "--report-dir",
            to_bash_path(report_dir),
        ]
        if force:
            args.append("--force")

        return run_bash_script(
            "backup_manager.sh",
            args=args,
            actor=actor.username,
            stream_to_console=stream,
        )

    def list_backups(
        self,
        actor: UserSession,
        backup_root: Path = BACKUPS_DIR,
        stream: bool = True,
    ) -> ScriptResult:
        """List currently retained backups (up to 3 most recent)."""
        self._require_non_restricted(actor)
        return run_bash_script(
            "backup_manager.sh",
            args=["list", "--backup-root", to_bash_path(backup_root)],
            actor=actor.username,
            stream_to_console=stream,
        )

    def run_security_and_malware_scan(
        self,
        actor: UserSession,
        target_dir: Path = TEST_ENV_DIR,
        report_dir: Path = REPORTS_DIR,
        use_clamav: bool = False,
        stream: bool = True,
    ) -> ScriptResult:
        """Execute Extended Script 4: Spyware, Malware & 'top' System Health Scanner."""
        self._require_non_restricted(actor)
        args = [
            "--target",
            to_bash_path(target_dir),
            "--report-dir",
            to_bash_path(report_dir),
        ]
        if use_clamav:
            args.append("--use-clamav")

        return run_bash_script(
            "security_scanner.sh",
            args=args,
            actor=actor.username,
            stream_to_console=stream,
        )

    # ------------------------------------------------------------------
    # Extended Capabilities: Optional psutil Telemetry, Cron Scheduler,
    # Continuous Watchdog & Unified Full Compliance Pipeline
    # ------------------------------------------------------------------
    def collect_psutil_snapshot(
        self,
        actor: UserSession,
        cpu_threshold: int = CPU_THRESHOLD_PERCENT,
        mem_threshold: int = MEMORY_THRESHOLD_PERCENT,
        disk_threshold: int = DISK_THRESHOLD_PERCENT,
    ) -> PsutilTelemetrySnapshot:
        """
        Cross-validate Linux `/proc` Bash metrics using Python `psutil` when
        installed on the host, degrading gracefully if `psutil` is not installed.
        """
        self._require_non_restricted(actor)
        if importlib.util.find_spec("psutil") is None:
            return PsutilTelemetrySnapshot(available=False, alerts=[])

        try:
            import psutil  # Optional enrichment library permitted by assessment brief

            cpu_pct = round(float(psutil.cpu_percent(interval=0.15)), 1)
            vmem = psutil.virtual_memory()
            mem_pct = round(float(vmem.percent), 1)
            mem_used_mb = int(vmem.used // (1024 * 1024))
            mem_total_mb = int(vmem.total // (1024 * 1024))

            swap_pct = 0.0
            try:
                swap_pct = round(float(psutil.swap_memory().percent), 1)
            except Exception:
                pass

            try:
                disk_usage = psutil.disk_usage(str(PROJECT_ROOT))
                disk_pct = round(float(disk_usage.percent), 1)
            except Exception:
                # Fallback to stdlib shutil.disk_usage (e.g. older psutil C-ext on Python 3.13+)
                du = shutil.disk_usage(str(PROJECT_ROOT))
                disk_pct = round(((du.total - du.free) * 100.0) / du.total, 1) if du.total > 0 else 0.0

            proc_count = len(psutil.pids())

            freq_mhz: Optional[float] = None
            try:
                freq_info = psutil.cpu_freq()
                if freq_info and freq_info.current:
                    freq_mhz = round(float(freq_info.current), 1)
            except Exception:
                freq_mhz = None
        except Exception:
            return PsutilTelemetrySnapshot(available=False, alerts=[])

        alerts: List[str] = []
        if cpu_pct > cpu_threshold:
            alerts.append(f"CPU {cpu_pct}% > {cpu_threshold}%")
        if mem_pct > mem_threshold:
            alerts.append(f"MEM {mem_pct}% > {mem_threshold}%")
        if disk_pct > disk_threshold:
            alerts.append(f"DISK {disk_pct}% > {disk_threshold}%")

        return PsutilTelemetrySnapshot(
            available=True,
            cpu_percent=cpu_pct,
            memory_percent=mem_pct,
            memory_used_mb=mem_used_mb,
            memory_total_mb=mem_total_mb,
            swap_percent=swap_pct,
            disk_percent=disk_pct,
            process_count=proc_count,
            cpu_freq_mhz=freq_mhz,
            alerts=alerts,
        )

    def manage_schedule(
        self,
        actor: UserSession,
        action: str = "preview",
        profile: str = "standard",
        report_dir: Path = REPORTS_DIR,
        stream: bool = True,
    ) -> ScriptResult:
        """
        Invoke `scripts/scheduler_manager.sh` to preview, inspect, install, or
        remove automated Ubuntu/Raspberry Pi cron maintenance jobs.
        """
        self._require_admin(actor)
        valid_actions = ("preview", "status", "install", "remove")
        if action not in valid_actions:
            raise ValueError(f"Invalid schedule action '{action}'. Expected one of {valid_actions}.")
        if profile not in ("standard", "frequent"):
            raise ValueError("Invalid schedule profile. Choose 'standard' or 'frequent'.")

        return run_bash_script(
            "scheduler_manager.sh",
            args=[action, "--profile", profile, "--report-dir", to_bash_path(report_dir)],
            actor=actor.username,
            stream_to_console=stream,
        )

    def run_continuous_watchdog(
        self,
        actor: UserSession,
        cycles: int = 3,
        interval_sec: float = 2.0,
        report_dir: Path = REPORTS_DIR,
        stream: bool = True,
    ) -> WatchdogRunSummary:
        """
        Execute bounded continuous resource-monitoring polling cycles (`1..60`),
        recording threshold alerts across each sample window.
        """
        self._require_non_restricted(actor)
        if cycles < 1 or cycles > 60:
            raise ValueError("Watchdog cycles must be between 1 and 60.")
        if interval_sec < 0.0 or interval_sec > 300.0:
            raise ValueError("Watchdog interval_sec must be between 0 and 300 seconds.")

        start = time.monotonic()
        completed_cycles = 0
        alert_cycles = 0
        snapshots: List[Dict[str, Any]] = []

        try:
            for idx in range(1, cycles + 1):
                res = self.run_resource_monitor(
                    actor,
                    report_dir=report_dir,
                    stream=False,
                )
                ps_snap = self.collect_psutil_snapshot(actor)
                has_alert = ("--> [ALERT]" in res.stdout) or bool(ps_snap.alerts)
                if has_alert:
                    alert_cycles += 1
                completed_cycles += 1

                entry = {
                    "cycle": idx,
                    "timestamp": current_timestamp(),
                    "script_rc": res.return_code,
                    "duration_sec": res.duration_sec,
                    "alert_triggered": has_alert,
                    "psutil_cpu_pct": ps_snap.cpu_percent if ps_snap.available else None,
                    "psutil_mem_pct": ps_snap.memory_percent if ps_snap.available else None,
                }
                snapshots.append(entry)
                if stream:
                    badge = "ALERT" if has_alert else "OK"
                    ps_note = (
                        f" | psutil CPU={ps_snap.cpu_percent}% MEM={ps_snap.memory_percent}%"
                        if ps_snap.available
                        else ""
                    )
                    print(
                        f"  [Cycle {idx}/{cycles}] [{entry['timestamp']}] Status={badge} "
                        f"(scan={res.duration_sec}s{ps_note})"
                    )

                if idx < cycles and interval_sec > 0:
                    time.sleep(interval_sec)
        except KeyboardInterrupt:
            if stream:
                print("\n  [INFO] Continuous watchdog stopped early by user (Ctrl+C).")

        elapsed = round(time.monotonic() - start, 3)
        log_audit_event(
            actor.username,
            "WATCHDOG_RUN",
            f"cycles={completed_cycles}/{cycles} alerts={alert_cycles} duration={elapsed}s",
        )
        return WatchdogRunSummary(
            cycles_completed=completed_cycles,
            alert_cycles=alert_cycles,
            total_duration_sec=elapsed,
            snapshots=snapshots,
        )

    def run_full_compliance_pipeline(
        self,
        actor: UserSession,
        target_dir: Path = TEST_ENV_DIR,
        backup_root: Path = BACKUPS_DIR,
        report_dir: Path = REPORTS_DIR,
        audit_log_path: Path = AUDIT_LOG_FILE,
        auto_seed_if_missing: bool = True,
        stream: bool = True,
    ) -> CompliancePipelineResult:
        """
        Execute an end-to-end automated OS Compliance & Data-Protection Pipeline:
          1. Seed test environment automatically if `target_dir` does not exist yet
          2. DAC + MAC/sysctl Permission Audit (`permission_auditor.sh`)
          3. Kernel `/proc` + `psutil` Resource & Thermal Monitor (`resource_monitor.sh`)
          4. Spyware, Malware & Socket Heuristic Scan (`security_scanner.sh`)
          5. Snapshot Backup + 3-Backup Rotation (`backup_manager.sh backup`)
          6. Dual-Layer SHA-256 Archive & Manifest Verification (`backup_manager.sh verify`)
          7. Cryptographic Audit Log Hash-Chain Verification (`verify_audit_log_integrity`)
        Saves consolidated TXT and JSON executive reports into `report_dir`.
        """
        self._require_admin(actor)
        if not is_safe_user_path(target_dir) or not is_safe_user_path(backup_root):
            raise ValueError("Pipeline target_dir and backup_root must be safe non-system paths.")

        report_dir.mkdir(parents=True, exist_ok=True)
        pipeline_start = time.monotonic()
        stages: List[PipelineStageRecord] = []

        if not target_dir.is_dir() and auto_seed_if_missing:
            seed_res = self.setup_test_environment(
                actor, target_dir=target_dir, report_dir=report_dir, stream=False
            )
            stages.append(
                PipelineStageRecord(
                    stage_name="0. Auto-Seed Test Environment",
                    status="OK" if seed_res.succeeded else "FAIL",
                    return_code=seed_res.return_code,
                    duration_sec=seed_res.duration_sec,
                    summary="Provisioned 4 departmental folders for baseline inspection",
                )
            )

        # Stage 1: DAC & MAC Permission Audit
        aud_res = self.run_permission_audit(
            actor, target_dir=target_dir, report_dir=report_dir, remediate=False, stream=False
        )
        stages.append(
            PipelineStageRecord(
                stage_name="1. DAC & MAC Permission Audit",
                status="OK" if aud_res.succeeded else "FAIL",
                return_code=aud_res.return_code,
                duration_sec=aud_res.duration_sec,
                summary="Audited world-writable, SUID/SGID, keys, POSIX ACLs & kernel sysctl",
            )
        )

        # Stage 2: Resource & Process Monitor + Optional psutil Cross-Validation
        mon_res = self.run_resource_monitor(actor, report_dir=report_dir, stream=False)
        ps_snap = self.collect_psutil_snapshot(actor)
        mon_alert = ("--> [ALERT]" in mon_res.stdout) or bool(ps_snap.alerts)
        stages.append(
            PipelineStageRecord(
                stage_name="2. Resource & Thermal Monitor",
                status="WARN" if mon_alert else ("OK" if mon_res.succeeded else "FAIL"),
                return_code=mon_res.return_code,
                duration_sec=mon_res.duration_sec,
                summary=(
                    f"Thresholds checked (80/75/85%); psutil={'active' if ps_snap.available else 'stdlib-only'}"
                ),
            )
        )

        # Stage 3: Spyware & Malware Heuristic Scanner
        sec_res = self.run_security_and_malware_scan(
            actor, target_dir=target_dir, report_dir=report_dir, stream=False
        )
        stages.append(
            PipelineStageRecord(
                stage_name="3. Spyware & Malware Heuristics",
                status="OK" if sec_res.succeeded else "FAIL",
                return_code=sec_res.return_code,
                duration_sec=sec_res.duration_sec,
                summary="Scanned processes, hidden executables, sockets & persistence hooks",
            )
        )

        # Stage 4: Backup Creation & 3-Slot Retention Rotation
        bak_res = self.create_backup(
            actor,
            source_dir=target_dir,
            backup_root=backup_root,
            report_dir=report_dir,
            keep_count=MAX_RETAINED_BACKUPS,
            stream=False,
        )
        stages.append(
            PipelineStageRecord(
                stage_name="4. Snapshot & Archive Backup",
                status="OK" if bak_res.succeeded else "FAIL",
                return_code=bak_res.return_code,
                duration_sec=bak_res.duration_sec,
                summary=f"Captured archive.tar.gz + SHA-256 manifest (keep={MAX_RETAINED_BACKUPS})",
            )
        )

        # Stage 5: Dual-Layer SHA-256 Backup Verification
        ver_res = self.verify_backup(
            actor,
            backup_id="latest",
            backup_root=backup_root,
            report_dir=report_dir,
            stream=False,
        )
        stages.append(
            PipelineStageRecord(
                stage_name="5. SHA-256 Backup Verification",
                status="OK" if ver_res.succeeded else "FAIL",
                return_code=ver_res.return_code,
                duration_sec=ver_res.duration_sec,
                summary="Verified both archive.tar.gz envelope and per-file SHA-256 manifest",
            )
        )

        # Stage 6: Tamper-Evident Audit Log Chain Verification
        t_chain = time.monotonic()
        chain_res = verify_audit_log_integrity(log_path=audit_log_path)
        chain_dur = round(time.monotonic() - t_chain, 4)
        stages.append(
            PipelineStageRecord(
                stage_name="6. Audit Log SHA-256 Chain",
                status="OK" if chain_res.valid else "FAIL",
                return_code=0 if chain_res.valid else 4,
                duration_sec=chain_dur,
                summary=chain_res.reason,
            )
        )

        total_dur = round(time.monotonic() - pipeline_start, 3)
        any_fail = any(s.status == "FAIL" for s in stages)
        any_warn = any(s.status == "WARN" for s in stages)
        overall = "FAILED" if any_fail else ("ATTENTION_REQUIRED" if any_warn else "HEALTHY_COMPLIANT")

        run_ts = current_timestamp()
        file_ts = current_timestamp(for_filename=True)
        host_summary = get_host_summary()
        txt_path = report_dir / f"full_compliance_{file_ts}.txt"
        json_path = report_dir / f"full_compliance_{file_ts}.json"

        report_lines = [
            "=" * 78,
            " EXECUTIVE SYSTEM COMPLIANCE, SECURITY & BACKUP PIPELINE REPORT",
            "=" * 78,
            f" Run Date & Time   : {run_ts}",
            f" Host Platform     : {host_summary}",
            f" Target Directory  : {target_dir}",
            f" Overall Posture   : {overall}",
            f" Total Pipeline    : {total_dur}s",
            "-" * 78,
        ]
        if ps_snap.available:
            report_lines.append(
                f" psutil Telemetry  : CPU={ps_snap.cpu_percent}% | MEM={ps_snap.memory_percent}% "
                f"({ps_snap.memory_used_mb}/{ps_snap.memory_total_mb} MB) | "
                f"DISK={ps_snap.disk_percent}% | Procs={ps_snap.process_count}"
            )
            report_lines.append("-" * 78)

        for st in stages:
            report_lines.append(
                f" [{st.status:<4}] {st.stage_name:<31} ({st.duration_sec:>5.2f}s) | {st.summary}"
            )
        report_lines.extend(
            [
                "-" * 78,
                f" Saved JSON Summary: {json_path}",
                "=" * 78,
            ]
        )
        rendered_report = "\n".join(report_lines) + "\n"
        txt_path.write_text(rendered_report, encoding="utf-8")
        json_path.write_text(
            json.dumps(
                {
                    "timestamp": run_ts,
                    "host_summary": host_summary,
                    "overall_status": overall,
                    "total_duration_sec": total_dur,
                    "psutil_snapshot": asdict(ps_snap),
                    "stages": [asdict(s) for s in stages],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        if stream:
            print(rendered_report, end="")

        log_audit_event(
            actor.username,
            "COMPLIANCE_PIPELINE",
            f"status={overall} duration={total_dur}s report={txt_path.name}",
            log_path=audit_log_path,
        )
        return CompliancePipelineResult(
            timestamp=run_ts,
            host_summary=host_summary,
            overall_status=overall,
            total_duration_sec=total_dur,
            stages=stages,
            psutil_snapshot=ps_snap,
            report_txt_path=txt_path,
            report_json_path=json_path,
        )

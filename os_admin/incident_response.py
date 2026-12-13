"""
os_admin/incident_response.py
=============================
Automated Virus, Malware & Spyware Incident Response, Vulnerable Port Scanner,
Quarantine Vault Isolation, and Self-Healing File/Port Repair Engine.

INCIDENT RESPONSE WORKFLOW (NIST SP 800-61 ALIGNED):
1. Detection & Analysis (`scan_threats_and_ports`):
   - Scans workspace/target directories for Virus signatures (EICAR standard
     test signature, base64-to-shell droppers, simulated virus markers),
     Malware artefacts (hidden executables, masqueraded double-extension files
     such as '*.pdf.sh', '/dev/tcp' reverse shells, 'LD_PRELOAD=' rootkit hooks),
     and Spyware indicators ('/dev/input/event' keyloggers, 'xinput test' X11
     sniffers, spyware beacon markers, rogue '/dev/shm' processes).
   - Audits all active listening TCP/UDP ports against `VULNERABLE_PORTS_CATALOG`
     (Telnet 23, FTP 21, SMB 445, Docker 2375, Metasploit 4444, ADB 5555,
     VNC 5900, Redis 6379, IRC C2 6667, Elite RAT 31337, etc.).
2. Containment (`quarantine/` Vault):
   - Moves infected or malicious files into `quarantine/incident_<timestamp>/`
     with `.quarantined` suffix, strips execute/read/write bits (`chmod 0000`
     inside a `0700` directory on Linux/Raspberry Pi), and writes a SHA-256
     forensic manifest (`quarantine_manifest.json`).
3. Eradication & Recovery (`execute_safety_procedures`):
   - File Repair Priority 1: Checks retained backups (`backups/backup_*`),
     verifies SHA-256 manifest integrity AND confirms the backup copy is threat-
     free before restoring the clean file automatically.
   - File Repair Priority 2: For infected user text/config files with no prior
     backup that contain legitimate lines alongside injected malicious lines,
     surgically strips the malicious payload lines and resets safe `0640` DAC
     permissions (while keeping pure droppers isolated in `quarantine/`).
   - Port Repair / Mitigation: Safely terminates unprivileged user-space rogue
     C2/backdoor listener processes (protecting PID 1, current session, and OS
     services) and generates `ufw` firewall lockdown commands for exposed ports.
4. Post-Incident Reporting:
   - Saves timestamped TXT and JSON incident reports in `reports/` and records
     every containment action in the SHA-256 hash-chained audit trail.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional

from os_admin.auth_manager import PermissionDeniedError, UserSession
from os_admin.config import (
    BACKUPS_DIR,
    QUARANTINE_DIR,
    REPORTS_DIR,
    TEST_ENV_DIR,
    VULNERABLE_PORTS_CATALOG,
    current_timestamp,
    ensure_runtime_directories,
    get_host_summary,
    is_safe_user_path,
)
from os_admin.script_runner import log_audit_event, run_bash_script, to_bash_path

# Construct signature strings via concatenation so this source module itself is
# never flagged if a scanner inspects project source files.
_EICAR_TOKEN = "EICAR-STANDARD" + "-ANTIVIRUS-TEST-FILE"
_SIM_VIRUS_TOKEN = "AUDIT_SIMULATED_" + "VIRUS_SIGNATURE"
_SIM_SPYWARE_TOKEN = "AUDIT_SIMULATED_" + "SPYWARE_BEACON"

VIRUS_LINE_RE = re.compile(
    rf"({re.escape(_EICAR_TOKEN)}|{re.escape(_SIM_VIRUS_TOKEN)}|"
    r"base64\s+(-d|--decode)\s*\|\s*(ba)?sh)",
    re.IGNORECASE,
)
SPYWARE_LINE_RE = re.compile(
    rf"(/dev/input/event\d*|xinput\s+test|{re.escape(_SIM_SPYWARE_TOKEN)}|"
    r"\b(logkeys|pykeylogger|uberkey|xspy)\b)",
    re.IGNORECASE,
)
MALWARE_LINE_RE = re.compile(
    r"(/dev/(tcp|udp)/[0-9a-zA-Z._-]+/\d+|LD_PRELOAD=\S+)",
    re.IGNORECASE,
)

MASQUERADE_SUFFIXES = (".pdf.sh", ".doc.sh", ".jpg.sh", ".png.elf", ".txt.bin", ".exe.sh")

# High-confidence malware/RAT C2 ports eligible for automatic rogue-listener termination
ROGUE_C2_PORTS = frozenset({1337, 4444, 4445, 5555, 6667, 31337})

PROTECTED_PROCESS_NAMES = frozenset(
    {
        "systemd",
        "init",
        "sshd",
        "dbus-daemon",
        "networkmanager",
        "udevd",
        "dockerd",
        "mysqld",
        "postgres",
        "svchost.exe",
        "system",
        "services.exe",
        "lsass.exe",
    }
)


@dataclass
class FileThreatFinding:
    """Represents a detected virus, malware, or spyware file inside the target directory."""

    file_path: str
    relative_path: str
    category: str  # 'VIRUS' | 'MALWARE' | 'SPYWARE'
    severity: str  # 'CRITICAL' | 'HIGH' | 'MEDIUM'
    reason: str
    pure_dropper: bool


@dataclass
class VulnerablePortFinding:
    """Represents an active listening port matching the vulnerable/backdoor port matrix."""

    port: int
    protocol: str
    bind_address: str
    service_label: str
    severity: str
    pid: Optional[int]
    process_name: str
    advice: str


@dataclass
class ThreatAssessment:
    """Pre-remediation diagnostic snapshot of all detected threats and vulnerable ports."""

    timestamp: str
    target_dir: str
    file_threats: List[FileThreatFinding]
    vulnerable_ports: List[VulnerablePortFinding]
    scanner_stdout: str = ""

    @property
    def total_indicators(self) -> int:
        return len(self.file_threats) + len(self.vulnerable_ports)

    @property
    def has_threats(self) -> bool:
        return self.total_indicators > 0


@dataclass
class RemediationActionRecord:
    """Outcome of quarantining/repairing a file or remediating a vulnerable port."""

    target: str
    category: str
    quarantine_path: Optional[str]
    repair_status: str
    success: bool
    detail: str


@dataclass
class SafetyProcedureReport:
    """Complete post-incident report after running safety, quarantine & repair steps."""

    incident_id: str
    timestamp: str
    host_summary: str
    quarantine_dir: Optional[Path]
    assessment: ThreatAssessment
    actions: List[RemediationActionRecord]
    report_txt_path: Path
    report_json_path: Path


class IncidentResponseEngine:
    """
    Detects virus/malware/spyware attacks and vulnerable open ports, isolates
    malicious artefacts in `quarantine/`, repairs affected files/ports where
    applicable, and writes forensic incident reports.
    """

    @staticmethod
    def _classify_file_content_and_name(
        file_path: Path,
        root_dir: Path,
    ) -> Optional[FileThreatFinding]:
        """Inspect filename, mode bits, and text content for virus/malware/spyware indicators."""
        try:
            stat_res = file_path.stat()
        except OSError:
            return None

        if stat_res.st_size > 2 * 1024 * 1024:
            return None

        name = file_path.name
        lower_name = name.lower()
        try:
            rel_str = file_path.resolve().relative_to(root_dir.resolve()).as_posix()
        except ValueError:
            rel_str = file_path.name

        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            text = ""

        # Check 1: Masqueraded double-extension dropper (always a pure dropper)
        if any(lower_name.endswith(sfx) for sfx in MASQUERADE_SUFFIXES):
            return FileThreatFinding(
                file_path=str(file_path.resolve()),
                relative_path=rel_str,
                category="MALWARE",
                severity="HIGH",
                reason=f"Masqueraded double-extension executable ('{name}')",
                pure_dropper=True,
            )

        # Check 2: Hidden dot-executable script/binary
        is_hidden = name.startswith(".")
        has_exec_bit = bool(stat_res.st_mode & 0o111) if os.name == "posix" else False
        looks_exec_script = lower_name.endswith((".sh", ".elf", ".bin", ".run")) or text.startswith("#!")
        if is_hidden and (has_exec_bit or looks_exec_script):
            cat = "SPYWARE" if SPYWARE_LINE_RE.search(text) else "MALWARE"
            return FileThreatFinding(
                file_path=str(file_path.resolve()),
                relative_path=rel_str,
                category=cat,
                severity="HIGH",
                reason=f"Hidden executable file ('{name}') in workspace",
                pure_dropper=True,
            )

        # Check 3: Content-level Virus / Spyware / Malware signatures
        lines = text.splitlines()
        has_virus = bool(VIRUS_LINE_RE.search(text))
        has_spyware = bool(SPYWARE_LINE_RE.search(text))
        has_malware = bool(MALWARE_LINE_RE.search(text))

        if not (has_virus or has_spyware or has_malware):
            return None

        # Determine whether the file is 100% malicious dropper vs an infected user document
        clean_substantive_lines = [
            ln
            for ln in lines
            if ln.strip()
            and not ln.strip().startswith("#!")
            and not VIRUS_LINE_RE.search(ln)
            and not SPYWARE_LINE_RE.search(ln)
            and not MALWARE_LINE_RE.search(ln)
        ]
        is_pure_dropper = len(clean_substantive_lines) == 0

        if has_virus:
            return FileThreatFinding(
                file_path=str(file_path.resolve()),
                relative_path=rel_str,
                category="VIRUS",
                severity="CRITICAL",
                reason="Matched virus/dropper signature (EICAR / encoded shell payload)",
                pure_dropper=is_pure_dropper,
            )
        if has_spyware:
            return FileThreatFinding(
                file_path=str(file_path.resolve()),
                relative_path=rel_str,
                category="SPYWARE",
                severity="HIGH",
                reason="Matched spyware keylogger / input-device / beacon hook",
                pure_dropper=is_pure_dropper,
            )
        return FileThreatFinding(
            file_path=str(file_path.resolve()),
            relative_path=rel_str,
            category="MALWARE",
            severity="HIGH",
            reason="Matched reverse-shell socket or LD_PRELOAD hijack pattern",
            pure_dropper=is_pure_dropper,
        )

    @staticmethod
    def _discover_vulnerable_listening_ports(
        simulated_ports: Optional[List[int]] = None,
    ) -> List[VulnerablePortFinding]:
        """
        Inspect active TCP/UDP listening sockets on the host and cross-reference
        against `VULNERABLE_PORTS_CATALOG`.
        """
        discovered: Dict[int, VulnerablePortFinding] = {}

        # Primary inspection via psutil when installed (provides PID & process name)
        if importlib.util.find_spec("psutil") is not None:
            try:
                import psutil

                for conn in psutil.net_connections(kind="inet"):
                    status = getattr(conn, "status", "")
                    if conn.type == socket.SOCK_STREAM and status != "LISTEN":
                        continue
                    if not conn.laddr:
                        continue
                    port = int(conn.laddr.port)
                    if port not in VULNERABLE_PORTS_CATALOG or port in discovered:
                        continue

                    svc_label, sev, advice = VULNERABLE_PORTS_CATALOG[port]
                    proto = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
                    pid = conn.pid
                    proc_name = "unknown"
                    if pid:
                        try:
                            proc_name = psutil.Process(pid).name()
                        except Exception:
                            proc_name = f"pid-{pid}"

                    discovered[port] = VulnerablePortFinding(
                        port=port,
                        protocol=proto,
                        bind_address=str(conn.laddr.ip),
                        service_label=svc_label,
                        severity=sev,
                        pid=pid,
                        process_name=proc_name,
                        advice=advice,
                    )
            except Exception:
                pass

        # Pure-stdlib TCP localhost fallback probe for high-risk backdoor ports
        for cand_port in sorted(ROGUE_C2_PORTS):
            if cand_port in discovered:
                continue
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.05)
                if probe.connect_ex(("127.0.0.1", cand_port)) == 0:
                    svc_label, sev, advice = VULNERABLE_PORTS_CATALOG[cand_port]
                    discovered[cand_port] = VulnerablePortFinding(
                        port=cand_port,
                        protocol="TCP",
                        bind_address="127.0.0.1",
                        service_label=svc_label,
                        severity=sev,
                        pid=None,
                        process_name="active-listener",
                        advice=advice,
                    )

        # Optional simulated ports for deterministic cross-platform testing
        if simulated_ports:
            for sp in simulated_ports:
                if sp in VULNERABLE_PORTS_CATALOG and sp not in discovered:
                    svc_label, sev, advice = VULNERABLE_PORTS_CATALOG[sp]
                    discovered[sp] = VulnerablePortFinding(
                        port=sp,
                        protocol="TCP",
                        bind_address="0.0.0.0",
                        service_label=svc_label,
                        severity=sev,
                        pid=None,
                        process_name="simulated-listener",
                        advice=advice,
                    )

        return [discovered[p] for p in sorted(discovered.keys())]

    def scan_threats_and_ports(
        self,
        actor: UserSession,
        target_dir: Path = TEST_ENV_DIR,
        report_dir: Path = REPORTS_DIR,
        use_clamav: bool = False,
        simulated_ports: Optional[List[int]] = None,
        stream_bash_report: bool = False,
    ) -> ThreatAssessment:
        """
        Execute both the Bash diagnostic scanner (`security_scanner.sh`) and
        structured Python threat/port analysis so the CLI knows immediately
        whether to trigger Virus/Malware Safety Procedures.
        """
        if actor.is_restricted:
            raise PermissionDeniedError(
                "Access Denied: Restricted browse-only accounts cannot run host security scans."
            )
        if not is_safe_user_path(target_dir):
            raise ValueError(f"Refusing to scan protected OS directory: {target_dir}")

        ensure_runtime_directories()
        report_dir.mkdir(parents=True, exist_ok=True)

        bash_args = ["--target", to_bash_path(target_dir), "--report-dir", to_bash_path(report_dir)]
        if use_clamav:
            bash_args.append("--use-clamav")
        if simulated_ports:
            bash_args.extend(["--simulate-ports", ",".join(str(p) for p in simulated_ports)])

        bash_res = run_bash_script(
            "security_scanner.sh",
            args=bash_args,
            actor=actor.username,
            stream_to_console=stream_bash_report,
        )

        file_threats: List[FileThreatFinding] = []
        if target_dir.is_dir():
            resolved_root = target_dir.resolve()
            quarantine_resolved = QUARANTINE_DIR.resolve()
            for item in sorted(resolved_root.rglob("*")):
                if not item.is_file():
                    continue
                try:
                    item.relative_to(quarantine_resolved)
                    continue
                except ValueError:
                    pass
                finding = self._classify_file_content_and_name(item, resolved_root)
                if finding is not None:
                    file_threats.append(finding)

        vuln_ports = self._discover_vulnerable_listening_ports(simulated_ports=simulated_ports)

        return ThreatAssessment(
            timestamp=current_timestamp(),
            target_dir=str(target_dir),
            file_threats=file_threats,
            vulnerable_ports=vuln_ports,
            scanner_stdout=bash_res.stdout,
        )

    def _find_clean_backup_copy(
        self,
        rel_path: str,
        backup_root: Path,
    ) -> Optional[Path]:
        """
        Search retained backups (newest first) for an intact, SHA-256 verified,
        and threat-free copy of `rel_path`.
        """
        if not backup_root.is_dir():
            return None

        slots = sorted(
            (p for p in backup_root.glob("backup_*") if p.is_dir()),
            reverse=True,
        )
        for slot in slots:
            candidate = slot / "files" / rel_path
            manifest = slot / "manifest.sha256"
            if not candidate.is_file() or not manifest.is_file():
                continue

            # Verify candidate matches recorded SHA-256 in manifest.sha256
            expected_hash: Optional[str] = None
            for line in manifest.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if len(stripped) > 66:
                    rec_hash = stripped[:64]
                    rec_rel = stripped[66:].lstrip("./")
                    if rec_rel == rel_path:
                        expected_hash = rec_hash
                        break

            if not expected_hash:
                continue

            actual_hash = hashlib.sha256(candidate.read_bytes()).hexdigest()
            if actual_hash != expected_hash:
                continue

            # Ensure the backup copy itself is clean (never restore a seeded dropper!)
            if self._classify_file_content_and_name(candidate, slot / "files") is None:
                return candidate

        return None

    @staticmethod
    def _sanitize_infected_text(raw_text: str) -> Optional[str]:
        """
        Remove lines matching virus, malware, or spyware patterns from an infected
        text file when legitimate non-malicious content remains.
        """
        kept_lines: List[str] = []
        removed = 0
        for line in raw_text.splitlines():
            if (
                VIRUS_LINE_RE.search(line)
                or SPYWARE_LINE_RE.search(line)
                or MALWARE_LINE_RE.search(line)
            ):
                removed += 1
            else:
                kept_lines.append(line)

        non_trivial = [ln for ln in kept_lines if ln.strip() and not ln.strip().startswith("#!")]
        if removed > 0 and non_trivial:
            return "\n".join(kept_lines) + "\n"
        return None

    @staticmethod
    def _remediate_vulnerable_port(
        port_finding: VulnerablePortFinding,
        terminate_rogue_listeners: bool,
    ) -> RemediationActionRecord:
        """
        Close/terminate unprivileged rogue backdoor listeners when safe and
        generate explicit host firewall containment commands for all vulnerable ports.
        """
        port = port_finding.port
        pid = port_finding.pid
        proc_lower = (port_finding.process_name or "").lower()
        ufw_cmd = f"sudo ufw deny {port}/{port_finding.protocol.lower()}"

        # Only auto-terminate confirmed rogue C2/backdoor ports owned by non-system processes
        if (
            terminate_rogue_listeners
            and port in ROGUE_C2_PORTS
            and pid is not None
            and pid > 1
            and pid != os.getpid()
            and pid != os.getppid()
            and proc_lower not in PROTECTED_PROCESS_NAMES
        ):
            terminated = False
            try:
                if importlib.util.find_spec("psutil") is not None:
                    import psutil

                    proc = psutil.Process(pid)
                    proc.terminate()
                    try:
                        proc.wait(timeout=2.0)
                    except psutil.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=1.0)
                    terminated = True
                else:
                    os.kill(pid, signal.SIGTERM)
                    time.sleep(0.3)
                    terminated = True
            except Exception as exc:
                return RemediationActionRecord(
                    target=f"{port_finding.protocol}:{port}",
                    category="VULN_PORT",
                    quarantine_path=None,
                    repair_status="PORT_REMEDIATION_FAILED",
                    success=False,
                    detail=f"Could not terminate PID {pid} ({port_finding.process_name}): {exc} | Run: {ufw_cmd}",
                )

            if terminated:
                return RemediationActionRecord(
                    target=f"{port_finding.protocol}:{port}",
                    category="VULN_PORT",
                    quarantine_path=None,
                    repair_status="PORT_CLOSED_ROGUE_PID_TERMINATED",
                    success=True,
                    detail=(
                        f"Terminated rogue listener PID {pid} ({port_finding.process_name}) "
                        f"on {port_finding.service_label} port {port}; firewall lock: `{ufw_cmd}`"
                    ),
                )

        return RemediationActionRecord(
            target=f"{port_finding.protocol}:{port}",
            category="VULN_PORT",
            quarantine_path=None,
            repair_status="PORT_FIREWALL_RULE_GENERATED",
            success=True,
            detail=(
                f"Preserved host daemon '{port_finding.process_name}' (PID={pid or 'N/A'}); "
                f"remediate exposure with `{ufw_cmd}` -- {port_finding.advice}"
            ),
        )

    def execute_safety_procedures(
        self,
        actor: UserSession,
        target_dir: Path = TEST_ENV_DIR,
        quarantine_root: Path = QUARANTINE_DIR,
        backup_root: Path = BACKUPS_DIR,
        report_dir: Path = REPORTS_DIR,
        assessment: Optional[ThreatAssessment] = None,
        remediate_ports: bool = True,
        simulated_ports: Optional[List[int]] = None,
    ) -> SafetyProcedureReport:
        """
        Execute automated Virus/Malware/Spyware Safety Procedures:
          1. Quarantine every detected malicious/infected file (`chmod 0000` + manifest).
          2. Repair affected legitimate files from SHA-256 verified backups (or
             surgical line sanitization if no backup exists yet).
          3. Remediate vulnerable/backdoor open ports (terminate rogue C2 PIDs &
             generate `ufw` firewall rules).
          4. Generate a timestamped Incident Response & Quarantine Report.
        """
        if not actor.is_admin:
            raise PermissionDeniedError(
                "Only an Administrator can execute quarantine and file/port repair procedures."
            )
        if not is_safe_user_path(target_dir) or not is_safe_user_path(quarantine_root):
            raise ValueError("Target and quarantine paths must be safe non-system directories.")

        ensure_runtime_directories()
        quarantine_root.mkdir(parents=True, exist_ok=True)
        report_dir.mkdir(parents=True, exist_ok=True)

        if os.name == "posix":
            try:
                os.chmod(quarantine_root, 0o700)
            except OSError:
                pass

        if assessment is None:
            assessment = self.scan_threats_and_ports(
                actor,
                target_dir=target_dir,
                report_dir=report_dir,
                simulated_ports=simulated_ports,
                stream_bash_report=False,
            )

        run_ts = current_timestamp()
        file_ts = current_timestamp(for_filename=True)
        incident_id = f"incident_{file_ts}"
        actions: List[RemediationActionRecord] = []
        quarantine_slot: Optional[Path] = None
        manifest_entries: List[dict] = []

        if assessment.file_threats:
            quarantine_slot = quarantine_root / incident_id
            seq = 1
            while quarantine_slot.exists():
                quarantine_slot = quarantine_root / f"{incident_id}_{seq:02d}"
                seq += 1
            quarantine_slot.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                try:
                    os.chmod(quarantine_slot, 0o700)
                except OSError:
                    pass

        for idx, ft in enumerate(assessment.file_threats, start=1):
            src_path = Path(ft.file_path)
            if not src_path.is_file():
                continue

            raw_infected = src_path.read_bytes()
            infected_sha256 = hashlib.sha256(raw_infected).hexdigest()
            assert quarantine_slot is not None

            safe_flat_name = ft.relative_path.replace("/", "__").replace("\\", "__")
            q_file = quarantine_slot / f"{idx:02d}_{safe_flat_name}.quarantined"
            q_file.write_bytes(raw_infected)
            # Defang quarantined payload so it can never be executed accidentally
            if os.name == "posix":
                try:
                    os.chmod(q_file, 0o000)
                except OSError:
                    pass

            # Remove infected file from live workspace
            src_path.unlink()

            # Attempt automated repair if applicable
            clean_backup_file = self._find_clean_backup_copy(ft.relative_path, backup_root)
            repair_status = "QUARANTINED_MALICIOUS_DROPPER"
            repair_detail = (
                f"Moved malicious {ft.category} artefact to quarantine (SHA-256={infected_sha256[:16]}...)"
            )

            if clean_backup_file is not None:
                src_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(clean_backup_file, src_path)
                if os.name == "posix":
                    try:
                        os.chmod(src_path, 0o640)
                    except OSError:
                        pass
                restored_hash = hashlib.sha256(src_path.read_bytes()).hexdigest()
                repair_status = "REPAIRED_FROM_VERIFIED_BACKUP"
                repair_detail = (
                    f"Quarantined infected file & restored clean SHA-256 verified copy "
                    f"({restored_hash[:16]}...)"
                )
            elif not ft.pure_dropper:
                decoded_text = raw_infected.decode("utf-8", errors="replace")
                sanitized = self._sanitize_infected_text(decoded_text)
                if sanitized is not None:
                    src_path.write_text(sanitized, encoding="utf-8")
                    if os.name == "posix":
                        try:
                            os.chmod(src_path, 0o640)
                        except OSError:
                            pass
                    # Confirm sanitized file passes threat check cleanly
                    if self._classify_file_content_and_name(src_path, target_dir.resolve()) is None:
                        repair_status = "REPAIRED_BY_SANITIZATION"
                        repair_detail = (
                            "Quarantined infected original & stripped injected malicious lines from live file"
                        )
                    else:
                        src_path.unlink(missing_ok=True)

            manifest_entries.append(
                {
                    "original_path": ft.file_path,
                    "relative_path": ft.relative_path,
                    "category": ft.category,
                    "severity": ft.severity,
                    "reason": ft.reason,
                    "infected_sha256": infected_sha256,
                    "quarantine_file": str(q_file),
                    "repair_status": repair_status,
                    "timestamp": run_ts,
                }
            )
            actions.append(
                RemediationActionRecord(
                    target=ft.relative_path,
                    category=ft.category,
                    quarantine_path=str(q_file),
                    repair_status=repair_status,
                    success=True,
                    detail=repair_detail,
                )
            )

        if quarantine_slot is not None:
            (quarantine_slot / "quarantine_manifest.json").write_text(
                json.dumps(
                    {
                        "incident_id": incident_id,
                        "created_at": run_ts,
                        "actor": actor.username,
                        "items": manifest_entries,
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

        # Remediate / report vulnerable listening ports
        for vp in assessment.vulnerable_ports:
            port_action = self._remediate_vulnerable_port(
                vp, terminate_rogue_listeners=remediate_ports
            )
            actions.append(port_action)

        host_info = get_host_summary()
        txt_path = report_dir / f"incident_response_{file_ts}.txt"
        json_path = report_dir / f"incident_response_{file_ts}.json"

        lines = [
            "=" * 78,
            " VIRUS, MALWARE, SPYWARE & VULNERABLE PORT INCIDENT RESPONSE REPORT",
            "=" * 78,
            f" Incident ID       : {incident_id}",
            f" Run Date & Time   : {run_ts}",
            f" Host Platform     : {host_info}",
            f" Executed By       : {actor.username} ({actor.role})",
            f" Target Directory  : {target_dir}",
            f" Quarantine Vault  : {quarantine_slot if quarantine_slot else 'None (0 file threats)'}",
            "-" * 78,
            f" Detected File Threats (Virus/Malware/Spyware) : {len(assessment.file_threats)}",
            f" Detected Vulnerable / Backdoor Open Ports     : {len(assessment.vulnerable_ports)}",
            "-" * 78,
            " [1] VULNERABLE & EXPOSED NETWORK PORTS",
        ]
        if assessment.vulnerable_ports:
            for vp in assessment.vulnerable_ports:
                lines.append(
                    f"   - [{vp.severity}] {vp.protocol}:{vp.port} ({vp.service_label}) "
                    f"bind={vp.bind_address} pid={vp.pid or 'N/A'} proc={vp.process_name} | {vp.advice}"
                )
        else:
            lines.append("   - [CLEAN] Zero vulnerable or backdoor ports detected.")

        lines.append("")
        lines.append(" [2] CONTAINMENT, QUARANTINE & REPAIR ACTIONS EXECUTED")
        if actions:
            for act in actions:
                lines.append(
                    f"   - [{act.repair_status}] {act.target} ({act.category}) -> {act.detail}"
                )
        else:
            lines.append("   - No containment actions required (workspace & ports clean).")

        lines.extend(
            [
                "-" * 78,
                f" Saved JSON Report : {json_path}",
                "=" * 78,
            ]
        )
        txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        json_path.write_text(
            json.dumps(
                {
                    "incident_id": incident_id,
                    "timestamp": run_ts,
                    "host_summary": host_info,
                    "quarantine_dir": str(quarantine_slot) if quarantine_slot else None,
                    "file_threats": [asdict(f) for f in assessment.file_threats],
                    "vulnerable_ports": [asdict(p) for p in assessment.vulnerable_ports],
                    "actions": [asdict(a) for a in actions],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        log_audit_event(
            actor.username,
            "INCIDENT_RESPONSE",
            f"incident={incident_id} files={len(assessment.file_threats)} "
            f"ports={len(assessment.vulnerable_ports)} actions={len(actions)}",
        )

        return SafetyProcedureReport(
            incident_id=incident_id,
            timestamp=run_ts,
            host_summary=host_info,
            quarantine_dir=quarantine_slot,
            assessment=assessment,
            actions=actions,
            report_txt_path=txt_path,
            report_json_path=json_path,
        )

    @staticmethod
    def list_quarantined_incidents(
        actor: UserSession,
        quarantine_root: Path = QUARANTINE_DIR,
    ) -> List[dict]:
        """Return metadata for all quarantined incidents inside `quarantine/`."""
        if not actor.is_admin:
            raise PermissionDeniedError("Only Administrators can inspect the quarantine vault.")
        if not quarantine_root.is_dir():
            return []

        records: List[dict] = []
        for slot in sorted(quarantine_root.glob("incident_*"), reverse=True):
            manifest = slot / "quarantine_manifest.json"
            if manifest.is_file():
                try:
                    data = json.loads(manifest.read_text(encoding="utf-8"))
                    records.append(data)
                except (OSError, json.JSONDecodeError):
                    continue
        return records

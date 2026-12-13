"""
os_admin/performance_profiler.py
================================
Empirical Algorithmic Complexity & Throughput Profiler for Ubuntu & Raspberry Pi.

DESIGN & MSc EVALUATION PURPOSE:
Supports quantitative performance evaluation of the core OS administration
algorithms across x86_64 Ubuntu desktops and ARM64 Raspberry Pi nodes:
  1. Key-Stretching Cost (O(I) iterations): Measures PBKDF2-HMAC-SHA256
     (120,000 iterations) latency in milliseconds and hashes/sec to evaluate
     brute-force resistance versus interactive login responsiveness.
  2. Cryptographic Integrity & Vault Throughput (O(B) bytes): Measures raw
     SHA-256 manifest hashing vs Authenticated Encrypt-then-MAC (OSVAULT-1.0)
     throughput in MiB/s across increasing payload sizes.
  3. VFS Inode Traversal & DAC Inspection Scaling (O(N) files): Benchmarks
     directory tree scanning and mode-bit extraction across N = 25, 100, and
     250 files inside an isolated temporary directory to empirically verify
     linear O(N) time complexity.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List

from os_admin.auth_manager import AuthManager, UserSession, hash_secret, verify_secret
from os_admin.config import (
    PBKDF2_ITERATIONS,
    REPORTS_DIR,
    current_timestamp,
    ensure_runtime_directories,
    get_host_summary,
)
from os_admin.file_manager import WorkspaceFileManager
from os_admin.script_runner import log_audit_event


@dataclass
class BenchmarkMetric:
    """Single empirical measurement row."""

    category: str
    workload: str
    complexity_class: str
    elapsed_ms: float
    throughput: str


@dataclass
class BenchmarkSuiteResult:
    """Aggregated benchmark output and saved report paths."""

    timestamp: str
    host_summary: str
    metrics: List[BenchmarkMetric]
    report_txt_path: Path
    report_json_path: Path


def _scan_dac_nodes(root_dir: Path) -> int:
    """Traverse `root_dir` and inspect POSIX/VFS mode bits on every node (O(N))."""
    inspected = 0
    for item in root_dir.rglob("*"):
        mode_bits = item.stat().st_mode & 0o7777
        _ = (mode_bits & 0o0002) != 0  # World-writable bit check
        _ = (mode_bits & 0o6000) != 0  # SUID/SGID bit check
        inspected += 1
    return inspected


class PerformanceProfiler:
    """Runs repeatable, non-destructive micro- and I/O-benchmarks in temp storage."""

    def run_suite(
        self,
        actor: UserSession,
        report_dir: Path = REPORTS_DIR,
    ) -> BenchmarkSuiteResult:
        AuthManager.require_admin(actor)
        ensure_runtime_directories()
        report_dir.mkdir(parents=True, exist_ok=True)
        run_ts = current_timestamp()
        file_ts = current_timestamp(for_filename=True)
        host_info = get_host_summary()

        metrics: List[BenchmarkMetric] = []

        # 1. PBKDF2-HMAC-SHA256 Key Derivation & Constant-Time Verification (O(I))
        rounds = 5
        t0 = time.perf_counter()
        last_salt, last_digest = "", ""
        for idx in range(rounds):
            last_salt, last_digest = hash_secret(f"BenchSecret#{idx}")
        kdf_total_ms = (time.perf_counter() - t0) * 1000.0
        kdf_avg_ms = round(kdf_total_ms / rounds, 2)
        ops_per_sec = round(1000.0 / max(kdf_avg_ms, 0.01), 2)
        metrics.append(
            BenchmarkMetric(
                category="Auth KDF",
                workload=f"PBKDF2-SHA256 ({PBKDF2_ITERATIONS:,} iter)",
                complexity_class="O(I) iterations",
                elapsed_ms=kdf_avg_ms,
                throughput=f"{ops_per_sec:.2f} hashes/s",
            )
        )

        t0 = time.perf_counter()
        for _ in range(rounds):
            verify_secret(f"BenchSecret#{rounds - 1}", last_salt, last_digest)
        ver_avg_ms = round(((time.perf_counter() - t0) * 1000.0) / rounds, 2)
        metrics.append(
            BenchmarkMetric(
                category="Constant-Time Verify",
                workload="PBKDF2 + hmac.compare_digest",
                complexity_class="O(I) constant-time",
                elapsed_ms=ver_avg_ms,
                throughput=f"{round(1000.0 / max(ver_avg_ms, 0.01), 2):.2f} checks/s",
            )
        )

        # 2. SHA-256 Manifest Hashing & OSVAULT-1.0 Authenticated Encryption (O(B))
        with tempfile.TemporaryDirectory() as tmp_root_str:
            tmp_root = Path(tmp_root_str)

            for size_kib in (64, 512):
                payload = (b"Linux-RaspberryPi-OS-Telemetry-Block-" * ((size_kib * 1024 // 37) + 1))[
                    : size_kib * 1024
                ]
                iters = 20
                t0 = time.perf_counter()
                for _ in range(iters):
                    hashlib.sha256(payload).hexdigest()
                sha_sec = max(time.perf_counter() - t0, 1e-6)
                total_mib = (len(payload) * iters) / (1024.0 * 1024.0)
                metrics.append(
                    BenchmarkMetric(
                        category="SHA-256 Integrity",
                        workload=f"{size_kib} KiB buffer (avg of {iters})",
                        complexity_class="O(B) linear bytes",
                        elapsed_ms=round((sha_sec / iters) * 1000.0, 3),
                        throughput=f"{round(total_mib / sha_sec, 1):.1f} MiB/s",
                    )
                )

            vault_ws = tmp_root / "vault_bench"
            fm = WorkspaceFileManager(
                workspace_root=vault_ws,
                policies_file=tmp_root / "bench_policies.json",
            )
            fm.create_directory(actor, "SecureLab")
            sample_text = "Confidential Raspberry Pi sensor telemetry line.\n" * 2048  # ~98 KiB
            fm.create_file(actor, "SecureLab/payload.dat", sample_text)

            t0 = time.perf_counter()
            fm.encrypt_file(actor, "SecureLab/payload.dat", "VaultBench!2026")
            fm.decrypt_file(actor, "SecureLab/payload.dat", "VaultBench!2026")
            vault_rt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            metrics.append(
                BenchmarkMetric(
                    category="OSVAULT-1.0 Cipher",
                    workload="98 KiB Encrypt-then-MAC + Decrypt",
                    complexity_class="O(I + B)",
                    elapsed_ms=vault_rt_ms,
                    throughput="Authenticated round-trip",
                )
            )

            # 3. Directory Tree VFS Inode & DAC Mode Inspection Scaling (O(N))
            for node_count in (25, 100, 250):
                tree_dir = tmp_root / f"tree_{node_count}"
                (tree_dir / "dept_a").mkdir(parents=True, exist_ok=True)
                (tree_dir / "dept_b").mkdir(parents=True, exist_ok=True)
                for i in range(node_count):
                    sub = "dept_a" if (i % 2 == 0) else "dept_b"
                    (tree_dir / sub / f"node_{i:04d}.txt").write_text("sample\n", encoding="utf-8")

                t0 = time.perf_counter()
                scanned = _scan_dac_nodes(tree_dir)
                scan_sec = max(time.perf_counter() - t0, 1e-6)
                scan_ms = round(scan_sec * 1000.0, 2)
                rate = int(round(scanned / scan_sec))
                metrics.append(
                    BenchmarkMetric(
                        category="DAC Tree Scan",
                        workload=f"N={node_count} files ({scanned} VFS nodes)",
                        complexity_class="O(N) VFS inodes",
                        elapsed_ms=scan_ms,
                        throughput=f"{rate:,} nodes/s",
                    )
                )

        txt_path = report_dir / f"algorithm_benchmark_{file_ts}.txt"
        json_path = report_dir / f"algorithm_benchmark_{file_ts}.json"

        lines = [
            "=" * 78,
            " ALGORITHMIC PERFORMANCE & COMPLEXITY BENCHMARK REPORT",
            "=" * 78,
            f" Run Date & Time : {run_ts}",
            f" Host Platform   : {host_info}",
            f" Executed By     : {actor.username} ({actor.role})",
            "-" * 78,
            f" {'Category':<20} | {'Workload':<32} | {'Time (ms)':>9} | {'Throughput'}",
            "-" * 78,
        ]
        for m in metrics:
            lines.append(
                f" {m.category:<20} | {m.workload:<32} | {m.elapsed_ms:>9.2f} | {m.throughput}"
            )
        lines.extend(
            [
                "-" * 78,
                " Complexity Notes:",
                "  * PBKDF2-HMAC-SHA256 scales as O(I) with iteration count I=120,000, deliberately",
                "    bounding offline password-cracking throughput while keeping login < 250 ms.",
                "  * SHA-256 manifest verification scales linearly O(B) with file byte volume B.",
                "  * DAC permission auditing scales linearly O(N) with directory inode count N.",
                f" Saved JSON Data : {json_path}",
                "=" * 78,
            ]
        )
        txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        json_path.write_text(
            json.dumps(
                {
                    "timestamp": run_ts,
                    "host_summary": host_info,
                    "executed_by": actor.username,
                    "metrics": [asdict(m) for m in metrics],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        log_audit_event(
            actor.username,
            "PERF_BENCHMARK",
            f"Completed {len(metrics)} empirical benchmarks -> {txt_path.name}",
        )
        return BenchmarkSuiteResult(
            timestamp=run_ts,
            host_summary=host_info,
            metrics=metrics,
            report_txt_path=txt_path,
            report_json_path=json_path,
        )

"""
os_admin/network_auth.py
========================
Network-Related Authentication, Origin CIDR Access Control, HMAC-SHA256 Session
Token Verification, TLS Endpoint Inspection, and Network Security Reporting.

DESIGN & SECURITY ARCHITECTURE:
1. Origin IP & CIDR Policy Gate (`data/network_auth_policy.json`):
   - Validates client IPv4/IPv6 addresses using `ipaddress` against an explicit
     IP blocklist and configurable trusted CIDR allowlist (loopback & RFC1918
     LAN subnets enabled by default for local Ubuntu / Raspberry Pi SSH use).
   - Tracks per-IP authentication failures and automatically blocks brute-force
     source IPs after `max_ip_failures` consecutive bad attempts.
2. Cryptographic Network Session Tokens (`HMAC-SHA256`):
   - Issues time-bounded (`ttl_sec`), IP-bound tokens signed with a 256-bit
     secret key (`secrets.token_hex(32)`).
   - Constant-time `hmac.compare_digest()` prevents timing attacks, while IP
     binding prevents stolen tokens from being replayed from another host.
3. TLS X.509 Certificate & Remote Endpoint Auth Probe:
   - Verifies remote HTTPS server TLS handshake version, cipher suite, X.509
     expiry timestamp, and HTTP authentication challenge headers (`401`/`403`).
4. Integrated OS + Application Network Authentication Report:
   - Runs `scripts/network_auth_guard.sh` (`sshd_config`, PAM, `ufw`/`fail2ban`,
     active remote sockets, `/var/log/auth.log`) and combines findings with
     application network token/IP intrusion telemetry into timestamped TXT/JSON
     reports inside `reports/`.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional

from os_admin.auth_manager import (
    AuthError,
    AuthManager,
    PermissionDeniedError,
    UserSession,
    normalise_username,
)
from os_admin.config import (
    NETWORK_POLICY_FILE,
    REPORTS_DIR,
    current_timestamp,
    ensure_runtime_directories,
    get_host_summary,
)
from os_admin.script_runner import log_audit_event, run_bash_script, to_bash_path
from os_admin.state_store import (
    StateFileCorruptError,
    exclusive_lock,
    read_json_object,
    write_json_atomic,
)

DEFAULT_ALLOWED_CIDRS = [
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
]


class NetworkAuthError(Exception):
    """Base exception for network authentication and origin policy failures."""


class NetworkOriginBlockedError(NetworkAuthError):
    """Raised when a client IP is blocked or outside permitted CIDR subnets."""


class NetworkTokenError(NetworkAuthError):
    """Raised when a network session token is expired, revoked, forged, or IP-mismatched."""


@dataclass
class NetworkSessionToken:
    """Signed, IP-bound, time-limited network authentication token."""

    token_id: str
    username: str
    role: str
    client_ip: str
    issued_at: float
    expires_at: float
    signature: str

    def to_compact_token(self) -> str:
        payload = (
            f"{self.token_id}|{self.username}|{self.role}|{self.client_ip}|"
            f"{self.issued_at:.3f}|{self.expires_at:.3f}"
        )
        return f"{payload}|{self.signature}"


@dataclass
class EndpointAuthCheckResult:
    """TLS & HTTP authentication inspection result for a remote HTTPS host."""

    url: str
    hostname: str
    port: int
    tls_verified: bool
    tls_version: str
    cipher_name: str
    cert_not_after: str
    http_status: int
    auth_header: str
    error: Optional[str] = None


@dataclass
class NetworkAuthAuditReport:
    """Consolidated OS + Application Network Authentication Report."""

    timestamp: str
    host_summary: str
    enforce_cidr_allowlist: bool
    allowed_cidrs: List[str]
    blocked_ips: List[str]
    active_token_count: int
    failed_ip_events: Dict[str, int]
    os_script_output: str
    report_txt_path: Path
    report_json_path: Path


class NetworkAuthManager:
    """Manages IP/CIDR network gates, HMAC-SHA256 network tokens, and auth reports."""

    def __init__(
        self,
        policy_file: Path = NETWORK_POLICY_FILE,
        max_ip_failures: int = 5,
    ) -> None:
        self.policy_file = policy_file
        self.max_ip_failures = max(1, int(max_ip_failures))
        ensure_runtime_directories()
        self._ensure_policy_initialized()

    def _load_state(self) -> dict:
        """
        Load the network policy, failing closed if the file is corrupt:
        regenerating defaults would silently clear the IP blocklist and
        replace the token-signing key.
        """
        try:
            return read_json_object(self.policy_file, strict=True)
        except StateFileCorruptError as exc:
            raise NetworkAuthError(
                f"Network policy file '{self.policy_file}' is corrupt or unreadable. Restore it "
                "from a backup, or remove it to regenerate defaults (this clears the IP "
                "blocklist and invalidates every issued token)."
            ) from exc

    def _save_state(self, state: dict) -> None:
        write_json_atomic(self.policy_file, state)

    def _ensure_policy_initialized(self) -> None:
        with exclusive_lock(self.policy_file):
            state = self._load_state()
            changed = False
            if not state.get("hmac_key_hex"):
                state["hmac_key_hex"] = secrets.token_hex(32)
                changed = True
            if "enforce_cidr_allowlist" not in state:
                state["enforce_cidr_allowlist"] = True
                changed = True
            if "allowed_cidrs" not in state:
                state["allowed_cidrs"] = list(DEFAULT_ALLOWED_CIDRS)
                changed = True
            if "blocked_ips" not in state:
                state["blocked_ips"] = []
                changed = True
            if "ip_failures" not in state:
                state["ip_failures"] = {}
                changed = True
            if "revoked_tokens" not in state:
                state["revoked_tokens"] = []
                changed = True
            if "issued_tokens" not in state:
                state["issued_tokens"] = {}
                changed = True
            if changed:
                self._save_state(state)

    @staticmethod
    def _normalise_ip(raw_ip: str) -> str:
        try:
            return str(ipaddress.ip_address(raw_ip.strip()))
        except ValueError as exc:
            raise NetworkAuthError(f"Invalid IPv4/IPv6 address '{raw_ip}': {exc}") from exc

    def check_origin_allowed(self, client_ip: str) -> str:
        """Validate `client_ip` against blocklist and optional CIDR allowlist."""
        norm_ip = self._normalise_ip(client_ip)
        ip_obj = ipaddress.ip_address(norm_ip)
        state = self._load_state()

        if norm_ip in state.get("blocked_ips", []):
            raise NetworkOriginBlockedError(
                f"Network access denied: source IP '{norm_ip}' is blocked by security policy."
            )

        if state.get("enforce_cidr_allowlist", True):
            allowed_nets = [
                ipaddress.ip_network(cidr, strict=False)
                for cidr in state.get("allowed_cidrs", DEFAULT_ALLOWED_CIDRS)
            ]
            if not any(ip_obj in net for net in allowed_nets):
                raise NetworkOriginBlockedError(
                    f"Network access denied: source IP '{norm_ip}' is outside trusted subnets."
                )

        return norm_ip

    def _compute_token_mac(self, payload_fields: str, key_hex: str) -> str:
        return hmac.new(
            bytes.fromhex(key_hex),
            payload_fields.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def authenticate_network_session(
        self,
        auth_manager: AuthManager,
        username: str,
        password: str,
        client_ip: str = "127.0.0.1",
        ttl_sec: int = 1800,
    ) -> NetworkSessionToken:
        """
        Authenticate user credentials over a network context:
          1. Verifies source IP is not blocked and matches allowed CIDR subnets.
          2. Verifies username/password via `AuthManager` (recording per-IP
             failures and auto-blocking brute-force IPs after `max_ip_failures`).
          3. Returns an HMAC-SHA256 signed, IP-bound `NetworkSessionToken`.
        """
        norm_ip = self.check_origin_allowed(client_ip)
        with exclusive_lock(self.policy_file):
            state = self._load_state()

            try:
                user_session = auth_manager.authenticate(username, password)
            except AuthError as exc:
                ip_fails = state.setdefault("ip_failures", {})
                count = int(ip_fails.get(norm_ip, 0)) + 1
                ip_fails[norm_ip] = count

                if count >= self.max_ip_failures:
                    blocked = state.setdefault("blocked_ips", [])
                    if norm_ip not in blocked:
                        blocked.append(norm_ip)
                    self._save_state(state)
                    log_audit_event(
                        username or "unknown",
                        "NET_IP_AUTOBLOCK",
                        f"Auto-blocked source IP {norm_ip} after {count} failed network logins",
                    )
                    raise NetworkOriginBlockedError(
                        f"Source IP '{norm_ip}' has been automatically blocked after "
                        f"{count} failed network authentication attempts."
                    ) from exc

                self._save_state(state)
                log_audit_event(
                    username or "unknown",
                    "NET_AUTH_FAIL",
                    f"ip={norm_ip} attempt={count}/{self.max_ip_failures}",
                )
                raise NetworkAuthError(f"Network authentication failed from {norm_ip}: {exc}") from exc

            # Reset IP failure count on valid login
            if norm_ip in state.get("ip_failures", {}):
                state["ip_failures"][norm_ip] = 0

            now_ts = round(time.time(), 3)
            exp_ts = round(now_ts + max(60, int(ttl_sec)), 3)
            token_id = secrets.token_hex(8)
            payload = f"{token_id}|{user_session.username}|{user_session.role}|{norm_ip}|{now_ts:.3f}|{exp_ts:.3f}"
            sig = self._compute_token_mac(payload, state["hmac_key_hex"])

            token = NetworkSessionToken(
                token_id=token_id,
                username=user_session.username,
                role=user_session.role,
                client_ip=norm_ip,
                issued_at=now_ts,
                expires_at=exp_ts,
                signature=sig,
            )
            state.setdefault("issued_tokens", {})[token_id] = {
                "username": token.username,
                "role": token.role,
                "client_ip": token.client_ip,
                "expires_at": token.expires_at,
            }
            self._save_state(state)
        log_audit_event(
            token.username,
            "NET_TOKEN_ISSUED",
            f"token_id={token_id} ip={norm_ip} ttl={ttl_sec}s",
        )
        return token

    def verify_network_token(
        self,
        compact_token: str,
        client_ip: str,
    ) -> NetworkSessionToken:
        """
        Validate a compact HMAC-SHA256 network session token and enforce both
        TTL expiration and strict source-IP binding.
        """
        norm_ip = self.check_origin_allowed(client_ip)
        parts = compact_token.strip().split("|")
        if len(parts) != 7:
            raise NetworkTokenError("Malformed network authentication token.")

        token_id, uname, role, bound_ip, iat_s, exp_s, supplied_sig = parts
        try:
            iat = float(iat_s)
            exp = float(exp_s)
        except ValueError as exc:
            raise NetworkTokenError("Invalid timestamp fields in network token.") from exc

        state = self._load_state()
        if token_id in state.get("revoked_tokens", []):
            raise NetworkTokenError(f"Network token '{token_id}' has been revoked.")

        payload = f"{token_id}|{uname}|{role}|{bound_ip}|{iat:.3f}|{exp:.3f}"
        expected_sig = self._compute_token_mac(payload, state["hmac_key_hex"])
        if not hmac.compare_digest(supplied_sig, expected_sig):
            log_audit_event(uname or "unknown", "NET_TOKEN_FORGED", f"HMAC mismatch from ip={norm_ip}")
            raise NetworkTokenError("Network token HMAC-SHA256 signature verification failed.")

        if bound_ip != norm_ip:
            log_audit_event(
                uname,
                "NET_TOKEN_IP_MISMATCH",
                f"token_ip={bound_ip} caller_ip={norm_ip}",
            )
            raise NetworkTokenError(
                f"Network token replay blocked: token bound to '{bound_ip}', presented from '{norm_ip}'."
            )

        if time.time() > exp:
            raise NetworkTokenError("Network authentication token has expired.")

        return NetworkSessionToken(
            token_id=token_id,
            username=uname,
            role=role,
            client_ip=bound_ip,
            issued_at=iat,
            expires_at=exp,
            signature=supplied_sig,
        )

    def revoke_network_token(self, actor: UserSession, token_id: str) -> None:
        """Revoke one token. Non-administrators may only revoke tokens issued to them."""
        with exclusive_lock(self.policy_file):
            state = self._load_state()
            owner = state.get("issued_tokens", {}).get(token_id, {}).get("username")
            if not actor.is_admin and owner != actor.username:
                raise PermissionDeniedError("Administrator privileges required to revoke arbitrary tokens.")
            revoked = state.setdefault("revoked_tokens", [])
            if token_id not in revoked:
                revoked.append(token_id)
            state.get("issued_tokens", {}).pop(token_id, None)
            self._save_state(state)
        log_audit_event(actor.username, "NET_TOKEN_REVOKED", f"token_id={token_id}")

    def revoke_user_tokens(self, actor: UserSession, target_username: str) -> int:
        """
        Revoke every network token issued to a user. Run when the account is
        deleted, disabled, changes role, or changes password, because a token
        carries the role it was issued with. Returns the number revoked.
        """
        uname = normalise_username(target_username)
        if not actor.is_admin and actor.username != uname:
            raise PermissionDeniedError("Administrator privileges required to revoke another user's tokens.")

        with exclusive_lock(self.policy_file):
            state = self._load_state()
            issued = state.get("issued_tokens", {})
            doomed = [tid for tid, meta in issued.items() if meta.get("username") == uname]
            revoked = state.setdefault("revoked_tokens", [])
            for token_id in doomed:
                issued.pop(token_id)
                if token_id not in revoked:
                    revoked.append(token_id)
            if doomed:
                self._save_state(state)

        if doomed:
            log_audit_event(actor.username, "NET_TOKENS_REVOKED", f"user='{uname}' count={len(doomed)}")
        return len(doomed)

    def add_allowed_cidr(self, actor: UserSession, cidr: str) -> str:
        AuthManager.require_admin(actor)
        net = ipaddress.ip_network(cidr.strip(), strict=False)
        norm_cidr = str(net)
        with exclusive_lock(self.policy_file):
            state = self._load_state()
            cidrs = state.setdefault("allowed_cidrs", [])
            if norm_cidr not in cidrs:
                cidrs.append(norm_cidr)
                self._save_state(state)
        log_audit_event(actor.username, "NET_CIDR_ALLOW", f"cidr={norm_cidr}")
        return f"Added trusted network subnet '{norm_cidr}'."

    def block_ip(self, actor: UserSession, ip_str: str) -> str:
        AuthManager.require_admin(actor)
        norm_ip = self._normalise_ip(ip_str)
        with exclusive_lock(self.policy_file):
            state = self._load_state()
            blocked = state.setdefault("blocked_ips", [])
            if norm_ip not in blocked:
                blocked.append(norm_ip)
                self._save_state(state)
        log_audit_event(actor.username, "NET_IP_BLOCK", f"ip={norm_ip}")
        return f"Blocked source IP '{norm_ip}'."

    def unblock_ip(self, actor: UserSession, ip_str: str) -> str:
        AuthManager.require_admin(actor)
        norm_ip = self._normalise_ip(ip_str)
        with exclusive_lock(self.policy_file):
            state = self._load_state()
            blocked = state.get("blocked_ips", [])
            if norm_ip in blocked:
                blocked.remove(norm_ip)
            state.get("ip_failures", {}).pop(norm_ip, None)
            self._save_state(state)
        log_audit_event(actor.username, "NET_IP_UNBLOCK", f"ip={norm_ip}")
        return f"Unblocked source IP '{norm_ip}' and cleared failure counter."

    def inspect_https_endpoint_auth(
        self,
        actor: UserSession,
        raw_url: str,
        timeout_sec: int = 8,
    ) -> EndpointAuthCheckResult:
        """
        Inspect a remote HTTPS server's TLS certificate handshake and HTTP
        authentication headers (`WWW-Authenticate`) safely.
        """
        candidate = raw_url.strip()
        if "://" not in candidate:
            candidate = "https://" + candidate
        parsed = urllib.parse.urlparse(candidate)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise NetworkAuthError("Endpoint TLS authentication check requires a valid https:// hostname.")

        host = parsed.hostname
        port = parsed.port or 443
        tls_ver = "N/A"
        cipher_name = "N/A"
        not_after = "N/A"
        tls_ok = False

        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout_sec) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    tls_ok = True
                    tls_ver = tls_sock.version() or "TLS"
                    cipher_info = tls_sock.cipher()
                    cipher_name = cipher_info[0] if cipher_info else "Unknown"
                    cert = tls_sock.getpeercert() or {}
                    not_after = str(cert.get("notAfter", "Verified"))
        except Exception as exc:
            return EndpointAuthCheckResult(
                url=candidate,
                hostname=host,
                port=port,
                tls_verified=False,
                tls_version=tls_ver,
                cipher_name=cipher_name,
                cert_not_after=not_after,
                http_status=0,
                auth_header="None",
                error=f"TLS verification failed: {exc}",
            )

        http_status = 200
        auth_hdr = "None (Public / No HTTP Challenge)"
        req = urllib.request.Request(candidate, headers={"User-Agent": "LinuxOSAdminSuite-NetAuth/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                http_status = getattr(resp, "status", 200)
                auth_hdr = resp.headers.get("WWW-Authenticate") or auth_hdr
        except urllib.error.HTTPError as exc:
            http_status = exc.code
            auth_hdr = exc.headers.get("WWW-Authenticate") or f"HTTP {exc.code} ({exc.reason})"
        except Exception as exc:
            return EndpointAuthCheckResult(
                url=candidate,
                hostname=host,
                port=port,
                tls_verified=tls_ok,
                tls_version=tls_ver,
                cipher_name=cipher_name,
                cert_not_after=not_after,
                http_status=0,
                auth_header="None",
                error=str(exc),
            )

        log_audit_event(
            actor.username,
            "NET_TLS_PROBE",
            f"host={host}:{port} tls={tls_ver} http={http_status}",
        )
        return EndpointAuthCheckResult(
            url=candidate,
            hostname=host,
            port=port,
            tls_verified=tls_ok,
            tls_version=tls_ver,
            cipher_name=cipher_name,
            cert_not_after=not_after,
            http_status=http_status,
            auth_header=auth_hdr,
        )

    def generate_network_auth_report(
        self,
        actor: UserSession,
        report_dir: Path = REPORTS_DIR,
        sshd_config_path: Optional[Path] = None,
        auth_log_path: Optional[Path] = None,
        stream: bool = False,
    ) -> NetworkAuthAuditReport:
        """
        Execute `scripts/network_auth_guard.sh` (SSH/PAM/socket/auth.log audit)
        and merge with application-layer NetworkAuthManager policy & token state
        into a unified timestamped TXT & JSON report.
        """
        AuthManager.require_admin(actor)
        ensure_runtime_directories()
        report_dir.mkdir(parents=True, exist_ok=True)

        args = ["--report-dir", to_bash_path(report_dir)]
        if sshd_config_path is not None:
            args.extend(["--sshd-config", to_bash_path(sshd_config_path)])
        if auth_log_path is not None:
            args.extend(["--auth-log", to_bash_path(auth_log_path)])

        os_res = run_bash_script(
            "network_auth_guard.sh",
            args=args,
            actor=actor.username,
            stream_to_console=False,
        )

        state = self._load_state()
        now_ts = time.time()
        active_tokens = {
            tid: meta
            for tid, meta in state.get("issued_tokens", {}).items()
            if float(meta.get("expires_at", 0.0)) > now_ts
            and tid not in state.get("revoked_tokens", [])
        }

        run_ts = current_timestamp()
        file_ts = current_timestamp(for_filename=True)
        host_info = get_host_summary()
        txt_path = report_dir / f"network_auth_report_{file_ts}.txt"
        json_path = report_dir / f"network_auth_report_{file_ts}.json"

        allowed_cidrs = list(state.get("allowed_cidrs", DEFAULT_ALLOWED_CIDRS))
        blocked_ips = list(state.get("blocked_ips", []))
        ip_failures = dict(state.get("ip_failures", {}))
        enforce_cidr = bool(state.get("enforce_cidr_allowlist", True))

        lines = [
            "=" * 78,
            " UNIFIED NETWORK AUTHENTICATION, SSH & ORIGIN ACCESS CONTROL REPORT",
            "=" * 78,
            f" Run Date & Time          : {run_ts}",
            f" Host Platform            : {host_info}",
            f" Executed By              : {actor.username} ({actor.role})",
            f" CIDR Allowlist Enforced  : {'YES' if enforce_cidr else 'NO'}",
            f" Trusted Subnets          : {', '.join(allowed_cidrs) or '(none)'}",
            f" Blocked Attacker IPs     : {', '.join(blocked_ips) or 'None'}",
            f" Active HMAC Net Tokens   : {len(active_tokens)}",
            f" Per-IP Failed Auth Map   : {ip_failures if ip_failures else 'Zero failed IP attempts'}",
            "-" * 78,
            os_res.stdout.rstrip(),
            "-" * 78,
            f" Saved JSON Report        : {json_path}",
            "=" * 78,
        ]
        rendered = "\n".join(lines) + "\n"
        txt_path.write_text(rendered, encoding="utf-8")

        report_obj = NetworkAuthAuditReport(
            timestamp=run_ts,
            host_summary=host_info,
            enforce_cidr_allowlist=enforce_cidr,
            allowed_cidrs=allowed_cidrs,
            blocked_ips=blocked_ips,
            active_token_count=len(active_tokens),
            failed_ip_events=ip_failures,
            os_script_output=os_res.stdout,
            report_txt_path=txt_path,
            report_json_path=json_path,
        )
        json_path.write_text(
            json.dumps(
                {
                    **{
                        k: v
                        for k, v in asdict(report_obj).items()
                        if k not in ("report_txt_path", "report_json_path")
                    },
                    "report_txt_path": str(txt_path),
                    "report_json_path": str(json_path),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

        if stream:
            print(rendered, end="")

        log_audit_event(
            actor.username,
            "NET_AUTH_REPORT",
            f"blocked_ips={len(blocked_ips)} active_tokens={len(active_tokens)} report={txt_path.name}",
        )
        return report_obj

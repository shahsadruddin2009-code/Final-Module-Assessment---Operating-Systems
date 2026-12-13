"""
os_admin/browser_sandbox.py
===========================
Restricted-Mode Web Browser Sandbox for Ubuntu Linux & Raspberry Pi OS.

DESIGN & SECURITY NOTES:
When an Administrator creates a user in 'restricted' mode, that user is ONLY
permitted to browse external HTTP/HTTPS websites and MUST NOT access any local
files or folders on the computer.

To enforce this strictly:
1. Protocol Whitelisting: Only 'http://' and 'https://' schemes are permitted.
   Local URI schemes ('file://', 'javascript:', 'data:', 'ftp://') and raw
   filesystem paths ('/etc/passwd', '../', '~/') are unconditionally rejected.
2. Localhost / Loopback Blocking: Loopback and link-local addresses ('localhost',
   '127.0.0.1', '::1', '0.0.0.0', '169.254.169.254') are blocked so a restricted
   user cannot probe local admin services running on the Raspberry Pi / Ubuntu host.
3. Dual-Mode Browsing Support:
   - Terminal Summary Mode (works over headless Raspberry Pi SSH & CLI): Fetches
     HTTP status, page <title>, and stripped readable text preview via urllib.
   - Native Linux Browser Mode: Safely launches 'lynx'/'w3m' (terminal) or
     'chromium-browser'/'firefox'/'xdg-open' (Ubuntu/Pi Desktop) using argument
     vectors (`shell=False`) so command injection is impossible.
"""

from __future__ import annotations

import html.parser
import ipaddress
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import List, Optional

from os_admin.auth_manager import UserSession
from os_admin.config import ALLOWED_WEB_PORTS
from os_admin.script_runner import log_audit_event

FORBIDDEN_CHARS_RE = re.compile(r"[\s;|&`$\r\n\x00]")


class BrowserSecurityError(Exception):
    """Raised when a URL fails restricted-sandbox validation."""


@dataclass
class WebPreviewResult:
    """Structured result from terminal HTTP/HTTPS page preview."""

    url: str
    status_code: int
    title: str
    content_snippet: str
    error: Optional[str] = None


class _PlainTextExtractor(html.parser.HTMLParser):
    """Lightweight stdlib HTML parser that extracts <title> and visible body text."""

    def __init__(self) -> None:
        super().__init__()
        self._in_title = False
        self._skip_depth = 0
        self.title_parts: List[str] = []
        self.text_parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: list) -> None:
        del attrs
        lower = tag.lower()
        if lower == "title":
            self._in_title = True
        elif lower in ("script", "style", "noscript", "svg"):
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower == "title":
            self._in_title = False
        elif lower in ("script", "style", "noscript", "svg") and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        cleaned = " ".join(data.split())
        if not cleaned:
            return
        if self._in_title:
            self.title_parts.append(cleaned)
        elif self._skip_depth == 0:
            self.text_parts.append(cleaned)


def validate_and_normalise_url(raw_url: str) -> str:
    """
    Validate that `raw_url` points to a safe, external HTTP/HTTPS website and
    cannot reference local computer files (`file://`, `/home/...`) or loopback.
    """
    candidate = raw_url.strip()
    if not candidate:
        raise BrowserSecurityError("URL cannot be empty.")

    if FORBIDDEN_CHARS_RE.search(candidate):
        raise BrowserSecurityError(
            "URL contains forbidden whitespace or shell control characters."
        )

    # Explicitly reject local path prefixes before adding default https://
    if candidate.startswith(("/", "./", "../", "~", "\\")) or re.match(r"^[a-zA-Z]:\\", candidate):
        raise BrowserSecurityError(
            "Local filesystem paths are blocked. Only external http:// or https:// websites are allowed."
        )

    # Add https:// if user typed a bare domain like 'bbc.co.uk'
    if "://" not in candidate:
        if ":" in candidate.split("/")[0] and not candidate.split("/")[0].split(":")[1].isdigit():
            # Reject non-http schemes such as 'file:/etc/passwd' or 'javascript:alert(1)'
            raise BrowserSecurityError(
                "Unsupported URI scheme. Only http:// and https:// websites are permitted."
            )
        candidate = "https://" + candidate

    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme.lower() not in ("http", "https"):
        raise BrowserSecurityError(
            f"Blocked URI scheme '{parsed.scheme}://'. Restricted mode permits only http:// and https://."
        )

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise BrowserSecurityError(f"Invalid TCP port in URL: {exc}") from exc

    if explicit_port is not None and explicit_port not in ALLOWED_WEB_PORTS:
        raise BrowserSecurityError(
            f"Blocked unsafe or vulnerable network port ':{explicit_port}'. "
            f"Browser sandbox allows only standard web ports {ALLOWED_WEB_PORTS}."
        )

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname or "." not in hostname and hostname != "example":
        # Also block 'localhost' and single-label local hostnames
        if hostname in ("localhost", "ip6-localhost", "raspberrypi", "ubuntu"):
            raise BrowserSecurityError(
                f"Access to local host '{hostname}' is blocked in Restricted Browse-Only mode."
            )
        raise BrowserSecurityError(f"Invalid external domain name: '{hostname}'.")

    if hostname.endswith(".local") or hostname == "localhost":
        raise BrowserSecurityError(
            f"Local network host '{hostname}' is blocked in Restricted Browse-Only mode."
        )

    # Check literal IP addresses against loopback / private / link-local ranges
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if (
            ip_obj.is_loopback
            or ip_obj.is_private
            or ip_obj.is_link_local
            or ip_obj.is_unspecified
        ):
            raise BrowserSecurityError(
                f"Private or loopback IP '{hostname}' is blocked in Restricted mode."
            )
    except ValueError:
        # Not an IP literal (normal DNS hostname)
        pass

    return candidate


def fetch_web_preview(
    actor: UserSession,
    raw_url: str,
    timeout_sec: int = 10,
    max_chars: int = 900,
) -> WebPreviewResult:
    """
    Safely fetch an external webpage summary directly inside the Linux terminal.
    Ideal for headless Raspberry Pi SSH sessions or quick CLI browsing.
    """
    safe_url = validate_and_normalise_url(raw_url)
    log_audit_event(actor.username, "WEB_BROWSE_PREVIEW", f"url={safe_url} role={actor.role}")

    req = urllib.request.Request(
        safe_url,
        headers={"User-Agent": "LinuxOSAdminSuite-SafeBrowser/1.0"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            status = getattr(resp, "status", 200)
            raw_bytes = resp.read(524_288)
            charset = resp.headers.get_content_charset() or "utf-8"
            html_text = raw_bytes.decode(charset, errors="replace")

        parser = _PlainTextExtractor()
        parser.feed(html_text)
        title = " ".join(parser.title_parts).strip() or "(Untitled Page)"
        body_preview = " ".join(parser.text_parts).strip()
        if len(body_preview) > max_chars:
            body_preview = body_preview[:max_chars].rstrip() + " ..."

        return WebPreviewResult(
            url=safe_url,
            status_code=status,
            title=title,
            content_snippet=body_preview or "(No readable text content extracted)",
        )

    except urllib.error.HTTPError as exc:
        return WebPreviewResult(
            url=safe_url,
            status_code=exc.code,
            title="HTTP Error",
            content_snippet="",
            error=f"HTTP {exc.code}: {exc.reason}",
        )
    except urllib.error.URLError as exc:
        return WebPreviewResult(
            url=safe_url,
            status_code=0,
            title="Network Error",
            content_snippet="",
            error=f"Failed to reach '{safe_url}': {exc.reason}",
        )
    except TimeoutError:
        return WebPreviewResult(
            url=safe_url,
            status_code=0,
            title="Timeout",
            content_snippet="",
            error=f"Connection timed out after {timeout_sec} seconds.",
        )
    except OSError as exc:
        return WebPreviewResult(
            url=safe_url,
            status_code=0,
            title="Socket Error",
            content_snippet="",
            error=f"Network error: {exc}",
        )


def launch_external_browser(actor: UserSession, raw_url: str) -> str:
    """
    Launch an installed Linux browser (GUI on Ubuntu/Pi Desktop, or terminal
    browser lynx/w3m over SSH) with `shell=False` and validated HTTP/HTTPS URL.
    """
    safe_url = validate_and_normalise_url(raw_url)
    log_audit_event(actor.username, "WEB_BROWSER_LAUNCH", f"url={safe_url} role={actor.role}")

    has_gui_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))

    if has_gui_display:
        # Prefer Chromium (default on Raspberry Pi OS) or Firefox in private/incognito mode
        for gui_bin, extra_flags in (
            ("chromium-browser", ["--incognito"]),
            ("chromium", ["--incognito"]),
            ("firefox", ["--private-window"]),
            ("xdg-open", []),
        ):
            resolved_bin = shutil.which(gui_bin)
            if resolved_bin:
                subprocess.Popen(
                    [resolved_bin, *extra_flags, safe_url],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                return f"Opened '{safe_url}' in {gui_bin}."

    # Remote-SSH / WSL / DevContainer host browser bridge (e.g. VS Code $BROWSER helper)
    raw_env_browser = os.environ.get("BROWSER", "").strip()
    if raw_env_browser:
        for candidate_bin in raw_env_browser.split(os.pathsep):
            candidate_bin = candidate_bin.strip()
            if not candidate_bin:
                continue
            resolved_env = shutil.which(candidate_bin)
            if not resolved_env:
                continue
            bin_name = os.path.basename(resolved_env).lower()
            if bin_name in ("lynx", "w3m", "links"):
                continue
            try:
                proc = subprocess.run(
                    [resolved_env, safe_url],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=8,
                    check=False,
                )
                if proc.returncode == 0:
                    return f"Opened '{safe_url}' in external browser ({os.path.basename(resolved_env)})."
            except subprocess.TimeoutExpired:
                return f"Opened '{safe_url}' in external browser ({os.path.basename(resolved_env)})."
            except OSError:
                continue

    # Terminal text-mode browser fallback (SSH / Headless Raspberry Pi)
    for cli_browser, extra_flags in (
        (
            "lynx",
            [
                "-useragent=Mozilla/5.0 (X11; Linux) L_y_n_x",
                "-accept_all_cookies",
                "-validate",  # enforces HTTP/HTTPS-only & disables local file/shell access
            ],
        ),
        ("w3m", []),
        ("links", []),
    ):
        resolved_cli = shutil.which(cli_browser)
        if resolved_cli:
            subprocess.run([resolved_cli, *extra_flags, safe_url], check=False)
            return f"Closed terminal browser session ({cli_browser}) for '{safe_url}'."

    return (
        f"No standalone browser binary found (DISPLAY={has_gui_display}). "
        f"Use Terminal Web Preview option or install 'lynx' (sudo apt install lynx)."
    )

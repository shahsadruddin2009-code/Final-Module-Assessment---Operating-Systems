# Linux & Raspberry Pi OS Administration Suite

**Student:** Shahzad Sadruddin (`2513806`)  
**Module:** Operating Systems — Final Module Assessment (MSc Software Engineering, St Mary's University)  
**Target Environment:** Ubuntu Linux & Raspberry Pi OS (Command-Prompt CLI, Python 3.8+ & GNU Bash)

---

## 1. Project Structure

```text
Final Module Assessment - Operating Systems - Shahzad Sadruddin - 2513806/
├── main.py                         # Interactive role-aware Linux CLI menu & automation entry point
├── requirements.txt                # Zero mandatory external dependencies (Python 3.8+ stdlib)
├── README.md                       # Software installation, execution, and testing guide
├── scripts/                        # Modular POSIX/GNU Bash scripts (Unix LF line endings)
│   ├── setup_test_env.sh           # Seeds 4 departmental folders with sample & weak-DAC files
│   ├── permission_auditor.sh       # Core 1: DAC auditor + AppArmor/SELinux MAC & kernel sysctl check
│   ├── resource_monitor.sh         # Core 2: CPU (>80%), RAM (>75%), Disk (>85%), 'top', Pi throttle & kill
│   ├── backup_manager.sh           # Core 3: Atomic lock, 3-backup rotation, dual SHA-256 & self-heal restore
│   ├── security_scanner.sh         # Extended: Virus/malware/spyware heuristics, vulnerable ports & ClamAV
│   ├── os_user_provisioner.sh      # Extended: Hybrid Linux rbash & setfacl user/folder isolation
│   ├── scheduler_manager.sh        # Extended: Idempotent cron schedule preview, status, install & removal
│   └── network_auth_guard.sh       # Extended: SSH (sshd_config), PAM, auth.log & socket auth auditor
├── os_admin/                       # Modular Python package
│   ├── config.py                   # Scenario thresholds, vulnerable port matrix, quarantine & guardrails
│   ├── ui.py                       # Terminal colours, ASCII tables & exception-safe prompts
│   ├── script_runner.py            # Subprocess runner, LF self-healing, hash-chained & forward-secure sealed audit log
│   ├── state_store.py              # Atomic 0600 JSON writes, flock locking & fail-closed strict reads
│   ├── auth_manager.py             # PBKDF2-SHA256 auth, lockout, password policy/ageing, account lifecycle & automation token
│   ├── file_manager.py             # Duplicate check, inherited DAC/passwords & OSVAULT-1.0 file encryption
│   ├── browser_sandbox.py          # Restricted web-only sandbox (blocks file://, unsafe ports & private IPs)
│   ├── bash_console.py             # Guarded custom Bash executor with timeout & exception handling
│   ├── incident_response.py        # Virus/malware/spyware quarantine, file backup/sanitization & port repair
│   ├── network_auth.py             # HMAC-SHA256 IP-bound tokens, CIDR allow/blocklists, TLS & SSH reports
│   ├── time_manager.py             # System date, time, IANA timezone, RTC & NTP clock manager (timedatectl)
│   ├── health_service.py           # Service facade, live htop/memory monitor, psutil, watchdog & pipeline
│   └── performance_profiler.py     # Empirical O(I)/O(B)/O(N) algorithm benchmark profiler (TXT + JSON)
├── tests/                          # Automated unit & integration test suite
│   ├── test_auth_and_roles.py
│   ├── test_file_and_dir_acl.py
│   ├── test_bash_console.py
│   ├── test_core_scripts.py
│   ├── test_advanced_features.py
│   ├── test_incident_and_net_auth.py
│   └── test_line_endings.py
├── data/                           # Hashed user DB, folder/network policies & SHA-256 chained audit logs
├── quarantine/                     # Defanged (0000) isolated virus/malware/spyware artefacts & manifests
├── reports/                        # Timestamped TXT & JSON reports from scripts, incidents & benchmarks
└── backups/                        # Retained backups (automatically pruned to 3 most recent)
```

---

## 2. Running on Ubuntu Linux or Raspberry Pi

1. **Open a terminal in the project folder and ensure execute permissions:**
   ```bash
   chmod +x main.py scripts/*.sh
   python3 --version
   ```

2. **(Optional) Install POSIX ACL & terminal browser packages on Ubuntu / Raspberry Pi:**
   ```bash
   sudo apt update
   sudo apt install -y acl lynx htop
   ```

3. **Launch the Interactive Command-Prompt Menu:**
   ```bash
   python3 main.py
   ```
   - **Initial Bootstrap Administrator Credentials:**
     - **Username:** `admin`
     - **Password:** `Admin@2026` *(This published default is temporary: the first login forces you to choose a new password before the menu opens. You can then create your own Admin, Standard, or Restricted Browse-Only users inside Menu `[7]`.)*

4. **Direct Command-Line Action Flags (Optional):**

   Every action flag needs an authenticated Administrator. At a terminal you are asked for a username and password; `--user NAME` names the account up front (the password is then prompted for, or read from stdin in a script). An account that still has a temporary or default password must first log in through the menu and choose a new one.

   Unattended runs (cron, no terminal) are **refused by default**. An Administrator enables them in Menu `[7] -> [9]`, which issues a revocable token limited to the four scheduled jobs (`--monitor-resources`, `--audit-permissions`, `--backup-now`, `--security-scan`). The token is saved owner-only in `data/automation.key` (or supply it as `OS_ADMIN_AUTOMATION_TOKEN` and delete the file), only its SHA-256 is kept for checking, and it stops working if the issuing Administrator is deleted, disabled or demoted. `--setup-test-env` and `--incident-response` can never be run by token.
   ```bash
   python3 main.py --user admin --backup-now
   python3 main.py --setup-test-env
   python3 main.py --audit-permissions
   python3 main.py --monitor-resources
   python3 main.py --backup-now
   python3 main.py --security-scan
   python3 main.py --full-compliance
   python3 main.py --incident-response
   python3 main.py --network-auth-audit
   python3 main.py --benchmark
   python3 main.py --verify-audit-log
   python3 main.py --schedule-preview
   python3 main.py --time-status
   ```

---

## 3. Advanced Architecture & Security Features

- **System Date, Time, Timezone & NTP Clock Manager:** Menu `[10]` and `--time-status` inspect live local date/time, UTC, hardware RTC, IANA timezone, zone abbreviation/UTC offset, DST state, kernel uptime, and `systemd-timesyncd` NTP sync status, while permitting Administrators to safely change the date, time, IANA timezone (with region/city search), and automatic NTP synchronization (`shell=False`, auto-pausing NTP when applying manual clock overrides).
- **Live Interactive `htop` & Real-Time Memory Breakdown:** Menu `[3]` combines `resource_monitor.sh` threshold audits with interactive live `htop` views (default & `%MEM`-sorted, automatically enforcing `--readonly` for non-admin Standard users) plus an instant `/proc/meminfo` RAM, Buffers/Cache, Swap, Load Average, and Top-RSS process breakdown.

- **Virus, Malware & Spyware Incident Response + Quarantine & File/Port Repair:** Menu `[5]` and `--incident-response` detect virus signatures (EICAR, base64 shell droppers), malware (masqueraded extensions, `/dev/tcp/` reverse shells, `LD_PRELOAD`), spyware (`/dev/input/event` keyloggers, X11 snoopers), and **vulnerable/backdoor listening ports** (`21`, `23`, `445`, `1337`, `2375`, `3389`, `4444`, `5555`, `5900`, `6379`, `6667`, `31337`). When threats are detected, it prompts to run **Automated Safety Procedures**: isolating malicious artefacts in `quarantine/` (`0000` permissions + SHA-256 forensic manifest), repairing infected legitimate files from verified clean backups (or stripping injected malicious lines), terminating rogue user-space C2 listeners, generating `ufw` port-lockdown rules, and saving an Incident Response Report (`TXT` + `JSON`).
- **Network Authentication, SSH Hardening & IP/Token Gate:** Menu `[N]` and `--network-auth-audit` pair `network_auth_guard.sh` (`sshd_config`, PAM lockout, `ufw`/`fail2ban`, established remote sockets, `/var/log/auth.log` failed login telemetry) with `NetworkAuthManager` (HMAC-SHA256 IP-bound session tokens, CIDR subnet allowlists, automatic brute-force IP blocking, and HTTPS TLS X.509 certificate/auth challenge inspection).

- **Tamper-Evident Audit Trail (Hash Chain + Forward-Secure Seal):** Every event in `data/audit_events.log` chains `seq`, `prev` digest prefix, and `SHA-256(seq|ts|user|category|detail|prev_hash)`, with built-in chain verification (`--verify-audit-log` / Menu `[9] -> [6]`). The chain alone exposes accidental or naive edits, but anyone able to rewrite the file could recompute it. Menu `[9] -> [7]` therefore adds a forward-secure seal modelled on `systemd-journald` FSS: a secret key signs a running HMAC over the chain and is replaced by its own hash after every record, so the key left on disk can only sign future records. The original key is displayed once and kept off the host; `OS_ADMIN_AUDIT_SEAL_KEY=<key> python3 main.py --verify-audit-log` then proves that no earlier record was rewritten, including records written before sealing was switched on. Appends are serialised with `flock` and read only the tail of the file.
- **PAM-Style Persistent Brute-Force Lockout (`AccountLockedError`):** Consecutive failed logins persist in `data/users.json` and lock targeted accounts for 300s (with Administrator unlock in Menu `[7] -> [7]`). Failure counters are updated under an exclusive `flock`, so parallel guesses from several terminals cannot overwrite each other's count, and unknown usernames cost the same PBKDF2 time as real ones.
- **Shadow-Suite Style Account Lifecycle:** Password quality rules (minimum 8 characters, 3 of 4 character classes, no username, like `pam_pwquality`), reuse history of the previous 3 passwords (`pam_pwhistory`), 90-day maximum password age and forced change at next login for default, administrator-created and administrator-reset passwords (`chage`), account disable/re-enable without deletion in Menu `[7] -> [8]` (`usermod -L/-U`), and a `lastlog`-style banner showing the previous login and failed attempts since. Changing your own password requires the current password. Policy values live in `os_admin/config.py`.
- **Stale-Session & Corruption Safety:** User-management actions are authorised against the stored account rather than the in-memory session, and the interactive session is re-read from `users.json` on every menu pass, so a deleted, disabled, or demoted account loses access immediately. Sessions are immutable. State files are replaced atomically (`fsync` + `rename`) under `flock`, and a corrupt `users.json`, `dir_policies.json` or `network_auth_policy.json` stops the affected feature with an error instead of silently falling back to empty defaults.
- **Access Dies With the Account:** Deleting a user revokes every folder grant held under that name (folders it owned pass to the deleting Administrator) and all of its network tokens, so a new account that reuses the name starts with nothing. Disabling, changing role, or changing a password also revokes that user's network tokens.
- **Upgradable Password Hashing:** New hashes use PBKDF2-HMAC-SHA256 at 600,000 iterations (current OWASP guidance). Each stored hash, folder password and encrypted file records the count it was made with, so older ones keep working and login passwords are re-hashed at the current strength on the next login. On slow hardware set `OS_ADMIN_PBKDF2_ITERATIONS` (minimum 120,000); `--benchmark` reports the cost per hash.
- **Hierarchical DAC & Vault Encryption at Rest (`OSVAULT-1.0`):** Subfolders automatically inherit ancestor password locks and user DAC grants (`none` < `read` < `write` < `edit`), while sensitive files can be encrypted at rest using PBKDF2-HMAC-SHA256 key separation + Encrypt-then-MAC (`HMAC-SHA256`).
- **Dual-Layer Self-Healing Backups & Atomic Concurrency Locking:** `backup_manager.sh` uses kernel-atomic lock directories to prevent cron/CLI race conditions, verifies both `archive.tar.gz` (`archive.sha256`) and per-file `manifest.sha256`, and automatically reconstructs damaged snapshots from the verified tarball during recovery.
- **MAC/Kernel Hardening & Raspberry Pi Telemetry:** `permission_auditor.sh` inspects AppArmor/SELinux and `/proc/sys` kernel protections (`protected_symlinks`, `protected_hardlinks`, ASLR), while `resource_monitor.sh` decodes Raspberry Pi `vcgencmd get_throttled` under-voltage/thermal bitmasks and pairs `/proc` metrics with optional `psutil` cross-validation.
- **Automated Cron Scheduler & Empirical Algorithm Profiler:** `scheduler_manager.sh` manages idempotent `crontab` schedules (`preview`/`status`/`install`/`remove`), and `performance_profiler.py` produces empirical $O(I)$, $O(B)$, and $O(N)$ latency/throughput reports (`TXT` + `JSON`) for critical evaluation.

---

## 4. Running the Automated Test Suite

From the project directory on Ubuntu or Raspberry Pi, run:

```bash
python3 -m unittest discover -s tests -v
```

Tests never touch the real `data/` folder: the test package points `OS_ADMIN_DATA_DIR` (the setting that relocates the user database, policies and audit log) at a throwaway directory.

The suite hashes many passwords, so at the default 600,000 iterations it takes a few minutes. For a quicker run at the minimum work factor:

```bash
OS_ADMIN_PBKDF2_ITERATIONS=120000 python3 -m unittest discover -s tests -v
```

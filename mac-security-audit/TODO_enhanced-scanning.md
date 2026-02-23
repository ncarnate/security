# TODO: Enhanced Scanning — Phase A Limitations & Future Research

Current Phase A coverage: network exposure, launchd persistence, running processes, core hardening state.

Below is what Phase A **cannot** detect or verify, organized by research area.

## 1. Persistence mechanisms not yet covered

- [ ] Login items (`~/Library/Application Support/com.apple.backgroundtaskmanagementagent`)
- [ ] Shell startup files (`.zshrc`, `.zprofile`, `.bashrc`, `.bash_profile`, `/etc/zshrc`, `/etc/profile`)
- [ ] Cron jobs (`crontab -l`, `/etc/crontab`, `/var/at/tabs/`)
- [ ] Periodic scripts (`/etc/periodic/`, `/usr/local/etc/periodic/`)
- [ ] At jobs (`atq`)
- [ ] Configuration profiles (`profiles list`, `profiles show`)
- [ ] Authorization plugins (`/Library/Security/SecurityAgentPlugins/`)
- [ ] Spotlight importers / QuickLook plugins in writable locations
- [ ] Kernel extensions (`kextstat` — mostly legacy on Apple Silicon)
- [ ] System extensions (`systemextensionsctl list`)

## 2. Certificate and trust store

- [ ] Root certificate trust additions (`security dump-trust-settings`, `security find-certificate -a`)
- [ ] User-added root CAs in system and user keychains
- [ ] Keychain integrity / unexpected keychain files

## 3. Binary and file integrity

- [ ] YARA rule scanning against known malware signatures
- [ ] Code signature verification for all non-Apple binaries (Phase A only spot-checks suspicious paths)
- [ ] File hash comparison against known-good baselines
- [ ] Detection of unsigned or ad-hoc signed binaries in `/Applications`, `/usr/local/`, Homebrew prefix
- [ ] Quarantine attribute audit (`xattr -l` for `com.apple.quarantine`)
- [ ] Dylib hijacking / injection (`DYLD_INSERT_LIBRARIES` in environment, unexpected `.dylib` in app bundles)

## 4. In-memory and runtime threats

- [ ] In-memory-only malware (no disk artifact)
- [ ] Process injection / hollowing
- [ ] Rootkits that hide from userland tools (`ps`, `lsof`, `netstat`)
- [ ] `DYLD_INSERT_LIBRARIES` or `DYLD_FRAMEWORK_PATH` set in running process environments

## 5. Network and C2 analysis

- [ ] DNS query logging / anomalous resolution patterns
- [ ] Encrypted C2 channel detection (requires traffic analysis)
- [ ] TLS certificate pinning bypass / MITM proxy detection
- [ ] Passive DNS history for outbound connections
- [ ] Firewall rule audit (per-application allow/deny list via `socketfilterfw`)

## 6. Firmware and boot chain

- [ ] Firmware-level compromise (requires Apple Configurator / DFU-mode verification)
- [ ] Sealed system volume integrity beyond `csrutil authenticated-root status`
- [ ] Boot policy verification on Apple Silicon (`bputil`)

## 7. Browser and application layer

- [ ] Browser extensions (Chrome, Brave, Firefox, Safari)
- [ ] Browser proxy / certificate settings
- [ ] SSH authorized_keys / known_hosts anomalies
- [ ] Application-specific persistence (Electron apps, VS Code extensions, etc.)

## 8. Supply-chain and signed-software risks

- [ ] Compromised but validly signed applications
- [ ] Homebrew package integrity (`brew audit`, `brew verify` if available)
- [ ] npm / pip / gem global installs in unexpected locations

## 9. Automation and operational improvements

- [ ] Scheduled baseline diff (launchd plist or cron for periodic re-scan)
- [ ] Alerting on baseline drift (email, webhook, or local notification)
- [ ] Sudo-elevated scan mode for system-domain launchctl, sharing status, and full network state
- [ ] Machine-readable diff output (JSON) for CI/automation integration
- [ ] Remote scan aggregation for multi-machine environments

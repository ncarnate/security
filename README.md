# macOS Security Tools

Local, read-only security audit tools for macOS (Apple Silicon).

## Active Tools

### `mac-security-audit/` — Generic macOS Security Scanner

Generic scanner for any Mac (dev laptop, headless Mac Mini, client machine). Covers persistence, processes, hardening, network listeners, VPN posture, and trust store.

```bash
cd mac-security-audit
bun src/cli.js scan
bun src/cli.js scan --modules persistence,hardening,vpn-posture
bun src/cli.js baseline save
bun src/cli.js baseline compare
bun src/cli.js report --format markdown
```

### `mac-infra-audit/` — Machine/Infrastructure-Specific Scanner

Runtime-configured scanner for overlay exposure and dev repo hygiene (ZeroTier/Tailscale reachability posture, wildcard binds, `.env` secret hygiene).

```bash
cd mac-infra-audit
bun src/cli.js scan
bun src/cli.js scan --modules dev-hygiene --paths /path/to/project-a,/path/to/project-b
bun src/cli.js baseline save
bun src/cli.js baseline compare
bun src/cli.js report --format markdown
```

### Private Machine Config (`private/`)

Machine-local config lives under `private/` (ignored by git). `mac-infra-audit` auto-loads `private/machine-config.js` and also supports `SECURITY_MACHINE_CONFIG` for explicit path selection (useful from a sourced zsh file such as `private/machine-env.zsh`).

- Local (ignored): `private/machine-config.js`, `private/machine-env.zsh`
- Templates (publishable): `machine-config.example.js`, `machine-env.example.zsh`
- `--allow-overlay-probes` enables local-only `nc -z` checks against detected overlay IPs

## Legacy Artifacts (Superseded)

- `mac-compromise-audit/` → functionality moved into `mac-security-audit/`
- `network-security-check.js` → functionality moved into `mac-security-audit/src/modules/vpn-posture.js`

## Requirements

- macOS (Apple Silicon)
- [Bun](https://bun.sh)
- Some checks require `sudo` for read-only elevation

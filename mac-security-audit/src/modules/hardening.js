import { run_cmd } from "../utils.js";

async function check_firewall() {
  let fw_bin = "/usr/libexec/ApplicationFirewall/socketfilterfw";
  let parts = await Promise.all([
    run_cmd(fw_bin, ["--getglobalstate"]),
    run_cmd(fw_bin, ["--getstealthmode"]),
    run_cmd(fw_bin, ["--listapps"]),
    run_cmd(fw_bin, ["--getallowsigned"]),
    run_cmd(fw_bin, ["--getallowsignedapp"]),
  ]);

  let state_result = parts[0];
  let stealth_result = parts[1];
  let listapps_result = parts[2];
  let allow_signed_builtin_result = parts[3];
  let allow_signed_downloaded_result = parts[4];

  let enabled = state_result.stdout.includes("enabled") || state_result.stdout.includes("State = 1") || state_result.stdout.includes("State = 2");
  let block_all = state_result.stdout.includes("State = 2");
  let stealth_enabled = stealth_result.stdout.includes("mode is on") || stealth_result.stdout.includes("enabled");

  let auto_allow_builtin = /ALLOWSIGNED\s*=\s*1/i.test(allow_signed_builtin_result.stdout) || /enabled/i.test(allow_signed_builtin_result.stdout);
  let auto_allow_downloaded = /ALLOWSIGNEDAPP\s*=\s*1/i.test(allow_signed_downloaded_result.stdout) || /enabled/i.test(allow_signed_downloaded_result.stdout);

  let app_rules = [];
  if (listapps_result.ok && listapps_result.stdout) {
    let lines = listapps_result.stdout.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      let line = lines[i].trim();
      if (!line) continue;
      if (/^The application firewall/i.test(line)) continue;
      app_rules.push(line);
    }
  }

  return {
    state: block_all ? 2 : enabled ? 1 : 0,
    stateLabel: block_all ? "block-all" : enabled ? "on" : "off",
    blockAll: block_all,
    stealthEnabled: stealth_enabled,
    autoAllowSignedBuiltIn: auto_allow_builtin,
    autoAllowSignedDownloaded: auto_allow_downloaded,
    appRules: app_rules,
    raw: {
      state: state_result.stdout || state_result.stderr,
      stealth: stealth_result.stdout || stealth_result.stderr,
      listapps: listapps_result.stdout || listapps_result.stderr,
      allowsigned: allow_signed_builtin_result.stdout || allow_signed_builtin_result.stderr,
      allowsignedapp: allow_signed_downloaded_result.stdout || allow_signed_downloaded_result.stderr,
    },
    errors: {
      listapps: listapps_result.ok ? null : (listapps_result.stderr || listapps_result.stdout || "socketfilterfw --listapps failed"),
    },
  };
}

async function check_filevault() {
  let result = await run_cmd("fdesetup", ["status"]);
  return {
    enabled: result.stdout.includes("FileVault is On"),
    raw: result.stdout || result.stderr,
    error: result.ok ? null : (result.stderr || result.stdout || "fdesetup status failed"),
  };
}

async function check_sip() {
  let result = await run_cmd("csrutil", ["status"]);
  return {
    enabled: result.stdout.includes("enabled"),
    raw: result.stdout || result.stderr,
    error: result.ok ? null : (result.stderr || result.stdout || "csrutil status failed"),
  };
}

async function check_authenticated_root() {
  let result = await run_cmd("csrutil", ["authenticated-root", "status"]);
  let raw = result.stdout || result.stderr;
  return {
    enabled: raw.includes("enabled"),
    raw,
    error: result.ok ? null : (result.stderr || result.stdout || "csrutil authenticated-root status failed"),
  };
}

async function check_gatekeeper() {
  let result = await run_cmd("spctl", ["--status"]);
  return {
    enabled: result.stdout.includes("assessments enabled"),
    raw: result.stdout || result.stderr,
    error: result.ok ? null : (result.stderr || result.stdout || "spctl --status failed"),
  };
}

function active_from_launchctl_lines(lines, label_substring) {
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i];
    if (!line.includes(label_substring)) continue;
    let pid = line.split("\t")[0];
    if (!pid) continue;
    pid = pid.trim();
    if (pid && pid !== "-" && /^\d+$/.test(pid)) return true;
  }
  return false;
}

async function check_remote_services() {
  let launchctl_out = await run_cmd("launchctl", ["list"]);
  let text = launchctl_out.stdout || "";
  let lines = text.split("\n");
  let services = {
    ssh: {
      loaded: text.includes("com.openssh.sshd"),
      active: active_from_launchctl_lines(lines, "com.openssh.sshd"),
    },
    screenSharing: {
      loaded: text.includes("com.apple.screensharing"),
      active: active_from_launchctl_lines(lines, "com.apple.screensharing"),
      note: "User-domain launchctl only; system domain verification may require sudo.",
    },
    fileSharing: {
      loaded: text.includes("com.apple.smbd"),
      active: active_from_launchctl_lines(lines, "com.apple.smbd"),
    },
    remoteAppleEvents: {
      loaded: text.includes("com.apple.AEServer"),
      active: active_from_launchctl_lines(lines, "com.apple.AEServer"),
    },
  };
  return {
    services,
    raw: text || launchctl_out.stderr,
    error: launchctl_out.ok ? null : (launchctl_out.stderr || launchctl_out.stdout || "launchctl list failed"),
  };
}

async function check_sharepoints() {
  let result = await run_cmd("sharing", ["-l"]);
  let shares = [];
  let lines = (result.stdout || "").split("\n");
  let current = null;
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i];
    let name_match = line.match(/^name:\s+(.+)/i);
    if (name_match) {
      if (current) shares.push(current);
      current = { name: name_match[1].trim() };
      continue;
    }
    if (!current) continue;
    let kv = line.match(/^(\w[\w\s]*):\s+(.+)/);
    if (!kv) continue;
    let key = kv[1].trim().toLowerCase().replace(/\s+/g, "_");
    current[key] = kv[2].trim();
  }
  if (current) shares.push(current);
  return {
    shares,
    raw: result.stdout || result.stderr,
    error: result.ok ? null : (result.stderr || result.stdout || "sharing -l failed"),
  };
}

async function check_zerotier() {
  let result = await run_cmd("zerotier-cli", ["info"]);
  if (result.code === -1) {
    return { installed: false, running: false, info: null, error: null };
  }
  if (result.ok) {
    return { installed: true, running: true, info: result.stdout, error: null };
  }
  return { installed: true, running: false, info: result.stderr || result.stdout, error: null };
}

export async function run() {
  let results = await Promise.all([
    check_firewall(),
    check_filevault(),
    check_sip(),
    check_authenticated_root(),
    check_gatekeeper(),
    check_remote_services(),
    check_sharepoints(),
    check_zerotier(),
  ]);

  let firewall = results[0];
  let fileVault = results[1];
  let sip = results[2];
  let authenticatedRoot = results[3];
  let gatekeeper = results[4];
  let remote = results[5];
  let sharepoints = results[6];
  let zerotier = results[7];

  let findings = [];

  if (firewall.state === 0) {
    findings.push({
      severity: "high",
      category: "hardening",
      item: "Firewall disabled",
      evidence: firewall.raw.state || firewall.raw,
      whyItMatters: "Without the macOS application firewall, inbound connections to listening services are allowed.",
      confidence: "high",
      recommendedNextStep: "Enable the firewall and verify stealth mode.",
    });
  }
  if (!firewall.stealthEnabled) {
    findings.push({
      severity: "medium",
      category: "hardening",
      item: "Stealth mode disabled",
      evidence: firewall.raw.stealth || "No stealth mode output",
      whyItMatters: "Stealth mode reduces host visibility to network scans.",
      confidence: "high",
      recommendedNextStep: "Enable stealth mode in socketfilterfw or System Settings.",
    });
  }
  if (!fileVault.enabled) {
    findings.push({
      severity: "high",
      category: "hardening",
      item: "FileVault disabled",
      evidence: fileVault.raw,
      whyItMatters: "Disk encryption protects data at rest if the machine is lost or stolen.",
      confidence: "high",
      recommendedNextStep: "Enable FileVault in System Settings > Privacy & Security.",
    });
  }
  if (!sip.enabled) {
    findings.push({
      severity: "critical",
      category: "hardening",
      item: "SIP disabled",
      evidence: sip.raw,
      whyItMatters: "System Integrity Protection prevents modification of protected system paths and security settings.",
      confidence: "high",
      recommendedNextStep: "Re-enable SIP from Recovery (`csrutil enable`) unless this is an intentional lab system.",
    });
  }
  if (!gatekeeper.enabled) {
    findings.push({
      severity: "high",
      category: "hardening",
      item: "Gatekeeper disabled",
      evidence: gatekeeper.raw,
      whyItMatters: "Gatekeeper provides a baseline execution control for downloaded apps.",
      confidence: "high",
      recommendedNextStep: "Re-enable Gatekeeper (`spctl --master-enable`) unless intentionally disabled for a trusted workflow.",
    });
  }

  if (firewall.autoAllowSignedBuiltIn) {
    findings.push({
      severity: "low",
      category: "hardening",
      item: "Firewall auto-allow signed built-in apps enabled",
      evidence: firewall.raw.allowsigned || "",
      whyItMatters: "Auto-allow reduces prompts but can widen inbound allowances for signed apps.",
      confidence: "high",
      recommendedNextStep: "Review if this convenience tradeoff is acceptable for the machine role.",
    });
  }
  if (firewall.autoAllowSignedDownloaded) {
    findings.push({
      severity: "medium",
      category: "hardening",
      item: "Firewall auto-allow downloaded signed apps enabled",
      evidence: firewall.raw.allowsignedapp || "",
      whyItMatters: "Downloaded signed apps may be permitted inbound without explicit review.",
      confidence: "high",
      recommendedNextStep: "Consider disabling auto-allow for downloaded signed apps and reviewing per-app firewall rules.",
    });
  }

  let remote_services = remote.services;
  let remote_keys = Object.keys(remote_services);
  for (let i = 0; i < remote_keys.length; i += 1) {
    let name = remote_keys[i];
    let state = remote_services[name];
    if (state.active) {
      findings.push({
        severity: "medium",
        category: "hardening",
        item: "Remote service active: " + name,
        evidence: JSON.stringify(state),
        whyItMatters: "Remote services expand the attack surface and should be enabled only when needed.",
        confidence: "high",
        recommendedNextStep: "Disable the service if unused or restrict network exposure.",
      });
    } else if (state.loaded) {
      findings.push({
        severity: "low",
        category: "hardening",
        item: "Remote service registered (not active): " + name,
        evidence: JSON.stringify(state),
        whyItMatters: "Registered remote services can be activated later and should still be reviewed.",
        confidence: "medium",
        recommendedNextStep: "Confirm the service is intentionally present and remains disabled when unused.",
      });
    }
  }

  if (sharepoints.shares.length > 0) {
    findings.push({
      severity: "medium",
      category: "config",
      item: "Active sharepoints configured",
      evidence: sharepoints.shares.map(function (s) { return (s.name || "unknown") + " (guest access: " + (s.guest_access || "0") + ")"; }).join("\n"),
      whyItMatters: "Sharepoints may expose local data on LAN or overlay networks when file sharing is enabled.",
      confidence: "high",
      recommendedNextStep: "Review and remove unused shares; disable guest access where present.",
    });
  }

  if (zerotier.installed) {
    findings.push({
      severity: "low",
      category: "network",
      item: "ZeroTier overlay network installed",
      evidence: "ZeroTier installed, running: " + String(zerotier.running),
      whyItMatters: "Overlay networks create alternate reachability paths that bypass normal LAN assumptions.",
      confidence: "high",
      recommendedNextStep: "Review network membership and overlay-exposed services with mac-infra-audit.",
    });
  }

  let data = {
    firewall,
    fileVault,
    sip,
    authenticatedRoot,
    gatekeeper,
    remoteServices: remote.services,
    sharepoints: sharepoints.shares,
    zerotier,
  };

  return { findings, data };
}

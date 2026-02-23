import { severity_rank } from "./utils.js";

function get_module(scan_result, name) {
  return scan_result && scan_result.modules && scan_result.modules[name] ? scan_result.modules[name] : null;
}

function get_data(scan_result, name) {
  let mod = get_module(scan_result, name);
  return mod ? mod.data || {} : {};
}

function sort_findings(findings) {
  findings.sort(function (a, b) {
    let rank_diff = severity_rank(a.severity) - severity_rank(b.severity);
    if (rank_diff !== 0) return rank_diff;
    if ((a.module || "") < (b.module || "")) return -1;
    if ((a.module || "") > (b.module || "")) return 1;
    if ((a.item || "") < (b.item || "")) return -1;
    if ((a.item || "") > (b.item || "")) return 1;
    return 0;
  });
}

export function generateFindings(scan_result) {
  let findings = [];
  let modules = scan_result && scan_result.modules ? scan_result.modules : {};
  let names = Object.keys(modules);
  for (let i = 0; i < names.length; i += 1) {
    let name = names[i];
    let list = modules[name].findings || [];
    for (let j = 0; j < list.length; j += 1) {
      findings.push(list[j]);
    }
  }
  sort_findings(findings);
  return findings;
}

function truncate(text, max) {
  let value = String(text || "");
  if (value.length <= max) return value;
  return value.slice(0, max - 3) + "...";
}

function safe_join(list, empty_label) {
  if (!list || list.length === 0) return empty_label;
  return list.join(", ");
}

function push_finding_block(lines, finding, index) {
  lines.push("### " + index + ". [" + String(finding.severity || "info").toUpperCase() + "] " + finding.item);
  lines.push("");
  lines.push("- **Severity:** " + finding.severity);
  lines.push("- **Category:** " + finding.category);
  lines.push("- **Module:** " + finding.module);
  lines.push("- **Confidence:** " + finding.confidence);
  lines.push("- **Evidence:**");
  lines.push("```");
  lines.push(String(finding.evidence || ""));
  lines.push("```");
  lines.push("- **Why it matters:** " + String(finding.whyItMatters || ""));
  lines.push("- **Recommended next step:** " + String(finding.recommendedNextStep || ""));
  lines.push("");
}

export function formatMarkdownReport(scan_result, findings) {
  let meta = scan_result.meta || {};
  let ts = meta.timestamp || new Date().toISOString();
  let lines = [];

  lines.push("# macOS Security Audit Report");
  lines.push("**Date:** " + ts + "  ");
  lines.push("**Host:** " + String(meta.hostname || "unknown") + "  ");
  lines.push("**Platform:** " + String(meta.platform || "unknown") + " / " + String(meta.arch || "unknown") + "  ");
  lines.push("**Scanner version:** " + String(meta.scannerVersion || "unknown") + "  ");
  lines.push("**Scan duration:** " + String(scan_result.elapsedSeconds || 0) + "s  ");
  lines.push("**Modules:** " + safe_join(meta.selectedModules || [], "none") + "  ");
  lines.push("");

  lines.push("## Findings (" + findings.length + " total)");
  lines.push("");
  if (findings.length === 0) {
    lines.push("No findings requiring attention.");
    lines.push("");
  }

  let by_module = new Map();
  for (let i = 0; i < findings.length; i += 1) {
    let finding = findings[i];
    let name = finding.module || "unknown";
    if (!by_module.has(name)) by_module.set(name, []);
    by_module.get(name).push(finding);
  }

  let module_order = meta.selectedModules || Object.keys(scan_result.modules || {});
  let counter = 1;
  for (let i = 0; i < module_order.length; i += 1) {
    let name = module_order[i];
    let list = by_module.get(name) || [];
    if (list.length === 0) continue;
    lines.push("### Module: `" + name + "`");
    lines.push("");
    list.sort(function (a, b) { return severity_rank(a.severity) - severity_rank(b.severity); });
    for (let j = 0; j < list.length; j += 1) {
      push_finding_block(lines, list[j], counter);
      counter += 1;
    }
  }

  let hardening = get_data(scan_result, "hardening");
  let network = get_data(scan_result, "network-listeners");
  let persistence = get_data(scan_result, "persistence");
  let processes = get_data(scan_result, "processes");
  let vpn = get_data(scan_result, "vpn-posture");
  let trust = get_data(scan_result, "trust-store");

  lines.push("## Verified Controls");
  lines.push("");
  lines.push("| Control | Status |");
  lines.push("|---|---|");
  if (hardening.firewall) lines.push("| Firewall | " + hardening.firewall.stateLabel + " |");
  if (hardening.firewall) lines.push("| Stealth Mode | " + (hardening.firewall.stealthEnabled ? "enabled" : "disabled") + " |");
  if (hardening.fileVault) lines.push("| FileVault | " + (hardening.fileVault.enabled ? "enabled" : "disabled") + " |");
  if (hardening.sip) lines.push("| SIP | " + (hardening.sip.enabled ? "enabled" : "disabled") + " |");
  if (hardening.authenticatedRoot) lines.push("| Authenticated Root | " + (hardening.authenticatedRoot.enabled ? "enabled" : "disabled / unknown") + " |");
  if (hardening.gatekeeper) lines.push("| Gatekeeper | " + (hardening.gatekeeper.enabled ? "enabled" : "disabled") + " |");
  lines.push("");

  lines.push("## Current Exposure Summary");
  lines.push("");
  if (network.summary) {
    lines.push("- **TCP listeners:** " + network.summary.tcpListenerCount + " (" + network.summary.wildcardTcpListeners + " wildcard)");
    lines.push("- **UDP listeners:** " + network.summary.udpListenerCount);
    lines.push("- **Outbound connections:** " + network.summary.outboundCount);
    lines.push("- **VPN/overlay interfaces:** " + network.summary.vpnInterfaceCount + " (" + safe_join(network.vpnInterfaces || [], "none") + ")");
    lines.push("");
  }
  if (hardening.remoteServices) {
    let active = [];
    let keys = Object.keys(hardening.remoteServices);
    for (let i = 0; i < keys.length; i += 1) {
      let key = keys[i];
      if (hardening.remoteServices[key].active) active.push(key);
    }
    lines.push("- **Remote services active:** " + safe_join(active, "none"));
    lines.push("- **Sharepoints:** " + ((hardening.sharepoints && hardening.sharepoints.length > 0) ? hardening.sharepoints.map(function (s) { return s.name; }).join(", ") : "none"));
    lines.push("");
  }

  if (network.tcpListeners && network.tcpListeners.length > 0) {
    lines.push("### TCP Listeners");
    lines.push("");
    lines.push("| Process | PID | Bind | Port | Class |");
    lines.push("|---|---|---|---|---|");
    for (let i = 0; i < network.tcpListeners.length; i += 1) {
      let item = network.tcpListeners[i];
      lines.push("| " + item.command + " | " + item.pid + " | " + item.bindAddress + " | " + item.port + " | " + item.bindClass + " |");
    }
    lines.push("");
  }

  lines.push("## Persistence Summary");
  lines.push("");
  if (persistence.launchd && persistence.launchd.summary) {
    let ls = persistence.launchd.summary;
    lines.push("- **Total launch items:** " + ls.total);
    lines.push("- **Apple:** " + ls.apple);
    lines.push("- **Known apps:** " + ls.knownApp);
    lines.push("- **Unknown (review):** " + ls.unknown);
    lines.push("- **Suspicious:** " + ls.suspicious);
    lines.push("- **Currently loaded:** " + ls.loaded);
  }
  if (persistence.loginItems) {
    lines.push("- **Login items (parsed):** " + ((persistence.loginItems.parsed || []).length));
  }
  if (persistence.cron) {
    lines.push("- **Cron entries:** " + ((((persistence.cron.userCrontab || {}).entries || []).length) + (((persistence.cron.etcCrontab || {}).entries || []).length)));
  }
  if (persistence.shellStartup && persistence.shellStartup.entries) {
    let suspicious_hits = 0;
    for (let i = 0; i < persistence.shellStartup.entries.length; i += 1) {
      suspicious_hits += (persistence.shellStartup.entries[i].suspicious || []).length;
    }
    lines.push("- **Shell startup suspicious hits:** " + suspicious_hits);
  }
  if (persistence.configurationProfiles) {
    lines.push("- **Configuration profiles:** " + ((persistence.configurationProfiles.names || []).length));
  }
  if (persistence.systemExtensions) {
    lines.push("- **System extensions:** " + ((persistence.systemExtensions.entries || []).length));
  }
  lines.push("");

  if (persistence.launchd && persistence.launchd.flagged && persistence.launchd.flagged.length > 0) {
    lines.push("### Flagged Launch Items");
    lines.push("");
    lines.push("| Label | Scope | Program | Classification | Loaded |");
    lines.push("|---|---|---|---|---|");
    for (let i = 0; i < persistence.launchd.flagged.length; i += 1) {
      let item = persistence.launchd.flagged[i];
      lines.push("| " + item.label + " | " + item.scope + " | " + truncate(item.program || "N/A", 60) + " | " + item.classification + " | " + (item.loaded ? "yes" : "no") + " |");
    }
    lines.push("");
  }

  lines.push("## Security Config Summary");
  lines.push("");
  if (hardening.firewall) lines.push("- Firewall: " + hardening.firewall.stateLabel + ", stealth: " + String(hardening.firewall.stealthEnabled));
  if (hardening.fileVault) lines.push("- FileVault: " + (hardening.fileVault.enabled ? "on" : "off"));
  if (hardening.sip) lines.push("- SIP: " + (hardening.sip.enabled ? "enabled" : "DISABLED"));
  if (hardening.authenticatedRoot) lines.push("- Authenticated Root: " + (hardening.authenticatedRoot.enabled ? "enabled" : "disabled/unknown"));
  if (hardening.gatekeeper) lines.push("- Gatekeeper: " + (hardening.gatekeeper.enabled ? "enabled" : "DISABLED"));
  if (hardening.firewall) {
    lines.push("- Firewall auto-allow signed built-in: " + String(hardening.firewall.autoAllowSignedBuiltIn));
    lines.push("- Firewall auto-allow signed downloaded: " + String(hardening.firewall.autoAllowSignedDownloaded));
    lines.push("- Firewall per-app rules listed: " + ((hardening.firewall.appRules || []).length));
  }
  if (hardening.zerotier && hardening.zerotier.installed) {
    lines.push("- ZeroTier: installed, running=" + String(hardening.zerotier.running));
  }
  lines.push("");

  lines.push("## Process Summary");
  lines.push("");
  if (processes.summary) {
    lines.push("- **Total processes:** " + processes.summary.total);
    lines.push("- **Recognized Apple:** " + processes.summary.apple);
    lines.push("- **Suspicious path:** " + processes.summary.suspiciousPath);
    lines.push("- **Flagged (inspected):** " + processes.summary.flaggedCount);
    lines.push("- **Orphan suspicious:** " + processes.summary.orphanSuspicious);
  }
  lines.push("");

  lines.push("## VPN Posture Summary");
  lines.push("");
  if (vpn.summary) {
    lines.push("- **Routing:** " + String(vpn.summary.routingLabel));
    lines.push("- **Tunneled:** " + String(vpn.summary.tunneled));
    lines.push("- **utun interfaces:** " + String(vpn.summary.utunCount));
    lines.push("- **VPN providers (process signal):** " + String(vpn.summary.providerCount));
    lines.push("- **Public IPv4:** " + String((vpn.egress || {}).ipv4 || "unavailable"));
    lines.push("- **Public IPv6:** " + String((vpn.egress || {}).ipv6 || "unavailable"));
    lines.push("- **DNS resolvers:** " + ((vpn.dns && vpn.dns.resolvers && vpn.dns.resolvers.length > 0) ? vpn.dns.resolvers.join(", ") : "none parsed"));
  }
  lines.push("");

  lines.push("## Trust Store Summary");
  lines.push("");
  if (trust.summary) {
    lines.push("- **System certs parsed:** " + trust.summary.systemCertificateCount);
    lines.push("- **User certs parsed:** " + trust.summary.userCertificateCount);
    lines.push("- **Unknown issuer certs:** " + trust.summary.unknownIssuerCount);
    lines.push("- **Admin trust overrides present:** " + String(trust.summary.adminTrustOverridesPresent));
    lines.push("- **User trust overrides present:** " + String(trust.summary.userTrustOverridesPresent));
  }
  lines.push("");

  lines.push("## Limitations");
  lines.push("");
  lines.push("This scanner provides a high-signal posture and persistence audit. It **cannot**:");
  lines.push("");
  lines.push("- Prove the system is 100% clean");
  lines.push("- Detect in-memory-only malware or kernel/firmware rootkits hidden from userland tools");
  lines.push("- Fully validate all binary integrity or supply-chain compromise");
  lines.push("- Reliably parse every macOS proprietary plist/profile/trust format without elevated access");
  lines.push("- Inspect browser extensions or per-browser security settings");
  lines.push("");

  lines.push("## Recommended Ongoing Checks");
  lines.push("");
  lines.push("1. Re-run the scanner periodically and compare against baseline");
  lines.push("2. Review new launchd items, login items, profiles, and trust store changes before accepting them");
  lines.push("3. Investigate new wildcard listeners or overlay interface changes immediately");
  lines.push("4. Verify VPN posture (routing + DNS + egress IP) before public WiFi use");
  lines.push("5. Use `mac-infra-audit` for overlay exposure and dev repo hygiene on machines with infra roles");
  lines.push("");
  lines.push("---");
  lines.push("*Generated by mac-security-audit v" + String(meta.scannerVersion || "unknown") + "*");

  return lines.join("\n");
}

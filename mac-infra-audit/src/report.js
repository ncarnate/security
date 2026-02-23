import { severity_rank } from "./utils.js";

function get_data(scanResult, name) {
  return scanResult && scanResult.modules && scanResult.modules[name] ? scanResult.modules[name].data || {} : {};
}

export function generateFindings(scanResult) {
  let findings = [];
  let modules = scanResult.modules || {};
  let names = Object.keys(modules);
  for (let i = 0; i < names.length; i += 1) {
    let list = modules[names[i]].findings || [];
    for (let j = 0; j < list.length; j += 1) findings.push(list[j]);
  }
  findings.sort(function (a, b) {
    let diff = severity_rank(a.severity) - severity_rank(b.severity);
    if (diff !== 0) return diff;
    if ((a.module || "") < (b.module || "")) return -1;
    if ((a.module || "") > (b.module || "")) return 1;
    return 0;
  });
  return findings;
}

function safe_join(values, emptyLabel) {
  return values && values.length > 0 ? values.join(", ") : emptyLabel;
}

export function formatMarkdownReport(scanResult, findings) {
  let meta = scanResult.meta || {};
  let overlay = get_data(scanResult, "overlay-networks");
  let dev = get_data(scanResult, "dev-hygiene");
  let lines = [];

  lines.push("# macOS Infrastructure Audit Report");
  lines.push("**Date:** " + (meta.timestamp || new Date().toISOString()) + "  ");
  lines.push("**Host:** " + (meta.hostname || "unknown") + "  ");
  lines.push("**Scanner version:** " + (meta.scannerVersion || "unknown") + "  ");
  lines.push("**Scan duration:** " + String(scanResult.elapsedSeconds || 0) + "s  ");
  lines.push("");

  lines.push("## Findings (" + findings.length + " total)");
  lines.push("");
  if (findings.length === 0) {
    lines.push("No findings requiring attention.");
    lines.push("");
  }

  for (let i = 0; i < findings.length; i += 1) {
    let f = findings[i];
    lines.push("### " + (i + 1) + ". [" + f.severity.toUpperCase() + "] " + f.item);
    lines.push("");
    lines.push("- **Severity:** " + f.severity);
    lines.push("- **Category:** " + f.category);
    lines.push("- **Module:** " + f.module);
    lines.push("- **Confidence:** " + f.confidence);
    lines.push("- **Evidence:**");
    lines.push("```");
    lines.push(String(f.evidence || ""));
    lines.push("```");
    lines.push("- **Why it matters:** " + String(f.whyItMatters || ""));
    lines.push("- **Recommended next step:** " + String(f.recommendedNextStep || ""));
    lines.push("");
  }

  lines.push("## Overlay Network Summary");
  lines.push("");
  lines.push("- **Overlay IPs:** " + safe_join(overlay.overlayIps || [], "none"));
  lines.push("- **ZeroTier networks joined:** " + safe_join(((overlay.networkMembership || {}).joined) || [], "none"));
  lines.push("- **Unexpected networks:** " + safe_join(((overlay.networkMembership || {}).unexpected) || [], "none"));
  lines.push("- **Wildcard TCP listeners:** " + String(((overlay.wildcardTcpListeners || []).length)));
  lines.push("- **Reachable overlay services:** " + String(((overlay.reachableOverlayPorts || []).length)));
  lines.push("- **Probes skipped:** " + String(((overlay.summary || {}).probesSkipped || false)));
  lines.push("");

  if ((overlay.reachableOverlayPorts || []).length > 0) {
    lines.push("### Reachable Overlay Services");
    lines.push("");
    lines.push("| IP | Port | Process | PID |");
    lines.push("|---|---|---|---|");
    for (let i = 0; i < overlay.reachableOverlayPorts.length; i += 1) {
      let item = overlay.reachableOverlayPorts[i];
      lines.push("| " + item.ip + " | " + item.port + " | " + item.command + " | " + item.pid + " |");
    }
    lines.push("");
  }

  lines.push("## Dev Hygiene Summary");
  lines.push("");
  if (dev.summary) {
    lines.push("- **Wildcard binds found:** " + dev.summary.wildcardBindCount);
    lines.push("- **Runtime wildcard binds:** " + dev.summary.runtimeWildcardBindCount);
    lines.push("- **.env files found:** " + dev.summary.envFileCount);
    lines.push("- **.env files with secrets:** " + dev.summary.envFilesWithSecrets);
    lines.push("- **Unignored secret .env files:** " + dev.summary.unignoredSecretEnvFiles);
    lines.push("- **Shell config risks:** " + dev.summary.shellConfigRiskCount);
  }
  lines.push("");

  if ((dev.wildcardBinds || []).length > 0) {
    lines.push("### Wildcard Bind Hits");
    lines.push("");
    lines.push("| Severity | File | Line | Snippet |");
    lines.push("|---|---|---|---|");
    for (let i = 0; i < dev.wildcardBinds.length; i += 1) {
      let hit = dev.wildcardBinds[i];
      let file = hit.file.length > 90 ? "..." + hit.file.slice(-87) : hit.file;
      let snippet = (hit.snippet || "").replace(/\|/g, "\\|").slice(0, 80);
      lines.push("| " + hit.severity + " | " + file + " | " + hit.line + " | " + snippet + " |");
    }
    lines.push("");
  }

  lines.push("## Limitations");
  lines.push("");
  lines.push("- Overlay reachability probes are skipped unless `--allow-overlay-probes` is provided");
  lines.push("- `.gitignore` coverage checks use simple pattern matching (not full gitignore semantics)");
  lines.push("- Code scanning is text-based and cannot prove runtime bind behavior without executing services");
  lines.push("");

  lines.push("## Recommended Next Steps");
  lines.push("");
  lines.push("1. Fix runtime wildcard binds (`0.0.0.0`) by defaulting to `127.0.0.1`");
  lines.push("2. Add explicit overlay port allowlists and deny critical system/control ports");
  lines.push("3. Ensure secret `.env` files are ignored and rotate exposed credentials if needed");
  lines.push("4. Re-run after changes and compare baselines for new exposure");
  lines.push("");

  return lines.join("\n");
}

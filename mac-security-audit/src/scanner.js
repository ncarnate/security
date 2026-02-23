import { hostname } from "os";
import * as persistence_module from "./modules/persistence.js";
import * as processes_module from "./modules/processes.js";
import * as hardening_module from "./modules/hardening.js";
import * as network_listeners_module from "./modules/network-listeners.js";
import * as vpn_posture_module from "./modules/vpn-posture.js";
import * as trust_store_module from "./modules/trust-store.js";

const MODULES = {
  persistence: { label: "Persistence", impl: persistence_module },
  processes: { label: "Processes", impl: processes_module },
  hardening: { label: "Hardening", impl: hardening_module },
  "network-listeners": { label: "Network Listeners", impl: network_listeners_module },
  "vpn-posture": { label: "VPN Posture", impl: vpn_posture_module },
  "trust-store": { label: "Trust Store", impl: trust_store_module },
};

export function list_module_names() {
  return Object.keys(MODULES);
}

export function normalize_module_selection(input) {
  if (!input || input.length === 0) return list_module_names();
  let selected = [];
  let seen = new Set();
  for (let i = 0; i < input.length; i += 1) {
    let name = input[i];
    if (!MODULES[name]) {
      throw new Error("Unknown module: " + name + " (available: " + list_module_names().join(", ") + ")");
    }
    if (seen.has(name)) continue;
    seen.add(name);
    selected.push(name);
  }
  return selected;
}

export async function runScan(options) {
  let opts = options || {};
  let selected = normalize_module_selection(opts.modules || []);
  let start_time = Date.now();

  let meta = {
    hostname: hostname(),
    platform: process.platform,
    arch: process.arch,
    timestamp: new Date().toISOString(),
    scannerVersion: "1.0.0",
    scannerName: "mac-security-audit",
    phase: "refactor",
    selectedModules: selected,
  };

  console.log("[scan] Starting mac-security-audit scan...");

  let modules = {};
  for (let i = 0; i < selected.length; i += 1) {
    let name = selected[i];
    let entry = MODULES[name];
    console.log("[scan] Running " + name + "...");
    let started = Date.now();
    let result = await entry.impl.run(opts);
    let findings = [];
    let source_findings = (result && result.findings) || [];
    for (let j = 0; j < source_findings.length; j += 1) {
      let finding = source_findings[j];
      findings.push({
        module: name,
        severity: finding.severity,
        category: finding.category,
        evidence: finding.evidence,
        item: finding.item,
        whyItMatters: finding.whyItMatters,
        confidence: finding.confidence,
        recommendedNextStep: finding.recommendedNextStep,
      });
    }

    modules[name] = {
      findings,
      data: (result && result.data) || {},
      elapsedMs: Date.now() - started,
      label: entry.label,
    };
  }

  let elapsed_seconds = Number(((Date.now() - start_time) / 1000).toFixed(1));
  console.log("[scan] Scan complete in " + elapsed_seconds + "s");

  return {
    meta,
    modules,
    elapsedSeconds: elapsed_seconds,
  };
}

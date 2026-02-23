import { hostname } from "os";
import * as overlay_networks_module from "./modules/overlay-networks.js";
import * as dev_hygiene_module from "./modules/dev-hygiene.js";

const MODULES = {
  "overlay-networks": { label: "Overlay Networks", impl: overlay_networks_module },
  "dev-hygiene": { label: "Dev Hygiene", impl: dev_hygiene_module }
};

export function list_module_names() {
  return Object.keys(MODULES);
}

export function normalize_module_selection(input) {
  if (!input || input.length === 0) return list_module_names();
  let seen = new Set();
  let out = [];
  for (let i = 0; i < input.length; i += 1) {
    let name = input[i];
    if (!MODULES[name]) {
      throw new Error("Unknown module: " + name + " (available: " + list_module_names().join(", ") + ")");
    }
    if (seen.has(name)) continue;
    seen.add(name);
    out.push(name);
  }
  return out;
}

export async function runScan(options) {
  let opts = options || {};
  let selected = normalize_module_selection(opts.modules || []);
  let started = Date.now();

  let meta = {
    hostname: hostname(),
    platform: process.platform,
    arch: process.arch,
    timestamp: new Date().toISOString(),
    scannerName: "mac-infra-audit",
    scannerVersion: "1.0.0",
    selectedModules: selected
  };

  console.log("[scan] Starting mac-infra-audit scan...");

  let modules = {};
  for (let i = 0; i < selected.length; i += 1) {
    let name = selected[i];
    console.log("[scan] Running " + name + "...");
    let module_started = Date.now();
    let result = await MODULES[name].impl.run(opts);
    let findings = [];
    let source = (result && result.findings) || [];
    for (let j = 0; j < source.length; j += 1) {
      let finding = source[j];
      findings.push({ ...finding, module: name });
    }
    modules[name] = {
      label: MODULES[name].label,
      findings,
      data: (result && result.data) || {},
      elapsedMs: Date.now() - module_started
    };
  }

  let elapsedSeconds = Number(((Date.now() - started) / 1000).toFixed(1));
  console.log("[scan] Scan complete in " + elapsedSeconds + "s");

  return { meta, modules, elapsedSeconds };
}

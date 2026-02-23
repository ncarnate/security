import { mkdir, writeFile } from "fs/promises";
import { join } from "path";
import { pathToFileURL } from "url";
import { runScan, list_module_names } from "./scanner.js";
import { saveBaseline, loadBaseline, compareBaselines } from "./baseline.js";
import { generateFindings, formatMarkdownReport } from "./report.js";

const ROOT = join(import.meta.dir, "..");
const WORKSPACE_ROOT = join(ROOT, "..");
const REPORTS_DIR = join(ROOT, "reports");
const BASELINES_DIR = join(ROOT, "baselines");

function today() {
  return new Date().toISOString().split("T")[0].replace(/-/g, "");
}

async function ensure_dirs() {
  await mkdir(REPORTS_DIR, { recursive: true });
  await mkdir(BASELINES_DIR, { recursive: true });
}

function get_flag_value(args, flag) {
  let idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return null;
  return args[idx + 1];
}

function parse_modules(args) {
  let raw = get_flag_value(args, "--modules");
  if (!raw) return [];
  return raw.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
}

function parse_paths(args) {
  let raw = get_flag_value(args, "--paths");
  if (!raw) return [];
  return raw.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
}

function has_flag(args, flag) {
  return args.indexOf(flag) !== -1;
}

async function load_config() {
  let candidates = [];
  if (process.env.SECURITY_MACHINE_CONFIG) {
    candidates.push(process.env.SECURITY_MACHINE_CONFIG);
  }
  candidates.push(join(WORKSPACE_ROOT, "private", "machine-config.js"));
  candidates.push(join(WORKSPACE_ROOT, "machine-config.js"));
  candidates.push(join(ROOT, "config.js"));

  for (let i = 0; i < candidates.length; i += 1) {
    let config_path = candidates[i];
    try {
      let mod = await import(pathToFileURL(config_path).href + "?t=" + Date.now());
      let raw = mod.default || {};
      if (raw.mac_infra_audit && typeof raw.mac_infra_audit === "object") {
        return raw.mac_infra_audit;
      }
      if (raw.macInfraAudit && typeof raw.macInfraAudit === "object") {
        return raw.macInfraAudit;
      }
      return raw;
    } catch (error) {
      let msg = error && error.message ? error.message : String(error);
      if (msg.includes("Cannot find module") || msg.includes("ENOENT")) {
        continue;
      }
      throw error;
    }
  }
  return {};
}

async function build_scan_options(args) {
  let config = await load_config();
  return {
    modules: parse_modules(args),
    config,
    overridePaths: parse_paths(args),
    allowOverlayProbes: has_flag(args, "--allow-overlay-probes")
  };
}

async function cmd_scan(args) {
  await ensure_dirs();
  let scan_opts = await build_scan_options(args);
  let result = await runScan(scan_opts);
  let findings = generateFindings(result);
  let markdown = formatMarkdownReport(result, findings);

  let json_path = join(REPORTS_DIR, "scan_" + today() + ".json");
  let md_path = join(REPORTS_DIR, "AUDIT_" + today() + "_mac-infra-audit.md");
  await writeFile(json_path, JSON.stringify(result, null, 2));
  await writeFile(md_path, markdown);
  console.log("[output] Raw JSON saved: " + json_path);
  console.log("[output] Markdown report saved: " + md_path);

  let existing = await loadBaseline("latest");
  if (!existing) {
    let path = await saveBaseline(result);
    console.log("[output] Initial baseline saved: " + path);
  } else {
    let path = await saveBaseline(result, "scan_" + today());
    console.log("[output] Scan snapshot saved: " + path);
    let diffs = compareBaselines(existing, result);
    if (diffs.length === 0) {
      console.log("[baseline] No changes since last baseline.");
    } else {
      console.log("[baseline] " + diffs.length + " change(s) since last baseline:");
      for (let i = 0; i < diffs.length; i += 1) {
        console.log("  [" + diffs[i].severity + "] " + diffs[i].type + ": " + diffs[i].detail);
      }
    }
  }
}

async function cmd_baseline_save(args) {
  await ensure_dirs();
  let result = await runScan(await build_scan_options(args));
  let path = await saveBaseline(result);
  console.log("[baseline] Baseline saved: " + path);
}

async function cmd_baseline_compare(args) {
  await ensure_dirs();
  let previous = await loadBaseline("latest");
  if (!previous) {
    console.error("[baseline] No existing baseline found. Run 'baseline save' first.");
    process.exit(1);
  }
  let current = await runScan(await build_scan_options(args));
  let diffs = compareBaselines(previous, current);
  if (diffs.length === 0) {
    console.log("[baseline] No changes detected.");
    return;
  }
  console.log("[baseline] " + diffs.length + " change(s) detected:");
  for (let i = 0; i < diffs.length; i += 1) {
    console.log("  [" + diffs[i].severity + "] " + diffs[i].type + ": " + diffs[i].detail);
  }
}

async function cmd_report(args) {
  await ensure_dirs();
  let format = get_flag_value(args, "--format") || "markdown";
  let result = await runScan(await build_scan_options(args));
  let findings = generateFindings(result);
  if (format === "json") {
    let path = join(REPORTS_DIR, "report_" + today() + ".json");
    await writeFile(path, JSON.stringify({ meta: result.meta, findings }, null, 2));
    console.log("[output] JSON report: " + path);
    return;
  }
  let path = join(REPORTS_DIR, "AUDIT_" + today() + "_mac-infra-audit.md");
  await writeFile(path, formatMarkdownReport(result, findings));
  console.log("[output] Markdown report: " + path);
}

function usage() {
  console.log("mac-infra-audit — Infrastructure-specific scanner");
  console.log("");
  console.log("Commands:");
  console.log("  scan [--modules a,b] [--paths p1,p2] [--allow-overlay-probes]");
  console.log("  baseline save [same flags]");
  console.log("  baseline compare [same flags]");
  console.log("  report [--format markdown|json] [same flags]");
  console.log("");
  console.log("Modules: " + list_module_names().join(", "));
}

let args = process.argv.slice(2);
let command = args[0];
let subcommand = args[1];

try {
  if (command === "scan") {
    await cmd_scan(args.slice(1));
  } else if (command === "baseline") {
    if (subcommand === "save") {
      await cmd_baseline_save(args.slice(2));
    } else if (subcommand === "compare") {
      await cmd_baseline_compare(args.slice(2));
    } else {
      usage();
      process.exit(1);
    }
  } else if (command === "report") {
    await cmd_report(args.slice(1));
  } else {
    usage();
  }
} catch (error) {
  console.error("[error]", error && error.message ? error.message : error);
  if (process.env.DEBUG && error && error.stack) console.error(error.stack);
  process.exit(1);
}

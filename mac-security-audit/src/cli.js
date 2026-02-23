import { mkdir, writeFile } from "fs/promises";
import { join } from "path";
import { runScan, list_module_names } from "./scanner.js";
import { saveBaseline, loadBaseline, compareBaselines } from "./baseline.js";
import { generateFindings, formatMarkdownReport } from "./report.js";

const ROOT = join(import.meta.dir, "..");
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
  if (idx === -1) return null;
  if (idx + 1 >= args.length) return null;
  return args[idx + 1];
}

function parse_modules_flag(args) {
  let value = get_flag_value(args, "--modules");
  if (!value) return [];
  let parts = value.split(",");
  let out = [];
  for (let i = 0; i < parts.length; i += 1) {
    let name = parts[i].trim();
    if (!name) continue;
    out.push(name);
  }
  return out;
}

async function build_scan_result(args) {
  let modules = parse_modules_flag(args);
  return runScan({ modules });
}

async function cmd_scan(args) {
  await ensure_dirs();
  let result = await build_scan_result(args);
  let findings = generateFindings(result);
  let markdown = formatMarkdownReport(result, findings);

  let json_path = join(REPORTS_DIR, "scan_" + today() + ".json");
  await writeFile(json_path, JSON.stringify(result, null, 2));
  console.log("[output] Raw JSON saved: " + json_path);

  let md_path = join(REPORTS_DIR, "AUDIT_" + today() + "_mac-security-audit.md");
  await writeFile(md_path, markdown);
  console.log("[output] Markdown report saved: " + md_path);

  let existing = await loadBaseline("latest");
  if (!existing) {
    let baseline_path = await saveBaseline(result);
    console.log("[output] Initial baseline saved: " + baseline_path);
  } else {
    let snapshot_name = "scan_" + today();
    let baseline_path = await saveBaseline(result, snapshot_name);
    console.log("[output] Scan snapshot saved: " + baseline_path);
    let diffs = compareBaselines(existing, result);
    if (diffs.length === 0) {
      console.log("[baseline] No changes since last baseline.");
    } else {
      console.log("[baseline] " + diffs.length + " change(s) since last baseline:");
      for (let i = 0; i < diffs.length; i += 1) {
        let diff = diffs[i];
        console.log("  [" + diff.severity + "] " + diff.type + ": " + diff.detail);
      }
    }
  }
}

async function cmd_baseline_save(args) {
  await ensure_dirs();
  let result = await build_scan_result(args);
  let baseline_path = await saveBaseline(result);
  console.log("[baseline] Baseline saved: " + baseline_path);
}

async function cmd_baseline_compare(args) {
  await ensure_dirs();
  let previous = await loadBaseline("latest");
  if (!previous) {
    console.error("[baseline] No existing baseline found. Run 'baseline save' first.");
    process.exit(1);
  }
  let current = await build_scan_result(args);
  let diffs = compareBaselines(previous, current);
  if (diffs.length === 0) {
    console.log("[baseline] No changes detected.");
    return;
  }
  console.log("[baseline] " + diffs.length + " change(s) detected:");
  for (let i = 0; i < diffs.length; i += 1) {
    let diff = diffs[i];
    console.log("  [" + diff.severity + "] " + diff.type + ": " + diff.detail);
  }
}

async function cmd_report(args) {
  await ensure_dirs();
  let format = get_flag_value(args, "--format") || "markdown";
  let result = await build_scan_result(args);
  let findings = generateFindings(result);

  if (format === "json") {
    let path = join(REPORTS_DIR, "report_" + today() + ".json");
    await writeFile(path, JSON.stringify({ meta: result.meta, findings }, null, 2));
    console.log("[output] JSON report: " + path);
    return;
  }

  let markdown = formatMarkdownReport(result, findings);
  let path = join(REPORTS_DIR, "AUDIT_" + today() + "_mac-security-audit.md");
  await writeFile(path, markdown);
  console.log("[output] Markdown report: " + path);
}

function print_usage() {
  console.log("mac-security-audit — Generic macOS security scanner");
  console.log("");
  console.log("Commands:");
  console.log("  scan [--modules a,b]           Run full scan, save JSON + markdown + baseline snapshot");
  console.log("  baseline save [--modules a,b]  Save current state as baseline");
  console.log("  baseline compare [--modules a,b] Compare current state against saved baseline");
  console.log("  report [--format X] [--modules a,b] Generate report (markdown or json)");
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
      print_usage();
      process.exit(1);
    }
  } else if (command === "report") {
    await cmd_report(args.slice(1));
  } else {
    print_usage();
  }
} catch (error) {
  console.error("[error]", error && error.message ? error.message : error);
  if (process.env.DEBUG && error && error.stack) console.error(error.stack);
  process.exit(1);
}

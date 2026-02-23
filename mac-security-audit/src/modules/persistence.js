import { readdir } from "fs/promises";
import { join } from "path";
import { createHash } from "crypto";
import { classify_launchd_label, is_suspicious_path, is_known_apple_system_extension } from "../allowlist.js";
import { run_cmd, read_text_if_exists, list_dir_safe } from "../utils.js";

function sha256(text) {
  return createHash("sha256").update(text).digest("hex");
}

async function plist_to_json(path) {
  let result = await run_cmd("plutil", ["-convert", "json", "-o", "-", path]);
  if (!result.ok || !result.stdout) return null;
  try {
    return JSON.parse(result.stdout);
  } catch {
    return null;
  }
}

async function scan_launchd_dir(dir_path) {
  let entries = [];
  let files;
  try {
    files = await readdir(dir_path);
  } catch {
    return entries;
  }

  for (let i = 0; i < files.length; i += 1) {
    let file = files[i];
    if (!file.endsWith(".plist")) continue;
    let full_path = join(dir_path, file);
    let plist = await plist_to_json(full_path);
    let label = (plist && plist.Label) || file.replace(/\.plist$/, "");
    let program = (plist && plist.Program) || (plist && plist.ProgramArguments && plist.ProgramArguments[0]) || null;
    let program_args = (plist && plist.ProgramArguments) || [];
    let run_at_load = (plist && plist.RunAtLoad) || false;
    let keep_alive = (plist && plist.KeepAlive) || false;
    let classification = classify_launchd_label(label);
    let suspicious_target = is_suspicious_path(program);

    entries.push({
      file: full_path,
      label,
      program,
      programArgs: program_args,
      runAtLoad: run_at_load,
      keepAlive: keep_alive,
      classification,
      suspiciousTarget: suspicious_target,
      watchPaths: (plist && plist.WatchPaths) || null,
      startInterval: (plist && plist.StartInterval) || null,
    });
  }

  return entries;
}

async function get_launchctl_loaded_state() {
  let result = await run_cmd("launchctl", ["list"]);
  let loaded = new Map();
  let text = result.stdout || "";
  let lines = text.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i];
    let parts = line.split("\t");
    if (parts.length < 3) continue;
    let pid = parts[0].trim();
    let last_exit = parts[1].trim();
    let label = parts[2].trim();
    if (!label || label === "Label") continue;
    loaded.set(label, {
      pid: pid === "-" ? null : pid,
      lastExit: last_exit,
      domain: "user",
    });
  }
  return {
    loaded,
    error: result.ok ? null : (result.stderr || result.stdout || "launchctl list failed"),
  };
}

async function collect_launchd() {
  let home = process.env.HOME || "";
  let dirs = [
    { path: home + "/Library/LaunchAgents", scope: "user-agent" },
    { path: "/Library/LaunchAgents", scope: "system-agent" },
    { path: "/Library/LaunchDaemons", scope: "system-daemon" },
  ];

  let results = [];
  for (let i = 0; i < dirs.length; i += 1) {
    let dir = dirs[i];
    let items = await scan_launchd_dir(dir.path);
    for (let j = 0; j < items.length; j += 1) {
      items[j].scope = dir.scope;
      results.push(items[j]);
    }
  }

  let state_result = await get_launchctl_loaded_state();
  let loaded_state = state_result.loaded;
  for (let i = 0; i < results.length; i += 1) {
    let entry = results[i];
    let state = loaded_state.get(entry.label);
    if (state) {
      entry.loaded = true;
      entry.pid = state.pid;
      entry.lastExit = state.lastExit;
    } else {
      entry.loaded = false;
    }
  }

  let flagged = [];
  for (let i = 0; i < results.length; i += 1) {
    let entry = results[i];
    if (entry.classification === "unknown" || entry.classification === "suspicious" || entry.suspiciousTarget) {
      flagged.push(entry);
    }
  }

  return {
    entries: results,
    flagged,
    summary: {
      total: results.length,
      apple: results.filter(function (e) { return e.classification === "apple"; }).length,
      knownApp: results.filter(function (e) { return e.classification === "known-app"; }).length,
      unknown: results.filter(function (e) { return e.classification === "unknown"; }).length,
      suspicious: results.filter(function (e) { return e.classification === "suspicious"; }).length,
      loaded: results.filter(function (e) { return e.loaded; }).length,
    },
    errors: {
      launchctl: state_result.error,
    },
  };
}

async function collect_login_items() {
  let home = process.env.HOME || "";
  let btm_path = join(home, "Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm");
  let btm_json = await plist_to_json(btm_path);
  let sfl_result = await run_cmd("sfltool", ["dumpbtm"]);

  let items = [];
  if (btm_json) {
    let text = JSON.stringify(btm_json);
    let label_matches = text.match(/com\.[A-Za-z0-9_.-]+/g) || [];
    let seen = new Set();
    for (let i = 0; i < label_matches.length; i += 1) {
      let label = label_matches[i];
      if (seen.has(label)) continue;
      seen.add(label);
      items.push({ source: "backgrounditems.btm", label });
    }
  }

  if (sfl_result.ok && sfl_result.stdout) {
    let lines = sfl_result.stdout.split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      let line = lines[i].trim();
      if (!line) continue;
      if (!/bundle|identifier|name/i.test(line)) continue;
      items.push({ source: "sfltool", raw: line });
    }
  }

  return {
    path: btm_path,
    parsed: items,
    rawAvailable: Boolean(btm_json),
    sfltoolAvailable: sfl_result.code !== -1,
    errors: {
      btm: btm_json ? null : "Could not parse backgrounditems.btm (may be unreadable or unsupported format)",
      sfltool: sfl_result.ok || sfl_result.code === -1 ? null : (sfl_result.stderr || sfl_result.stdout || "sfltool dumpbtm failed"),
    },
  };
}

async function collect_cron_jobs() {
  let user_crontab = await run_cmd("crontab", ["-l"]);
  let etc_crontab = await read_text_if_exists("/etc/crontab");
  let at_tabs = [];
  let at_dir = "/var/at/tabs";
  let files = await list_dir_safe(at_dir);
  for (let i = 0; i < files.length; i += 1) {
    let name = files[i];
    let full = join(at_dir, name);
    let content = await read_text_if_exists(full);
    at_tabs.push({ file: full, readable: content !== null, lineCount: content ? content.split("\n").length : 0 });
  }

  function active_lines(text) {
    if (!text) return [];
    let lines = text.split("\n");
    let out = [];
    for (let i = 0; i < lines.length; i += 1) {
      let line = lines[i].trim();
      if (!line) continue;
      if (line.startsWith("#")) continue;
      out.push(line);
    }
    return out;
  }

  return {
    userCrontab: {
      readable: user_crontab.ok || (user_crontab.stderr || "").includes("no crontab"),
      raw: user_crontab.stdout || user_crontab.stderr || "",
      entries: active_lines(user_crontab.stdout),
      error: user_crontab.ok ? null : (user_crontab.stderr && !user_crontab.stderr.includes("no crontab") ? user_crontab.stderr : null),
    },
    etcCrontab: {
      readable: etc_crontab !== null,
      entries: active_lines(etc_crontab || ""),
      sha256: etc_crontab !== null ? sha256(etc_crontab) : null,
    },
    atTabs: at_tabs,
  };
}

async function collect_periodic_scripts() {
  let dirs = [
    "/etc/periodic/daily",
    "/etc/periodic/weekly",
    "/etc/periodic/monthly",
    "/usr/local/etc/periodic",
  ];

  let entries = [];
  for (let i = 0; i < dirs.length; i += 1) {
    let dir = dirs[i];
    let files = await list_dir_safe(dir);
    for (let j = 0; j < files.length; j += 1) {
      let file = files[j];
      let non_apple = dir.startsWith("/usr/local/") || /^local-/.test(file) || /^99/.test(file);
      entries.push({ dir, file, nonAppleLikely: non_apple });
    }
  }

  return {
    entries,
    suspicious: entries.filter(function (item) { return item.nonAppleLikely; }),
  };
}

function shell_suspicious_patterns() {
  return [
    { name: "curl_pipe_shell", re: /curl[^\n|]*\|\s*(sh|bash|zsh)\b/i },
    { name: "wget_pipe_shell", re: /wget[^\n|]*\|\s*(sh|bash|zsh)\b/i },
    { name: "dyld_insert", re: /DYLD_INSERT_LIBRARIES\s*=/ },
    { name: "dyld_framework", re: /DYLD_FRAMEWORK_PATH\s*=/ },
    { name: "base64_decode_exec", re: /base64\s+(-d|--decode).*(\||\$\()/i },
    { name: "eval_command_substitution", re: /eval\s+[`$][(]?/i },
  ];
}

async function collect_shell_startup() {
  let home = process.env.HOME || "";
  let files = [
    join(home, ".zshrc"),
    join(home, ".zprofile"),
    join(home, ".bashrc"),
    join(home, ".bash_profile"),
    "/etc/zshrc",
    "/etc/zprofile",
    "/etc/profile",
  ];
  let patterns = shell_suspicious_patterns();
  let entries = [];

  for (let i = 0; i < files.length; i += 1) {
    let file = files[i];
    let content = await read_text_if_exists(file);
    if (content === null) {
      entries.push({ file, readable: false, exists: false, sha256: null, suspicious: [] });
      continue;
    }

    let suspicious = [];
    let lines = content.split("\n");
    for (let line_index = 0; line_index < lines.length; line_index += 1) {
      let line = lines[line_index];
      let trimmed = line.trim();
      if (!trimmed) continue;
      for (let p = 0; p < patterns.length; p += 1) {
        let pat = patterns[p];
        if (!pat.re.test(line)) continue;
        suspicious.push({ pattern: pat.name, line: line_index + 1, snippet: trimmed.slice(0, 200) });
      }
    }

    entries.push({
      file,
      readable: true,
      exists: true,
      sha256: sha256(content),
      suspicious,
    });
  }

  return { entries };
}

function parse_profile_names(raw) {
  let names = [];
  let matches = raw.match(/<key>PayloadDisplayName<\/key>\s*<string>([^<]+)<\/string>/g) || [];
  for (let i = 0; i < matches.length; i += 1) {
    let m = matches[i].match(/<string>([^<]+)<\/string>/);
    if (m && m[1]) names.push(m[1]);
  }
  let id_matches = raw.match(/<key>PayloadIdentifier<\/key>\s*<string>([^<]+)<\/string>/g) || [];
  for (let j = 0; j < id_matches.length; j += 1) {
    let n = id_matches[j].match(/<string>([^<]+)<\/string>/);
    if (n && n[1]) names.push(n[1]);
  }
  let uniq = [];
  let seen = new Set();
  for (let k = 0; k < names.length; k += 1) {
    if (seen.has(names[k])) continue;
    seen.add(names[k]);
    uniq.push(names[k]);
  }
  return uniq;
}

async function collect_profiles() {
  let result = await run_cmd("profiles", ["show", "-output", "stdout-xml"]);
  if (!result.ok || !result.stdout) {
    result = await run_cmd("profiles", ["list", "-output", "stdout-xml"]);
  }

  let raw = result.stdout || result.stderr || "";
  let names = parse_profile_names(result.stdout || "");
  let flagged = [];
  let lower = raw.toLowerCase();
  let has_network_keywords = lower.includes("vpn") || lower.includes("proxy") || lower.includes("dns") || lower.includes("payloadtype");
  let has_cert_keywords = lower.includes("certificate") || lower.includes("trust") || lower.includes("payloadcontent");

  for (let i = 0; i < names.length; i += 1) {
    let name = names[i];
    let non_apple = !name.toLowerCase().includes("apple");
    if (!non_apple) continue;
    flagged.push({
      name,
      nonApple: true,
      modifiesNetworkLikely: has_network_keywords,
      modifiesTrustLikely: has_cert_keywords,
    });
  }

  return {
    readable: result.ok,
    names,
    flagged,
    rawPreview: raw.slice(0, 2000),
    error: result.ok ? null : (result.stderr || result.stdout || "profiles command failed"),
  };
}

async function collect_system_extensions() {
  let result = await run_cmd("systemextensionsctl", ["list"]);
  let lines = (result.stdout || "").split("\n");
  let entries = [];
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i].trim();
    if (!line) continue;
    if (/^\*/.test(line)) continue;
    if (/^---/.test(line)) continue;
    if (/^enabled\s+active/i.test(line)) continue;

    let match = line.match(/\*?\s*([^\s]+)\s+([^\s]+)\s+\(([^)]+)\)/);
    if (match) {
      let team = match[1];
      let identifier = match[2];
      let version = match[3];
      entries.push({
        team,
        identifier,
        version,
        isApple: is_known_apple_system_extension(identifier),
        raw: line,
      });
    }
  }

  let flagged = entries.filter(function (entry) { return !entry.isApple; });
  return {
    entries,
    flagged,
    error: result.ok ? null : (result.stderr || result.stdout || "systemextensionsctl list failed"),
    raw: result.stdout || result.stderr,
  };
}

async function collect_authorization_plugins() {
  let dir = "/Library/Security/SecurityAgentPlugins";
  let files = await list_dir_safe(dir);
  let entries = [];
  for (let i = 0; i < files.length; i += 1) {
    let file = files[i];
    let is_apple = file.startsWith("Apple") || file.startsWith("apple") || file.startsWith("builtin");
    entries.push({ file, path: join(dir, file), isAppleLikely: is_apple });
  }
  let flagged = entries.filter(function (entry) { return !entry.isAppleLikely; });
  return { dir, entries, flagged };
}

export async function run() {
  let parts = await Promise.all([
    collect_launchd(),
    collect_login_items(),
    collect_cron_jobs(),
    collect_periodic_scripts(),
    collect_shell_startup(),
    collect_profiles(),
    collect_system_extensions(),
    collect_authorization_plugins(),
  ]);

  let launchd = parts[0];
  let loginItems = parts[1];
  let cron = parts[2];
  let periodic = parts[3];
  let shellStartup = parts[4];
  let profiles = parts[5];
  let systemExtensions = parts[6];
  let authorizationPlugins = parts[7];

  let findings = [];

  for (let i = 0; i < launchd.flagged.length; i += 1) {
    let entry = launchd.flagged[i];
    let suspicious = entry.classification === "suspicious" || entry.suspiciousTarget;
    findings.push({
      severity: suspicious ? "high" : "medium",
      category: "persistence",
      item: (suspicious ? "Suspicious" : "Unknown") + " launch item: " + entry.label,
      evidence: "Label: " + entry.label + "\nFile: " + entry.file + "\nProgram: " + String(entry.program || "N/A") + "\nRunAtLoad: " + String(entry.runAtLoad) + "\nLoaded: " + String(entry.loaded),
      whyItMatters: "Launch agents and daemons provide persistence across logins and reboots.",
      confidence: suspicious ? "medium" : "low",
      recommendedNextStep: "Inspect the plist and target binary, then verify code signature and software provenance.",
    });
  }

  let shell_entries = shellStartup.entries;
  for (let i = 0; i < shell_entries.length; i += 1) {
    let file = shell_entries[i];
    for (let j = 0; j < file.suspicious.length; j += 1) {
      let hit = file.suspicious[j];
      findings.push({
        severity: hit.pattern.startsWith("dyld") ? "high" : "medium",
        category: "persistence",
        item: "Suspicious shell startup content in " + file.file,
        evidence: "Line " + hit.line + " [" + hit.pattern + "]: " + hit.snippet,
        whyItMatters: "Shell startup files can inject commands or environment variables into interactive and automated sessions.",
        confidence: "medium",
        recommendedNextStep: "Review the line, confirm intent, and remove or isolate it if unexpected.",
      });
    }
  }

  if (cron.userCrontab.entries.length > 0) {
    findings.push({
      severity: "medium",
      category: "persistence",
      item: "User crontab entries present",
      evidence: cron.userCrontab.entries.join("\n"),
      whyItMatters: "Cron jobs provide scheduled persistence and can run hidden background tasks.",
      confidence: "high",
      recommendedNextStep: "Review each job and remove or document unexpected entries.",
    });
  }
  if (cron.etcCrontab.entries.length > 0) {
    findings.push({
      severity: "low",
      category: "persistence",
      item: "/etc/crontab entries present",
      evidence: cron.etcCrontab.entries.join("\n"),
      whyItMatters: "System cron entries may be legitimate but should be tracked for drift.",
      confidence: "medium",
      recommendedNextStep: "Baseline the expected entries and investigate changes.",
    });
  }

  for (let i = 0; i < periodic.suspicious.length; i += 1) {
    let item = periodic.suspicious[i];
    findings.push({
      severity: "low",
      category: "persistence",
      item: "Non-Apple periodic script entry",
      evidence: item.dir + "/" + item.file,
      whyItMatters: "Periodic scripts can execute automatically and are often overlooked.",
      confidence: "low",
      recommendedNextStep: "Review the file and verify the owning tool/package.",
    });
  }

  for (let i = 0; i < profiles.flagged.length; i += 1) {
    let item = profiles.flagged[i];
    let severity = item.modifiesTrustLikely ? "high" : item.modifiesNetworkLikely ? "medium" : "low";
    findings.push({
      severity,
      category: "config",
      item: "Non-Apple configuration profile present",
      evidence: item.name + " | network=" + String(item.modifiesNetworkLikely) + " trust=" + String(item.modifiesTrustLikely),
      whyItMatters: "Profiles can silently change network settings, install certificates, and enforce device policy.",
      confidence: "medium",
      recommendedNextStep: "Review the profile payloads and confirm they are expected for this machine.",
    });
  }

  for (let i = 0; i < systemExtensions.flagged.length; i += 1) {
    let item = systemExtensions.flagged[i];
    findings.push({
      severity: "low",
      category: "persistence",
      item: "Non-Apple system extension present",
      evidence: item.raw,
      whyItMatters: "System extensions can affect networking, endpoint security, or filesystem behavior.",
      confidence: "high",
      recommendedNextStep: "Confirm the vendor/team identifier and business need for the extension.",
    });
  }

  for (let i = 0; i < authorizationPlugins.flagged.length; i += 1) {
    let item = authorizationPlugins.flagged[i];
    findings.push({
      severity: "medium",
      category: "persistence",
      item: "Non-Apple authorization plugin present",
      evidence: item.path,
      whyItMatters: "SecurityAgent plugins can influence authentication flows and should be tightly controlled.",
      confidence: "medium",
      recommendedNextStep: "Inspect the plugin and verify it belongs to trusted identity/security software.",
    });
  }

  let shell_summary = { totalFiles: shellStartup.entries.length, suspiciousHits: 0 };
  for (let i = 0; i < shellStartup.entries.length; i += 1) {
    shell_summary.suspiciousHits += shellStartup.entries[i].suspicious.length;
  }

  let data = {
    launchd,
    loginItems,
    cron,
    periodicScripts: periodic,
    shellStartup,
    configurationProfiles: profiles,
    systemExtensions,
    authorizationPlugins,
    summary: {
      launchdFlagged: launchd.flagged.length,
      loginItemsParsed: loginItems.parsed.length,
      cronEntries: cron.userCrontab.entries.length + cron.etcCrontab.entries.length,
      shellStartup: shell_summary,
      profiles: profiles.names.length,
      systemExtensions: systemExtensions.entries.length,
      authorizationPlugins: authorizationPlugins.entries.length,
    },
  };

  return { findings, data };
}

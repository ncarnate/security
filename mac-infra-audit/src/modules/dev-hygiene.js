import { readdir, stat } from "fs/promises";
import { join, extname, basename, dirname, relative } from "path";
import { read_text_if_exists } from "../utils.js";

function normalize_excludes(values) {
  let set = new Set();
  for (let i = 0; i < (values || []).length; i += 1) {
    set.add(String(values[i]));
  }
  set.add("venv");
  set.add(".venv");
  set.add("__pycache__");
  set.add("site-packages");
  return set;
}

function should_exclude_path(path, exclude_set) {
  let parts = path.split("/");
  for (let i = 0; i < parts.length; i += 1) {
    if (exclude_set.has(parts[i])) return true;
  }
  return false;
}

function wildcard_bind_patterns() {
  return [
    /0\.0\.0\.0/,
    /host(?:name)?\s*:\s*['\"]0\.0\.0\.0['\"]/i,
    /INADDR_ANY/,
  ];
}

function secret_key_name(line) {
  let match = line.match(/^\s*([A-Za-z0-9_]*(KEY|SECRET|TOKEN|PASSWORD)[A-Za-z0-9_]*)\s*=/i);
  return match ? match[1] : null;
}

function is_comment_line(line, extension) {
  let trimmed = line.trim();
  if (!trimmed) return false;
  if (extension === ".js" || extension === ".ts") {
    return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
  }
  if (extension === ".cfg" || extension === ".toml") {
    return trimmed.startsWith("#") || trimmed.startsWith(";");
  }
  if (extension === ".yaml" || extension === ".yml") {
    return trimmed.startsWith("#");
  }
  return false;
}

function is_runtime_code_extension(extension) {
  return extension === ".js" || extension === ".ts";
}

function scan_wildcard_bind_file(file_path, content) {
  let extension = extname(file_path).toLowerCase();
  let patterns = wildcard_bind_patterns();
  let lines = content.split("\n");
  let hits = [];
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i];
    let matched = false;
    for (let p = 0; p < patterns.length; p += 1) {
      if (patterns[p].test(line)) {
        matched = true;
        break;
      }
    }
    if (!matched) continue;
    let comment_line = is_comment_line(line, extension);
    let runtime_ext = is_runtime_code_extension(extension);
    let severity = runtime_ext && !comment_line ? "high" : "low";
    hits.push({
      file: file_path,
      line: i + 1,
      severity,
      extension,
      commentLine: comment_line,
      snippet: line.trim().slice(0, 240),
    });
  }
  return hits;
}

async function path_exists(path) {
  try {
    await stat(path);
    return true;
  } catch {
    return false;
  }
}

async function is_env_ignored(env_path, scan_root) {
  let current = dirname(env_path);
  let root = scan_root;
  while (current && current.startsWith(root)) {
    let gitignore_path = join(current, ".gitignore");
    let text = await read_text_if_exists(gitignore_path);
    if (text) {
      let rel_from_gitignore_dir = relative(current, env_path).replace(/\\/g, "/");
      let rel_base = basename(env_path);
      let lines = text.split("\n");
      for (let i = 0; i < lines.length; i += 1) {
        let line = lines[i].trim();
        if (!line || line.startsWith("#")) continue;
        if (line === ".env" || line === "*.env" || line === rel_base || line === rel_from_gitignore_dir || line === rel_from_gitignore_dir.replace(/^\.\//, "")) {
          return true;
        }
        if (line.endsWith("/") && rel_from_gitignore_dir.startsWith(line)) {
          return true;
        }
      }
    }
    if (current === root) break;
    let parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return false;
}

async function walk_scan_path(root_path, exclude_set, scan_extensions, state) {
  let dir_entries;
  try {
    dir_entries = await readdir(root_path, { withFileTypes: true });
  } catch {
    state.errors.push("Unreadable directory: " + root_path);
    return;
  }

  for (let i = 0; i < dir_entries.length; i += 1) {
    let entry = dir_entries[i];
    let full = join(root_path, entry.name);
    if (should_exclude_path(full, exclude_set)) continue;

    if (entry.isDirectory()) {
      await walk_scan_path(full, exclude_set, scan_extensions, state);
      continue;
    }

    if (entry.isSymbolicLink && entry.isSymbolicLink()) {
      continue;
    }

    if (entry.name === ".env" || entry.name.startsWith(".env.")) {
      let content = await read_text_if_exists(full);
      if (content !== null) {
        let lines = content.split("\n");
        let keys = [];
        let seen = new Set();
        for (let j = 0; j < lines.length; j += 1) {
          let key = secret_key_name(lines[j]);
          if (!key) continue;
          if (seen.has(key)) continue;
          seen.add(key);
          keys.push(key);
        }
        let ignored = await is_env_ignored(full, state.currentRoot);
        state.envFiles.push({
          file: full,
          ignoredByGitignore: ignored,
          secretKeyNames: keys,
        });
      }
    }

    let extension = extname(entry.name).toLowerCase();
    let scan_for_bind = scan_extensions.indexOf(extension) !== -1 || entry.name === "pkg";
    if (!scan_for_bind) continue;

    let content = await read_text_if_exists(full);
    if (content === null) continue;
    let hits = scan_wildcard_bind_file(full, content);
    for (let j = 0; j < hits.length; j += 1) {
      state.wildcardBinds.push(hits[j]);
    }
  }
}

function shell_risk_patterns() {
  return [
    { type: "DYLD_INSERT_LIBRARIES", re: /DYLD_INSERT_LIBRARIES\s*=/ },
    { type: "DYLD_FRAMEWORK_PATH", re: /DYLD_FRAMEWORK_PATH\s*=/ },
    { type: "EXPORTED_SECRET", re: /export\s+([A-Za-z0-9_]*(KEY|SECRET|TOKEN|PASSWORD)[A-Za-z0-9_]*)\s*=/i },
  ];
}

async function scan_shell_configs() {
  let home = process.env.HOME || "";
  let files = [
    join(home, ".zshrc"),
    join(home, ".zprofile"),
    join(home, ".bashrc"),
    join(home, ".bash_profile"),
  ];
  let patterns = shell_risk_patterns();
  let hits = [];
  for (let i = 0; i < files.length; i += 1) {
    let file = files[i];
    if (!(await path_exists(file))) continue;
    let content = await read_text_if_exists(file);
    if (content === null) continue;
    let lines = content.split("\n");
    for (let j = 0; j < lines.length; j += 1) {
      let line = lines[j];
      let trimmed = line.trim();
      if (!trimmed) continue;
      for (let p = 0; p < patterns.length; p += 1) {
        let pattern = patterns[p];
        let match = line.match(pattern.re);
        if (!match) continue;
        hits.push({
          file,
          line: j + 1,
          type: pattern.type,
          keyName: pattern.type === "EXPORTED_SECRET" ? match[1] : null,
          snippet: trimmed.slice(0, 240),
        });
      }
    }
  }
  return hits;
}

export async function run(options) {
  let opts = options || {};
  let config = opts.config || {};
  let dev_config = config.devHygiene || {};
  let scan_paths = Array.isArray(opts.overridePaths) && opts.overridePaths.length > 0 ? opts.overridePaths : (dev_config.scanPaths || []);
  let exclude_set = normalize_excludes(dev_config.excludePatterns || []);
  let scan_extensions = dev_config.scanExtensions || [".js", ".ts", ".json", ".cfg", ".toml", ".yaml", ".yml"];

  let wildcard_binds = [];
  let env_files = [];
  let errors = [];

  for (let i = 0; i < scan_paths.length; i += 1) {
    let root = scan_paths[i];
    let state = {
      wildcardBinds: wildcard_binds,
      envFiles: env_files,
      errors,
      currentRoot: root,
    };
    await walk_scan_path(root, exclude_set, scan_extensions, state);
  }

  let shell_hits = await scan_shell_configs();

  let findings = [];
  for (let i = 0; i < wildcard_binds.length; i += 1) {
    let hit = wildcard_binds[i];
    findings.push({
      severity: hit.severity,
      category: "dev-hygiene",
      item: (hit.severity === "high" ? "Wildcard bind in runtime code" : "Wildcard bind in config/comment") + ": " + hit.file,
      evidence: hit.file + ":" + hit.line + " | " + hit.snippet,
      whyItMatters: "Explicit wildcard binds (`0.0.0.0`) often create accidental LAN/overlay exposure when services are started locally.",
      confidence: "high",
      recommendedNextStep: hit.severity === "high" ? "Default to `127.0.0.1` and require an explicit public/overlay flag for wildcard binds." : "Review whether this is documentation-only or a config path that can affect runtime behavior.",
    });
  }

  for (let i = 0; i < env_files.length; i += 1) {
    let file = env_files[i];
    if (file.secretKeyNames.length === 0) continue;
    if (file.ignoredByGitignore) continue;
    findings.push({
      severity: "medium",
      category: "dev-hygiene",
      item: ".env file with secrets not covered by .gitignore",
      evidence: file.file + " | keys: " + file.secretKeyNames.join(", "),
      whyItMatters: "Unignored env files with secrets are easy to commit accidentally and expose credentials.",
      confidence: "high",
      recommendedNextStep: "Add ignore rules and rotate secrets if the file may have been committed or shared.",
    });
  }

  for (let i = 0; i < shell_hits.length; i += 1) {
    let hit = shell_hits[i];
    let severity = (hit.type === "DYLD_INSERT_LIBRARIES" || hit.type === "DYLD_FRAMEWORK_PATH") ? "medium" : "low";
    findings.push({
      severity,
      category: "dev-hygiene",
      item: "Shell config risk in startup file",
      evidence: hit.file + ":" + hit.line + " | " + hit.type + (hit.keyName ? " " + hit.keyName : ""),
      whyItMatters: "Shell startup files can leak secrets or alter runtime linking behavior for developer workflows and local tools.",
      confidence: "high",
      recommendedNextStep: "Remove or isolate the setting and keep secrets in a managed local secret store when possible.",
    });
  }

  let data = {
    scannedPaths: scan_paths,
    wildcardBinds: wildcard_binds,
    envFiles: env_files,
    shellConfigRisks: shell_hits,
    summary: {
      wildcardBindCount: wildcard_binds.length,
      runtimeWildcardBindCount: wildcard_binds.filter(function (item) { return item.severity === "high"; }).length,
      envFileCount: env_files.length,
      envFilesWithSecrets: env_files.filter(function (item) { return item.secretKeyNames.length > 0; }).length,
      unignoredSecretEnvFiles: env_files.filter(function (item) { return item.secretKeyNames.length > 0 && !item.ignoredByGitignore; }).length,
      shellConfigRiskCount: shell_hits.length,
    },
    errors,
  };

  return { findings, data };
}

import { readFile, readdir, stat } from "fs/promises";
import { createHash } from "crypto";

export async function run_cmd(cmd, args, options) {
  let proc;
  try {
    proc = Bun.spawn([cmd].concat(args || []), {
      stdout: "pipe",
      stderr: "pipe",
      ...(options || {}),
    });
  } catch (error) {
    return {
      ok: false,
      code: -1,
      stdout: "",
      stderr: String(error && error.message ? error.message : error),
      cmd,
      args: args || [],
    };
  }

  let stdout = "";
  let stderr = "";
  if (proc.stdout) {
    stdout = await new Response(proc.stdout).text();
  }
  if (proc.stderr) {
    stderr = await new Response(proc.stderr).text();
  }
  let code = await proc.exited;

  return {
    ok: code === 0,
    code,
    stdout: stdout.trim(),
    stderr: stderr.trim(),
    cmd,
    args: args || [],
  };
}

export async function run_shell(command) {
  return run_cmd("zsh", ["-lc", command]);
}

export async function read_text_if_exists(path) {
  try {
    return await readFile(path, "utf8");
  } catch {
    return null;
  }
}

export async function list_dir_safe(path) {
  try {
    return await readdir(path);
  } catch {
    return [];
  }
}

export async function stat_safe(path) {
  try {
    return await stat(path);
  } catch {
    return null;
  }
}

export function sha256_hex(input) {
  return createHash("sha256").update(input).digest("hex");
}

export function severity_rank(severity) {
  if (severity === "critical") return 0;
  if (severity === "high") return 1;
  if (severity === "medium") return 2;
  if (severity === "low") return 3;
  if (severity === "info") return 4;
  return 5;
}

export function uniq(values) {
  let set = new Set();
  let out = [];
  for (let value of values || []) {
    if (value === undefined || value === null) continue;
    if (set.has(value)) continue;
    set.add(value);
    out.push(value);
  }
  return out;
}

export function trim_lines(text) {
  if (!text) return [];
  let parts = text.split("\n");
  let out = [];
  for (let i = 0; i < parts.length; i += 1) {
    let line = parts[i].trim();
    if (!line) continue;
    out.push(line);
  }
  return out;
}

export function short_json(value) {
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

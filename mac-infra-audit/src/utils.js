import { readFile, readdir } from "fs/promises";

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
    };
  }

  let stdout = proc.stdout ? await new Response(proc.stdout).text() : "";
  let stderr = proc.stderr ? await new Response(proc.stderr).text() : "";
  let code = await proc.exited;
  return {
    ok: code === 0,
    code,
    stdout: stdout.trim(),
    stderr: stderr.trim(),
  };
}

export async function read_text_if_exists(path) {
  try {
    return await readFile(path, "utf8");
  } catch {
    return null;
  }
}

export async function readdir_safe(path, options) {
  try {
    return await readdir(path, options);
  } catch {
    return [];
  }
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
  for (let i = 0; i < (values || []).length; i += 1) {
    let value = values[i];
    if (set.has(value)) continue;
    set.add(value);
    out.push(value);
  }
  return out;
}

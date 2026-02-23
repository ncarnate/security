import { is_apple_process, is_suspicious_path } from "../allowlist.js";
import { run_cmd } from "../utils.js";

async function check_code_signature(path) {
  let result = await run_cmd("codesign", ["-dvv", path]);
  if (!result.ok) {
    return {
      signed: false,
      authority: null,
      teamId: null,
      detail: result.stderr || result.stdout || "codesign check failed",
    };
  }

  let detail = result.stderr || result.stdout || "";
  let authority_match = detail.match(/Authority=(.+)/);
  let team_match = detail.match(/TeamIdentifier=(.+)/);

  return {
    signed: true,
    authority: authority_match ? authority_match[1] : "unknown",
    teamId: team_match ? team_match[1] : "unknown",
    detail,
  };
}

async function read_process_environment(pid) {
  let result = await run_cmd("ps", ["eww", "-p", String(pid), "-o", "pid=,command="]);
  let text = result.stdout || result.stderr || "";
  let flags = [];
  if (text.includes("DYLD_INSERT_LIBRARIES=")) flags.push("DYLD_INSERT_LIBRARIES");
  if (text.includes("DYLD_FRAMEWORK_PATH=")) flags.push("DYLD_FRAMEWORK_PATH");
  return {
    checked: result.ok,
    raw: text,
    flags,
    error: result.ok ? null : (result.stderr || result.stdout || "ps eww failed"),
  };
}

function parse_process_line(line) {
  let match = line.match(/^\s*(\d+)\s+(\d+)\s+(\S+)\s+(.*)$/);
  if (!match) return null;
  let pid = match[1];
  let ppid = match[2];
  let user = match[3];
  let full_args = match[4] || "";
  let executable = full_args.split(" ")[0] || "";
  let name = executable.split("/").pop() || executable;
  let is_system_path = executable.startsWith("/System/") || executable.startsWith("/usr/") || executable.startsWith("/sbin/");

  return {
    pid,
    ppid,
    user,
    executable,
    args: full_args.trim(),
    name,
    isApple: is_apple_process(name) || is_system_path,
    suspiciousPath: is_suspicious_path(executable),
  };
}

export async function run() {
  let ps_result = await run_cmd("ps", ["-Aww", "-o", "pid=,ppid=,user=,args="]);
  let lines = (ps_result.stdout || "").split("\n");
  let processes = [];
  for (let i = 0; i < lines.length; i += 1) {
    let parsed = parse_process_line(lines[i]);
    if (!parsed) continue;
    processes.push(parsed);
  }

  let suspicious = [];
  for (let i = 0; i < processes.length; i += 1) {
    let item = processes[i];
    if (item.suspiciousPath && !item.isApple) suspicious.push(item);
  }

  let pid_map = new Map();
  for (let i = 0; i < processes.length; i += 1) {
    pid_map.set(processes[i].pid, processes[i]);
  }

  let orphan_suspicious = [];
  for (let i = 0; i < processes.length; i += 1) {
    let item = processes[i];
    if (item.isApple) continue;
    if (item.ppid === "1" && item.suspiciousPath) {
      orphan_suspicious.push(item);
    }
  }

  let flagged = [];
  let max_signatures = 10;
  for (let i = 0; i < suspicious.length && i < max_signatures; i += 1) {
    let proc = suspicious[i];
    let sig = await check_code_signature(proc.executable);
    let env = await read_process_environment(proc.pid);
    flagged.push({
      pid: proc.pid,
      ppid: proc.ppid,
      user: proc.user,
      executable: proc.executable,
      args: proc.args,
      name: proc.name,
      suspiciousPath: proc.suspiciousPath,
      codeSignature: sig,
      environmentCheck: env,
    });
  }

  let findings = [];
  for (let i = 0; i < flagged.length; i += 1) {
    let item = flagged[i];
    findings.push({
      severity: "high",
      category: "process",
      item: "Process in suspicious location: " + item.name,
      evidence: "PID " + item.pid + " | User: " + item.user + " | Path: " + item.executable + "\nArgs: " + item.args + "\nCode signed: " + String(item.codeSignature.signed) + " | Authority: " + String(item.codeSignature.authority || "N/A"),
      whyItMatters: "Executables running from temporary or user-writable locations are a common persistence and malware pattern.",
      confidence: "medium",
      recommendedNextStep: "Inspect the binary, validate its signature, and determine why it is running from a writable path.",
    });

    let env_flags = item.environmentCheck && item.environmentCheck.flags ? item.environmentCheck.flags : [];
    if (env_flags.length > 0) {
      findings.push({
        severity: "high",
        category: "process",
        item: "Suspicious process environment variables: " + item.name,
        evidence: "PID " + item.pid + " has env flags: " + env_flags.join(", "),
        whyItMatters: "DYLD_* environment variables can be used for library/framework injection and runtime manipulation.",
        confidence: "high",
        recommendedNextStep: "Inspect the full process environment and parent process chain. Confirm the variables are expected for this workflow.",
      });
    }
  }

  let data = {
    total: processes.length,
    processes: processes.map(function (item) {
      return {
        pid: item.pid,
        ppid: item.ppid,
        user: item.user,
        executable: item.executable,
        name: item.name,
        isApple: item.isApple,
        suspiciousPath: item.suspiciousPath,
      };
    }),
    flagged,
    orphanSuspicious: orphan_suspicious,
    summary: {
      total: processes.length,
      apple: processes.filter(function (item) { return item.isApple; }).length,
      suspiciousPath: suspicious.length,
      flaggedCount: flagged.length,
      orphanSuspicious: orphan_suspicious.length,
    },
    errors: {
      ps: ps_result.ok ? null : (ps_result.stderr || ps_result.stdout || "ps failed"),
    },
  };

  return { findings, data };
}

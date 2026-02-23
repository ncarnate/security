import { readFile, writeFile, mkdir } from "fs/promises";
import { join } from "path";

const BASELINES_DIR = join(import.meta.dir, "..", "baselines");

function path_for(name) {
  return join(BASELINES_DIR, name + ".json");
}

export async function saveBaseline(scanResult, name) {
  await mkdir(BASELINES_DIR, { recursive: true });
  let fileName = name || ("baseline_" + new Date().toISOString().replace(/[:.]/g, "-"));
  let path = path_for(fileName);
  let json = JSON.stringify(scanResult, null, 2);
  await writeFile(path, json);
  await writeFile(path_for("latest"), json);
  return path;
}

export async function loadBaseline(name) {
  try {
    return JSON.parse(await readFile(path_for(name || "latest"), "utf8"));
  } catch {
    return null;
  }
}

function get_data(scanResult, moduleName) {
  return scanResult && scanResult.modules && scanResult.modules[moduleName] ? scanResult.modules[moduleName].data || {} : {};
}

function has_module(scanResult, moduleName) {
  return Boolean(scanResult && scanResult.modules && scanResult.modules[moduleName]);
}

function push_set_diffs(diffs, prevSet, curSet, newType, removedType, newSeverity, removedSeverity) {
  for (let key of curSet) {
    if (!prevSet.has(key)) diffs.push({ type: newType, detail: key, severity: newSeverity });
  }
  for (let key of prevSet) {
    if (!curSet.has(key)) diffs.push({ type: removedType, detail: key, severity: removedSeverity });
  }
}

export function compareBaselines(previous, current) {
  let diffs = [];

  if (has_module(previous, "overlay-networks") && has_module(current, "overlay-networks")) {
    let prevOverlay = get_data(previous, "overlay-networks");
    let curOverlay = get_data(current, "overlay-networks");
    let prevNetworks = new Set(((prevOverlay.networkMembership || {}).joined) || []);
    let curNetworks = new Set(((curOverlay.networkMembership || {}).joined) || []);
    push_set_diffs(diffs, prevNetworks, curNetworks, "new-overlay-network", "removed-overlay-network", "medium", "info");

    let prevReachable = new Set();
    let curReachable = new Set();
    let prevReachableList = prevOverlay.reachableOverlayPorts || [];
    let curReachableList = curOverlay.reachableOverlayPorts || [];
    for (let i = 0; i < prevReachableList.length; i += 1) {
      let item = prevReachableList[i];
      prevReachable.add(item.ip + ":" + item.port + ":" + item.command);
    }
    for (let i = 0; i < curReachableList.length; i += 1) {
      let item = curReachableList[i];
      curReachable.add(item.ip + ":" + item.port + ":" + item.command);
    }
    push_set_diffs(diffs, prevReachable, curReachable, "new-reachable-overlay-port", "removed-reachable-overlay-port", "high", "info");
  }

  if (has_module(previous, "dev-hygiene") && has_module(current, "dev-hygiene")) {
    let prevDev = get_data(previous, "dev-hygiene");
    let curDev = get_data(current, "dev-hygiene");
    let prevWildcard = new Set();
    let curWildcard = new Set();
    let prevWildcardList = prevDev.wildcardBinds || [];
    let curWildcardList = curDev.wildcardBinds || [];
    for (let i = 0; i < prevWildcardList.length; i += 1) prevWildcard.add(prevWildcardList[i].file + ":" + prevWildcardList[i].line);
    for (let i = 0; i < curWildcardList.length; i += 1) curWildcard.add(curWildcardList[i].file + ":" + curWildcardList[i].line);
    push_set_diffs(diffs, prevWildcard, curWildcard, "new-wildcard-bind", "removed-wildcard-bind", "medium", "info");

    let prevEnv = new Set();
    let curEnv = new Set();
    let prevEnvList = prevDev.envFiles || [];
    let curEnvList = curDev.envFiles || [];
    for (let i = 0; i < prevEnvList.length; i += 1) prevEnv.add(prevEnvList[i].file);
    for (let i = 0; i < curEnvList.length; i += 1) curEnv.add(curEnvList[i].file);
    push_set_diffs(diffs, prevEnv, curEnv, "new-env-file", "removed-env-file", "medium", "info");
  }

  return diffs;
}

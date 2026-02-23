import { readFile, writeFile, mkdir } from "fs/promises";
import { join } from "path";
import { snapshot_has_tunneled_routing, routing_summary_label } from "./modules/vpn-posture.js";

const BASELINES_DIR = join(import.meta.dir, "..", "baselines");

function baseline_path(name) {
  return join(BASELINES_DIR, name + ".json");
}

function now_name() {
  return "baseline_" + new Date().toISOString().replace(/[:.]/g, "-");
}

export async function saveBaseline(scan_result, name) {
  await mkdir(BASELINES_DIR, { recursive: true });
  let file_name = name || now_name();
  let path = baseline_path(file_name);
  let json = JSON.stringify(scan_result, null, 2);
  await writeFile(path, json);
  await writeFile(baseline_path("latest"), json);
  return path;
}

export async function loadBaseline(name) {
  let target = name || "latest";
  try {
    let text = await readFile(baseline_path(target), "utf8");
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function push_set_diffs(diffs, prev_set, cur_set, type_new, type_removed, severity_new, severity_removed) {
  for (let key of cur_set) {
    if (!prev_set.has(key)) {
      diffs.push({ type: type_new, detail: key, severity: severity_new });
    }
  }
  for (let key of prev_set) {
    if (!cur_set.has(key)) {
      diffs.push({ type: type_removed, detail: key, severity: severity_removed });
    }
  }
}

function get_module_data(scan_result, name) {
  return scan_result && scan_result.modules && scan_result.modules[name] ? scan_result.modules[name].data || {} : {};
}

function has_module(scan_result, name) {
  return Boolean(scan_result && scan_result.modules && scan_result.modules[name]);
}

function shell_hash_map(persistence_data) {
  let map = new Map();
  let entries = (((persistence_data || {}).shellStartup || {}).entries) || [];
  for (let i = 0; i < entries.length; i += 1) {
    let item = entries[i];
    if (!item || !item.file) continue;
    map.set(item.file, item.sha256 || null);
  }
  return map;
}

export function compareBaselines(previous, current) {
  let diffs = [];

  if (has_module(previous, "network-listeners") && has_module(current, "network-listeners")) {
    let prev_network = get_module_data(previous, "network-listeners");
    let cur_network = get_module_data(current, "network-listeners");
    let prev_tcp = new Set();
    let cur_tcp = new Set();
    let prev_tcp_list = prev_network.tcpListeners || [];
    let cur_tcp_list = cur_network.tcpListeners || [];
    for (let i = 0; i < prev_tcp_list.length; i += 1) {
      let item = prev_tcp_list[i];
      prev_tcp.add(item.command + ":" + item.port + ":" + item.bindAddress);
    }
    for (let i = 0; i < cur_tcp_list.length; i += 1) {
      let item = cur_tcp_list[i];
      cur_tcp.add(item.command + ":" + item.port + ":" + item.bindAddress);
    }
    push_set_diffs(diffs, prev_tcp, cur_tcp, "new-tcp-listener", "removed-tcp-listener", "medium", "info");
  }

  let prev_persistence = has_module(previous, "persistence") ? get_module_data(previous, "persistence") : null;
  let cur_persistence = has_module(current, "persistence") ? get_module_data(current, "persistence") : null;

  if (prev_persistence && cur_persistence) {
    let prev_launchd = new Set();
    let cur_launchd = new Set();
    let prev_launchd_entries = ((prev_persistence.launchd || {}).entries) || [];
    let cur_launchd_entries = ((cur_persistence.launchd || {}).entries) || [];
    for (let i = 0; i < prev_launchd_entries.length; i += 1) prev_launchd.add(prev_launchd_entries[i].label);
    for (let i = 0; i < cur_launchd_entries.length; i += 1) cur_launchd.add(cur_launchd_entries[i].label);
    push_set_diffs(diffs, prev_launchd, cur_launchd, "new-launchd-entry", "removed-launchd-entry", "medium", "info");

    let prev_login_items = new Set();
    let cur_login_items = new Set();
    let prev_login_list = ((prev_persistence.loginItems || {}).parsed) || [];
    let cur_login_list = ((cur_persistence.loginItems || {}).parsed) || [];
    for (let i = 0; i < prev_login_list.length; i += 1) {
      let item = prev_login_list[i];
      prev_login_items.add(item.label || item.raw || JSON.stringify(item));
    }
    for (let i = 0; i < cur_login_list.length; i += 1) {
      let item = cur_login_list[i];
      cur_login_items.add(item.label || item.raw || JSON.stringify(item));
    }
    push_set_diffs(diffs, prev_login_items, cur_login_items, "new-login-item", "removed-login-item", "medium", "info");

    let prev_cron = new Set();
    let cur_cron = new Set();
    let prev_user_cron = (((prev_persistence.cron || {}).userCrontab || {}).entries) || [];
    let prev_etc_cron = (((prev_persistence.cron || {}).etcCrontab || {}).entries) || [];
    let cur_user_cron = (((cur_persistence.cron || {}).userCrontab || {}).entries) || [];
    let cur_etc_cron = (((cur_persistence.cron || {}).etcCrontab || {}).entries) || [];
    for (let i = 0; i < prev_user_cron.length; i += 1) prev_cron.add("user:" + prev_user_cron[i]);
    for (let i = 0; i < prev_etc_cron.length; i += 1) prev_cron.add("etc:" + prev_etc_cron[i]);
    for (let i = 0; i < cur_user_cron.length; i += 1) cur_cron.add("user:" + cur_user_cron[i]);
    for (let i = 0; i < cur_etc_cron.length; i += 1) cur_cron.add("etc:" + cur_etc_cron[i]);
    push_set_diffs(diffs, prev_cron, cur_cron, "new-cron-entry", "removed-cron-entry", "medium", "info");

    let prev_hashes = shell_hash_map(prev_persistence);
    let cur_hashes = shell_hash_map(cur_persistence);
    let all_shell_files = new Set();
    for (let key of prev_hashes.keys()) all_shell_files.add(key);
    for (let key of cur_hashes.keys()) all_shell_files.add(key);
    for (let file of all_shell_files) {
      let prev_hash = prev_hashes.get(file);
      let cur_hash = cur_hashes.get(file);
      if (prev_hash !== cur_hash) {
        diffs.push({
          type: "shell-startup-hash-change",
          detail: file + ": " + String(prev_hash) + " -> " + String(cur_hash),
          severity: "high",
        });
      }
    }

    let prev_profiles = new Set((((prev_persistence.configurationProfiles || {}).names) || []));
    let cur_profiles = new Set((((cur_persistence.configurationProfiles || {}).names) || []));
    push_set_diffs(diffs, prev_profiles, cur_profiles, "new-config-profile", "removed-config-profile", "medium", "info");

    let prev_system_ext = new Set();
    let cur_system_ext = new Set();
    let prev_ext_list = (((prev_persistence.systemExtensions || {}).entries) || []);
    let cur_ext_list = (((cur_persistence.systemExtensions || {}).entries) || []);
    for (let i = 0; i < prev_ext_list.length; i += 1) prev_system_ext.add(prev_ext_list[i].identifier || prev_ext_list[i].raw);
    for (let i = 0; i < cur_ext_list.length; i += 1) cur_system_ext.add(cur_ext_list[i].identifier || cur_ext_list[i].raw);
    push_set_diffs(diffs, prev_system_ext, cur_system_ext, "new-system-extension", "removed-system-extension", "medium", "info");
  }

  if (has_module(previous, "trust-store") && has_module(current, "trust-store")) {
    let prev_trust = get_module_data(previous, "trust-store");
    let cur_trust = get_module_data(current, "trust-store");
    let prev_certs = new Set();
    let cur_certs = new Set();
    let prev_cert_list = (prev_trust.systemCertificates || []).concat(prev_trust.userCertificates || []);
    let cur_cert_list = (cur_trust.systemCertificates || []).concat(cur_trust.userCertificates || []);
    for (let i = 0; i < prev_cert_list.length; i += 1) {
      let cert = prev_cert_list[i];
      prev_certs.add((cert.source || "?") + ":" + (cert.fingerprint256 || cert.subject || cert.issuer || JSON.stringify(cert)));
    }
    for (let i = 0; i < cur_cert_list.length; i += 1) {
      let cert = cur_cert_list[i];
      cur_certs.add((cert.source || "?") + ":" + (cert.fingerprint256 || cert.subject || cert.issuer || JSON.stringify(cert)));
    }
    push_set_diffs(diffs, prev_certs, cur_certs, "new-trust-store-entry", "removed-trust-store-entry", "medium", "info");
  }

  if (has_module(previous, "hardening") && has_module(current, "hardening")) {
    let prev_h = get_module_data(previous, "hardening");
    let cur_h = get_module_data(current, "hardening");
    let hardening_keys = ["fileVault", "sip", "gatekeeper"];
    for (let i = 0; i < hardening_keys.length; i += 1) {
      let key = hardening_keys[i];
      let prev_enabled = prev_h[key] ? prev_h[key].enabled : undefined;
      let cur_enabled = cur_h[key] ? cur_h[key].enabled : undefined;
      if (prev_enabled !== undefined && cur_enabled !== undefined && prev_enabled !== cur_enabled) {
        diffs.push({ type: "hardening-change", detail: key + ": " + prev_enabled + " -> " + cur_enabled, severity: "high" });
      }
    }
    if (prev_h.firewall && cur_h.firewall) {
      if (prev_h.firewall.state !== cur_h.firewall.state) {
        diffs.push({ type: "hardening-change", detail: "firewall.state: " + prev_h.firewall.state + " -> " + cur_h.firewall.state, severity: "high" });
      }
      if (prev_h.firewall.stealthEnabled !== cur_h.firewall.stealthEnabled) {
        diffs.push({ type: "hardening-change", detail: "firewall.stealth: " + prev_h.firewall.stealthEnabled + " -> " + cur_h.firewall.stealthEnabled, severity: "medium" });
      }
    }
  }

  if (has_module(previous, "vpn-posture") && has_module(current, "vpn-posture")) {
    let prev_vpn = get_module_data(previous, "vpn-posture");
    let cur_vpn = get_module_data(current, "vpn-posture");
    let prev_snapshot = prev_vpn.snapshot || {};
    let cur_snapshot = cur_vpn.snapshot || {};
    let prev_route_label = routing_summary_label(prev_snapshot);
    let cur_route_label = routing_summary_label(cur_snapshot);
    if (prev_route_label !== cur_route_label) {
      diffs.push({ type: "vpn-routing-change", detail: prev_route_label + " -> " + cur_route_label, severity: "medium" });
    }
    if ((prev_snapshot.publicIPv4 || null) !== (cur_snapshot.publicIPv4 || null)) {
      diffs.push({ type: "vpn-egress-ipv4-change", detail: String(prev_snapshot.publicIPv4 || null) + " -> " + String(cur_snapshot.publicIPv4 || null), severity: "medium" });
    }
    if ((prev_snapshot.publicIPv6 || null) !== (cur_snapshot.publicIPv6 || null)) {
      diffs.push({ type: "vpn-egress-ipv6-change", detail: String(prev_snapshot.publicIPv6 || null) + " -> " + String(cur_snapshot.publicIPv6 || null), severity: "low" });
    }
    let prev_dns = JSON.stringify(prev_snapshot.dnsResolvers || []);
    let cur_dns = JSON.stringify(cur_snapshot.dnsResolvers || []);
    if (prev_dns !== cur_dns) {
      diffs.push({ type: "vpn-dns-change", detail: prev_dns + " -> " + cur_dns, severity: "medium" });
    }
    let prev_tunnel = snapshot_has_tunneled_routing(prev_snapshot);
    let cur_tunnel = snapshot_has_tunneled_routing(cur_snapshot);
    if (prev_tunnel !== cur_tunnel) {
      diffs.push({ type: "vpn-tunnel-state-change", detail: String(prev_tunnel) + " -> " + String(cur_tunnel), severity: "high" });
    }
  }

  return diffs;
}

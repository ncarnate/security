import { run_cmd, uniq } from "../utils.js";

function parse_lsof_tcp_listeners(output) {
  let lines = output.split("\n");
  let entries = [];
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i];
    if (!line || line.startsWith("COMMAND")) continue;
    let parts = line.split(/\s+/);
    if (parts.length < 9) continue;
    let command = parts[0];
    let pid = parts[1];
    let user = parts[2];
    let family = parts[4];
    let name_field = parts.slice(8).join(" ");
    let m = name_field.match(/^(.+?):(\d+)\s*(\(LISTEN\))?$/);
    if (!m) continue;
    let bind = m[1].replace(/^\[|\]$/g, "");
    let port = Number(m[2]);
    let bind_class = (bind === "*" || bind === "0.0.0.0" || bind === "::") ? "wildcard" : ((bind === "127.0.0.1" || bind === "::1" || bind.startsWith("127.")) ? "loopback" : "specific");
    entries.push({ command, pid, user, family, bindAddress: bind, port, bindClass: bind_class, raw: line });
  }
  return entries;
}

function parse_zerotier_listnetworks(output) {
  let lines = output.split("\n");
  let networks = [];
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i].trim();
    if (!line) continue;
    if (/^200\s+listnetworks/i.test(line)) continue;
    if (/^<nwid>/.test(line)) continue;
    let parts = line.split(/\s+/);
    if (parts.length < 3) continue;
    let network_id = parts[0];
    if (!/^[0-9a-f]{16}$/i.test(network_id)) continue;
    let status = parts[5] || parts[4] || "unknown";
    let managed_ips = [];
    for (let j = 0; j < parts.length; j += 1) {
      if (parts[j].includes("/")) managed_ips.push(parts[j]);
    }
    networks.push({
      networkId: network_id,
      status,
      managedIps: managed_ips,
      raw: line,
    });
  }
  return networks;
}

function tailscale_overlay_ips(json) {
  let ips = [];
  try {
    let data = JSON.parse(json);
    let self = data.Self || {};
    let list = self.TailscaleIPs || [];
    for (let i = 0; i < list.length; i += 1) ips.push(list[i]);
  } catch {
    return [];
  }
  return uniq(ips);
}

function normalize_overlay_ipv4(ips) {
  let out = [];
  for (let i = 0; i < ips.length; i += 1) {
    let ip = ips[i];
    let base = ip.split("/")[0];
    if (/^\d+\.\d+\.\d+\.\d+$/.test(base)) out.push(base);
  }
  return uniq(out);
}

async function probe_overlay_port(ip, port) {
  let result = await run_cmd("nc", ["-z", "-w1", ip, String(port)]);
  return {
    ip,
    port,
    reachable: result.ok,
    error: result.ok ? null : (result.stderr || result.stdout || null),
  };
}

export async function run(options) {
  let opts = options || {};
  let config = opts.config || {};
  let overlay_config = config.overlay || {};
  let expected_networks = overlay_config.expectedNetworks || [];
  let allowed_ports = overlay_config.allowedOverlayPorts || [];
  let denied_ports = overlay_config.deniedOverlayPorts || [];
  let allow_probes = opts.allowOverlayProbes === true;

  let parts = await Promise.all([
    run_cmd("zerotier-cli", ["info"]),
    run_cmd("zerotier-cli", ["listnetworks"]),
    run_cmd("tailscale", ["status", "--json"]),
    run_cmd("lsof", ["-nP", "-iTCP", "-sTCP:LISTEN"]),
  ]);

  let zt_info = parts[0];
  let zt_list = parts[1];
  let tailscale = parts[2];
  let lsof_result = parts[3];

  let zerotier = {
    installed: zt_info.code !== -1,
    running: zt_info.ok,
    infoRaw: zt_info.stdout || zt_info.stderr || null,
    networks: zt_list.ok ? parse_zerotier_listnetworks(zt_list.stdout) : [],
    error: zt_info.code === -1 ? null : (zt_info.ok ? null : (zt_info.stderr || zt_info.stdout || "zerotier-cli info failed")),
  };

  let tailscale_status = {
    installed: tailscale.code !== -1,
    running: tailscale.ok,
    raw: tailscale.stdout || tailscale.stderr || null,
    overlayIps: tailscale.ok ? tailscale_overlay_ips(tailscale.stdout) : [],
    error: tailscale.code === -1 ? null : (tailscale.ok ? null : (tailscale.stderr || tailscale.stdout || "tailscale status failed")),
  };

  let overlay_ips = [];
  for (let i = 0; i < zerotier.networks.length; i += 1) {
    let ips = zerotier.networks[i].managedIps || [];
    for (let j = 0; j < ips.length; j += 1) overlay_ips.push(ips[j]);
  }
  for (let i = 0; i < tailscale_status.overlayIps.length; i += 1) overlay_ips.push(tailscale_status.overlayIps[i]);
  let overlay_ipv4 = normalize_overlay_ipv4(overlay_ips);

  let listeners = lsof_result.ok ? parse_lsof_tcp_listeners(lsof_result.stdout) : [];
  let wildcard_listeners = [];
  for (let i = 0; i < listeners.length; i += 1) {
    if (listeners[i].bindClass === "wildcard") wildcard_listeners.push(listeners[i]);
  }

  let probes = [];
  let probes_skipped = false;
  if (overlay_ipv4.length > 0 && wildcard_listeners.length > 0) {
    if (allow_probes) {
      let tasks = [];
      for (let i = 0; i < overlay_ipv4.length; i += 1) {
        let ip = overlay_ipv4[i];
        for (let j = 0; j < wildcard_listeners.length; j += 1) {
          let listener = wildcard_listeners[j];
          tasks.push(probe_overlay_port(ip, listener.port).then(function (probe) {
            probe.command = listener.command;
            probe.pid = listener.pid;
            probe.bindAddress = listener.bindAddress;
            probe.family = listener.family;
            return probe;
          }));
        }
      }
      probes = await Promise.all(tasks);
    } else {
      probes_skipped = true;
    }
  }

  let reachable = [];
  for (let i = 0; i < probes.length; i += 1) {
    if (probes[i].reachable) reachable.push(probes[i]);
  }

  let joined_networks = zerotier.networks.map(function (n) { return n.networkId; });
  let unexpected_networks = [];
  for (let i = 0; i < joined_networks.length; i += 1) {
    if (expected_networks.indexOf(joined_networks[i]) === -1) unexpected_networks.push(joined_networks[i]);
  }

  let findings = [];
  findings.push({
    severity: "info",
    category: "overlay-network",
    item: "Overlay network status summary",
    evidence: "ZeroTier installed=" + String(zerotier.installed) + " running=" + String(zerotier.running) + " networks=" + (joined_networks.join(", ") || "none") + "\nTailscale installed=" + String(tailscale_status.installed) + " running=" + String(tailscale_status.running) + " ips=" + ((tailscale_status.overlayIps || []).join(", ") || "none") + "\nOverlay IPs: " + (overlay_ipv4.join(", ") || "none"),
    whyItMatters: "Overlay status determines whether local wildcard listeners may be reachable by peers outside the local LAN.",
    confidence: "high",
    recommendedNextStep: "Review reachable overlay services against policy and disable overlays when not needed.",
  });

  for (let i = 0; i < unexpected_networks.length; i += 1) {
    findings.push({
      severity: "medium",
      category: "overlay-network",
      item: "Unexpected overlay network membership",
      evidence: unexpected_networks[i],
      whyItMatters: "Unexpected overlay memberships expand peer reachability and bypass normal network assumptions.",
      confidence: "high",
      recommendedNextStep: "Leave the network or update policy if membership is intentional.",
    });
  }

  if (probes_skipped) {
    findings.push({
      severity: "low",
      category: "overlay-network",
      item: "Overlay reachability probes skipped",
      evidence: "Overlay IPs detected but `--allow-overlay-probes` was not set. Probes only target local overlay IPs using `nc -z`.",
      whyItMatters: "Without probes, wildcard bind risk is inferred from listeners but actual overlay reachability is not confirmed.",
      confidence: "high",
      recommendedNextStep: "Re-run with `--allow-overlay-probes` after confirming local overlay probing is acceptable.",
    });
  }

  for (let i = 0; i < reachable.length; i += 1) {
    let item = reachable[i];
    let port = Number(item.port);
    let denied = denied_ports.indexOf(port) !== -1;
    let allowed = allowed_ports.indexOf(port) !== -1;
    let severity = denied ? "critical" : allowed ? "info" : "high";
    let label = denied ? "Denied port reachable on overlay" : allowed ? "Allowed port reachable on overlay" : "Unexpected service reachable on overlay";
    findings.push({
      severity,
      category: "overlay-network",
      item: label,
      evidence: item.command + " (PID " + item.pid + ") reachable on " + item.ip + ":" + item.port,
      whyItMatters: "Wildcard listeners reachable on overlay can become peer-accessible and, depending on gateway policy, proxyable.",
      confidence: "high",
      recommendedNextStep: denied ? "Stop the service or block the port on overlay/gateway policy immediately." : (allowed ? "Keep policy documented and monitor for changes." : "Bind the service to localhost or add an explicit allow/deny policy."),
    });
  }

  let data = {
    zerotier,
    tailscale: tailscale_status,
    overlayIps: overlay_ipv4,
    wildcardTcpListeners: wildcard_listeners,
    reachableOverlayPorts: reachable,
    networkMembership: {
      joined: joined_networks,
      expected: expected_networks,
      unexpected: unexpected_networks,
    },
    policy: {
      allowedOverlayPorts: allowed_ports,
      deniedOverlayPorts: denied_ports,
    },
    summary: {
      overlayIpCount: overlay_ipv4.length,
      wildcardListenerCount: wildcard_listeners.length,
      reachableCount: reachable.length,
      probesSkipped: probes_skipped,
    },
    errors: {
      lsof: lsof_result.ok ? null : (lsof_result.stderr || lsof_result.stdout || "lsof failed"),
      zerotierListNetworks: zt_list.ok ? null : (zt_list.code === -1 ? null : (zt_list.stderr || zt_list.stdout || "zerotier-cli listnetworks failed")),
    },
  };

  return { findings, data };
}

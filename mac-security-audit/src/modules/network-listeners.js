import { is_suspicious_path } from "../allowlist.js";
import { run_cmd } from "../utils.js";

function classify_bind(addr) {
  if (!addr) return "unknown";
  if (addr === "*" || addr === "0.0.0.0" || addr === "::") return "wildcard";
  if (addr === "127.0.0.1" || addr === "::1") return "loopback";
  if (addr.startsWith("127.")) return "loopback";
  return "specific";
}

function parse_lsof_line(line) {
  let parts = line.split(/\s+/);
  if (parts.length < 9) return null;
  return {
    command: parts[0],
    pid: parts[1],
    user: parts[2],
    type: parts[4],
    proto: parts[7],
    name_field: parts.slice(8).join(" "),
  };
}

function parse_listener_endpoint(name_field) {
  let bind_address = "*";
  let port = "";
  let match = name_field.match(/^(.+?):(\d+)\s*(\(LISTEN\))?$/);
  if (!match) {
    match = name_field.match(/^(.+?):(\d+)/);
  }
  if (match) {
    bind_address = match[1].replace(/^\[|\]$/g, "");
    port = match[2];
  }
  return { bind_address, port };
}

async function check_tcp_listeners() {
  let result = await run_cmd("lsof", ["-iTCP", "-sTCP:LISTEN", "-nP"]);
  if (!result.ok) {
    return { entries: [], error: result.stderr || result.stdout || "lsof failed" };
  }

  let lines = result.stdout.split("\n");
  let listeners = [];
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i];
    if (!line || line.startsWith("COMMAND")) continue;
    let parsed = parse_lsof_line(line);
    if (!parsed) continue;
    let endpoint = parse_listener_endpoint(parsed.name_field);
    let bind_class = classify_bind(endpoint.bind_address);
    listeners.push({
      command: parsed.command,
      pid: parsed.pid,
      user: parsed.user,
      protocol: "TCP",
      family: parsed.type,
      bindAddress: endpoint.bind_address,
      port: endpoint.port,
      bindClass: bind_class,
      suspicious: bind_class === "wildcard" || is_suspicious_path(parsed.command),
      raw: line,
    });
  }

  return { entries: listeners, error: null };
}

async function check_udp_listeners() {
  let result = await run_cmd("lsof", ["-iUDP", "-nP"]);
  if (!result.ok) {
    return { entries: [], error: result.stderr || result.stdout || "lsof failed" };
  }

  let lines = result.stdout.split("\n");
  let listeners = [];
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i];
    if (!line || line.startsWith("COMMAND")) continue;
    let parsed = parse_lsof_line(line);
    if (!parsed) continue;
    let endpoint = parse_listener_endpoint(parsed.name_field);
    let bind_class = classify_bind(endpoint.bind_address);
    let port_num = Number(endpoint.port || 0);
    listeners.push({
      command: parsed.command,
      pid: parsed.pid,
      user: parsed.user,
      protocol: "UDP",
      family: parsed.type,
      bindAddress: endpoint.bind_address,
      port: endpoint.port,
      bindClass: bind_class,
      highSignal: bind_class === "wildcard" || (port_num > 0 && port_num < 1024),
      raw: line,
    });
  }

  return { entries: listeners, error: null };
}

async function check_outbound_connections() {
  let result = await run_cmd("lsof", ["-iTCP", "-sTCP:ESTABLISHED", "-nP"]);
  if (!result.ok) {
    return { entries: [], error: result.stderr || result.stdout || "lsof failed" };
  }

  let lines = result.stdout.split("\n");
  let connections = [];
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i];
    if (!line || line.startsWith("COMMAND")) continue;
    let parsed = parse_lsof_line(line);
    if (!parsed) continue;
    connections.push({
      command: parsed.command,
      pid: parsed.pid,
      user: parsed.user,
      detail: parsed.name_field,
      raw: line,
    });
  }
  return { entries: connections, error: null };
}

async function check_network_interfaces() {
  let result = await run_cmd("ifconfig", ["-a"]);
  if (!result.ok) {
    return { entries: [], error: result.stderr || result.stdout || "ifconfig failed" };
  }

  let lines = result.stdout.split("\n");
  let interfaces = [];
  let current = null;
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i];
    let if_match = line.match(/^(\S+):\s+flags=/);
    if (if_match) {
      if (current) interfaces.push(current);
      current = {
        name: if_match[1],
        flags: line,
        addresses: [],
        isVPN: /^utun|^ipsec|^tun|^tap|^zt|^feth/.test(if_match[1]),
      };
      continue;
    }
    if (current && line.trim()) {
      current.addresses.push(line.trim());
    }
  }
  if (current) interfaces.push(current);

  return { entries: interfaces, error: null };
}

export async function run() {
  let parts = await Promise.all([
    check_tcp_listeners(),
    check_udp_listeners(),
    check_outbound_connections(),
    check_network_interfaces(),
  ]);

  let tcp = parts[0];
  let udp = parts[1];
  let outbound = parts[2];
  let interfaces_result = parts[3];
  let interfaces = interfaces_result.entries;
  let vpn_interfaces = [];
  for (let i = 0; i < interfaces.length; i += 1) {
    if (interfaces[i].isVPN) vpn_interfaces.push(interfaces[i].name);
  }

  let findings = [];
  let tcp_listeners = tcp.entries;
  for (let i = 0; i < tcp_listeners.length; i += 1) {
    let item = tcp_listeners[i];
    if (item.bindClass === "wildcard") {
      findings.push({
        severity: "medium",
        category: "network",
        item: "Wildcard TCP listener: " + item.command + ":" + item.port,
        evidence: item.command + " (PID " + item.pid + ") listening on " + item.bindAddress + ":" + item.port + " [" + item.family + "]",
        whyItMatters: "Listening on all interfaces exposes the service to the local network and potentially overlay networks.",
        confidence: "high",
        recommendedNextStep: "Verify this service needs network-wide access. Prefer binding to 127.0.0.1 for local-only services.",
      });
      continue;
    }
    if (item.bindClass === "specific") {
      findings.push({
        severity: "low",
        category: "network",
        item: "Specific-bind TCP listener: " + item.command + ":" + item.port,
        evidence: item.command + " (PID " + item.pid + ") listening on " + item.bindAddress + ":" + item.port,
        whyItMatters: "A non-loopback bind may expose a service on a specific network interface.",
        confidence: "medium",
        recommendedNextStep: "Confirm the bound interface is expected and constrained.",
      });
    }
  }

  if (vpn_interfaces.length > 0) {
    findings.push({
      severity: "info",
      category: "network",
      item: "VPN/overlay network interfaces detected",
      evidence: "VPN/overlay interfaces: " + vpn_interfaces.join(", "),
      whyItMatters: "Overlay interfaces create additional network paths and should be reviewed.",
      confidence: "high",
      recommendedNextStep: "Confirm these interfaces correspond to expected VPN/overlay software.",
    });
  }

  let data = {
    tcpListeners: tcp.entries,
    udpListeners: udp.entries,
    outboundConnections: outbound.entries,
    interfaces: interfaces.map(function (item) {
      return { name: item.name, isVPN: item.isVPN };
    }),
    vpnInterfaces: vpn_interfaces,
    summary: {
      tcpListenerCount: tcp.entries.length,
      wildcardTcpListeners: tcp.entries.filter(function (item) { return item.bindClass === "wildcard"; }).length,
      udpListenerCount: udp.entries.length,
      outboundCount: outbound.entries.length,
      vpnInterfaceCount: vpn_interfaces.length,
    },
    errors: {
      tcp: tcp.error,
      udp: udp.error,
      outbound: outbound.error,
      interfaces: interfaces_result.error,
    },
  };

  return { findings, data };
}

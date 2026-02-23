import { run_cmd, uniq } from "../utils.js";

function parse_route(output) {
  let iface = (output.match(/interface:\s+(\S+)/) || [])[1] || null;
  let gateway = (output.match(/gateway:\s+(\S+)/) || [])[1] || null;
  return { iface, gateway };
}

function parse_inet_routes(output) {
  let lines = output.split("\n");
  let entries = [];
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i].trim();
    if (!line) continue;
    if (/^Destination\s+Gateway\s+Flags\s+Netif/.test(line)) continue;
    if (/^Routing tables$/i.test(line)) continue;
    if (/^Internet:$/i.test(line)) continue;
    if (/^Expire\b/i.test(line)) continue;
    let parts = line.split(/\s+/);
    if (parts.length < 4) continue;
    entries.push({
      destination: parts[0],
      gateway: parts[1],
      flags: parts[2],
      netif: parts[3],
    });
  }
  return entries;
}

function detect_ipv4_full_tunnel(routes) {
  let zero_route = null;
  let upper_route = null;
  for (let i = 0; i < routes.length; i += 1) {
    let route = routes[i];
    if (route.destination === "0/1") zero_route = route;
    if (route.destination === "128.0/1" || route.destination === "128/1") upper_route = route;
  }
  if (!zero_route || !upper_route) {
    return { fullTunnel: false, iface: null, gateway: null };
  }
  if (zero_route.netif === upper_route.netif && zero_route.netif && zero_route.netif.startsWith("utun")) {
    return {
      fullTunnel: true,
      iface: zero_route.netif,
      gateway: zero_route.gateway || upper_route.gateway || null,
    };
  }
  return { fullTunnel: false, iface: null, gateway: null };
}

function parse_utun(output) {
  let matches = output.matchAll(/^(utun\d+):/gm);
  let values = [];
  for (let match of matches) {
    values.push(match[1]);
  }
  return uniq(values);
}

function parse_dns_resolvers(output) {
  let matches = output.matchAll(/nameserver\[\d+\]\s*:\s*(\S+)/g);
  let resolvers = [];
  for (let match of matches) {
    resolvers.push(match[1]);
  }
  return uniq(resolvers);
}

function is_private_or_local_resolver(ip) {
  if (!ip) return false;
  let normalized = String(ip).toLowerCase();
  if (normalized === "::1") return true;
  if (normalized.startsWith("fe80:")) return true;
  if (normalized.startsWith("fd") || normalized.startsWith("fc")) return true;
  if (normalized.startsWith("127.")) return true;
  if (normalized.startsWith("10.")) return true;
  if (normalized.startsWith("192.168.")) return true;
  if (normalized.startsWith("169.254.")) return true;
  let octets = normalized.split(".");
  if (octets.length === 4) {
    let first = Number(octets[0]);
    let second = Number(octets[1]);
    if (first === 172 && second >= 16 && second <= 31) return true;
  }
  return false;
}

function snapshot_has_tunneled_routing(snapshot) {
  if (!snapshot || typeof snapshot !== "object") return false;
  if (typeof snapshot.defaultInterface === "string" && snapshot.defaultInterface.startsWith("utun")) return true;
  if (typeof snapshot.fullTunnelInterface === "string" && snapshot.fullTunnelInterface.startsWith("utun")) return true;
  return false;
}

function routing_summary_label(snapshot) {
  if (!snapshot || typeof snapshot !== "object") return "unknown";
  if (typeof snapshot.defaultInterface === "string" && snapshot.defaultInterface.startsWith("utun")) {
    return "default:" + snapshot.defaultInterface;
  }
  if (typeof snapshot.fullTunnelInterface === "string" && snapshot.fullTunnelInterface.startsWith("utun")) {
    return "split-full-tunnel:" + snapshot.fullTunnelInterface;
  }
  if (typeof snapshot.defaultInterface === "string" && snapshot.defaultInterface) {
    return "default:" + snapshot.defaultInterface;
  }
  return "unknown";
}

function detect_vpn_provider_processes(pgrep_text) {
  let providers = [];
  let lines = pgrep_text.split("\n");
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i].trim();
    if (!line) continue;
    let lower = line.toLowerCase();
    if (lower.includes("expressvpn")) providers.push("ExpressVPN");
    if (lower.includes("nordvpn")) providers.push("NordVPN");
    if (lower.includes("tailscaled") || lower.includes("tailscale")) providers.push("Tailscale");
    if (lower.includes("wireguard")) providers.push("WireGuard");
    if (lower.includes("openvpn")) providers.push("OpenVPN");
    if (lower.includes("zerotier")) providers.push("ZeroTier");
  }
  return uniq(providers);
}

export { snapshot_has_tunneled_routing, routing_summary_label };

export async function run() {
  let snapshot = {
    timestamp: new Date().toISOString(),
    defaultInterface: null,
    defaultGateway: null,
    fullTunnelInterface: null,
    fullTunnelGateway: null,
    utunInterfaces: [],
    publicIPv4: null,
    publicIPv6: null,
    dnsResolvers: [],
    localOrPrivateResolvers: [],
    firewallEnabled: null,
    stealthMode: null,
    vpnProviders: [],
  };

  let route_result = await run_cmd("route", ["-n", "get", "default"]);
  let inet_routes_result = await run_cmd("netstat", ["-rn", "-f", "inet"]);
  let full_tunnel = { fullTunnel: false, iface: null, gateway: null };
  let inet_routes = [];
  if (inet_routes_result.ok) {
    inet_routes = parse_inet_routes(inet_routes_result.stdout);
    full_tunnel = detect_ipv4_full_tunnel(inet_routes);
    if (full_tunnel.fullTunnel) {
      snapshot.fullTunnelInterface = full_tunnel.iface;
      snapshot.fullTunnelGateway = full_tunnel.gateway;
    }
  }
  if (route_result.ok) {
    let route = parse_route(route_result.stdout);
    snapshot.defaultInterface = route.iface;
    snapshot.defaultGateway = route.gateway;
  }

  let ifconfig_result = await run_cmd("ifconfig", ["-a"]);
  if (ifconfig_result.ok) {
    snapshot.utunInterfaces = parse_utun(ifconfig_result.stdout);
  }

  let expressvpn_status = null;
  let expressvpn_bin = await run_cmd("zsh", ["-lc", "command -v expressvpn"]);
  if (expressvpn_bin.ok && expressvpn_bin.stdout) {
    let status = await run_cmd("expressvpn", ["status"]);
    expressvpn_status = {
      available: true,
      ok: status.ok,
      raw: (status.stdout || status.stderr || "").split("\n").slice(0, 6).join("\n"),
      connected: /connected to/i.test(status.stdout || ""),
    };
  } else {
    expressvpn_status = { available: false, ok: false, raw: null, connected: false };
  }

  let pgrep_result = await run_cmd("pgrep", ["-lf", "expressvpn|nordvpn|tailscale|tailscaled|wireguard|openvpn|zerotier"]);
  if (pgrep_result.ok && pgrep_result.stdout) {
    snapshot.vpnProviders = detect_vpn_provider_processes(pgrep_result.stdout);
  }
  if (expressvpn_status.connected && snapshot.vpnProviders.indexOf("ExpressVPN") === -1) {
    snapshot.vpnProviders.push("ExpressVPN");
  }

  let ipv4_result = await run_cmd("curl", ["-4s", "--max-time", "8", "https://ifconfig.io"]);
  if (ipv4_result.ok && ipv4_result.stdout) {
    snapshot.publicIPv4 = ipv4_result.stdout.split("\n")[0].trim();
  }

  let ipv6_result = await run_cmd("curl", ["-6s", "--max-time", "8", "https://ifconfig.io"]);
  if (ipv6_result.ok && ipv6_result.stdout) {
    snapshot.publicIPv6 = ipv6_result.stdout.split("\n")[0].trim();
  }

  let dns_result = await run_cmd("scutil", ["--dns"]);
  if (dns_result.ok) {
    snapshot.dnsResolvers = parse_dns_resolvers(dns_result.stdout);
    let local = [];
    for (let i = 0; i < snapshot.dnsResolvers.length; i += 1) {
      let resolver = snapshot.dnsResolvers[i];
      if (is_private_or_local_resolver(resolver)) local.push(resolver);
    }
    snapshot.localOrPrivateResolvers = local;
  }

  let findings = [];
  let tunneled = snapshot_has_tunneled_routing(snapshot);
  let route_label = routing_summary_label(snapshot);
  findings.push({
    severity: tunneled ? "info" : "low",
    category: "network",
    item: "VPN routing posture",
    evidence: "Routing: " + route_label + " | utun interfaces: " + (snapshot.utunInterfaces.join(", ") || "none"),
    whyItMatters: "Routing and tunnel interface state help verify whether VPN traffic is actually tunneled.",
    confidence: route_result.ok ? "high" : "medium",
    recommendedNextStep: tunneled ? "Confirm this matches expected VPN state." : "If a VPN should be active, verify the client status and routing table.",
  });

  if (snapshot.vpnProviders.length > 0 || expressvpn_status.connected) {
    findings.push({
      severity: "info",
      category: "network",
      item: "VPN provider processes detected",
      evidence: "Providers: " + (snapshot.vpnProviders.join(", ") || "none") + (expressvpn_status && expressvpn_status.raw ? "\nExpressVPN status:\n" + expressvpn_status.raw : ""),
      whyItMatters: "Process-level VPN presence is a weak signal that should be cross-checked against routing and DNS.",
      confidence: "medium",
      recommendedNextStep: "Use routing + DNS + egress IP together to confirm effective tunnel state.",
    });
  }

  if (tunneled && snapshot.localOrPrivateResolvers.length > 0) {
    findings.push({
      severity: "medium",
      category: "network",
      item: "Local/private DNS resolvers while tunneled",
      evidence: snapshot.localOrPrivateResolvers.join(", "),
      whyItMatters: "This can indicate split DNS or a DNS leak depending on VPN configuration and resolver ownership.",
      confidence: "medium",
      recommendedNextStep: "Verify these resolvers are expected for the VPN client (for example, VPN-provided private DNS).",
    });
  }

  if (!snapshot.publicIPv4) {
    findings.push({
      severity: "low",
      category: "network",
      item: "Public IPv4 egress check unavailable",
      evidence: ipv4_result.stderr || ipv4_result.stdout || "curl -4 to ifconfig.io failed",
      whyItMatters: "Public egress IP is useful for verifying VPN transitions and leak detection.",
      confidence: "high",
      recommendedNextStep: "Retry when outbound network access to ifconfig.io is available.",
    });
  }

  let data = {
    snapshot,
    route: route_result.ok ? parse_route(route_result.stdout) : null,
    inetRoutes: inet_routes,
    fullTunnel: full_tunnel,
    expressvpnStatus: expressvpn_status,
    dns: {
      resolvers: snapshot.dnsResolvers,
      localOrPrivateResolvers: snapshot.localOrPrivateResolvers,
      rawAvailable: dns_result.ok,
    },
    egress: {
      ipv4: snapshot.publicIPv4,
      ipv6: snapshot.publicIPv6,
      ipv4Error: ipv4_result.ok ? null : (ipv4_result.stderr || ipv4_result.stdout || "curl -4 failed"),
      ipv6Error: ipv6_result.ok ? null : (ipv6_result.stderr || ipv6_result.stdout || "curl -6 failed"),
    },
    summary: {
      tunneled,
      routingLabel: route_label,
      defaultInterface: snapshot.defaultInterface,
      fullTunnelInterface: snapshot.fullTunnelInterface,
      utunCount: snapshot.utunInterfaces.length,
      providerCount: snapshot.vpnProviders.length,
      dnsResolverCount: snapshot.dnsResolvers.length,
      localResolverCount: snapshot.localOrPrivateResolvers.length,
    },
    errors: {
      route: route_result.ok ? null : (route_result.stderr || route_result.stdout || "route default failed"),
      inetRoutes: inet_routes_result.ok ? null : (inet_routes_result.stderr || inet_routes_result.stdout || "netstat -rn -f inet failed"),
      ifconfig: ifconfig_result.ok ? null : (ifconfig_result.stderr || ifconfig_result.stdout || "ifconfig failed"),
      dns: dns_result.ok ? null : (dns_result.stderr || dns_result.stdout || "scutil --dns failed"),
    },
  };

  return { findings, data };
}

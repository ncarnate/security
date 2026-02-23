export const KNOWN_APPLE_PROCESSES = new Set([
  "kernel_task",
  "launchd",
  "logd",
  "UserEventAgent",
  "cfprefsd",
  "distnoted",
  "trustd",
  "syslogd",
  "configd",
  "mDNSResponder",
  "opendirectoryd",
  "securityd",
  "remoted",
  "coreduetd",
  "mds",
  "mds_stores",
  "diskarbitrationd",
  "WindowServer",
  "Finder",
  "Dock",
  "SystemUIServer",
  "loginwindow",
  "pboard",
  "sharingd",
  "airportd",
  "bluetoothd",
  "coreaudiod",
  "powerd",
  "thermalmonitord",
  "notifyd",
  "fseventsd",
  "nsurlsessiond",
  "lsd",
  "iconservicesagent",
  "containermanagerd",
  "symptomsd",
  "rapportd",
  "cloudd",
  "bird",
  "secd",
  "mediaremoted",
  "ControlCenter",
  "CommCenter",
  "apsd",
  "NotificationCenter",
  "runningboardd",
  "networkserviceproxy",
  "EndpointSecuritySystemExtension",
]);

export const KNOWN_APPLE_LAUNCHD_PREFIXES = ["com.apple.", "com.openssh."];

export const KNOWN_COMMON_APP_PREFIXES = [
  "com.google.",
  "com.microsoft.",
  "com.docker.",
  "com.1password.",
  "com.crowdstrike.",
  "com.objective-see.",
  "org.mozilla.",
  "com.brave.",
  "com.raycast.",
  "com.anthropic.",
  "com.linear.",
  "com.figma.",
  "io.tailscale.",
  "com.zerotier.",
  "com.nordvpn.",
  "com.wireguard.",
  "com.expressvpn.",
  "us.zoom.",
  "com.slack.",
  "com.tinyspeck.",
  "homebrew.mxcl.",
  "Adobe_Genuine_Software_Integrity_Service",
];

export const SUSPICIOUS_PATHS = [
  "/tmp/",
  "/var/tmp/",
  "/private/tmp/",
  "/private/var/tmp/",
  "/Users/*/Downloads/",
  "/Users/*/.Trash/",
];

export const SUSPICIOUS_LAUNCHD_PATTERNS = [
  /^[a-z]{1,3}\.[a-z]{3,8}$/,
  /update.*helper/i,
  /com\.apple\.[a-z]+d$/,
];

export const KNOWN_ROOT_CA_ISSUER_PATTERNS = [
  "Apple Root CA",
  "Apple Public EV",
  "DigiCert",
  "Let's Encrypt",
  "Google Trust Services",
  "GlobalSign",
  "Sectigo",
  "Comodo",
  "Entrust",
  "ISRG Root",
  "Baltimore CyberTrust",
  "Amazon Root CA",
  "Microsoft RSA Root",
  "Starfield",
  "Go Daddy Root",
  "GeoTrust",
  "VeriSign",
  "Trustwave",
  "USERTrust",
  "IdenTrust",
  "Buypass",
  "SwissSign",
  "HARICA",
  "Actalis",
  "SecureTrust",
  "QuoVadis",
  "Telia",
  "D-TRUST",
  "T-TeleSec",
  "AffirmTrust",
  "TrustAsia",
  "eMudhra",
];

export const KNOWN_APPLE_SYSTEM_EXTENSION_PREFIXES = [
  "com.apple.",
];

export function is_apple_process(name) {
  return KNOWN_APPLE_PROCESSES.has(name);
}

export function is_suspicious_path(path) {
  if (!path) return false;
  let lower = String(path).toLowerCase();
  for (let i = 0; i < SUSPICIOUS_PATHS.length; i += 1) {
    let pattern = SUSPICIOUS_PATHS[i].replace(/\*/g, "[^/]+");
    if (new RegExp(pattern, "i").test(lower)) {
      return true;
    }
  }
  return false;
}

export function classify_launchd_label(label) {
  if (!label) return "unknown";
  for (let i = 0; i < KNOWN_APPLE_LAUNCHD_PREFIXES.length; i += 1) {
    if (label.startsWith(KNOWN_APPLE_LAUNCHD_PREFIXES[i])) return "apple";
  }
  for (let i = 0; i < KNOWN_COMMON_APP_PREFIXES.length; i += 1) {
    if (label.startsWith(KNOWN_COMMON_APP_PREFIXES[i])) return "known-app";
  }
  for (let i = 0; i < SUSPICIOUS_LAUNCHD_PATTERNS.length; i += 1) {
    if (SUSPICIOUS_LAUNCHD_PATTERNS[i].test(label)) return "suspicious";
  }
  return "unknown";
}

export function is_known_root_issuer(issuer) {
  if (!issuer) return false;
  for (let i = 0; i < KNOWN_ROOT_CA_ISSUER_PATTERNS.length; i += 1) {
    if (String(issuer).includes(KNOWN_ROOT_CA_ISSUER_PATTERNS[i])) return true;
  }
  return false;
}

export function is_known_apple_system_extension(identifier) {
  if (!identifier) return false;
  for (let i = 0; i < KNOWN_APPLE_SYSTEM_EXTENSION_PREFIXES.length; i += 1) {
    if (identifier.startsWith(KNOWN_APPLE_SYSTEM_EXTENSION_PREFIXES[i])) return true;
  }
  return false;
}

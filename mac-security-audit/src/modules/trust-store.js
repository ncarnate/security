import { X509Certificate } from "crypto";
import { is_known_root_issuer } from "../allowlist.js";
import { run_cmd } from "../utils.js";

function extract_pem_blocks(text) {
  let blocks = [];
  if (!text) return blocks;
  let re = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
  let matches = text.match(re) || [];
  for (let i = 0; i < matches.length; i += 1) {
    blocks.push(matches[i]);
  }
  return blocks;
}

function parse_certs_from_pem_output(text, source) {
  let pem_blocks = extract_pem_blocks(text);
  let certs = [];
  for (let i = 0; i < pem_blocks.length; i += 1) {
    let pem = pem_blocks[i];
    try {
      let cert = new X509Certificate(pem);
      let issuer = cert.issuer || "";
      let subject = cert.subject || "";
      certs.push({
        source,
        subject,
        issuer,
        fingerprint256: cert.fingerprint256 || null,
        validFrom: cert.validFrom || null,
        validTo: cert.validTo || null,
        selfSignedLikely: subject && issuer && subject === issuer,
        knownIssuer: is_known_root_issuer(issuer),
      });
    } catch (error) {
      certs.push({
        source,
        parseError: String(error && error.message ? error.message : error),
        knownIssuer: false,
      });
    }
  }
  return certs;
}

function normalize_trust_dump(result) {
  let raw = result.stdout || result.stderr || "";
  let lower = raw.toLowerCase();
  let unavailable = !result.ok && (lower.includes("no keychain is available") || lower.includes("trust settings file") || lower.includes("no trust settings"));
  let empty_like = lower.includes("no trust settings") || lower.includes("no keychain is available");
  return {
    ok: result.ok,
    raw,
    unavailable,
    emptyLike: empty_like,
    hasOverrides: Boolean(raw && !empty_like && raw.length > 0),
    preview: raw.slice(0, 2000),
  };
}

export async function run() {
  let home = process.env.HOME || "";
  let user_keychain = home + "/Library/Keychains/login.keychain-db";

  let results = await Promise.all([
    run_cmd("security", ["dump-trust-settings", "-d"]),
    run_cmd("security", ["dump-trust-settings", "-u"]),
    run_cmd("security", ["find-certificate", "-a", "-p", "/Library/Keychains/System.keychain"]),
    run_cmd("security", ["find-certificate", "-a", "-p", user_keychain]),
  ]);

  let admin_trust = normalize_trust_dump(results[0]);
  let user_trust = normalize_trust_dump(results[1]);
  let system_certs = parse_certs_from_pem_output(results[2].stdout || "", "system");
  let user_certs = parse_certs_from_pem_output(results[3].stdout || "", "user");

  let unknown_issuer_certs = [];
  let all = system_certs.concat(user_certs);
  for (let i = 0; i < all.length; i += 1) {
    let cert = all[i];
    if (cert.parseError) continue;
    if (cert.knownIssuer) continue;
    unknown_issuer_certs.push(cert);
  }

  let findings = [];

  if (admin_trust.hasOverrides) {
    findings.push({
      severity: "medium",
      category: "trust-store",
      item: "Admin trust settings overrides present",
      evidence: admin_trust.preview,
      whyItMatters: "Trust settings overrides can change certificate validation behavior and persist across scans.",
      confidence: "medium",
      recommendedNextStep: "Review each admin-domain trust override and confirm it is intentional.",
    });
  }

  if (user_trust.hasOverrides) {
    findings.push({
      severity: "high",
      category: "trust-store",
      item: "User trust settings overrides present",
      evidence: user_trust.preview,
      whyItMatters: "User-domain trust overrides can silently trust or distrust certificates beyond system defaults.",
      confidence: "medium",
      recommendedNextStep: "Review user trust settings and remove unexpected overrides.",
    });
  }

  let max_unknown_findings = 15;
  for (let i = 0; i < unknown_issuer_certs.length && i < max_unknown_findings; i += 1) {
    let cert = unknown_issuer_certs[i];
    findings.push({
      severity: cert.source === "user" ? "medium" : "low",
      category: "trust-store",
      item: "Certificate issuer not in known root allowlist",
      evidence: "Source: " + cert.source + "\nIssuer: " + String(cert.issuer) + "\nSubject: " + String(cert.subject) + (cert.fingerprint256 ? "\nSHA256: " + cert.fingerprint256 : ""),
      whyItMatters: "Unexpected issuers may indicate enterprise roots, security tooling, or malicious trust anchors and should be reviewed.",
      confidence: "low",
      recommendedNextStep: "Validate the certificate purpose and issuer. Add trusted enterprise roots to the allowlist only after review.",
    });
  }

  let data = {
    trustSettings: {
      admin: admin_trust,
      user: user_trust,
    },
    systemCertificates: system_certs,
    userCertificates: user_certs,
    summary: {
      systemCertificateCount: system_certs.length,
      userCertificateCount: user_certs.length,
      unknownIssuerCount: unknown_issuer_certs.length,
      adminTrustOverridesPresent: admin_trust.hasOverrides,
      userTrustOverridesPresent: user_trust.hasOverrides,
    },
    errors: {
      systemKeychain: results[2].ok ? null : (results[2].stderr || results[2].stdout || "system keychain certificate enumeration failed"),
      userKeychain: results[3].ok ? null : (results[3].stderr || results[3].stdout || "user keychain certificate enumeration failed"),
    },
  };

  return { findings, data };
}

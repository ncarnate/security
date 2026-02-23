export default {
  mac_infra_audit: {
    overlay: {
      expectedNetworks: [],
      allowedOverlayPorts: [],
      deniedOverlayPorts: [9993, 88]
    },
    devHygiene: {
      scanPaths: [],
      excludePatterns: ["node_modules", ".git", "dist", "build", ".next", "vendor"],
      scanExtensions: [".js", ".ts", ".json", ".cfg", ".toml", ".yaml", ".yml"]
    }
  }
};

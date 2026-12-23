// CycloneDX SBOM from the real lockfile. No network and no extra package.
// Usage: node tools/security/sbom.mjs [--out sbom.cdx.json]
import fs from "node:fs";
import path from "node:path";

const lockPath = "package-lock.json";
if (!fs.existsSync(lockPath)) {
  console.error("sbom: package-lock.json not found. Run npm install first.");
  process.exit(1);
}

const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
const root = lock.packages?.[""] ?? {};
const packages = lock.packages ?? {};

const components = [];
for (const [key, meta] of Object.entries(packages)) {
  if (!key || key === "") continue;
  if (!meta || typeof meta !== "object") continue;
  if (meta.link) continue;
  const name = key.includes("node_modules/") ? key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length) : key;
  if (!meta.version) continue;
  const purlName = name.startsWith("@") ? `%40${name.slice(1)}` : name;
  components.push({
    type: "library",
    name,
    version: meta.version,
    purl: `pkg:npm/${purlName}@${meta.version}`,
    scope: meta.dev ? "optional" : "required",
    ...(meta.resolved ? { externalReferences: [{ type: "distribution", url: meta.resolved }] } : {}),
  });
}

components.sort((a, b) => a.name.localeCompare(b.name));

const sbom = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    tools: [{ vendor: "sentinel-atlas", name: "tools/security/sbom.mjs", version: "1" }],
    component: {
      type: "application",
      name: root.name || "sentinel-backend",
      version: root.version || "0.0.0",
    },
  },
  components,
};

const outIndex = process.argv.indexOf("--out");
const out = outIndex > -1 ? process.argv[outIndex + 1] : "sbom.cdx.json";
fs.writeFileSync(out, JSON.stringify(sbom, null, 2) + "\n");

// Gate: an empty or tiny SBOM means the lockfile changed shape, not that the app is safe.
const minimum = 10;
if (components.length < minimum) {
  console.error(`sbom: only ${components.length} component(s) found. Expected at least ${minimum}. The lockfile is not what this gate expects.`);
  process.exit(1);
}
const devCount = components.filter((c) => c.scope === "optional").length;
console.log(`sbom: ${components.length} components (${components.length - devCount} runtime, ${devCount} dev) -> ${path.resolve(out)}`);

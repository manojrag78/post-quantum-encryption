import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = dirname(fileURLToPath(import.meta.url));

let cachedAddon = null;

function resolvePlatformTriple() {
  const { platform, arch } = process;
  if (platform === "win32" && arch === "x64") return "win32-x64-msvc";
  if (platform === "win32" && arch === "arm64") return "win32-arm64-msvc";
  if (platform === "linux" && arch === "x64") return "linux-x64-gnu";
  if (platform === "linux" && arch === "arm64") return "linux-arm64-gnu";
  if (platform === "darwin" && arch === "x64") return "darwin-x64";
  if (platform === "darwin" && arch === "arm64") return "darwin-arm64";
  throw new Error(`Unsupported platform/architecture: ${platform}/${arch}`);
}

export function loadNative() {
  if (cachedAddon !== null) {
    return cachedAddon;
  }

  const triple = resolvePlatformTriple();
  const candidates = [
    join(__dirname, "..", `quantumshield-pqc.${triple}.node`),
    join(__dirname, "..", "quantumshield-pqc.node"),
  ];

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      cachedAddon = require(candidate);
      return cachedAddon;
    }
  }

  const pkgName = `quantumshield-crypto-${triple}`;
  try {
    cachedAddon = require(pkgName);
    return cachedAddon;
  } catch (err) {
    throw new Error(
      `Failed to load QuantumShield native addon for ${triple}. Tried local binaries and package "${pkgName}": ${err.message}`
    );
  }
}

export function requireFeature(featureName) {
  const addon = loadNative();
  const features = addon.supportedFeatures();
  if (!features.includes(featureName)) {
    throw new Error(
      `QuantumShield native binary was compiled without the "${featureName}" feature (enabled: [${features.join(", ")}])`
    );
  }
  return addon;
}

export function toBytes(input) {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (typeof input === "string") {
    return new TextEncoder().encode(input);
  }
  throw new TypeError("Expected Uint8Array or string");
}

/**
 * Overwrite a sensitive Uint8Array buffer with zeros in place.
 */
export function zeroize(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("Expected Uint8Array");
  }
  bytes.fill(0);
}

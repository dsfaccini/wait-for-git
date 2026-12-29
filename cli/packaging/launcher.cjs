#!/usr/bin/env node
"use strict";

const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const NPM_ROOT_PACKAGE = "wait-for-git";

const PLATFORM_PACKAGES = Object.assign(Object.create(null), {
  "linux-x64": "wait-for-git-linux-x64",
  "linux-arm64": "wait-for-git-linux-arm64",
  "darwin-x64": "wait-for-git-darwin-x64",
  "darwin-arm64": "wait-for-git-darwin-arm64",
});

function fail(message) {
  console.error(message);
  process.exit(1);
}

function isRegularFile(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function resolvePlatformPackageJson(pkgRoot, platformPackage) {
  const nested = path.join(
    pkgRoot,
    "node_modules",
    platformPackage,
    "package.json",
  );
  if (isRegularFile(nested)) {
    return nested;
  }

  // Walk upward only within an enclosing node_modules tree so directories
  // above the project root (such as /tmp/node_modules) are never consulted.
  let nmDir = path.dirname(pkgRoot);
  while (path.basename(nmDir) === "node_modules") {
    const candidate = path.join(nmDir, platformPackage, "package.json");
    if (isRegularFile(candidate)) {
      return candidate;
    }
    const ownerDir = path.dirname(nmDir);
    const ownerParent = path.dirname(ownerDir);
    if (path.basename(ownerParent) === "node_modules") {
      nmDir = ownerParent;
    } else if (
      path.basename(ownerParent).startsWith("@") &&
      path.basename(path.dirname(ownerParent)) === "node_modules"
    ) {
      nmDir = path.dirname(ownerParent);
    } else {
      break;
    }
  }

  if (process.versions && process.versions.pnp) {
    try {
      return require("node:module")
        .createRequire(__filename)
        .resolve(`${platformPackage}/package.json`);
    } catch {
      return null;
    }
  }

  return null;
}

const pkgRoot = path.resolve(path.dirname(fs.realpathSync(__filename)), "..");

let launcherPkgJson;
try {
  launcherPkgJson = JSON.parse(
    fs.readFileSync(path.join(pkgRoot, "package.json"), "utf8"),
  );
} catch (error) {
  fail(
    `wfg: failed to read launcher package.json: ${error instanceof Error ? error.message : String(error)}`,
  );
}

const command =
  launcherPkgJson &&
  typeof launcherPkgJson === "object" &&
  typeof launcherPkgJson.name === "string" &&
  launcherPkgJson.name.length > 0
    ? launcherPkgJson.name
    : "wfg";

const targetKey = `${process.platform}-${process.arch}`;
if (!Object.prototype.hasOwnProperty.call(PLATFORM_PACKAGES, targetKey)) {
  const supported = Object.keys(PLATFORM_PACKAGES).join(", ");
  fail(
    `${command}: unsupported platform ${targetKey}. Supported targets: ${supported}.`,
  );
}

const platformPackage = PLATFORM_PACKAGES[targetKey];

const platformPkgJsonPath = resolvePlatformPackageJson(
  pkgRoot,
  platformPackage,
);
if (platformPkgJsonPath === null) {
  fail(
    `${command}: optional dependency ${platformPackage} is not installed. ` +
      `npm skips optional dependencies when --no-optional or --omit=optional is set. ` +
      `Reinstall ${NPM_ROOT_PACKAGE} without omitting optional dependencies (for example: npm install -g ${NPM_ROOT_PACKAGE}).`,
  );
}

let platformPkgJson;
try {
  platformPkgJson = JSON.parse(fs.readFileSync(platformPkgJsonPath, "utf8"));
} catch (error) {
  fail(
    `${command}: failed to read ${platformPackage}/package.json: ${error instanceof Error ? error.message : String(error)}`,
  );
}

if (
  !platformPkgJson ||
  typeof platformPkgJson !== "object" ||
  platformPkgJson.name !== platformPackage
) {
  fail(
    `${command}: invalid package metadata in ${platformPackage}/package.json (expected name ${platformPackage}).`,
  );
}

if (
  typeof launcherPkgJson.version !== "string" ||
  launcherPkgJson.version.length === 0 ||
  platformPkgJson.version !== launcherPkgJson.version
) {
  fail(
    `${command}: version mismatch between ${command} (${String(launcherPkgJson.version)}) and ${platformPackage} (${String(platformPkgJson.version)}). Reinstall ${NPM_ROOT_PACKAGE} (for example: npm install -g ${NPM_ROOT_PACKAGE}) so both packages match.`,
  );
}

const platformPkgDir = path.dirname(platformPkgJsonPath);
const candidateBinary = path.join(platformPkgDir, "bin", "wfg");

let realPkgDir;
let realBinary;
try {
  realPkgDir = fs.realpathSync(platformPkgDir);
  realBinary = fs.realpathSync(candidateBinary);
} catch {
  fail(
    `${command}: binary not found at ${candidateBinary}. Reinstall ${platformPackage} to restore it.`,
  );
}

const relative = path.relative(realPkgDir, realBinary);
if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) {
  fail(
    `${command}: resolved binary ${realBinary} escapes package directory ${realPkgDir}.`,
  );
}

let binaryStat;
try {
  binaryStat = fs.statSync(realBinary);
} catch {
  fail(
    `${command}: binary not accessible at ${realBinary}. Reinstall ${platformPackage} to restore it.`,
  );
}

if (!binaryStat.isFile()) {
  fail(`${command}: expected ${realBinary} to be a regular file.`);
}

const child = spawn(realBinary, process.argv.slice(2), { stdio: "inherit" });

for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(sig, () => {
    if (child.exitCode === null && child.signalCode === null) {
      try {
        child.kill(sig);
      } catch {
        // Child exited between state check and kill().
      }
    }
  });
}

child.on("error", (error) => {
  fail(`${command}: failed to execute ${realBinary}: ${error.message}`);
});

child.on("exit", (code, signal) => {
  if (signal) {
    const sigNum = os.constants.signals[signal] || 0;
    const fallbackCode = sigNum ? 128 + sigNum : 1;
    process.removeAllListeners(signal);
    if (process.pid !== 1) {
      process.kill(process.pid, signal);
      setImmediate(() => process.exit(fallbackCode));
      return;
    }
    process.exit(fallbackCode);
  }
  process.exit(code ?? 1);
});

import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const gatewayDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const distDir = join(gatewayDir, "dist");
const wranglerBin = join(
  gatewayDir,
  "node_modules",
  ".bin",
  process.platform === "win32" ? "wrangler.cmd" : "wrangler",
);

function stripJsoncComments(input) {
  let output = "";
  let inString = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    const next = input[i + 1];
    if (inString) {
      output += ch ?? "";
      if (ch === "\\" && next !== undefined) {
        output += next;
        i += 1;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      output += ch;
    } else if (ch === "/" && next === "/") {
      i += 2;
      while (i < input.length && input[i] !== "\n") {
        i += 1;
      }
      if (i < input.length) {
        output += "\n";
      }
    } else if (ch === "/" && next === "*") {
      i += 2;
      while (i + 1 < input.length && !(input[i] === "*" && input[i + 1] === "/")) {
        i += 1;
      }
      i += 1;
    } else if (ch !== undefined) {
      output += ch;
    }
  }
  return output;
}

if (!existsSync(wranglerBin)) {
  throw new Error(`Missing local Wrangler binary at ${wranglerBin}`);
}

const gatewayConfigPath = join(gatewayDir, "wrangler.jsonc");
const gatewayConfig = JSON.parse(stripJsoncComments(readFileSync(gatewayConfigPath, "utf8")));
const compatibilityDate = gatewayConfig.compatibility_date;
if (typeof compatibilityDate !== "string" || compatibilityDate.length === 0) {
  throw new Error("gateway/wrangler.jsonc is missing compatibility_date");
}

mkdirSync(distDir, { recursive: true });
const tempRoot = mkdtempSync(join(tmpdir(), "wfg-wrangler-build-"));

try {
  const gatewayOutDir = join(tempRoot, "gateway");
  const adminOutDir = join(tempRoot, "admin");
  const adminConfigPath = join(tempRoot, "wrangler.admin.jsonc");

  writeFileSync(
    adminConfigPath,
    JSON.stringify(
      {
        name: "wfg-admin",
        main: resolve(gatewayDir, "src/admin.ts"),
        compatibility_date: compatibilityDate,
        workers_dev: false,
        preview_urls: false,
        limits: {
          cpu_ms: 50,
        },
      },
      null,
      2,
    ),
    "utf8",
  );

  execFileSync(
    wranglerBin,
    ["deploy", "--dry-run", "--outdir", gatewayOutDir, "--config", gatewayConfigPath],
    {
      cwd: gatewayDir,
      stdio: "inherit",
    },
  );
  execFileSync(
    wranglerBin,
    ["deploy", "--dry-run", "--outdir", adminOutDir, "--config", adminConfigPath],
    {
      cwd: gatewayDir,
      stdio: "inherit",
    },
  );

  cpSync(join(gatewayOutDir, "index.js"), join(distDir, "index.js"));
  cpSync(join(adminOutDir, "admin.js"), join(distDir, "admin.js"));
} finally {
  rmSync(tempRoot, { recursive: true, force: true });
}

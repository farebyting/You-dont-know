
import fs from "fs/promises";
import fsSync from "fs";
import path from "path";
import { spawn } from "child_process";
import { createProxyPool, getProviderConnections, getProxyPools } from "../../models/index.js";

function toBoolean(value) {
  if (value === "true") return true;
  if (value === "false") return false;
  return undefined;
}

const VALID_PROXY_TYPES = ["http", "vercel", "cloudflare", "deno"];

function normalizeProxyPoolInput(body = {}) {
  const name = typeof body?.name === "string" ? body.name.trim() : "";
  const proxyUrl = typeof body?.proxyUrl === "string" ? body.proxyUrl.trim() : "";
  const noProxy = typeof body?.noProxy === "string" ? body.noProxy.trim() : "";
  const isActive = body?.isActive === undefined ? true : body.isActive === true;
  const strictProxy = body?.strictProxy === true;
  const type = VALID_PROXY_TYPES.includes(body?.type) ? body.type : "http";

  if (!name) {
    return { error: "Name is required" };
  }

  if (!proxyUrl) {
    return { error: "Proxy URL is required" };
  }

  return { name, proxyUrl, noProxy, isActive, strictProxy, type };
}

function buildUsageMap(connections = []) {
  const usageMap = new Map();

  for (const connection of connections) {
    const proxyPoolId = connection?.providerSpecificData?.proxyPoolId;
    if (!proxyPoolId) continue;

    usageMap.set(proxyPoolId, (usageMap.get(proxyPoolId) || 0) + 1);
  }

  return usageMap;
}

// ── Scraper global state (survives frontend refresh) ───────────────────
if (!global._scraperState) {
  global._scraperState = {
    active: false,
    phase: "idle",
    logs: [],
    stats: { total: 0, created: 0, skipped: 0, failed: 0 },
    startedAt: null,
    finishedAt: null,
    error: null,
    binaryStdOut: "",
    binaryStdErr: "",
  };
}

const MAX_LOGS = 500;

function scraperLog(level, message) {
  const entry = {
    t: Date.now(),
    level,
    message: typeof message === "string" ? message : String(message),
  };
  console.log(`[SCRAPER] ${level.toUpperCase()} ${message}`);
  global._scraperState.logs.push(entry);
  if (global._scraperState.logs.length > MAX_LOGS) {
    global._scraperState.logs = global._scraperState.logs.slice(-MAX_LOGS);
  }
}

function getProxyScraperDir() {
  return path.resolve(process.cwd(), "..", "..", "proxy-scraper-checker");
}

function getProxyScraperExe(scraperDir) {
  const exeName = process.platform === "win32" ? "proxy-scraper-checker.exe" : "proxy-scraper-checker";
  return path.join(scraperDir, "target", "release", exeName);
}

function parseProxyLine(line, protocol) {
  const trimmed = String(line || "").trim();
  if (!trimmed || trimmed.startsWith("#")) return null;

  const withProtocol = trimmed.includes("://") ? trimmed : `${protocol}://${trimmed}`;
  let url;
  try {
    url = new URL(withProtocol);
  } catch {
    return null;
  }
  if (!url.hostname || !url.port) return null;
  return url.toString();
}

async function readScrapedProxyUrls(scraperDir) {
  const outputDir = path.join(scraperDir, "out", "proxies");
  const specs = [
    ["http", "http.txt"],
    ["socks4", "socks4.txt"],
    ["socks5", "socks5.txt"],
  ];
  const urls = [];
  for (const [protocol, fileName] of specs) {
    const filePath = path.join(outputDir, fileName);
    let text = "";
    try {
      text = await fs.readFile(filePath, "utf8");
    } catch (error) {
      if (error?.code === "ENOENT") {
        scraperLog("warn", `Output file not found: ${fileName} (skipping ${protocol})`);
        continue;
      }
      throw error;
    }
    const lines = text.split(/\r?\n/).filter((l) => l.trim());
    scraperLog("info", `Read ${lines.length} proxies from ${fileName}`);
    for (const line of lines) {
      const proxyUrl = parseProxyLine(line, protocol);
      if (proxyUrl) urls.push({ protocol, proxyUrl });
    }
  }
  return urls;
}

// ── Background scraper runner ──────────────────────────────────────────
async function runScraperInBackground() {
  const state = global._scraperState;
  state.active = true;
  state.phase = "starting";
  state.logs = [];
  state.stats = { total: 0, created: 0, skipped: 0, failed: 0 };
  state.startedAt = Date.now();
  state.finishedAt = null;
  state.error = null;
  state.binaryStdOut = "";
  state.binaryStdErr = "";

  try {
    const scraperDir = getProxyScraperDir();
    scraperLog("info", `Scraper directory: ${scraperDir}`);

    // Phase 1: Check binary exists
    state.phase = "checking-binary";
    const scraperExe = getProxyScraperExe(scraperDir);
    scraperLog("info", `Looking for binary: ${scraperExe}`);

    let exeExists = false;
    try {
      await fs.access(scraperExe);
      exeExists = true;
    } catch {
      exeExists = false;
    }

    if (!exeExists) {
      scraperLog("error", `Binary not found at: ${scraperExe}`);
      scraperLog("error", "Please build the proxy-scraper-checker first: cd proxy-scraper-checker && cargo build --release");
      state.error = "Binary not found. Run: cargo build --release in proxy-scraper-checker directory.";
      state.phase = "error";
      state.active = false;
      state.finishedAt = Date.now();
      return;
    }
    scraperLog("ok", "Binary found ✓");

    // Phase 2: Check config exists
    state.phase = "checking-config";
    const configPath = path.join(scraperDir, "config.toml");
    try {
      await fs.access(configPath);
      scraperLog("ok", "config.toml found ✓");
    } catch {
      scraperLog("warn", "config.toml not found — using defaults");
    }

    // Phase 3: Run the binary
    state.phase = "running";
    scraperLog("info", "Launching proxy-scraper-checker binary...");
    scraperLog("info", "This will scrape proxy sources and check them. May take 1-3 minutes.");

    const { stdout, stderr } = await new Promise<{ stdout: string; stderr: string }>((resolve, reject) => {
      const child = spawn(scraperExe, [], {
        cwd: scraperDir,
        windowsHide: true,
        env: { ...process.env, NO_COLOR: "1" },
      });
      let out = "";
      let err = "";

      child.stdout.on("data", (chunk) => {
        const text = chunk.toString();
        out += text;
        state.binaryStdOut = out;
        // Log non-empty lines as they come in
        for (const line of text.split(/\r?\n/)) {
          if (line.trim()) {
            scraperLog("binary", line.trim());
          }
        }
      });

      child.stderr.on("data", (chunk) => {
        const text = chunk.toString();
        err += text;
        state.binaryStdErr = err;
        for (const line of text.split(/\r?\n/)) {
          if (line.trim()) {
            scraperLog("binary-err", line.trim());
          }
        }
      });

      child.on("error", (err) => {
        scraperLog("error", `Failed to spawn process: ${err.message}`);
        reject(err);
      });

      child.on("close", (code) => {
        if (code === 0) {
          scraperLog("ok", `Binary completed successfully (exit code 0) ✓`);
          resolve({ stdout: out, stderr: err });
        } else {
          scraperLog("error", `Binary exited with code ${code}`);
          reject(new Error(`proxy-scraper-checker exited with code ${code}`));
        }
      });
    });

    // Phase 4: Read output files
    state.phase = "reading-output";
    scraperLog("info", "Reading scraped proxy output files...");
    const scraped = await readScrapedProxyUrls(scraperDir);
    scraperLog("ok", `Total valid proxies parsed from output: ${scraped.length}`);

    // Also check the JSON output for stats
    try {
      const jsonPath = path.join(scraperDir, "out", "proxies.json");
      const jsonText = await fs.readFile(jsonPath, "utf8");
      const jsonData = JSON.parse(jsonText);
      if (Array.isArray(jsonData)) {
        scraperLog("info", `JSON output contains ${jsonData.length} proxy entries`);
      }
    } catch {
      // JSON file optional
    }

    // Phase 5: Import into DB
    state.phase = "importing";
    scraperLog("info", "Importing proxies into database...");
    const existing = await getProxyPools();
    const existingUrls = new Set(existing.map((pool) => String(pool.proxyUrl || "").trim()));
    scraperLog("info", `Existing proxy pools in DB: ${existing.length}`);

    let created = 0;
    let skipped = 0;
    let failed = 0;
    const seen = new Set();

    for (let i = 0; i < scraped.length; i++) {
      const item = scraped[i];
      if (seen.has(item.proxyUrl) || existingUrls.has(item.proxyUrl)) {
        skipped += 1;
        continue;
      }
      seen.add(item.proxyUrl);
      try {
        const url = new URL(item.proxyUrl);
        const hostLabel = url.port ? `${url.hostname}:${url.port}` : url.hostname;
        await createProxyPool({
          name: `Scraped ${item.protocol.toUpperCase()} ${hostLabel}`,
          proxyUrl: item.proxyUrl,
          noProxy: "",
          type: "http",
          isActive: true,
          strictProxy: true,
          testStatus: "active",
          lastTestedAt: new Date().toISOString(),
          lastError: null,
        });
        existingUrls.add(item.proxyUrl);
        created += 1;
        if (created % 50 === 0) {
          scraperLog("info", `Imported ${created} proxies so far... (${i + 1}/${scraped.length} processed)`);
        }
      } catch (error) {
        scraperLog("warn", `Failed to import proxy ${item.proxyUrl}: ${error.message}`);
        failed += 1;
      }
    }

    state.stats = { total: scraped.length, created, skipped, failed };
    state.phase = "done";
    state.finishedAt = Date.now();
    state.active = false;

    scraperLog("ok", `════════════════════════════════════════════`);
    scraperLog("ok", `✓ Scraper finished!`);
    scraperLog("ok", `  Total scraped: ${scraped.length}`);
    scraperLog("ok", `  Created:       ${created}`);
    scraperLog("ok", `  Skipped:       ${skipped} (duplicates)`);
    scraperLog("ok", `  Failed:        ${failed}`);
    scraperLog("ok", `  Duration:      ${((state.finishedAt - state.startedAt) / 1000).toFixed(1)}s`);
    scraperLog("ok", `════════════════════════════════════════════`);
  } catch (error) {
    state.phase = "error";
    state.error = error.message || String(error);
    state.active = false;
    state.finishedAt = Date.now();
    scraperLog("error", `Scraper failed: ${error.message || error}`);
  }
}

// GET /api/proxy-pools - List proxy pools
export async function GET_handler(req, res) {
  try {
    const { searchParams } = new URL('http://localhost' + req.originalUrl);
    const isActive = toBoolean(searchParams.get("isActive"));
    const includeUsage = searchParams.get("includeUsage") === "true";

    const filter = {};
    if (isActive !== undefined) {
      filter.isActive = isActive;
    }

    const proxyPools = await getProxyPools(filter);

    if (!includeUsage) {
      return res.json({ proxyPools });
    }

    const connections = await getProviderConnections();
    const usageMap = buildUsageMap(connections);

    const enrichedProxyPools = proxyPools.map((pool) => ({
      ...pool,
      boundConnectionCount: usageMap.get(pool.id) || 0,
    }));

    return res.json({ proxyPools: enrichedProxyPools });
  } catch (error) {
    console.log("Error fetching proxy pools:", error);
    return res.status(500).json({ error: "Failed to fetch proxy pools" });
  }
}

// POST /api/proxy-pools - Create proxy pool
export async function POST_handler(req, res) {
  try {
    const body = req.body;
    if (body?.action === "run-scraper") {
      // Start background scraper job — returns immediately
      if (global._scraperState.active) {
        return res.status(409).json({ error: "Scraper is already running", phase: global._scraperState.phase });
      }

      // Kick off background task (fire-and-forget)
      runScraperInBackground().catch((err) => {
        console.error("[SCRAPER] Unhandled error in background:", err);
      });

      return res.json({
        ok: true,
        message: "Scraper started in background. Poll /api/proxy-pools/scraper-status for progress.",
        startedAt: global._scraperState.startedAt,
      });
    }

    const normalized = normalizeProxyPoolInput(body);

    if (normalized.error) {
      return res.status(400).json({ error: normalized.error });
    }

    const proxyPool = await createProxyPool(normalized);
    return res.status(201).json({ proxyPool });
  } catch (error) {
    console.log("Error creating proxy pool:", error);
    return res.status(500).json({ error: "Failed to create proxy pool", details: error?.message || String(error) });
  }
}
